//! 在线条目写路径:本地编辑 → 草稿 → 后台 CAS 提交 → 结果事件。
//!
//! UI 线程只负责把用户的编辑意图变成一条 [`OnlineCommand::Write`],真正的
//! 草稿构造、CAS 提交、冲突 rebase 都在 `pnb-online` 线程完成。写入串行化由
//! [`WriteState::gate`] 保证:两个并发写都以旧 `base_version` 出发时,后一个
//! 必然撞版本冲突,串行化让它看到前一个提交换来的新文档。
//!
//! # 会话代次与取消
//!
//! 每条写命令都携带 UI 提交时的 `start_generation`。任务拿到串行锁后、构造
//! 草稿后以及批量操作的每一步之前都核对「会话仍解锁且代次仍是它」;锁定/
//! 登出会同步清空暂存草稿并 abort 在途写任务,队列里尚未出队的旧写命令也
//! 会在出队时按代次丢弃。所有写事件只贴 `start_generation`,由 UI 再按当前
//! 代次过滤,绝不读取完成时的新会话代次。
//!
//! # 冲突处理
//!
//! - 只有「非创建的记录版本冲突」才暂存 rebase 后的草稿供覆盖重试
//!   ([`should_stage_retry`]);冲突事件明确带回 `retry_staged`,没有草稿的
//!   收藏/回收站/恢复/彻底删除/批量冲突只提示刷新后重做。
//! - 创建草稿冲突:绝不 rebase 成覆盖,终态放弃([`ConflictAdvice::CreateBlocked`])。
//! - Manifest 冲突 / 墓碑:`save_*` 返回终态冲突,UI 刷新后重做
//!   ([`ConflictAdvice::ReloadManifest`] / [`ConflictAdvice::Purged`])。
//!
//! 判定规则在 [`crate::online_write`](可移植、Linux 可测);本模块只做 client-core
//! 类型的搬运与网络调用。
//!
//! # 已知边界
//!
//! 批量操作(收藏、移动、恢复、彻底删除)按记录串行提交,不构成协议层原子
//! 批次:中途某条冲突/失败会停止后续记录,界面按服务器真实状态刷新。分类/标签
//! 的重命名与删除会级联改写条目,在线模式下暂不支持。

use std::collections::HashMap;
use std::sync::Mutex;

use pnb_client_core::{
    ConflictKind, ConflictPayload, Draft, EntryPayload, ManifestPayload, RemoteVaultService,
    SaveOutcome, ServiceError, SharedSettings,
};
use pnb_protocol::SCHEMA_VERSION;
use pnb_protocol::api::decode_id_hex;
use pnb_protocol::envelope::RecordKind;
use tokio::task::AbortHandle;

use crate::model::{Entry, now_secs};
use crate::online_write::{WriteConflictKind, session_matches, should_stage_retry};
use crate::win::online::bridge::EventSink;
use crate::win::online::events::{OnlineEvent, OnlineWrite, SafeError, SafeErrorKind};

/// 冲突后暂存、等待用户确认覆盖重试的条目草稿。
struct PendingDraft {
    label: &'static str,
    draft: Draft,
}

/// 写路径的跨任务共享状态。
pub(crate) struct WriteState {
    /// 串行化写入:并发写都以旧 `base_version` 出发会互相冲突。
    gate: tokio::sync::Mutex<()>,
    /// 冲突后暂存、等待用户确认重试的草稿(键为 UI 写入序号)。
    pending: Mutex<HashMap<u64, PendingDraft>>,
    /// 在途写任务的 abort 句柄;锁定/登出/关闭时同步取消。
    inflight: Mutex<Vec<AbortHandle>>,
}

impl WriteState {
    pub(crate) fn new() -> Self {
        Self {
            gate: tokio::sync::Mutex::new(()),
            pending: Mutex::new(HashMap::new()),
            inflight: Mutex::new(Vec::new()),
        }
    }

    /// 丢弃所有待重试草稿并取消在途写任务(锁定/登出/关闭时调用,敏感
    /// 字段随之清零)。
    pub(crate) fn clear(&self) {
        self.pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        let handles: Vec<AbortHandle> = {
            let mut inflight = self
                .inflight
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            inflight.drain(..).collect()
        };
        for handle in handles {
            handle.abort();
        }
    }

    /// 丢弃指定写入序号对应的待重试草稿(用户放弃覆盖时调用)。
    pub(crate) fn discard(&self, op: u64) {
        self.pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&op);
    }

    /// 登记一个在途写任务的 abort 句柄,并顺带回收已完成任务的句柄。
    pub(crate) fn register_inflight(&self, handle: AbortHandle) {
        let mut inflight = self
            .inflight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inflight.retain(|entry| !entry.is_finished());
        inflight.push(handle);
    }

    /// 在暂存锁内原子核对草稿代次仍等于当前已解锁会话,避免锁定清空后
    /// 又把旧代次明文草稿塞回表中。
    fn store(&self, op: u64, pending: PendingDraft, service: &RemoteVaultService) -> bool {
        let draft_generation = pending.draft.generation();
        let mut map = self
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !session_matches(
            draft_generation,
            service.session().generation(),
            service.session().is_unlocked(),
        ) {
            return false;
        }
        map.insert(op, pending);
        true
    }

    fn take(&self, op: u64) -> Option<PendingDraft> {
        self.pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&op)
    }
}

fn session_alive(service: &RemoteVaultService, generation: u64) -> bool {
    session_matches(
        generation,
        service.session().generation(),
        service.session().is_unlocked(),
    )
}

/// 执行一条写入命令(在后台任务的串行 gate 内调用)。
pub(crate) async fn perform_write(
    service: &RemoteVaultService,
    sink: &EventSink,
    state: &WriteState,
    op: u64,
    start_generation: u64,
    write: OnlineWrite,
) {
    let _guard = state.gate.lock().await;
    if !session_alive(service, start_generation) {
        return;
    }
    let label = write.stable_label();
    match write {
        OnlineWrite::Create { payload } => match service.begin_create(payload) {
            Ok(draft) if draft.generation() == start_generation => {
                save_entry(
                    service,
                    sink,
                    state,
                    op,
                    start_generation,
                    label,
                    draft,
                )
                .await;
            }
            Ok(_) => {}
            Err(error) => emit_write_error(service, sink, start_generation, &error, op, label).await,
        },
        OnlineWrite::Replace { payload } => {
            let record_id = match decode_id_hex(&payload.id) {
                Ok(id) => id,
                Err(_) => {
                    emit_invalid_input(sink, start_generation, op, label);
                    return;
                }
            };
            match service.begin_update(record_id) {
                Ok(mut draft) if draft.generation() == start_generation => {
                    // 编辑器给的负载是「可编辑字段」;创建时间与删除标记以服务器
                    // 为准,与本地 `update_entry` 的逐字段行为一致。
                    draft.payload.apply_editable_fields_from(&payload);
                    draft.payload.updated = now_secs();
                    if !session_alive(service, start_generation) {
                        return;
                    }
                    save_entry(
                        service,
                        sink,
                        state,
                        op,
                        start_generation,
                        label,
                        draft,
                    )
                    .await;
                }
                Ok(_) => {}
                Err(error) => emit_write_error(service, sink, start_generation, &error, op, label).await,
            }
        }
        OnlineWrite::SetFavorite { ids, favorite } => {
            for id in ids {
                if !session_alive(service, start_generation) {
                    return;
                }
                let record_id = match decode_id_hex(&id) {
                    Ok(record_id) => record_id,
                    Err(_) => {
                        emit_invalid_input(sink, start_generation, op, label);
                        return;
                    }
                };
                let outcome = match service.begin_update(record_id) {
                    Ok(mut draft) if draft.generation() == start_generation => {
                        draft.payload.favorite = favorite;
                        draft.payload.updated = now_secs();
                        if !session_alive(service, start_generation) {
                            return;
                        }
                        service.save_draft(&mut draft).await
                    }
                    Ok(_) => return,
                    Err(error) => {
                        emit_write_error(service, sink, start_generation, &error, op, label).await;
                        return;
                    }
                };
                if !handle_bulk_outcome(service, sink, start_generation, outcome, op, label).await {
                    return;
                }
            }
            if !session_alive(service, start_generation) {
                return;
            }
            emit_write_applied(sink, service, start_generation, op, label);
        }
        OnlineWrite::MoveToBin { ids } => {
            let now = now_secs();
            for id in ids {
                if !session_alive(service, start_generation) {
                    return;
                }
                let record_id = match decode_id_hex(&id) {
                    Ok(record_id) => record_id,
                    Err(_) => {
                        emit_invalid_input(sink, start_generation, op, label);
                        return;
                    }
                };
                let outcome = match service.begin_update(record_id) {
                    Ok(mut draft) if draft.generation() == start_generation => {
                        draft.payload.deleted = Some(now);
                        draft.payload.updated = now;
                        if !session_alive(service, start_generation) {
                            return;
                        }
                        service.save_draft(&mut draft).await
                    }
                    Ok(_) => return,
                    Err(error) => {
                        emit_write_error(service, sink, start_generation, &error, op, label).await;
                        return;
                    }
                };
                if !handle_bulk_outcome(service, sink, start_generation, outcome, op, label).await {
                    return;
                }
            }
            if !session_alive(service, start_generation) {
                return;
            }
            emit_write_applied(sink, service, start_generation, op, label);
        }
        OnlineWrite::RestoreFromBin { ids } => {
            for id in ids {
                if !session_alive(service, start_generation) {
                    return;
                }
                let record_id = match decode_id_hex(&id) {
                    Ok(record_id) => record_id,
                    Err(_) => {
                        emit_invalid_input(sink, start_generation, op, label);
                        return;
                    }
                };
                let outcome = match service.begin_update(record_id) {
                    Ok(mut draft) if draft.generation() == start_generation => {
                        draft.payload.deleted = None;
                        draft.payload.updated = now_secs();
                        if !session_alive(service, start_generation) {
                            return;
                        }
                        service.save_draft(&mut draft).await
                    }
                    Ok(_) => return,
                    Err(error) => {
                        emit_write_error(service, sink, start_generation, &error, op, label).await;
                        return;
                    }
                };
                if !handle_bulk_outcome(service, sink, start_generation, outcome, op, label).await {
                    return;
                }
            }
            if !session_alive(service, start_generation) {
                return;
            }
            emit_write_applied(sink, service, start_generation, op, label);
        }
        OnlineWrite::Purge { ids } => {
            for id in ids {
                if !session_alive(service, start_generation) {
                    return;
                }
                let record_id = match decode_id_hex(&id) {
                    Ok(record_id) => record_id,
                    Err(_) => {
                        emit_invalid_input(sink, start_generation, op, label);
                        return;
                    }
                };
                let outcome = service
                    .purge_record_expected(record_id, start_generation)
                    .await;
                if !session_alive(service, start_generation) {
                    return;
                }
                if !handle_bulk_outcome(service, sink, start_generation, outcome, op, label).await {
                    return;
                }
            }
            if !session_alive(service, start_generation) {
                return;
            }
            emit_write_applied(sink, service, start_generation, op, label);
        }
        OnlineWrite::Manifest {
            categories,
            tags,
            bin_retention_days,
        } => {
            let payload = match ManifestPayload::new(
                categories,
                tags,
                SharedSettings {
                    bin_retention_days,
                },
            ) {
                Ok(payload) => payload,
                Err(_) => {
                    emit_invalid_input(sink, start_generation, op, label);
                    return;
                }
            };
            match service.begin_manifest(payload) {
                Ok(mut draft) if draft.generation() == start_generation => {
                    if !session_alive(service, start_generation) {
                        return;
                    }
                    match service.save_manifest_draft(&mut draft).await {
                        Ok(SaveOutcome::Applied { .. }) => {
                            if session_alive(service, start_generation) {
                                emit_write_applied(sink, service, start_generation, op, label);
                            }
                        }
                        Ok(SaveOutcome::Conflict(report)) => {
                            // 不暂存、不重试:本地集合已过时,自动覆盖会抹掉其它设备的
                            // 分类/标签。先向服务器同步最新文档再让用户重做。
                            let refreshed =
                                sync_after_change(service, sink, start_generation).await;
                            if session_alive(service, start_generation) {
                                emit_write_conflict(
                                    sink,
                                    start_generation,
                                    op,
                                    map_conflict_kind(report.kind),
                                    false,
                                    false,
                                    refreshed,
                                );
                            }
                        }
                        Err(error) => emit_write_error(service, sink, start_generation, &error, op, label).await,
                    }
                }
                Ok(_) => {}
                Err(error) => emit_write_error(service, sink, start_generation, &error, op, label).await,
            }
        }
    }
}

/// 重试一条已 rebase 的条目草稿(用户在冲突提示里点了「确定覆盖」)。
pub(crate) async fn retry_write(
    service: &RemoteVaultService,
    sink: &EventSink,
    state: &WriteState,
    op: u64,
    start_generation: u64,
) {
    let _guard = state.gate.lock().await;
    let Some(pending) = state.take(op) else {
        // 没有待重试草稿:必须回传明确终态事件,绝不静默让 UI 干等。
        emit_retry_unavailable(sink, start_generation, op, "retry_write");
        return;
    };
    let PendingDraft { label, mut draft } = pending;
    if !session_alive(service, start_generation) {
        return;
    }
    if draft.generation() != start_generation {
        emit_retry_unavailable(sink, start_generation, op, label);
        return;
    }
    draft.payload.updated = now_secs();
    save_entry(
        service,
        sink,
        state,
        op,
        start_generation,
        label,
        draft,
    )
    .await;
}

/// 单条草稿提交 + 冲突收口(创建/替换/重试共用)。草稿按值接管:冲突可重试时
/// 存入 pending 供 RetryWrite 取用,否则随函数返回被丢弃并清零。
async fn save_entry(
    service: &RemoteVaultService,
    sink: &EventSink,
    state: &WriteState,
    op: u64,
    start_generation: u64,
    label: &'static str,
    mut draft: Draft,
) {
    let is_create = draft.is_create();
    match service.save_draft(&mut draft).await {
        Ok(SaveOutcome::Applied { .. }) => {
            if session_alive(service, start_generation) {
                emit_write_applied(sink, service, start_generation, op, label);
            }
        }
        Ok(SaveOutcome::Conflict(report)) => {
            let kind = map_conflict_kind(report.kind);
            let retry_staged = if should_stage_retry(kind, is_create) {
                // 重试必须带上服务器最新记录的删除标记/创建时间:否则本端
                // 打开编辑器后他端把条目移入回收站,本端覆盖保存会把它复活。
                if let ConflictPayload::Entry(current) = &report.current_payload {
                    draft.payload.refresh_retained_fields_from(current);
                }
                state.store(op, PendingDraft { label, draft }, service)
            } else {
                false
            };
            let refreshed = sync_after_change(service, sink, start_generation).await;
            if !session_alive(service, start_generation) {
                state.discard(op);
                return;
            }
            emit_write_conflict(
                sink,
                start_generation,
                op,
                kind,
                is_create,
                retry_staged,
                refreshed,
            );
        }
        Err(error) => emit_write_error(service, sink, start_generation, &error, op, label).await,
    }
}

/// 批量操作单条结果:成功继续;冲突/失败回报后返回 false(中止后续记录)。
async fn handle_bulk_outcome(
    service: &RemoteVaultService,
    sink: &EventSink,
    start_generation: u64,
    outcome: Result<SaveOutcome, ServiceError>,
    op: u64,
    label: &'static str,
) -> bool {
    match outcome {
        Ok(SaveOutcome::Applied { .. }) => true,
        Ok(SaveOutcome::Conflict(report)) => {
            let refreshed = sync_after_change(service, sink, start_generation).await;
            if !session_alive(service, start_generation) {
                return false;
            }
            emit_write_conflict(
                sink,
                start_generation,
                op,
                map_conflict_kind(report.kind),
                false,
                false,
                refreshed,
            );
            false
        }
        Err(error) => {
            emit_write_error(service, sink, start_generation, &error, op, label).await;
            false
        }
    }
}

/// 把一份本地 `Entry`(镜像/编辑器结果)转成可提交的在线负载。
pub(crate) fn entry_to_payload(entry: &Entry) -> EntryPayload {
    EntryPayload {
        schema_version: SCHEMA_VERSION,
        record_kind: RecordKind::Entry,
        id: entry.id.clone(),
        title: entry.title.clone(),
        username: entry.username.clone(),
        password: zeroize::Zeroizing::new(entry.password.as_str().to_owned()),
        url: entry.url.clone(),
        api_key: zeroize::Zeroizing::new(entry.api_key.as_str().to_owned()),
        api_endpoint: entry.api_endpoint.clone(),
        notes: entry.notes.clone(),
        category: entry.category.clone(),
        tags: entry.tags.clone(),
        favorite: entry.favorite,
        created: entry.created,
        updated: entry.updated,
        deleted: entry.deleted,
    }
}

fn map_conflict_kind(kind: ConflictKind) -> WriteConflictKind {
    match kind {
        ConflictKind::Version => WriteConflictKind::Version,
        ConflictKind::Manifest => WriteConflictKind::Manifest,
        ConflictKind::Purged => WriteConflictKind::Purged,
    }
}

/// 会话代次变化/锁定/非法会话状态属于「结果已失效」,不该弹成写入失败。
fn swallowed(error: &ServiceError) -> bool {
    error.is_stale_session_result()
}

fn emit_write_applied(
    sink: &EventSink,
    service: &RemoteVaultService,
    generation: u64,
    op: u64,
    label: &'static str,
) {
    sink.emit(OnlineEvent::WriteApplied {
        generation,
        op,
        label,
        revision: service.revision().unwrap_or(0),
    });
}

/// 冲突/失败后尝试把引擎文档同步到服务器最新状态,供 UI 刷新并提示重做。
///
/// 成功时先发 Synced 事件(UI 据此重装镜像),再返回 true;失败或代次已
/// 失效返回 false(调用方文案会说明尚未取得服务器最新版本)。
async fn sync_after_change(
    service: &RemoteVaultService,
    sink: &EventSink,
    start_generation: u64,
) -> bool {
    if !session_alive(service, start_generation) {
        return false;
    }
    match service.sync_once().await {
        Ok(report) => {
            if !session_alive(service, start_generation) {
                return false;
            }
            sink.emit(OnlineEvent::Synced {
                generation: start_generation,
                full_sync: report.full_sync,
                revision: service.revision().unwrap_or(report.applied_revision),
                entries: service
                    .with_document(|vault| vault.entry_count())
                    .unwrap_or(report.records),
            });
            true
        }
        Err(error) => {
            if error.is_stale_session_result() || !session_alive(service, start_generation) {
                return false;
            }
            crate::logging::warn(format!(
                "online_write_refresh_failed kind={:?}",
                SafeError::from_service(&error).kind
            ));
            false
        }
    }
}

fn emit_write_conflict(
    sink: &EventSink,
    generation: u64,
    op: u64,
    kind: WriteConflictKind,
    is_create: bool,
    retry_staged: bool,
    refreshed: bool,
) {
    sink.emit(OnlineEvent::WriteConflict {
        generation,
        op,
        kind,
        is_create,
        retry_staged,
        refreshed,
    });
}

async fn emit_write_error(
    service: &RemoteVaultService,
    sink: &EventSink,
    generation: u64,
    error: &ServiceError,
    op: u64,
    label: &'static str,
) {
    if swallowed(error) {
        return;
    }
    let _ = sync_after_change(service, sink, generation).await;
    if !session_alive(service, generation) {
        return;
    }
    sink.emit(OnlineEvent::WriteFailed {
        generation,
        op,
        label,
        error: state_error(error),
    });
}

fn emit_invalid_input(
    sink: &EventSink,
    generation: u64,
    op: u64,
    label: &'static str,
) {
    sink.emit(OnlineEvent::WriteFailed {
        generation,
        op,
        label,
        error: SafeError {
            kind: SafeErrorKind::Protocol,
            retryable: false,
            session_lost: false,
        },
    });
}

fn emit_retry_unavailable(
    sink: &EventSink,
    generation: u64,
    op: u64,
    label: &'static str,
) {
    sink.emit(OnlineEvent::WriteFailed {
        generation,
        op,
        label,
        error: SafeError {
            kind: SafeErrorKind::RetryUnavailable,
            retryable: false,
            session_lost: false,
        },
    });
}

fn state_error(error: &ServiceError) -> SafeError {
    if matches!(error, ServiceError::State(_)) {
        // 编辑暂停(Reconnecting)/状态不允许等,给用户可重试的语义。
        SafeError {
            kind: SafeErrorKind::State,
            retryable: true,
            session_lost: false,
        }
    } else {
        SafeError::from_service(error)
    }
}
