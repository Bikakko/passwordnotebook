//! 在线写路径的**不依赖 Windows** 的纯规则。
//!
//! 在线模式下所有写入都要变成「草稿 → 后台 CAS 提交 → 结果事件」,UI 只在
//! 成功后由引擎刷新镜像。把「哪种编辑意图需要先读现有记录」「冲突该提示什么、
//! 能不能自动重试」「Manifest 冲突怎么合并」这些判定放在这里,而不是散进
//! Win32 事件处理里 —— 这样 Linux 上 `cargo test` 就能覆盖写路径的核心语义。
//!
//! 本模块不引用 `windows`、client-core 或任何异步运行时;`EntryIntent` 与
//! `WriteConflictKind` 是 client-core 对应类型的可移植镜像,Win32 层负责转换。

/// 一次在线条目写入的意图。
///
/// 「移到回收站/恢复」在协议层都是普通 `Entry/Upsert`(只改密文内的
/// `deleted`),彻底删除才是终态 `PurgeTombstone` —— 这条区分必须先在这里
/// 定死,否则 UI 很容易把「删除」当成墓碑写出去,条目就再也恢复不了。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryIntent {
    /// 新建条目:草稿 `base_version = 0`,冲突后绝不能被 rebase 成覆盖。
    Create,
    /// 整条替换现有条目的字段。
    Replace,
    /// 只切换收藏状态。
    SetFavorite,
    /// 移到回收站(可恢复):写 `deleted = 当前时间`。
    MoveToBin,
    /// 从回收站恢复:清空 `deleted`。
    Restore,
    /// 彻底删除:写永久墓碑,不可恢复。
    Purge,
}

impl EntryIntent {
    /// 是否需要先把现有记录读进草稿(即基于当前版本的 CAS 更新)。
    #[must_use]
    pub fn needs_existing(self) -> bool {
        !matches!(self, Self::Create)
    }

    /// 是否写入终态墓碑(彻底删除)。
    ///
    /// 只有这一种删除不可恢复;移到回收站仍然是普通更新。
    #[must_use]
    pub fn is_tombstone(self) -> bool {
        matches!(self, Self::Purge)
    }

    /// 是否是一次只改单个布尔/时间戳的轻量更新(可以在后台基于最新文档重建)。
    #[must_use]
    pub fn is_lightweight(self) -> bool {
        matches!(self, Self::SetFavorite | Self::MoveToBin | Self::Restore)
    }
}

/// 与 client-core `ConflictKind` 对应的可移植冲突分类。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteConflictKind {
    /// 记录版本冲突:服务器上是更新的版本。
    Version,
    /// Manifest(分类/标签/共享设置)版本冲突。
    Manifest,
    /// 记录已被其它设备彻底删除(永久墓碑),再写也无意义。
    Purged,
}

/// 命令发起时的会话代次是否仍是当前已解锁会话。
///
/// 锁屏/锁定/登出/重登都会推进代次,旧代次的写命令(即使负载已经构造好)
/// 必须在拿到锁后、构造草稿后与每一步之前被拒收。
#[must_use]
pub fn session_matches(command_generation: u64, current_generation: u64, unlocked: bool) -> bool {
    unlocked && command_generation == current_generation
}

/// 只有「非创建的记录版本冲突」才有资格暂存已 rebase 的草稿并覆盖重试。
///
/// 收藏、移入回收站、恢复、彻底删除(包括批量)以及 Manifest 都是直接调用
/// 门面,不带草稿;它们冲突后只能刷新并重做,不能承诺覆盖。
#[must_use]
pub fn should_stage_retry(kind: WriteConflictKind, is_create: bool) -> bool {
    matches!(kind, WriteConflictKind::Version) && !is_create
}

/// 冲突之后 UI 应该怎么做。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictAdvice {
    /// 可以带同一请求重试:后台草稿已 rebase 到服务器版本,重试即「用我的
    /// 修改覆盖对方修改」。必须经用户显式确认,不能静默覆盖。
    ///
    /// 仅当冲突来自带暂存草稿的非创建版本冲突时为真。
    OverwriteOnRetry,
    /// 创建草稿冲突:不能把「新建」改成「覆盖同 ID 的现有记录」,只能放弃
    /// 或另存为新条目。
    CreateBlocked,
    /// Manifest 冲突:本地的分类/标签集合已过时,必须放弃这次写入、刷新后
    /// 重做;自动重试会抹掉其它设备新增的分类/标签。
    ReloadManifest,
    /// 记录已被彻底删除:终态,放弃本次写入。
    Purged,
    /// 没有可重试草稿的版本冲突(收藏/回收站/恢复/彻底删除/批量):只刷新
    /// 到服务器最新版本并提示用户重新操作,绝不承诺「覆盖保存」。
    RefreshAndRedo,
}

/// 由冲突分类、草稿是否创建以及后台是否确实暂存了可重试草稿推导处理建议。
///
/// 关键不变式:`Purged` 永远终态;创建草稿在任何冲突下都不 rebase 成覆盖;
/// 只有 `retry_staged == true` 才允许 `OverwriteOnRetry`。
#[must_use]
pub fn conflict_advice(
    kind: WriteConflictKind,
    is_create: bool,
    retry_staged: bool,
) -> ConflictAdvice {
    match kind {
        WriteConflictKind::Purged => ConflictAdvice::Purged,
        WriteConflictKind::Manifest => ConflictAdvice::ReloadManifest,
        WriteConflictKind::Version if is_create => ConflictAdvice::CreateBlocked,
        WriteConflictKind::Version if retry_staged => ConflictAdvice::OverwriteOnRetry,
        WriteConflictKind::Version => ConflictAdvice::RefreshAndRedo,
    }
}

/// 冲突提示文案(标题, 正文)。正文只描述发生了什么与后果,
/// 不含服务器返回的原始错误文本。
///
/// refreshed 表示后台在回传冲突前是否已成功把引擎文档同步到服务器最新
/// 版本;未同步时绝不宣称「列表已刷新」,而是提示等待同步完成。
#[must_use]
pub fn conflict_message(
    kind: WriteConflictKind,
    is_create: bool,
    retry_staged: bool,
    refreshed: bool,
) -> (&'static str, &'static str) {
    match conflict_advice(kind, is_create, retry_staged) {
        ConflictAdvice::OverwriteOnRetry => (
            "保存冲突",
            if refreshed {
                "这个条目已在其它设备上被修改。\n\n\
                 选择「确定」会用你这次的修改覆盖服务器上的新版本；\n\
                 选择「取消」则放弃本次修改，并以服务器版本为准刷新列表。"
            } else {
                "这个条目已在其它设备上被修改。\n\n\
                 选择「确定」会用你这次的修改覆盖服务器上的新版本；\n\
                 选择「取消」则放弃本次修改。服务器最新版本尚未同步完成，请先等待同步。"
            },
        ),
        ConflictAdvice::CreateBlocked => (
            "无法新建",
            if refreshed {
                "服务器上已存在相同内容的记录，且与本次新建冲突。\n\n\
                 为避免覆盖别人的条目，本次新建已取消。\
                 列表已刷新为服务器最新版本，请重新新建一条。"
            } else {
                "服务器上已存在相同内容的记录，且与本次新建冲突。\n\n\
                 为避免覆盖别人的条目，本次新建已取消。\
                 尚未取得服务器最新版本，请等待同步完成后再重新新建。"
            },
        ),
        ConflictAdvice::ReloadManifest => (
            "分类/标签已更新",
            if refreshed {
                "分类或标签已在其它设备上被修改，本次改动未保存。\n\n\
                 列表已刷新为服务器最新版本，请重新操作一次。"
            } else {
                "分类或标签已在其它设备上被修改，本次改动未保存。\n\n\
                 尚未取得服务器最新版本，请等待同步完成后再重新操作。"
            },
        ),
        ConflictAdvice::Purged => (
            "条目已彻底删除",
            if refreshed {
                "这个条目已在其它设备上被彻底删除，无法再修改。\n\n\
                 列表已刷新为服务器最新版本。"
            } else {
                "这个条目已在其它设备上被彻底删除，无法再修改。\n\n\
                 尚未取得服务器最新版本，请等待同步完成。"
            },
        ),
        ConflictAdvice::RefreshAndRedo => (
            "条目已更新",
            if refreshed {
                "这个条目已在其它设备上被修改，本次修改未保存。\n\n\
                 列表已刷新为服务器最新版本，请重新操作一次。"
            } else {
                "这个条目已在其它设备上被修改，本次修改未保存。\n\n\
                 尚未取得服务器最新版本，请等待同步完成后再重新操作。"
            },
        ),
    }
}

/// 合并两份名称列表(分类或标签),用于把本地意图叠加到服务器最新集合上。
///
/// 规则:先保留 `local` 的顺序与拼写,再追加 `server` 中本地没有的名称;
/// 比较按 ASCII 大小写不敏感,重复时保留先出现的那一份拼写。返回的名称
/// 已去掉首尾空白并丢弃空串。
#[must_use]
pub fn merge_names(local: &[String], server: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(local.len() + server.len());
    for name in local.iter().chain(server.iter()) {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !out.iter().any(|seen| seen.eq_ignore_ascii_case(trimmed)) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 回收站与彻底删除必须是两种不同的写入。
    #[test]
    fn only_purge_writes_a_tombstone() {
        assert!(EntryIntent::Purge.is_tombstone());
        for intent in [
            EntryIntent::Create,
            EntryIntent::Replace,
            EntryIntent::SetFavorite,
            EntryIntent::MoveToBin,
            EntryIntent::Restore,
        ] {
            assert!(!intent.is_tombstone(), "{intent:?} 不应写墓碑");
        }
    }

    /// 只有新建不需要先读现有记录;其余都基于当前版本做 CAS。
    #[test]
    fn only_create_skips_the_existing_record() {
        assert!(!EntryIntent::Create.needs_existing());
        for intent in [
            EntryIntent::Replace,
            EntryIntent::SetFavorite,
            EntryIntent::MoveToBin,
            EntryIntent::Restore,
            EntryIntent::Purge,
        ] {
            assert!(intent.needs_existing(), "{intent:?} 必须先读现有记录");
        }
    }

    /// 轻量更新只改一个字段;整条替换与新建都不在此列。
    #[test]
    fn lightweight_updates_are_field_level_only() {
        for intent in [
            EntryIntent::SetFavorite,
            EntryIntent::MoveToBin,
            EntryIntent::Restore,
        ] {
            assert!(intent.is_lightweight(), "{intent:?} 应可基于最新文档重建");
        }
        assert!(!EntryIntent::Replace.is_lightweight());
        assert!(!EntryIntent::Create.is_lightweight());
    }

    /// 锁定或跨代次(重登/换账号)的旧写命令必须被拒收。
    #[test]
    fn session_matches_rejects_locked_and_stale_generations() {
        assert!(session_matches(7, 7, true));
        assert!(!session_matches(7, 7, false), "locked session must reject");
        assert!(!session_matches(7, 8, true), "old generation must be rejected");
        assert!(!session_matches(8, 7, true));
    }

    /// 只有非创建的记录版本冲突才暂存草稿等待覆盖重试。
    #[test]
    fn staging_retry_requires_a_non_create_version_conflict() {
        assert!(should_stage_retry(WriteConflictKind::Version, false));
        assert!(!should_stage_retry(WriteConflictKind::Version, true));
        for kind in [WriteConflictKind::Manifest, WriteConflictKind::Purged] {
            for is_create in [false, true] {
                assert!(!should_stage_retry(kind, is_create), "{kind:?}/{is_create}");
            }
        }
    }

    /// 终态与无草稿冲突永远放弃;创建草稿不能被 rebase 成覆盖。
    #[test]
    fn terminal_and_create_conflicts_never_overwrite() {
        for retry_staged in [false, true] {
            for is_create in [false, true] {
                assert_eq!(
                    conflict_advice(WriteConflictKind::Purged, is_create, retry_staged),
                    ConflictAdvice::Purged
                );
                assert_eq!(
                    conflict_advice(WriteConflictKind::Manifest, is_create, retry_staged),
                    ConflictAdvice::ReloadManifest
                );
            }
        }
        for retry_staged in [false, true] {
            assert_eq!(
                conflict_advice(WriteConflictKind::Version, true, retry_staged),
                ConflictAdvice::CreateBlocked
            );
        }
        assert_eq!(
            conflict_advice(WriteConflictKind::Version, false, true),
            ConflictAdvice::OverwriteOnRetry
        );
        assert_eq!(
            conflict_advice(WriteConflictKind::Version, false, false),
            ConflictAdvice::RefreshAndRedo
        );
    }

    /// 没有暂存草稿时绝不承诺覆盖;不同冲突的提示标题互不相同;
    /// 未完成服务器同步时绝不宣称列表已刷新。
    #[test]
    fn conflict_messages_are_distinct_and_non_empty() {
        let mut titles = Vec::new();
        for kind in [
            WriteConflictKind::Version,
            WriteConflictKind::Manifest,
            WriteConflictKind::Purged,
        ] {
            for is_create in [false, true] {
                for retry_staged in [false, true] {
                    for refreshed in [false, true] {
                        let (title, body) =
                            conflict_message(kind, is_create, retry_staged, refreshed);
                        assert!(!title.is_empty() && !body.is_empty());
                        titles.push(title);
                        let is_overwrite = conflict_advice(kind, is_create, retry_staged)
                            == ConflictAdvice::OverwriteOnRetry;
                        if refreshed {
                            assert!(body.contains("服务器"), "{body}");
                            assert!(!body.contains("尚未"), "{body}");
                        } else {
                            assert!(
                                !body.contains("列表已刷新"),
                                "unrefreshed message must not claim a refreshed list: {body}"
                            );
                            if !is_overwrite {
                                assert!(body.contains("尚未取得服务器最新版本"), "{body}");
                            }
                        }
                    }
                }
            }
        }
        titles.sort_unstable();
        titles.dedup();
        assert_eq!(titles.len(), 5, "{titles:?}");
        // 创建草稿的版本冲突独立于普通覆盖冲突。
        assert_eq!(
            conflict_message(WriteConflictKind::Version, true, false, true).0,
            conflict_message(WriteConflictKind::Version, false, false, true)
                .0
                .replace("条目已更新", "无法新建")
        );
        // 无草稿可重试时只提示刷新重做,绝不出现「覆盖」承诺。
        for refreshed in [false, true] {
            let (title, body) =
                conflict_message(WriteConflictKind::Version, false, false, refreshed);
            assert_eq!(title, "条目已更新");
            assert!(!body.contains("覆盖"), "{body}");
        }
        // 只有 OverwriteOnRetry 才明确说明「确定」会覆盖服务器版本。
        for refreshed in [false, true] {
            assert!(
                conflict_message(WriteConflictKind::Version, false, true, refreshed)
                    .1
                    .contains("覆盖服务器上的新版本")
            );
        }
    }

    /// 合并保留本地顺序与拼写,追加服务器新增项,大小写不敏感去重。
    #[test]
    fn merge_keeps_local_order_then_server_additions() {
        let local = vec!["Work".to_owned(), "  Personal ".to_owned()];
        let server = vec!["work".to_owned(), "Other".to_owned(), "".to_owned()];
        assert_eq!(
            merge_names(&local, &server),
            vec!["Work".to_owned(), "Personal".to_owned(), "Other".to_owned()]
        );
        assert!(merge_names(&[], &[]).is_empty());
        // 只做去重,不改大小写。
        assert_eq!(
            merge_names(&["Tag".to_owned()], &["TAG".to_owned()]),
            vec!["Tag".to_owned()]
        );
    }
}
