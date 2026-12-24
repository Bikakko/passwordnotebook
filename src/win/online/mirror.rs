//! 在线同步文档 → 本地只读 `Document` 镜像。
//!
//! Win32 层有约 94 处 `vault.*` 同步读调用(列表、搜索、筛选、详情、回收站),
//! 在线模式下不逐处改成异步,而是把 `SyncedVault` 映射成一份 `Document` 交给
//! [`VaultService::install_online_mirror`](crate::vault::VaultService::install_online_mirror):
//! 读接口照旧走内存,**写接口一律 [`VaultError::ReadOnly`]**。
//!
//! 映射只做「同步文档 → 展示文档」:条目按 payload 还原为 `Entry`,共享设置
//! (`bin_retention_days`)来自 Manifest;设备本地设置(`idle_lock_minutes` 等)
//! 由 `AppState::settings` 保留,不随镜像覆盖。

use pnb_client_core::{EntryPayload, SyncedVault};
use pnb_protocol::api::encode_id_hex;

use crate::model::{Document, Entry, Settings, now_secs};

/// 把一份同步文档映射为只读 `Document`。`local_settings` 提供设备本地字段,
/// 共享字段从 Manifest 覆盖。
pub fn document_from_synced(vault: &SyncedVault, local_settings: &Settings) -> Document {
    let mut document = Document {
        version: 1,
        created: now_secs(),
        settings: local_settings.clone(),
        categories: Vec::new(),
        tags: Vec::new(),
        entries: Vec::new(),
    };

    if let Some(manifest) = vault.manifest_payload() {
        document.categories = manifest.categories.clone();
        document.tags = manifest.tags.clone();
        document.settings.bin_retention_days = manifest.settings.bin_retention_days;
    }

    for (_id, synced) in vault.entries() {
        document.entries.push(entry_from_payload(synced.payload()));
    }

    document
}

fn entry_from_payload(payload: &EntryPayload) -> Entry {
    // `payload.id` 本身就是 32 位小写 hex;解析失败时保留原文,UI 只把它当 key。
    let id = pnb_protocol::api::decode_id_hex(&payload.id)
        .map(|bytes| encode_id_hex(&bytes))
        .unwrap_or_else(|_| payload.id.clone());
    Entry {
        id,
        title: payload.title.clone(),
        username: payload.username.clone(),
        password: zeroize::Zeroizing::new(payload.password.as_str().to_owned()),
        url: payload.url.clone(),
        api_key: zeroize::Zeroizing::new(payload.api_key.as_str().to_owned()),
        api_endpoint: payload.api_endpoint.clone(),
        notes: payload.notes.clone(),
        category: payload.category.clone(),
        tags: payload.tags.clone(),
        favorite: payload.favorite,
        created: payload.created,
        updated: payload.updated,
        deleted: payload.deleted,
    }
}

/// 编译期断言:穷尽解构 `EntryPayload`。
///
/// 不带 `..`:给 payload 新增字段时,这个解构会因「缺失字段/多余字段」
/// 编译失败,提醒同步更新 `entry_from_payload` —— 旧写法逐个 `let _ = &..`
/// 摘字段,新增字段时闭包照常编译,改漏了也没人发现。
const _: fn() = || {
    fn assert_entry_payload_fields(payload: &EntryPayload) {
        let EntryPayload {
            schema_version: _,
            record_kind: _,
            id: _,
            title: _,
            username: _,
            password: _,
            url: _,
            api_key: _,
            api_endpoint: _,
            notes: _,
            category: _,
            tags: _,
            favorite: _,
            created: _,
            updated: _,
            deleted: _,
        } = payload;
    }
    let _ = assert_entry_payload_fields;
};
