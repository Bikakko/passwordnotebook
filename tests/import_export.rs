//! 导入 / 导出的集成测试:走真实文件与真实保险库,验证往返保真与去重策略。
//!
//! 与 `tests/vault.rs` 一样使用便宜版 KDF 参数(8 KiB / t=1 / p=1)以保证速度。

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use password_notebook::export_import::{
    self, DuplicateStrategy, ExportOptions, Format, ImportOutcome,
};
use password_notebook::model::Entry;
use password_notebook::vault::VaultService;

const M: u32 = 8;
const T: u32 = 1;
const P: u32 = 1;
const PASSWORD: &str = "Correct-Horse-2024!";
const NEW_PASSWORD: &str = "Another-Battery-2024!";

/// 让**下一次**落盘失败:把 `data.pkk.tmp` 变成目录,`write_atomic` 在创建临时文件时
/// 就失败,正式文件 `data.pkk` 完好无损。返回那个目录,测完删掉即可恢复可写。
fn break_next_write(vault_path: &Path) -> PathBuf {
    let tmp = vault_path.with_extension("pkk.tmp");
    std::fs::create_dir(&tmp).unwrap();
    tmp
}

struct TempDir {
    dir: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "pnb-rs-ie-{tag}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }

    fn join(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// 建一个已解锁、含若干条目的库,返回服务实例。
    fn vault_with(&self, name: &str) -> VaultService {
        let path = self.join(name);
        VaultService::create_new_with_params(&path, PASSWORD, M, T, P).unwrap();
        let mut vault = VaultService::new();
        vault.open(&path, PASSWORD).unwrap();
        vault
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn sample_entry() -> Entry {
    Entry {
        title: "带,逗号 \"引号\"".into(),
        username: "user@example.com".into(),
        password: Zeroizing::new("p,w\"d\n含换行".into()),
        url: "https://example.com/login".into(),
        api_key: Zeroizing::new("sk-测试\n密钥".into()),
        api_endpoint: "https://api.example.com/v1".into(),
        category: "工作".into(),
        tags: vec!["重要".into(), "多次使用".into()],
        notes: "第一行\n第二行, 带逗号".into(),
        ..Default::default()
    }
}

fn plain_entry(title: &str, username: &str, password: &str) -> Entry {
    Entry {
        title: title.into(),
        username: username.into(),
        password: Zeroizing::new(password.into()),
        ..Default::default()
    }
}

fn assert_same_identity(a: &Entry, b: &Entry) {
    assert_eq!(a.title, b.title);
    assert_eq!(a.username, b.username);
    assert_eq!(a.password.as_str(), b.password.as_str());
    assert_eq!(a.url, b.url);
    assert_eq!(a.api_key.as_str(), b.api_key.as_str());
    assert_eq!(a.api_endpoint, b.api_endpoint);
    assert_eq!(a.category, b.category);
    assert_eq!(a.tags, b.tags);
    assert_eq!(a.notes, b.notes);
}

#[test]
fn csv_export_then_import_restores_fields() {
    let tmp = TempDir::new("csv-roundtrip");
    let mut source = tmp.vault_with("source.pkk");
    source.add_entry(sample_entry()).unwrap();
    source.add_entry(plain_entry("另一个", "u2", "pw2")).unwrap();

    let file = tmp.join("export.csv");
    let count = export_import::export_to_path(
        source.document().unwrap(),
        &file,
        Format::Csv,
        ExportOptions::default(),
    )
    .unwrap();
    assert_eq!(count, 2);

    let parsed = export_import::import_from_path(&file).unwrap();
    assert_eq!(parsed.len(), 2);

    let mut target = tmp.vault_with("target.pkk");
    let outcome = target.import_entries(parsed, DuplicateStrategy::Append).unwrap();
    assert_eq!(
        outcome,
        ImportOutcome {
            added: 2,
            updated: 0,
            skipped: 0,
            taxonomy_changed: false
        }
    );

    let mut restored = target
        .active_entries()
        .map(|e| e.title.clone())
        .collect::<Vec<_>>();
    restored.sort();
    let mut expected = vec!["带,逗号 \"引号\"", "另一个"];
    expected.sort();
    assert_eq!(restored, expected);

    let entry = target
        .active_entries()
        .find(|e| e.title.starts_with("带,"))
        .unwrap();
    assert_same_identity(&sample_entry(), entry);
}

#[test]
fn csv_without_passwords_does_not_wipe_existing_passwords_on_overwrite() {
    let tmp = TempDir::new("csv-nopw");
    let mut source = tmp.vault_with("source.pkk");
    source.add_entry(plain_entry("站点", "user", "super-secret")).unwrap();

    let file = tmp.join("nopw.csv");
    export_import::export_to_path(
        source.document().unwrap(),
        &file,
        Format::Csv,
        ExportOptions {
            include_secrets: false,
        },
    )
    .unwrap();

    let mut target = tmp.vault_with("target.pkk");
    target.add_entry(plain_entry("站点", "user", "原密码")).unwrap();

    let parsed = export_import::import_from_path(&file).unwrap();
    assert!(parsed[0].password.is_empty());

    let outcome = target.import_entries(parsed, DuplicateStrategy::Overwrite).unwrap();
    assert_eq!(outcome.updated, 1);

    let entry = target.active_entries().next().unwrap();
    assert_eq!(entry.password.as_str(), "原密码", "空密码不应覆盖已有密码");
}

#[test]
fn csv_without_secrets_keeps_existing_api_key_on_overwrite() {
    let tmp = TempDir::new("csv-nosecret");
    let mut source = tmp.vault_with("source.pkk");
    let mut original = plain_entry("站点", "user", "super-secret");
    original.api_key = Zeroizing::new("sk-secret".into());
    source.add_entry(original).unwrap();

    let file = tmp.join("nosecrets.csv");
    export_import::export_to_path(
        source.document().unwrap(),
        &file,
        Format::Csv,
        ExportOptions {
            include_secrets: false,
        },
    )
    .unwrap();

    let mut target = tmp.vault_with("target.pkk");
    let mut existing = plain_entry("站点", "user", "原密码");
    existing.api_key = Zeroizing::new("sk-原密钥".into());
    target.add_entry(existing).unwrap();

    let parsed = export_import::import_from_path(&file).unwrap();
    assert!(parsed[0].password.is_empty());
    assert!(parsed[0].api_key.is_empty());

    let outcome = target.import_entries(parsed, DuplicateStrategy::Overwrite).unwrap();
    assert_eq!(outcome.updated, 1);

    let entry = target.active_entries().next().unwrap();
    assert_eq!(entry.password.as_str(), "原密码", "空密码不应覆盖已有密码");
    assert_eq!(entry.api_key.as_str(), "sk-原密钥", "空密钥不应覆盖已有密钥");
}

#[test]
fn overwrite_updates_api_endpoint_and_keeps_blank_api_key() {
    let tmp = TempDir::new("api-overwrite");
    let mut vault = tmp.vault_with("vault.pkk");
    let mut original = plain_entry("服务", "u", "pw");
    original.api_key = Zeroizing::new("sk-old".into());
    original.api_endpoint = "https://old.example".into();
    vault.add_entry(original).unwrap();

    let mut incoming = plain_entry("服务", "u", "");
    incoming.api_endpoint = "https://new.example".into();
    let outcome = vault
        .import_entries(vec![incoming], DuplicateStrategy::Overwrite)
        .unwrap();
    assert_eq!(outcome.updated, 1);

    let entry = vault.active_entries().next().unwrap();
    assert_eq!(entry.api_key.as_str(), "sk-old", "空密钥不应覆盖已有密钥");
    assert_eq!(entry.api_endpoint, "https://new.example", "端点与网址同级,无条件覆盖");
}

#[test]
fn json_export_is_a_lossless_backup() {
    let tmp = TempDir::new("json-roundtrip");
    let mut source = tmp.vault_with("source.pkk");
    source.add_entry(sample_entry()).unwrap();
    // `add_entry` 会用当前时间覆盖 created/updated,所以以库内实际值为准,
    // 验证的是「导出 → 导入」这一段不丢时间戳。
    let (source_created, source_updated) = {
        let entry = source.active_entries().next().unwrap();
        (entry.created, entry.updated)
    };
    assert!(source_created > 0);

    let file = tmp.join("backup.json");
    export_import::export_to_path(
        source.document().unwrap(),
        &file,
        Format::Json,
        ExportOptions::default(),
    )
    .unwrap();

    let raw = std::fs::read_to_string(&file).unwrap();
    assert!(raw.contains(export_import::JSON_FORMAT_TAG));

    let parsed = export_import::import_from_path(&file).unwrap();
    let mut target = tmp.vault_with("target.pkk");
    target.import_entries(parsed, DuplicateStrategy::Append).unwrap();

    let restored = target.active_entries().next().unwrap();
    assert_same_identity(&sample_entry(), restored);
    assert_eq!(restored.created, source_created, "备份应保留创建时间");
    assert_eq!(restored.updated, source_updated);
    assert_eq!(target.known_categories(), vec!["工作".to_string()]);
    assert_eq!(
        target.known_tags(),
        vec!["多次使用".to_string(), "重要".to_string()]
    );
}

#[test]
fn json_backup_carries_favorites() {
    let tmp = TempDir::new("json-favorite");
    let mut source = tmp.vault_with("source.pkk");
    source.add_entry(sample_entry()).unwrap();
    let id = source.active_entries().next().unwrap().id.clone();
    source.toggle_favorite(&id).unwrap();

    let file = tmp.join("backup.json");
    export_import::export_to_path(
        source.document().unwrap(),
        &file,
        Format::Json,
        ExportOptions::default(),
    )
    .unwrap();

    let parsed = export_import::import_from_path(&file).unwrap();
    assert!(parsed[0].favorite, "备份文件里应带上收藏状态");

    let mut target = tmp.vault_with("target.pkk");
    target.import_entries(parsed, DuplicateStrategy::Append).unwrap();
    assert!(target.active_entries().next().unwrap().favorite);
}

#[test]
fn overwrite_import_keeps_existing_favorites() {
    let tmp = TempDir::new("favorite-keep");
    let mut vault = tmp.vault_with("vault.pkk");
    vault
        .add_entry(plain_entry("GitHub", "alice", "pw"))
        .unwrap();
    let id = vault.active_entries().next().unwrap().id.clone();
    vault.toggle_favorite(&id).unwrap();

    // CSV 没有收藏列,解析出来一律是「未收藏」——不能因此把库里的收藏抹掉。
    let csv = "title,username,password\nGitHub,alice,newpw\n";
    let incoming = export_import::parse(csv, Some(Format::Csv)).unwrap();
    assert!(!incoming[0].favorite);

    vault
        .import_entries(incoming, DuplicateStrategy::Overwrite)
        .unwrap();

    let entry = vault.active_entries().next().unwrap();
    assert!(entry.favorite, "覆盖导入不应清掉已有收藏");
    assert_eq!(entry.password.as_str(), "newpw");
    assert_eq!(entry.id, id, "覆盖导入应沿用原 id");
}

#[test]
fn failed_import_neither_touches_disk_nor_memory() {
    let tmp = TempDir::new("import-save-fail");
    let mut vault = tmp.vault_with("vault.pkk");
    vault
        .add_entry(plain_entry("Existing", "alice", "pw"))
        .unwrap();
    let path = vault.path().unwrap().to_path_buf();

    // 把库文件换成一个同名目录:write_atomic 最后那步改名必然失败
    // (Windows 的 MoveFileExW 与 POSIX 的 rename 都不允许用文件顶替目录)。
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();

    let csv = "title,username,password\nImported,bob,pw2\n";
    let incoming = export_import::parse(csv, Some(Format::Csv)).unwrap();
    let err = vault
        .import_entries(incoming, DuplicateStrategy::Append)
        .unwrap_err();
    assert!(!err.to_string().is_empty());

    // 1) 内存必须保持导入前的样子 —— 不能留下「导入了一半」的状态。
    assert_eq!(vault.entry_count(), 1, "导入失败后内存不该留下导入的条目");
    assert_eq!(vault.active_entries().next().unwrap().title, "Existing");

    // 2) 之后一次成功的保存,也不能把失败的导入顺带写出去。
    std::fs::remove_dir(&path).unwrap();
    vault.save().unwrap();

    let mut reopened = VaultService::new();
    reopened.open(&path, PASSWORD).unwrap();
    assert_eq!(reopened.entry_count(), 1);
    assert_eq!(reopened.active_entries().next().unwrap().title, "Existing");
    assert_eq!(
        reopened.active_entries().next().unwrap().password.as_str(),
        "pw",
        "原有条目不受影响"
    );
}

#[test]
fn failed_import_keeps_the_vault_openable_with_the_same_password() {
    let tmp = TempDir::new("import-save-fail-header");
    let mut vault = tmp.vault_with("vault.pkk");
    vault.add_entry(plain_entry("A", "a", "1")).unwrap();
    let path = vault.path().unwrap().to_path_buf();

    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let incoming = export_import::parse(
        "title,username,password\nB,b,2\n",
        Some(Format::Csv),
    )
    .unwrap();
    assert!(
        vault
            .import_entries(incoming, DuplicateStrategy::Append)
            .is_err()
    );
    assert_eq!(vault.entry_count(), 1);

    // 失败的那次写盘只动了内存里的载荷与 nonce,文件头(密码槽)不能被改坏。
    std::fs::remove_dir(&path).unwrap();
    vault.save().unwrap();

    let mut reopened = VaultService::new();
    reopened.open(&path, PASSWORD).expect("同一主密码必须仍能打开");
    assert_eq!(reopened.entry_count(), 1);
}

/// 复核过的缺陷:失败的导入若在 `file.payload` 里留下残渣,下面三条「只重包密钥槽、
/// 直接落盘 `file.payload`」的路径会把它真的写进磁盘。三条各一个用例。
mod failed_import_residue {
    use super::*;

    /// 建库、放一条 A、让下一次落盘失败、导入 B(失败)、恢复可写。
    /// 返回 (库实例, 库路径)。
    fn setup(tmp: &TempDir) -> (VaultService, PathBuf) {
        let mut vault = tmp.vault_with("vault.pkk");
        vault
            .add_entry(plain_entry("A", "alice", "pw-A"))
            .unwrap();
        let path = vault.path().unwrap().to_path_buf();

        let broken = break_next_write(&path);
        let incoming =
            export_import::parse("title,username,password\nB,bob,pw-B\n", Some(Format::Csv))
                .unwrap();
        assert!(
            vault
                .import_entries(incoming, DuplicateStrategy::Append)
                .is_err(),
            "这一次落盘必须失败,否则用例前提不成立"
        );
        assert_eq!(vault.entry_count(), 1, "内存里应只剩 A");
        std::fs::remove_dir(&broken).unwrap();

        (vault, path)
    }

    fn titles_after_reopen(path: &Path, password: &str) -> Vec<String> {
        let mut reopened = VaultService::new();
        reopened.open(path, password).unwrap();
        reopened
            .active_entries()
            .map(|e| e.title.clone())
            .collect()
    }

    #[test]
    fn not_written_by_password_change() {
        let tmp = TempDir::new("residue-change");
        let (mut vault, path) = setup(&tmp);
        vault.change_master_password(PASSWORD, NEW_PASSWORD).unwrap();
        assert_eq!(
            titles_after_reopen(&path, NEW_PASSWORD),
            vec!["A".to_string()],
            "改主密码时不该把失败的导入写进磁盘"
        );
    }

    #[test]
    fn not_written_by_password_reset() {
        let tmp = TempDir::new("residue-reset");
        let (mut vault, path) = setup(&tmp);
        vault.reset_master_password(NEW_PASSWORD).unwrap();
        assert_eq!(
            titles_after_reopen(&path, NEW_PASSWORD),
            vec!["A".to_string()],
            "重设密码时不该把失败的导入写进磁盘"
        );
    }

    #[test]
    fn not_written_by_recovery_regen() {
        let tmp = TempDir::new("residue-recovery");
        let (mut vault, path) = setup(&tmp);
        vault.regenerate_recovery_code().unwrap();
        assert_eq!(
            titles_after_reopen(&path, PASSWORD),
            vec!["A".to_string()],
            "重生成恢复码时不该把失败的导入写进磁盘"
        );
    }

    /// 载荷与随机数必须成对回滚:只回滚其一,下次落盘写出的文件解不开。
    #[test]
    fn vault_stays_openable_after_a_failed_write() {
        let tmp = TempDir::new("residue-openable");
        let (mut vault, path) = setup(&tmp);
        vault.save().unwrap();
        assert_eq!(titles_after_reopen(&path, PASSWORD), vec!["A".to_string()]);
    }
}

#[test]
fn import_respects_timestamps_from_the_file() {
    let tmp = TempDir::new("timestamps");
    let mut vault = tmp.vault_with("vault.pkk");

    let mut entry = plain_entry("有时间戳", "u", "pw");
    entry.created = 1_600_000_000;
    entry.updated = 1_600_000_500;
    vault.import_entries(vec![entry], DuplicateStrategy::Append).unwrap();

    let stored = vault.active_entries().next().unwrap();
    assert_eq!(stored.created, 1_600_000_000);
    assert_eq!(stored.updated, 1_600_000_500);
}

#[test]
fn skip_strategy_leaves_existing_entry_untouched() {
    let tmp = TempDir::new("skip");
    let mut vault = tmp.vault_with("vault.pkk");
    vault.add_entry(plain_entry("GitHub", "Me", "原密码")).unwrap();

    let incoming = vec![plain_entry("github", "me", "新密码")];
    let outcome = vault.import_entries(incoming, DuplicateStrategy::Skip).unwrap();

    assert_eq!(outcome.skipped, 1);
    assert_eq!(vault.entry_count(), 1);
    let entry = vault.active_entries().next().unwrap();
    assert_eq!(entry.password.as_str(), "原密码");
    assert_eq!(entry.title, "GitHub", "原条目不应被改写");
}

#[test]
fn overwrite_strategy_updates_existing_entry_and_keeps_id() {
    let tmp = TempDir::new("overwrite");
    let mut vault = tmp.vault_with("vault.pkk");
    let mut original = plain_entry("GitHub", "me", "旧密码");
    original.url = "https://old.example".into();
    vault.add_entry(original).unwrap();
    let original_id = vault.active_entries().next().unwrap().id.clone();
    let original_created = vault.active_entries().next().unwrap().created;

    let mut update = plain_entry("github", "ME", "新密码");
    update.url = "https://new.example".into();
    update.category = "开发".into();
    update.tags = vec!["内部".into()];

    let outcome = vault
        .import_entries(vec![update], DuplicateStrategy::Overwrite)
        .unwrap();

    assert_eq!(outcome.updated, 1);
    assert_eq!(vault.entry_count(), 1);
    let entry = vault.active_entries().next().unwrap();
    assert_eq!(entry.id, original_id, "覆盖应保留原 id");
    assert_eq!(entry.created, original_created);
    assert_eq!(entry.password.as_str(), "新密码");
    assert_eq!(entry.url, "https://new.example");
    assert_eq!(entry.category, "开发");
    assert_eq!(entry.tags, vec!["内部".to_string()]);
    assert!(vault.known_categories().contains(&"开发".to_string()));
    assert!(vault.known_tags().contains(&"内部".to_string()));
}

#[test]
fn append_strategy_always_adds_with_fresh_ids() {
    let tmp = TempDir::new("append");
    let mut vault = tmp.vault_with("vault.pkk");
    vault.add_entry(plain_entry("同一标题", "同一用户", "pw")).unwrap();

    let outcome = vault
        .import_entries(
            vec![plain_entry("同一标题", "同一用户", "pw")],
            DuplicateStrategy::Append,
        )
        .unwrap();

    assert_eq!(outcome.added, 1);
    assert_eq!(vault.entry_count(), 2);
    let ids: Vec<&str> = vault.active_entries().map(|e| e.id.as_str()).collect();
    assert_ne!(ids[0], ids[1], "重复导入也必须分配新 id");
}

/// 导入同一份 JSON 备份两次:第二次不比对就变成两份,跳过策略则一份不加。
#[test]
fn importing_own_backup_twice_is_idempotent_with_skip() {
    let tmp = TempDir::new("idempotent");
    let mut source = tmp.vault_with("source.pkk");
    source.add_entry(sample_entry()).unwrap();

    let file = tmp.join("backup.json");
    export_import::export_to_path(
        source.document().unwrap(),
        &file,
        Format::Json,
        ExportOptions::default(),
    )
    .unwrap();

    let mut target = tmp.vault_with("target.pkk");
    let first = target
        .import_entries(export_import::import_from_path(&file).unwrap(), DuplicateStrategy::Skip)
        .unwrap();
    let second = target
        .import_entries(export_import::import_from_path(&file).unwrap(), DuplicateStrategy::Skip)
        .unwrap();

    assert_eq!(first.added, 1);
    assert_eq!(second.skipped, 1);
    assert!(!second.changed());
    assert_eq!(target.entry_count(), 1);
}

#[test]
fn imported_entries_survive_reopen() {
    let tmp = TempDir::new("persist");
    let path = tmp.join("vault.pkk");
    {
        let mut vault = tmp.vault_with("vault.pkk");
        let outcome = vault
            .import_entries(
                vec![plain_entry("持久化", "u", "pw")],
                DuplicateStrategy::Append,
            )
            .unwrap();
        assert_eq!(outcome.added, 1);
    }

    let mut reopened = VaultService::new();
    reopened.open(&path, PASSWORD).unwrap();
    assert_eq!(reopened.entry_count(), 1);
    assert_eq!(reopened.active_entries().next().unwrap().title, "持久化");
}

#[test]
fn blank_rows_are_dropped() {
    let tmp = TempDir::new("blank");
    let mut vault = tmp.vault_with("vault.pkk");

    let incoming = vec![
        Entry::default(),
        plain_entry("真条目", "u", "pw"),
        Entry {
            title: "   ".into(),
            ..Default::default()
        },
    ];
    let outcome = vault.import_entries(incoming, DuplicateStrategy::Append).unwrap();
    assert_eq!(outcome.added, 1);
    assert_eq!(vault.entry_count(), 1);
}

#[test]
fn backup_file_copies_the_vault_and_stays_openable() {
    let tmp = TempDir::new("backup");
    let mut vault = tmp.vault_with("vault.pkk");
    vault.add_entry(plain_entry("备份前", "u", "pw")).unwrap();

    let backup = vault.backup_file().unwrap();
    assert!(backup.exists());
    assert_eq!(backup.extension().unwrap(), "bak");

    // 备份是加密副本:用同一个主密码能打开,且内容与备份时一致。
    let mut restored = VaultService::new();
    restored.open(&backup, PASSWORD).unwrap();
    assert_eq!(restored.entry_count(), 1);
    assert_eq!(restored.active_entries().next().unwrap().title, "备份前");
}

/// 备份失败不能毁掉上一份可用备份,也不能留下临时文件;成功后原子替换成当前库。
#[test]
fn backup_file_failure_preserves_the_previous_backup() {
    let tmp = TempDir::new("backup-atomic");
    let mut vault = tmp.vault_with("vault.pkk");
    vault.add_entry(plain_entry("旧备份内容", "u", "pw")).unwrap();

    let backup = vault.backup_file().unwrap();
    let previous_bytes = std::fs::read(&backup).unwrap();

    // 让下一次备份写临时文件时失败:在 data.pkk.bak.tmp 位置放一个同名目录。
    let tmp_path = backup.with_file_name("vault.pkk.bak.tmp");
    std::fs::create_dir(&tmp_path).unwrap();
    assert!(vault.backup_file().is_err(), "临时文件创建失败时备份应报错");
    assert_eq!(
        std::fs::read(&backup).unwrap(),
        previous_bytes,
        "失败的备份不能改动旧的 .bak"
    );
    std::fs::remove_dir(&tmp_path).unwrap();

    // 当前库已新增条目;再次备份应原子替换成最新内容。
    vault.add_entry(plain_entry("新内容", "u2", "pw2")).unwrap();
    let backup = vault.backup_file().unwrap();
    assert!(!tmp_path.exists(), "成功后不应残留临时文件");
    let latest_bytes = std::fs::read(vault.path().unwrap()).unwrap();
    assert_eq!(std::fs::read(&backup).unwrap(), latest_bytes);

    let mut restored = VaultService::new();
    restored.open(&backup, PASSWORD).unwrap();
    assert_eq!(restored.entry_count(), 2);
}

/// JSON 备份里顶层「先建后用」的分类/标签也要随导入恢复,并落盘持久化。
#[test]
fn json_backup_restores_unused_categories_and_tags() {
    let tmp = TempDir::new("taxonomy-backup");
    let mut source = tmp.vault_with("source.pkk");
    source.add_entry(plain_entry("条目", "u", "pw")).unwrap();
    source.add_category("闲置分类").unwrap();
    source.add_tag("闲置标签").unwrap();

    let file = tmp.join("backup.json");
    export_import::export_to_path(
        source.document().unwrap(),
        &file,
        Format::Json,
        ExportOptions::default(),
    )
    .unwrap();

    let mut target = tmp.vault_with("target.pkk");
    let data = export_import::import_from_path(&file).unwrap();
    let outcome = target
        .import_entries(data, DuplicateStrategy::Append)
        .unwrap();
    assert!(outcome.taxonomy_changed);

    assert!(target.known_categories().contains(&"闲置分类".to_string()));
    assert!(target.known_tags().contains(&"闲置标签".to_string()));

    // 重新打开验证已写进文件。
    let mut reopened = VaultService::new();
    reopened.open(target.path().unwrap(), PASSWORD).unwrap();
    assert!(reopened.known_categories().contains(&"闲置分类".to_string()));
    assert!(reopened.known_tags().contains(&"闲置标签".to_string()));

    // 再次导入同一份备份:分类/标签已存在,不应再被标记为有改动。
    let data = export_import::import_from_path(&file).unwrap();
    let again = reopened
        .import_entries(data, DuplicateStrategy::Skip)
        .unwrap();
    assert!(!again.changed(), "重复导入不应触发无意义的落盘");
}

/// 只有顶层分类/标签、没有任何活跃条目的 JSON 备份也应可导入。
#[test]
fn json_backup_with_only_taxonomy_is_importable() {
    let tmp = TempDir::new("taxonomy-only");
    let mut source = tmp.vault_with("source.pkk");
    source.add_category("个人").unwrap();
    source.add_tag("待用").unwrap();

    let file = tmp.join("backup.json");
    export_import::export_to_path(
        source.document().unwrap(),
        &file,
        Format::Json,
        ExportOptions::default(),
    )
    .unwrap();

    let mut target = tmp.vault_with("target.pkk");
    let data = export_import::import_from_path(&file).unwrap();
    assert!(data.entries.is_empty());
    let outcome = target
        .import_entries(data, DuplicateStrategy::Append)
        .unwrap();
    assert!(outcome.taxonomy_changed);
    assert!(target.known_categories().contains(&"个人".to_string()));
    assert!(target.known_tags().contains(&"待用".to_string()));

    let mut reopened = VaultService::new();
    reopened.open(target.path().unwrap(), PASSWORD).unwrap();
    assert!(reopened.known_categories().contains(&"个人".to_string()));
    assert!(reopened.known_tags().contains(&"待用".to_string()));
}

#[test]
fn duplicate_rows_inside_one_file_follow_the_same_strategy() {
    let tmp = TempDir::new("infiledupe");
    let file = tmp.join("dupes.csv");
    std::fs::write(
        &file,
        "标题,用户名,密码\n重复,用户,第一次\n重复,用户,第二次\n",
    )
    .unwrap();

    let entries = export_import::import_from_path(&file).unwrap();
    assert_eq!(entries.len(), 2);

    let mut vault = tmp.vault_with("vault.pkk");
    let skipped = vault.import_entries(entries, DuplicateStrategy::Skip).unwrap();
    assert_eq!(skipped.added, 1);
    assert_eq!(skipped.skipped, 1);
    assert_eq!(vault.entry_count(), 1);

    // 覆盖策略下,同一份文件里靠后的那一行最终生效。
    let entries = export_import::import_from_path(&file).unwrap();
    let overwritten = vault
        .import_entries(entries, DuplicateStrategy::Overwrite)
        .unwrap();
    assert_eq!(overwritten.updated, 2);
    assert_eq!(vault.entry_count(), 1);
    assert_eq!(
        vault.active_entries().next().unwrap().password.as_str(),
        "第二次"
    );
}

#[test]
fn import_from_path_reports_non_utf8_clearly() {
    let tmp = TempDir::new("encoding");
    let file = tmp.join("gbk.csv");
    // 典型 GBK 中文 + 非法 UTF-8 序列。
    std::fs::write(&file, [0xB1, 0xED, 0xCC, 0xE2, 0x2C, 0x61, 0x0A]).unwrap();

    let err = export_import::import_from_path(&file).unwrap_err();
    let message = err.to_string();
    assert!(message.contains("UTF-8"), "错误信息应指明编码问题:{message}");
}

#[test]
fn import_from_path_rejects_unrecognized_csv() {
    let tmp = TempDir::new("badheader");
    let file = tmp.join("bad.csv");
    std::fs::write(&file, "foo,bar\n1,2\n").unwrap();

    let err = export_import::import_from_path(&file).unwrap_err();
    assert!(err.to_string().contains("表头"));
}

/// 体积上限在**读取之前**生效:超限文件的内容不该被读进内存,报错要说明大小与上限。
#[test]
fn import_from_path_refuses_an_oversized_file() {
    use std::io::Write;

    let tmp = TempDir::new("toolarge");
    let file = tmp.join("huge.csv");
    let mut writer = std::io::BufWriter::new(std::fs::File::create(&file).unwrap());
    writer.write_all(b"Title,Username\n").unwrap();
    // 一行标题很短,但行数够多 —— 体积先撞上限,条数还没到。
    let chunk = "x,yyyyyyyy\n";
    let writes = export_import::MAX_IMPORT_BYTES / chunk.len() as u64 + 16;
    for _ in 0..writes {
        writer.write_all(chunk.as_bytes()).unwrap();
    }
    writer.flush().unwrap();
    drop(writer);

    let actual = std::fs::metadata(&file).unwrap().len();
    assert!(
        actual > export_import::MAX_IMPORT_BYTES,
        "测试文件应超过上限,实际 {actual}"
    );

    let err = export_import::import_from_path(&file).unwrap_err();
    let message = err.to_string();
    assert!(message.contains("太大了"), "{message}");
    // 错误信息里应是可读的大小,而不是裸字节数。
    assert!(message.contains("MB"), "{message}");
}

/// 非法 UTF-8 与体积上限的判定顺序:超限优先(读都没读,谈不上编码)。
#[test]
fn oversized_file_is_refused_before_decoding() {
    let tmp = TempDir::new("toobiggarbage");
    let file = tmp.join("huge.csv");
    // 用稀疏文件快速造出超限体积,内容随便填。
    let handle = std::fs::File::create(&file).unwrap();
    handle
        .set_len(export_import::MAX_IMPORT_BYTES + 1)
        .unwrap();
    drop(handle);

    let err = export_import::import_from_path(&file).unwrap_err();
    assert!(err.to_string().contains("太大了"), "{err}");
}

#[test]
fn csv_import_of_third_party_export_lands_in_the_vault() {
    let tmp = TempDir::new("thirdparty");
    let file = tmp.join("chrome.csv");
    std::fs::write(
        &file,
        "name,url,username,password,note\n示例站点,https://example.com,me@example.com,Pa55!,备注\n",
    )
    .unwrap();

    let mut vault = tmp.vault_with("vault.pkk");
    let outcome = vault
        .import_entries(
            export_import::import_from_path(&file).unwrap(),
            DuplicateStrategy::Skip,
        )
        .unwrap();

    assert_eq!(outcome.added, 1);
    let entry = vault.active_entries().next().unwrap();
    assert_eq!(entry.title, "示例站点");
    assert_eq!(entry.url, "https://example.com");
    assert_eq!(entry.username, "me@example.com");
    assert_eq!(entry.password.as_str(), "Pa55!");
    assert_eq!(entry.notes, "备注");
}

#[test]
fn import_requires_an_unlocked_vault() {
    let locked = VaultService::new();
    let mut locked = locked;
    let err = locked
        .import_entries(vec![plain_entry("x", "y", "z")], DuplicateStrategy::Append)
        .unwrap_err();
    assert!(matches!(err, password_notebook::error::VaultError::Locked));
}
