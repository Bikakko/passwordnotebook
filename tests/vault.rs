//! 保险库核心逻辑的集成测试。
//!
//! 为保证速度,全部使用便宜版 KDF 参数(8 KiB / t=1 / p=1);
//! 参数只影响派生耗时,不影响格式与流程。

use std::path::PathBuf;

use password_notebook::crypto::WRAPPED_KEY_LEN;
use password_notebook::error::VaultError;
use password_notebook::header::PREFIX_LEN;
use password_notebook::model::{now_secs, Entry};
use password_notebook::export_import::{DuplicateStrategy, ImportData};
use password_notebook::recovery;
use password_notebook::vault::VaultService;
use password_notebook::vaultfile::VaultFile;

const M: u32 = 8;
const T: u32 = 1;
const P: u32 = 1;
const PASSWORD: &str = "Correct-Horse-2024!";
const NEW_PASSWORD: &str = "Another-Battery-2024!";

struct TempVault {
    dir: PathBuf,
    path: PathBuf,
}

impl TempVault {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "pnb-rs-{tag}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.pkk");
        Self { dir, path }
    }

    fn create(&self, password: &str) -> String {
        // 集成测试用不到 Zeroizing(也不该为它引入 dev-dependency),转回普通 String。
        VaultService::create_new_with_params(&self.path, password, M, T, P)
            .unwrap()
            .to_string()
    }
}

impl Drop for TempVault {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn entry(title: &str, category: &str, tags: &[&str]) -> Entry {
    Entry {
        title: title.into(),
        username: format!("{title}@example.com"),
        password: zeroize::Zeroizing::new(format!("pw-{title}")),
        category: category.into(),
        tags: tags.iter().map(|s| s.to_string()).collect(),
        ..Default::default()
    }
}

#[test]
fn create_and_open() {
    let tv = TempVault::new("create");
    let code = tv.create(PASSWORD);

    assert!(VaultFile::looks_like_vault(&tv.path));
    assert_eq!(code.replace('-', "").len(), 32);
    assert!(recovery::is_valid(&code));

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();
    assert!(vault.is_unlocked());
    assert!(!vault.unlocked_with_recovery());
    assert_eq!(vault.entry_count(), 0);
}

#[test]
fn wrong_password_is_rejected() {
    let tv = TempVault::new("wrongpw");
    tv.create(PASSWORD);

    let err = VaultService::new().open(&tv.path, "not-the-password").unwrap_err();
    assert!(matches!(err, VaultError::WrongSecret(_)), "got {err:?}");

    assert!(!VaultService::verify_master_password(&tv.path, "nope").unwrap());
    assert!(VaultService::verify_master_password(&tv.path, PASSWORD).unwrap());
}

#[test]
fn entries_survive_reopen() {
    let tv = TempVault::new("persist");
    tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();
    vault.add_entry(entry("GitHub", "开发", &["工作", "代码"])).unwrap();
    vault.add_entry(entry("邮箱", "个人", &[])).unwrap();

    assert_eq!(vault.entry_count(), 2);
    assert!(vault.known_categories().contains(&"开发".to_string()));
    assert!(vault.known_tags().contains(&"代码".to_string()));

    let mut reopened = VaultService::new();
    reopened.open(&tv.path, PASSWORD).unwrap();
    assert_eq!(reopened.entry_count(), 2);

    let mail = reopened.active_entries().find(|e| e.title == "邮箱").unwrap();
    assert_eq!(mail.password.as_str(), "pw-邮箱");
    assert_eq!(mail.category, "个人");
}

#[test]
fn update_and_delete_flow() {
    let tv = TempVault::new("crud");
    tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();
    vault.add_entry(entry("站点", "开发", &[])).unwrap();

    let mut target = vault.active_entries().next().unwrap().clone();
    target.title = "站点(已改)".into();
    target.password = zeroize::Zeroizing::new("new-password".to_string());
    vault.update_entry(target.clone()).unwrap();

    let stored = vault.active_entries().next().unwrap();
    assert_eq!(stored.title, "站点(已改)");
    assert_eq!(stored.password.as_str(), "new-password");
    assert_eq!(stored.id, target.id, "更新不应改变 id");

    vault.move_to_bin(&target.id).unwrap();
    assert_eq!(vault.entry_count(), 0);
    assert_eq!(vault.deleted_count(), 1);

    vault.restore_from_bin(&target.id).unwrap();
    assert_eq!(vault.entry_count(), 1);

    // 彻底删除仅限回收站:活跃条目要被拦下(界面本来就从回收站页调它,
    // 这是 lib 层的纵深防御)。
    assert!(matches!(
        vault.purge(&target.id),
        Err(VaultError::Invalid(_))
    ));
    assert_eq!(vault.entry_count(), 1, "被拦下的彻底删除不能动到条目");

    // 未知 id 维持「无事发生」的旧行为。
    assert!(vault.purge("not-an-id").is_ok());

    vault.move_to_bin(&target.id).unwrap();
    vault.purge(&target.id).unwrap();
    assert_eq!(vault.entry_count(), 0);
    assert_eq!(vault.deleted_count(), 0);
}

/// 编辑器保存走 `update_entry`:它逐字段拷贝,漏一个字段就会出现
/// 「界面上保存成功、重开后少了两项」。
#[test]
fn update_entry_keeps_api_fields() {
    let tv = TempVault::new("update-api");
    tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();
    let mut original = entry("服务", "开发", &[]);
    original.api_key = zeroize::Zeroizing::new("sk-old".into());
    original.api_endpoint = "https://api.old.example".into();
    vault.add_entry(original).unwrap();

    let mut target = vault.active_entries().next().unwrap().clone();
    target.api_key = zeroize::Zeroizing::new("sk-new".into());
    target.api_endpoint = "https://api.new.example/v1".into();
    vault.update_entry(target).unwrap();

    let mut reopened = VaultService::new();
    reopened.open(&tv.path, PASSWORD).unwrap();
    let stored = reopened.active_entries().next().unwrap();
    assert_eq!(stored.api_key.as_str(), "sk-new");
    assert_eq!(stored.api_endpoint, "https://api.new.example/v1");
}

#[test]
fn empty_bin_keeps_active_entries() {
    let tv = TempVault::new("emptybin");
    tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();
    vault.add_entry(entry("保留", "c", &[])).unwrap();
    vault.add_entry(entry("删除", "c", &[])).unwrap();

    let doomed = vault
        .active_entries()
        .find(|e| e.title == "删除")
        .unwrap()
        .id
        .clone();
    vault.move_to_bin(&doomed).unwrap();
    vault.empty_bin().unwrap();

    assert_eq!(vault.entry_count(), 1);
    assert_eq!(vault.deleted_count(), 0);
    assert_eq!(vault.active_entries().next().unwrap().title, "保留");
}

#[test]
fn expired_bin_entries_are_purged() {
    let tv = TempVault::new("purge");
    tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();
    vault.add_entry(entry("A", "c", &[])).unwrap();
    let id = vault.active_entries().next().unwrap().id.clone();
    vault.move_to_bin(&id).unwrap();

    assert_eq!(vault.purge_expired_bin_entries(30).unwrap(), 0, "刚删除不应被清理");
    assert_eq!(vault.purge_expired_bin_entries(0).unwrap(), 0, "关闭保留期时不清空");

    // 保留期内的不会被清掉。
    assert_eq!(vault.purge_bin_entries_older_than(now_secs() - 60).unwrap(), 0);

    // 用一个「未来」的截止时间,模拟条目已过期。
    assert_eq!(vault.purge_bin_entries_older_than(now_secs() + 1).unwrap(), 1);
    assert_eq!(vault.deleted_count(), 0);
}

#[test]
fn recovery_code_unlocks_and_resets_password() {
    let tv = TempVault::new("recovery");
    let code = tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open_with_recovery_code(&tv.path, &code).unwrap();
    assert!(vault.unlocked_with_recovery());
    assert!(vault.is_unlocked());

    vault.reset_master_password(NEW_PASSWORD).unwrap();
    vault.lock();
    assert!(!vault.is_unlocked());

    let mut after = VaultService::new();
    after.open(&tv.path, NEW_PASSWORD).unwrap();
    assert!(!after.unlocked_with_recovery());
    assert!(!VaultService::verify_master_password(&tv.path, PASSWORD).unwrap());
}

/// 重设主密码失败时,不能把库留在「内存已解锁」状态。
///
/// 否则界面仍停留在锁定流程、`mode != Unlocked`,空闲锁定与锁屏事件都会跳过
/// `vault.lock()`,明文 DEK 便一直留存到进程退出。
#[test]
fn failed_password_reset_leaves_vault_locked() {
    let tv = TempVault::new("resetfail");
    let code = tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open_with_recovery_code(&tv.path, &code).unwrap();
    assert!(vault.is_unlocked());

    // 把整个目录删掉,让随后写盘必定失败。
    std::fs::remove_dir_all(&tv.dir).unwrap();

    let err = vault.reset_master_password(NEW_PASSWORD).unwrap_err();
    assert!(matches!(err, VaultError::Io(_)), "got {err:?}");
    assert!(!vault.is_unlocked(), "重设失败后不应留在解锁状态");
}

#[test]
fn recovery_code_accepts_loose_input() {
    let tv = TempVault::new("loose");
    let code = tv.create(PASSWORD);

    let messy = format!("  {}  ", code.replace('-', " ").to_lowercase());
    let mut vault = VaultService::new();
    vault.open_with_recovery_code(&tv.path, &messy).unwrap();
    assert!(vault.is_unlocked());
}

#[test]
fn bad_recovery_code_is_rejected() {
    let tv = TempVault::new("badrecovery");
    tv.create(PASSWORD);

    let err = VaultService::new()
        .open_with_recovery_code(&tv.path, "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA")
        .unwrap_err();
    assert!(matches!(err, VaultError::WrongSecret(_)));

    let err = VaultService::new()
        .open_with_recovery_code(&tv.path, "too-short")
        .unwrap_err();
    assert!(matches!(err, VaultError::WrongSecret(_)));
}

#[test]
fn change_master_password_keeps_recovery_code_and_data() {
    let tv = TempVault::new("changepw");
    let code = tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();
    vault.add_entry(entry("数据", "c", &[])).unwrap();
    vault.change_master_password(PASSWORD, NEW_PASSWORD).unwrap();

    assert!(VaultService::verify_master_password(&tv.path, NEW_PASSWORD).unwrap());
    assert!(!VaultService::verify_master_password(&tv.path, PASSWORD).unwrap());

    // 改密码不应该影响恢复码槽与载荷。
    let mut via_recovery = VaultService::new();
    via_recovery.open_with_recovery_code(&tv.path, &code).unwrap();
    assert_eq!(via_recovery.entry_count(), 1);

    let mut fresh = VaultService::new();
    fresh.open(&tv.path, NEW_PASSWORD).unwrap();
    assert_eq!(fresh.entry_count(), 1);
    assert_eq!(fresh.active_entries().next().unwrap().title, "数据");
}

#[test]
fn change_master_password_requires_correct_current() {
    let tv = TempVault::new("changepwbad");
    tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();
    let err = vault.change_master_password("wrong-current", NEW_PASSWORD).unwrap_err();
    assert!(matches!(err, VaultError::WrongSecret(_)));
    assert!(VaultService::verify_master_password(&tv.path, PASSWORD).unwrap());
}

#[test]
fn regenerate_recovery_code_invalidates_old_one() {
    let tv = TempVault::new("regen");
    let old = tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();
    let new = vault.regenerate_recovery_code().unwrap();
    assert_ne!(old, new.as_str());

    assert!(VaultService::new().open_with_recovery_code(&tv.path, &old).is_err());
    assert!(VaultService::new().open_with_recovery_code(&tv.path, &new).is_ok());
}

/// 改主密码时若写盘失败,内存头部必须回滚 —— 否则之后一次 save() 会把
/// 「新 salt/nonce + 旧密码槽」这种半成品持久化,主密码再也解不开。
#[test]
fn failed_password_change_rolls_back_header() {
    let tv = TempVault::new("changepwfail");
    tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();

    // 用一个同名目录顶住临时文件路径,让 write_atomic 必定失败。
    let blocker = tv.path.with_extension("pkk.tmp");
    std::fs::create_dir(&blocker).unwrap();

    let err = vault
        .change_master_password(PASSWORD, NEW_PASSWORD)
        .unwrap_err();
    assert!(matches!(err, VaultError::Io(_)), "got {err:?}");
    assert!(vault.is_unlocked(), "改动失败也不该把库锁上");

    // 挪开障碍,把当前内存状态落盘:磁盘上应仍是旧密码可解。
    std::fs::remove_dir(&blocker).unwrap();
    vault.save().unwrap();

    assert!(VaultService::verify_master_password(&tv.path, PASSWORD).unwrap());
    assert!(!VaultService::verify_master_password(&tv.path, NEW_PASSWORD).unwrap());
}

/// 重新生成恢复码时若写盘失败,同样不能把半成品头部留在内存里。
#[test]
fn failed_recovery_regen_rolls_back_header() {
    let tv = TempVault::new("regenfail");
    let old = tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();

    let blocker = tv.path.with_extension("pkk.tmp");
    std::fs::create_dir(&blocker).unwrap();

    let err = vault.regenerate_recovery_code().unwrap_err();
    assert!(matches!(err, VaultError::Io(_)), "got {err:?}");

    std::fs::remove_dir(&blocker).unwrap();
    vault.save().unwrap();

    // 旧恢复码在磁盘上仍然有效。
    VaultService::new()
        .open_with_recovery_code(&tv.path, &old)
        .unwrap();
}

#[test]
fn cached_key_unlock() {
    let tv = TempVault::new("cached");
    tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();
    let (_, _, dek) = vault.quick_unlock_material().unwrap();

    let mut cached = VaultService::new();
    cached.open_with_cached_key(&tv.path, dek.clone()).unwrap();
    assert!(cached.is_unlocked());

    let mut forged = VaultService::new();
    let err = forged
        .open_with_cached_key(&tv.path, zeroize::Zeroizing::new(vec![0u8; 32]))
        .unwrap_err();
    assert!(matches!(err, VaultError::WrongSecret(_)));
}

#[test]
fn tampered_payload_is_detected() {
    let tv = TempVault::new("tamperpayload");
    tv.create(PASSWORD);

    let mut bytes = std::fs::read(&tv.path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    std::fs::write(&tv.path, &bytes).unwrap();

    assert!(VaultService::new().open(&tv.path, PASSWORD).is_err());
}

#[test]
fn tampered_header_is_detected() {
    let tv = TempVault::new("tamperheader");
    tv.create(PASSWORD);

    let mut bytes = std::fs::read(&tv.path).unwrap();
    bytes[20] ^= 0xFF; // vault_id 区域,会改变所有 AAD
    std::fs::write(&tv.path, &bytes).unwrap();

    assert!(VaultService::new().open(&tv.path, PASSWORD).is_err());
}

#[test]
fn locked_service_refuses_operations() {
    let tv = TempVault::new("locked");
    tv.create(PASSWORD);

    let mut vault = VaultService::new();
    assert!(matches!(vault.save().unwrap_err(), VaultError::Locked));
    assert!(matches!(
        vault.add_entry(entry("x", "c", &[])).unwrap_err(),
        VaultError::Locked
    ));

    vault.open(&tv.path, PASSWORD).unwrap();
    vault.lock();
    assert!(!vault.is_unlocked());
    assert!(vault.document().is_none());
    assert!(matches!(vault.save().unwrap_err(), VaultError::Locked));
}

/// 让**下一次**落盘失败:把临时文件路径变成目录,`write_atomic` 在创建临时文件时
/// 就失败,正式文件完好无损。返回那个目录,恢复可写后删掉即可。
fn break_next_write(tv: &TempVault) -> PathBuf {
    let tmp = tv.path.with_extension("pkk.tmp");
    std::fs::create_dir(&tmp).unwrap();
    tmp
}

/// 落盘失败要留下「未落盘」标记,界面据此如实提示而不是装作没事。
#[test]
fn a_failed_save_leaves_the_unsaved_marker() {
    let tv = TempVault::new("dirty1");
    tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();
    assert!(!vault.has_unsaved_changes(), "刚打开时内存与磁盘一致");

    let tmp = break_next_write(&tv);
    assert!(vault.add_entry(entry("A", "c", &[])).is_err());
    assert!(vault.has_unsaved_changes(), "落盘失败后应标记为未落盘");

    // 挡路的目录删掉,下一次成功的 save() 应当顺手清掉标记。
    std::fs::remove_dir_all(&tmp).unwrap();
    vault.save().unwrap();
    assert!(!vault.has_unsaved_changes(), "补上一次成功落盘后标记应清除");
}

/// 锁定会连未落盘的改动一起丢掉,所以标记必须跟着 document 一起清 ——
/// 否则重新解锁后会误报一条根本不存在的内容。
#[test]
fn locking_clears_the_unsaved_marker() {
    let tv = TempVault::new("dirty2");
    tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();
    let tmp = break_next_write(&tv);
    assert!(vault.add_entry(entry("A", "c", &[])).is_err());
    assert!(vault.has_unsaved_changes());

    vault.lock();
    assert!(!vault.has_unsaved_changes(), "锁定后不该残留未落盘标记");

    std::fs::remove_dir_all(&tmp).unwrap();
    vault.open(&tv.path, PASSWORD).unwrap();
    assert!(!vault.has_unsaved_changes(), "重新解锁后磁盘即真相");
    assert_eq!(vault.entry_count(), 0, "没落盘的改动确实随锁定丢了");
}

/// 只重包密钥槽的三条路径直接落盘 `file.payload`,不经过 `save()`。
/// 若此刻内存里攒着未落盘的改动,那次写盘会把它们悄悄写旧内容覆盖掉 ——
/// 必须先把待写内容落盘。
#[test]
fn a_password_change_does_not_discard_pending_changes() {
    let tv = TempVault::new("dirty3");
    tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();
    vault.add_entry(entry("已落盘", "c", &[])).unwrap();

    // 让接下来的保存失败,攒下一条未落盘的改动。
    let tmp = break_next_write(&tv);
    assert!(vault.add_entry(entry("未落盘", "c", &[])).is_err());
    assert!(vault.has_unsaved_changes());

    // 挡路的目录删掉 —— 改密路径会先把待写内容落盘。
    std::fs::remove_dir_all(&tmp).unwrap();
    vault.change_master_password(PASSWORD, NEW_PASSWORD).unwrap();

    assert!(
        !vault.has_unsaved_changes(),
        "改密前应先把待写内容落盘,标记随之清除"
    );

    // 关键断言:重开磁盘文件,「未落盘」那条必须还在。
    let mut after = VaultService::new();
    after.open(&tv.path, NEW_PASSWORD).unwrap();
    let titles = set(&after.active_entries().map(|e| e.title.clone()).collect::<Vec<_>>());
    assert_eq!(
        titles,
        set(&["已落盘".to_string(), "未落盘".to_string()]),
        "改密不该把内存里待写的改动写丢"
    );
}

/// 导入是「在副本上算好再提交」,落盘成功后它连之前所有未落盘的改动一并写出,
/// 所以标记必须清掉(否则界面会一直提示有未保存内容)。
#[test]
fn a_successful_import_clears_the_unsaved_marker() {
    let tv = TempVault::new("dirty4");
    tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();

    let tmp = break_next_write(&tv);
    assert!(vault.add_entry(entry("先失败", "c", &[])).is_err());
    assert!(vault.has_unsaved_changes());
    std::fs::remove_dir_all(&tmp).unwrap();

    let incoming = vec![entry("导入的", "c", &[])];
    vault
        .import_entries(incoming, password_notebook::export_import::DuplicateStrategy::Append)
        .unwrap();

    assert!(
        !vault.has_unsaved_changes(),
        "导入落盘成功,应把之前未落盘的改动一起写出并清标记"
    );

    let mut after = VaultService::new();
    after.open(&tv.path, PASSWORD).unwrap();
    let titles = set(&after.active_entries().map(|e| e.title.clone()).collect::<Vec<_>>());
    assert_eq!(
        titles,
        set(&["先失败".to_string(), "导入的".to_string()]),
        "导入前的未落盘改动应被一并落盘"
    );
}

/// 比较集合(顺序无关)。`known_*` 返回是排好序的,但中文的排序顺序不好预判。
fn set<T: AsRef<str>>(names: &[T]) -> std::collections::BTreeSet<String> {
    names.iter().map(|s| s.as_ref().to_string()).collect()
}

#[test]
fn taxonomy_is_managed_separately_from_entries() {
    let tv = TempVault::new("taxonomy");
    tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();

    // 分类:先建,再让条目引用
    vault.add_category("开发").unwrap();
    vault.add_category("个人").unwrap();
    assert_eq!(set(&vault.known_categories()), set(&["开发", "个人"]));
    assert!(vault.add_category("开发").is_err(), "重复分类应被拒绝");

    vault.add_tag("工作").unwrap();
    vault.add_tag("代码").unwrap();
    assert_eq!(set(&vault.known_tags()), set(&["工作", "代码"]));

    let mut item = entry("站点", "开发", &["工作"]);
    item.id = Entry::new_id().unwrap();
    vault.add_entry(item).unwrap();

    // 重命名:条目上的引用要跟着改
    vault.rename_category("开发", "研发").unwrap();
    assert_eq!(set(&vault.known_categories()), set(&["个人", "研发"]));
    assert_eq!(vault.active_entries().next().unwrap().category, "研发");

    vault.rename_tag("工作", "上班").unwrap();
    assert_eq!(set(&vault.known_tags()), set(&["代码", "上班"]));
    assert_eq!(vault.active_entries().next().unwrap().tags, vec!["上班"]);

    // 删除:条目上的引用要清掉,条目本身保留
    vault.remove_tag("上班").unwrap();
    assert_eq!(set(&vault.known_tags()), set(&["代码"]));
    let only = vault.active_entries().next().unwrap();
    assert!(only.tags.is_empty());
    assert_eq!(only.title, "站点", "删标签不应动到条目本身");

    vault.remove_category("研发").unwrap();
    assert!(vault.active_entries().next().unwrap().category.is_empty());
    assert_eq!(vault.entry_count(), 1, "删分类不应删掉条目");

    // 重新打开后仍然是这套
    let mut reopened = VaultService::new();
    reopened.open(&tv.path, PASSWORD).unwrap();
    assert_eq!(set(&reopened.known_tags()), set(&["代码"]));
    // 「个人」还在(只删了「研发」)
    assert_eq!(set(&reopened.known_categories()), set(&["个人"]));
}

/// 文件格式敏感:Entry.password 换成 Zeroizing<String> 后,JSON 表示
/// 必须仍然是普通字符串,否则已存在的 .pkk 会读不出来。
#[test]
fn entry_password_stays_a_plain_json_string() {
    let entry = Entry {
        password: zeroize::Zeroizing::new("pw-x".to_string()),
        ..Default::default()
    };
    let json = serde_json::to_string(&entry).unwrap();
    assert!(
        json.contains("\"password\":\"pw-x\""),
        "password 的 JSON 表示被改动了:{json}"
    );

    // 反向:旧的 JSON(普通字符串)必须还能读进来。
    let back: Entry = serde_json::from_str(&json).unwrap();
    assert_eq!(back.password.as_str(), "pw-x");
}

// ---------- 收藏 ----------

#[test]
fn toggle_favorite_persists() {
    let tv = TempVault::new("fav");
    tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();
    vault.add_entry(entry("GitHub", "开发", &[])).unwrap();
    let id = vault.active_entries().next().unwrap().id.clone();

    assert!(!vault.active_entries().next().unwrap().favorite);
    assert!(vault.toggle_favorite(&id).unwrap());
    assert!(vault.active_entries().next().unwrap().favorite);

    // 落盘:重开之后收藏状态还在。
    let mut reopened = VaultService::new();
    reopened.open(&tv.path, PASSWORD).unwrap();
    assert!(reopened.active_entries().next().unwrap().favorite);

    assert!(!reopened.toggle_favorite(&id).unwrap());
    assert!(!reopened.active_entries().next().unwrap().favorite);
}

#[test]
fn toggle_favorite_rejects_unknown_id_and_locked_vault() {
    let tv = TempVault::new("fav-err");
    tv.create(PASSWORD);

    let mut locked = VaultService::new();
    assert!(matches!(
        locked.toggle_favorite("nope"),
        Err(VaultError::Locked)
    ));

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();
    assert!(matches!(
        vault.toggle_favorite("nope"),
        Err(VaultError::NotFound)
    ));
}

/// 收藏只在右键菜单里改,编辑框不提供这一项 —— 所以「编辑条目」不能顺手把
/// 收藏状态抹掉(`update_entry` 写回的是编辑器克隆出来的整条记录)。
#[test]
fn editing_an_entry_keeps_its_favorite() {
    let tv = TempVault::new("fav-edit");
    tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();
    vault.add_entry(entry("GitHub", "开发", &[])).unwrap();

    let id = vault.active_entries().next().unwrap().id.clone();
    vault.toggle_favorite(&id).unwrap();

    // 模拟编辑器:克隆原条目,只改自己负责的字段,收藏原样带过去。
    let mut edited = vault.active_entries().next().unwrap().clone();
    assert!(edited.favorite, "编辑器拿到的应是已收藏的条目");
    edited.notes = "改过的备注".into();
    vault.update_entry(edited).unwrap();

    let after = vault.active_entries().next().unwrap();
    assert!(after.favorite, "编辑不应清掉收藏");
    assert_eq!(after.notes, "改过的备注");
}

// ---------- verify_master_password 的错误区分 ----------

/// 「读不了」与「密码错」必须分开:前者把具体错误原样带出来,后者才是
/// `Ok(false)`。「当前登录密码不正确」只应在密码真的不正确时出现。
#[test]
fn verify_master_password_distinguishes_unreadable_files() {
    let tv = TempVault::new("verify-err");
    tv.create(PASSWORD);

    assert!(!VaultService::verify_master_password(&tv.path, "nope").unwrap());
    assert!(VaultService::verify_master_password(&tv.path, PASSWORD).unwrap());

    // 文件不存在 → 具体错误,而不是「密码不对」。
    let missing = tv.dir.join("missing.pkk");
    assert!(VaultService::verify_master_password(&missing, PASSWORD).is_err());

    // 只读头部与主密码槽:载荷整个截掉也照样能校验密码。
    let bytes = std::fs::read(&tv.path).unwrap();
    std::fs::write(&tv.path, &bytes[..PREFIX_LEN + WRAPPED_KEY_LEN]).unwrap();
    assert!(VaultService::verify_master_password(&tv.path, PASSWORD).unwrap());

    // 组合非法的头部(m=8 KiB 配 p=8,Argon2 要求 m ≥ 8p)在解析层就按
    // 损坏拒绝,不再拖到派生阶段报「Argon2 参数无效」。
    let mut combo = std::fs::read(&tv.path).unwrap();
    combo[13..17].copy_from_slice(&8u32.to_le_bytes());
    std::fs::write(&tv.path, &combo).unwrap();
    assert!(VaultService::verify_master_password(&tv.path, PASSWORD).is_err());

    // 头部损坏 → Err(Format),不再是被吞掉的 false。
    let mut broken = std::fs::read(&tv.path).unwrap();
    broken[0] = b'X';
    std::fs::write(&tv.path, &broken).unwrap();
    let err = VaultService::verify_master_password(&tv.path, PASSWORD).unwrap_err();
    assert!(matches!(err, VaultError::Format(_)), "got {err:?}");
}

// ---------- 密钥世代 ----------

/// 本机免密缓存靠 `key_generation` 换代失效:改主密码必须递增,
/// 重生成恢复码不动它(数据密钥与主密码都没变)。
#[test]
fn key_generation_bumps_only_on_password_change() {
    let tv = TempVault::new("keygen");
    tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();
    let (_, start, _) = vault.quick_unlock_material().unwrap();

    vault.regenerate_recovery_code().unwrap();
    let (_, after_regen, _) = vault.quick_unlock_material().unwrap();
    assert_eq!(after_regen, start, "重生成恢复码不该动密钥世代");

    vault.change_master_password(PASSWORD, NEW_PASSWORD).unwrap();
    let (_, after_change, _) = vault.quick_unlock_material().unwrap();
    assert_eq!(after_change, start + 1, "改主密码必须让免密缓存换代失效");
}

// ---------- 标识与分类标签规范化 ----------

/// 调用方给的 id 一律忽略:重复 id 会让编辑/删除/彻底删除作用到错误的对象。
#[test]
fn add_entry_always_assigns_a_fresh_id() {
    let tv = TempVault::new("freshid");
    tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();

    let mut first = entry("第一条", "c", &[]);
    first.id = "caller-chosen-id".into();
    vault.add_entry(first).unwrap();

    let mut second = entry("第二条", "c", &[]);
    second.id = "caller-chosen-id".into();
    vault.add_entry(second).unwrap();

    let entries: Vec<_> = vault.active_entries().collect();
    assert_eq!(entries.len(), 2);
    assert_ne!(entries[0].id, "caller-chosen-id");
    assert_ne!(entries[1].id, "caller-chosen-id");
    assert_ne!(entries[0].id, entries[1].id);
    assert_eq!(entries[0].id.len(), 32);
}

/// 分类去首尾空白;标签去空白、忽略 ASCII 大小写去重,并规范成库里已有拼写。
#[test]
fn category_and_tags_are_normalized_on_add_update_and_import() {
    let tv = TempVault::new("normalize");
    tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();
    vault.add_tag("Work").unwrap();

    let item = entry("站点", " 开发 ", &[" work ", "WORK", "", "  新  "]);
    vault.add_entry(item).unwrap();

    let stored = vault.active_entries().next().unwrap().clone();
    assert_eq!(stored.category, "开发");
    assert_eq!(stored.tags, vec!["Work".to_string(), "新".to_string()]);
    assert!(vault.known_categories().iter().any(|c| c == "开发"));
    assert_eq!(
        vault
            .known_tags()
            .iter()
            .filter(|t| t.eq_ignore_ascii_case("work"))
            .count(),
        1,
        "大小写变体应合并成一个标签"
    );
    assert!(vault.known_tags().iter().any(|t| t == "Work"));
    assert!(vault.known_tags().iter().any(|t| t == "新"));

    let mut edited = stored.clone();
    edited.category = " 个人 ".into();
    edited.tags = vec!["WORK".into(), " 新 ".into(), "work".into()];
    vault.update_entry(edited).unwrap();
    let after = vault.active_entries().next().unwrap();
    assert_eq!(after.category, "个人");
    assert_eq!(after.tags, vec!["Work".to_string(), "新".to_string()]);

    // 导入同样规范化,且导入的 id 也被忽略。
    let mut incoming = entry("导入项", " 工作 ", &[" work ", "IMPORTED", "imported"]);
    incoming.id = stored.id.clone();
    vault
        .import_entries(
            vec![incoming],
            password_notebook::export_import::DuplicateStrategy::Append,
        )
        .unwrap();
    let imported = vault
        .active_entries()
        .find(|e| e.title == "导入项")
        .unwrap();
    assert_ne!(imported.id, stored.id);
    assert_eq!(imported.category, "工作");
    assert_eq!(imported.tags, vec!["Work".to_string(), "IMPORTED".to_string()]);

    // 大小写不敏感的标签重命名/删除。
    vault.rename_tag("WORK", "工作标签").unwrap();
    assert!(vault.active_entries().all(|e| !e.tags.iter().any(|t| t == "Work")));
    assert!(vault.active_entries().any(|e| e.tags.iter().any(|t| t == "工作标签")));
    vault.remove_tag("工作标签").unwrap();
    assert!(vault.active_entries().all(|e| !e.tags.iter().any(|t| t == "工作标签")));
}

// ---------- 分类大小写口径 ----------

/// 分类与标签统一按 ASCII 大小写不敏感判重:
/// 新增/更新/导入都规范成已有拼写,重命名允许仅大小写变更。
#[test]
fn category_case_is_normalized_and_rename_can_fix_case() {
    let tv = TempVault::new("cat-case");
    tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();
    vault.add_category("Work").unwrap();
    assert!(
        vault.add_category("work").is_err(),
        "分类新增应忽略 ASCII 大小写判重"
    );

    // 新增条目分类规范成已有拼写,不产生第二个分类。
    vault.add_entry(entry("A", "work", &[])).unwrap();
    let stored = vault.active_entries().next().unwrap().clone();
    assert_eq!(stored.category, "Work");
    assert_eq!(vault.known_categories(), vec!["Work".to_string()]);

    // 更新条目分类同样规范化。
    let mut edited = stored.clone();
    edited.category = "WORK".into();
    vault.update_entry(edited).unwrap();
    assert_eq!(vault.active_entries().next().unwrap().category, "Work");

    // 导入条目与顶层分类合并都按忽略大小写处理。
    let incoming = ImportData {
        entries: vec![entry("B", "work", &[])],
        categories: vec!["work".into(), "WORK".into()],
        tags: Vec::new(),
    };
    vault.import_entries(incoming, DuplicateStrategy::Append).unwrap();
    let imported = vault.active_entries().find(|e| e.title == "B").unwrap();
    assert_eq!(imported.category, "Work");
    assert_eq!(vault.known_categories(), vec!["Work".to_string()]);

    // 重命名允许仅大小写变更(排除旧名自身),并同步更新条目。
    vault.rename_category("Work", "WORK").unwrap();
    assert_eq!(vault.known_categories(), vec!["WORK".to_string()]);
    assert!(
        vault
            .active_entries()
            .all(|e| e.category == "WORK"),
        "重命名应同步更新所有条目上的分类"
    );

    // 与其它分类撞名(忽略大小写)仍应拒绝。
    vault.add_category("Personal").unwrap();
    assert!(vault.rename_category("WORK", "personal").is_err());
    assert_eq!(vault.known_categories(), vec!["Personal".to_string(), "WORK".to_string()]);

    // 删除分类也按忽略大小写匹配。
    vault.remove_category("work").unwrap();
    assert_eq!(vault.known_categories(), vec!["Personal".to_string()]);
    assert!(vault.active_entries().all(|e| e.category.is_empty()));
}

/// 标签重命名同样允许修正大小写,但拒绝与其它标签撞名。
#[test]
fn tag_case_only_rename_is_allowed_but_not_conflicting_rename() {
    let tv = TempVault::new("tag-case-rename");
    tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();
    vault.add_tag("Work").unwrap();
    vault.add_entry(entry("A", "", &["work"])).unwrap();
    assert_eq!(
        vault.active_entries().next().unwrap().tags,
        vec!["Work".to_string()]
    );

    vault.rename_tag("Work", "WORK").unwrap();
    assert_eq!(vault.known_tags(), vec!["WORK".to_string()]);
    assert_eq!(
        vault.active_entries().next().unwrap().tags,
        vec!["WORK".to_string()]
    );

    vault.add_tag("Other").unwrap();
    assert!(vault.rename_tag("WORK", "other").is_err());
    assert_eq!(vault.known_tags(), vec!["Other".to_string(), "WORK".to_string()]);
}

/// 分类/标签重命名与删除会去空白、拦下条目独有同名项,并对条目内标签去重。
#[test]
fn taxonomy_rename_and_remove_handle_untrimmed_and_duplicate_entry_data() {
    let tv = TempVault::new("taxonomy-trim-dedup");
    tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();
    vault.add_entry(entry("C", " Work ", &["Dev", "dev"])).unwrap();
    vault.add_entry(entry("D", "Other", &["Ops"])).unwrap();
    assert!(vault.rename_category("Work", "other").is_err());
    assert!(vault.rename_tag("Dev", "ops").is_err());

    vault.rename_category(" Work ", "Team").unwrap();
    vault.rename_tag(" Dev ", "Code").unwrap();
    assert_eq!(vault.known_categories(), vec!["Other".to_string(), "Team".to_string()]);
    let c = vault
        .active_entries()
        .find(|e| e.title == "C")
        .unwrap();
    assert_eq!(c.category, "Team");
    assert_eq!(c.tags, vec!["Code".to_string()]);

    vault.remove_category(" team ").unwrap();
    vault.remove_tag(" code ").unwrap();
    let c = vault
        .active_entries()
        .find(|e| e.title == "C")
        .unwrap();
    assert!(c.category.is_empty());
    assert!(c.tags.is_empty());
}

#[test]
fn create_new_refuses_to_overwrite_existing_vault() {
    let tv = TempVault::new("create-new-no-overwrite");
    tv.create(PASSWORD);
    let before = std::fs::read(&tv.path).unwrap();
    assert!(VaultService::create_new(&tv.path, "AnotherPass123!").is_err());
    assert_eq!(std::fs::read(&tv.path).unwrap(), before);
}

#[test]
fn tag_names_reject_csv_separators() {
    let tv = TempVault::new("tag-separators");
    tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();

    vault.add_tag("正常").unwrap();
    for bad in ["a;b", "a|b", "换行\n内"] {
        assert!(
            vault.add_tag(bad).is_err(),
            "含分隔符的标签名应被拒绝:{bad:?}"
        );
        assert!(
            vault.rename_tag("正常", bad).is_err(),
            "改名成含分隔符的标签应被拒绝:{bad:?}"
        );
    }
    // 分类是单个单元格,不受标签拼接/拆分影响。
    vault.add_category("a;b").unwrap();
    assert_eq!(vault.known_tags(), vec!["正常".to_string()]);
}

#[test]
fn batch_entry_operations_work_atomically_and_enforce_invariants() {
    let tv = TempVault::new("batch-ops");
    tv.create(PASSWORD);

    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();
    vault.add_category("Work").unwrap();
    vault.add_entry(entry("A", "", &[])).unwrap();
    vault.add_entry(entry("B", "", &[])).unwrap();
    vault.add_entry(entry("C", "Work", &[])).unwrap();

    let id_of = |v: &VaultService, title: &str| -> String {
        v.document()
            .unwrap()
            .entries
            .iter()
            .find(|e| e.title == title)
            .unwrap()
            .id
            .clone()
    };
    let a = id_of(&vault, "A");
    let b = id_of(&vault, "B");
    let c = id_of(&vault, "C");

    // 空列表与未知 id 不触发改动也不污染分类表。
    assert_eq!(vault.set_favorites(&[], true).unwrap(), 0);
    assert_eq!(
        vault
            .move_entries_to_category(&["missing".to_string()], "Ghost")
            .unwrap(),
        0
    );
    assert_eq!(vault.known_categories(), vec!["Work".to_string()]);

    // 批量收藏与取消收藏。
    assert_eq!(vault.set_favorites(&[a.clone(), b.clone()], true).unwrap(), 2);
    assert_eq!(vault.set_favorites(&[a.clone(), b.clone()], true).unwrap(), 0);
    assert_eq!(vault.active_entries().filter(|e| e.favorite).count(), 2);
    assert_eq!(vault.set_favorites(std::slice::from_ref(&a), false).unwrap(), 1);
    assert_eq!(vault.active_entries().filter(|e| e.favorite).count(), 1);

    // 批量移动分类(ASCII 大小写规范化,已经在目标分类里的不计入 changed)。
    assert_eq!(
        vault
            .move_entries_to_category(&[a.clone(), c.clone()], "work")
            .unwrap(),
        1
    );
    assert_eq!(vault.known_categories(), vec!["Work".to_string()]);
    assert!(
        vault
            .active_entries()
            .filter(|e| e.id == a || e.id == c)
            .all(|e| e.category == "Work")
    );

    // 批量移入回收站。
    assert_eq!(
        vault
            .move_entries_to_bin(&[a.clone(), b.clone(), a.clone()])
            .unwrap(),
        2
    );
    assert_eq!(vault.entry_count(), 1);
    assert_eq!(vault.deleted_count(), 2);

    // 批量彻底删除拒绝混入活跃条目,且不删掉已进回收站的那条。
    assert!(vault.purge_entries(&[a.clone(), c.clone()]).is_err());
    assert_eq!(vault.deleted_count(), 2);
    assert_eq!(vault.entry_count(), 1);

    // 批量恢复。
    assert_eq!(vault.restore_entries_from_bin(std::slice::from_ref(&a)).unwrap(), 1);
    assert_eq!(vault.entry_count(), 2);
    assert_eq!(vault.deleted_count(), 1);

    // 批量彻底删除回收站中的条目并验证重新打开后状态一致。
    assert_eq!(vault.purge_entries(std::slice::from_ref(&b)).unwrap(), 1);
    assert_eq!(vault.deleted_count(), 0);

    let mut reopened = VaultService::new();
    reopened.open(&tv.path, PASSWORD).unwrap();
    let titles: Vec<String> = reopened
        .active_entries()
        .map(|e| e.title.clone())
        .collect();
    assert_eq!(titles, vec!["A".to_string(), "C".to_string()]);
    assert_eq!(reopened.deleted_count(), 0);
}

#[test]
fn batch_entry_operations_reject_locked_vault_even_when_empty() {
    let mut locked = VaultService::new();
    assert!(matches!(locked.move_entries_to_bin(&[]), Err(VaultError::Locked)));
    assert!(matches!(
        locked.restore_entries_from_bin(&[]),
        Err(VaultError::Locked)
    ));
    assert!(matches!(locked.purge_entries(&[]), Err(VaultError::Locked)));
    assert!(matches!(
        locked.move_entries_to_category(&[], "Work"),
        Err(VaultError::Locked)
    ));
    assert!(matches!(locked.set_favorites(&[], true), Err(VaultError::Locked)));
}

#[test]
fn move_entries_to_category_persists_when_only_categories_list_changes() {
    use password_notebook::crypto::{derive_key, open, random_array, seal};
    use password_notebook::model::Document;
    use password_notebook::vaultfile::VaultFile;

    let tv = TempVault::new("batch-move-cat-sync");
    tv.create(PASSWORD);

    // 构造真实历史库:条目的 category 为 "Orphan",但顶层 document.categories 为空。
    let mut file = VaultFile::read(&tv.path).unwrap();
    let kek = derive_key(
        PASSWORD.as_bytes(),
        &file.header.password_salt,
        file.header.m_cost_kib,
        file.header.t_cost,
        file.header.p_cost,
    )
    .unwrap();
    let dek = open(
        &kek[..],
        &file.header.password_nonce,
        &file.password_wrapped,
        &file.header.password_slot_aad(),
    )
    .unwrap();
    let plain = open(
        &dek,
        &file.header.payload_nonce,
        &file.payload,
        &file.header.payload_aad(),
    )
    .unwrap();
    let mut doc: Document = serde_json::from_slice(&plain).unwrap();
    let mut orphan = entry("Legacy", "Orphan", &[]);
    let id = orphan.id.clone();
    orphan.deleted = None;
    doc.categories.clear();
    doc.entries.push(orphan);
    let new_nonce: [u8; 12] = random_array().unwrap();
    file.header.payload_nonce = new_nonce;
    let new_plain = serde_json::to_vec(&doc).unwrap();
    file.payload = seal(&dek, &new_nonce, &new_plain, &file.header.payload_aad()).unwrap();
    file.write_atomic(&tv.path).unwrap();

    // 此时 document.categories 为空,条目分类已是 "Orphan"。
    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();
    assert!(vault.document().unwrap().categories.is_empty());

    // 移动到 " Orphan ":条目本身 changed == 0,但顶层 categories 新增了 "Orphan"。
    assert_eq!(
        vault
            .move_entries_to_category(std::slice::from_ref(&id), " Orphan ")
            .unwrap(),
        0
    );
    assert!(!vault.has_unsaved_changes());
    assert_eq!(vault.document().unwrap().categories, vec!["Orphan".to_string()]);

    // 重新打开后磁盘上必须也已经落盘了 "Orphan"。
    let mut reopened = VaultService::new();
    reopened.open(&tv.path, PASSWORD).unwrap();
    assert_eq!(
        reopened.document().unwrap().categories,
        vec!["Orphan".to_string()]
    );
}

/// 在线镜像:读接口照旧工作,但所有本地写路径都必须 fail-closed。
#[test]
fn online_mirror_is_read_only_and_clears_on_lock() {
    use password_notebook::model::Document;

    let mut document = Document {
        categories: vec!["Work".into()],
        tags: vec!["Tag".into()],
        ..Default::default()
    };
    let mut live = entry("Online", "Work", &["Tag"]);
    live.id = Entry::new_id().unwrap();
    let live_id = live.id.clone();
    document.entries.push(live);

    let mut vault = VaultService::new();
    vault.install_online_mirror(document);
    assert!(vault.is_online_mirror());
    assert!(vault.is_unlocked(), "镜像模式下文档存在即可视为已解锁");
    // 读接口正常。
    assert_eq!(vault.entry_count(), 1);
    assert_eq!(vault.known_categories(), vec!["Work".to_string()]);
    assert_eq!(vault.known_tags(), vec!["Tag".to_string()]);

    // 所有本地写接口都只读。
    let write_errors = [
        vault.add_entry(entry("Blocked", "Work", &[])).map(|_| ()),
        vault.update_entry(entry("Blocked", "Work", &[])),
        vault.move_to_bin(&live_id),
        vault.move_entries_to_bin(std::slice::from_ref(&live_id)).map(|_| ()),
        vault.restore_from_bin(&live_id),
        vault.restore_entries_from_bin(std::slice::from_ref(&live_id)).map(|_| ()),
        vault.purge(&live_id),
        vault.purge_entries(std::slice::from_ref(&live_id)).map(|_| ()),
        vault.move_entries_to_category(std::slice::from_ref(&live_id), "Other").map(|_| ()),
        vault.empty_bin(),
        vault.add_category("Other"),
        vault.rename_category("Work", "Job"),
        vault.remove_category("Work"),
        vault.add_tag("Other"),
        vault.rename_tag("Tag", "Label"),
        vault.remove_tag("Tag"),
        vault.update_settings(Default::default()),
        vault.purge_expired_bin_entries(30).map(|_| ()),
        vault.purge_bin_entries_older_than(0).map(|_| ()),
        vault.toggle_favorite(&live_id).map(|_| ()),
        vault.set_favorites(std::slice::from_ref(&live_id), true).map(|_| ()),
        vault.save(),
    ];
    for result in write_errors {
        assert!(
            matches!(result, Err(VaultError::ReadOnly)),
            "镜像模式下的本地写必须被拒绝, got {result:?}"
        );
    }
    // 文档没有被任何一次失败写入改动。
    assert_eq!(vault.entry_count(), 1);
    assert!(vault.document().unwrap().entries[0].deleted.is_none());

    // 导入同样被拒绝(它在副本上算,提交前就必须拦下)。
    let import = ImportData {
        entries: vec![entry("Imported", "Work", &[])],
        categories: vec![],
        tags: vec![],
    };
    assert!(matches!(
        vault.import_entries(import, DuplicateStrategy::Append),
        Err(VaultError::ReadOnly)
    ));

    // 锁定会清掉镜像标记与文档。
    vault.lock();
    assert!(!vault.is_online_mirror());
    assert!(!vault.is_unlocked());
    assert!(vault.document().is_none());

    // clear_online_mirror 同样回到锁定形态。
    let mut document = Document::default();
    document.entries.push(entry("Again", "", &[]));
    vault.install_online_mirror(document);
    assert!(vault.is_online_mirror());
    vault.clear_online_mirror();
    assert!(!vault.is_online_mirror());
    assert!(!vault.is_unlocked());
}

#[test]
fn clear_online_mirror_never_wipes_an_unlocked_local_vault() {
    let tv = TempVault::new("mirror-guard");
    tv.create(PASSWORD);
    let mut vault = VaultService::new();
    vault.open(&tv.path, PASSWORD).unwrap();
    vault.add_entry(entry("Local", "", &[])).unwrap();
    assert!(vault.is_unlocked() && !vault.is_online_mirror());

    // 迟到的在线失败/锁定事件调用 clear_online_mirror 时,本地已解锁会话必须原样保留。
    vault.clear_online_mirror();
    assert!(vault.is_unlocked());
    assert!(!vault.is_online_mirror());
    assert_eq!(vault.entry_count(), 1);
    assert!(vault.path().is_some());
}
