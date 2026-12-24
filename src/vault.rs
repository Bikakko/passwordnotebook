//! 保险库服务:解锁、持久化、以及所有条目与分类的读写。
//!
//! 数据密钥(DEK)只存在于内存中,`lock()` 或进程退出后即不可恢复。

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::crypto::{self, KEY_LEN};
use crate::error::{Result, VaultError};
use crate::export_import::{DuplicateStrategy, ImportData, ImportOutcome, dedupe_key, is_blank_entry};
use crate::header::VaultHeader;
use crate::model::{now_secs, Document, Entry};
use crate::recovery;
use crate::vaultfile::VaultFile;

pub struct VaultService {
    file: Option<VaultFile>,
    dek: Option<Zeroizing<Vec<u8>>>,
    document: Option<Document>,
    path: Option<PathBuf>,
    unlocked_with_recovery: bool,
    /// 「内存里的库比磁盘新」——某次改动没能落盘。
    ///
    /// 大部分单条改动 API 是「先改内存再 `save()`」:`save()` 失败(磁盘满、杀软占住
    /// 文件、OneDrive 同步冲突)时内存已经变了而磁盘没变。这些改动**不丢数据** ——
    /// 下一次任何成功的 `save()` 都会把它们一并写出去 —— 但在那之前,界面上不能
    /// 装作一切正常:用户看到「保存失败」就以为改动没了,重开程序却发现它其实在,
    /// 或者反过来,以为已经落盘却发现重启后回退到旧内容。
    ///
    /// 所以不靠各个 API 自己回滚(那要各自克隆一份文档),而是如实把这个状态标记出来,
    /// 让界面在状态栏持续提示,并在锁定/退出这类**真的会丢内存**的动作前拦一下。
    dirty: bool,
    /// 在线模式的只读镜像标记。
    ///
    /// Win32 层有约 94 处 `vault.*` 同步读调用,逐处改成异步不现实。在线模式下
    /// 由后台事件把 `SyncedVault` 映射成 `Document` 写进 `document`(不额外复制),
    /// 读接口照旧走内存;**所有本地写接口在镜像模式下都返回
    /// [`VaultError::ReadOnly`]** —— 写入只能经后台草稿命令完成,失败也绝不可
    /// 退化成整库本地覆盖。
    online_mirror: bool,
}
impl Default for VaultService {
    fn default() -> Self {
        Self::new()
    }
}

impl VaultService {
    pub fn new() -> Self {
        Self {
            file: None,
            dek: None,
            document: None,
            path: None,
            unlocked_with_recovery: false,
            dirty: false,
            online_mirror: false,
        }
    }

    // ---------- 状态 ----------

    /// 在线镜像模式:文档来自远端同步,本地写接口一律只读。
    pub fn is_online_mirror(&self) -> bool {
        self.online_mirror
    }

    /// 安装/替换在线镜像文档(由后台事件在 UI 线程调用)。
    ///
    /// 同时清掉 `dirty`:镜像不是本地未落盘改动,锁定/退出前不该拦用户。
    pub fn install_online_mirror(&mut self, document: Document) {
        self.online_mirror = true;
        self.document = Some(document);
        self.dek = None;
        self.file = None;
        // 清掉本地库路径:在线镜像不是本地库,path() 若残留会误导界面的
        // 「数据库路径」显示,并让导出/导入的防覆盖检查以为这里有本地库。
        self.path = None;
        self.unlocked_with_recovery = false;
        self.dirty = false;
    }

    /// 清空在线镜像并回到「锁定」形态(不改磁盘文件)。
    ///
    /// 只在当前确实是**在线镜像**时才动状态:若本地库正解锁(online_mirror 为假),
    /// 一条迟到的在线失败/锁定事件调用这里绝不能把已解锁的本地文档连同 DEK 一起
    /// 清掉。
    pub fn clear_online_mirror(&mut self) {
        if !self.online_mirror {
            return;
        }
        self.online_mirror = false;
        self.document = None;
        self.dek = None;
        self.file = None;
        self.path = None;
        self.unlocked_with_recovery = false;
        self.dirty = false;
    }

    fn reject_online_write(&self) -> Result<()> {
        if self.online_mirror {
            return Err(VaultError::ReadOnly);
        }
        Ok(())
    }

    pub fn is_unlocked(&self) -> bool {
        if self.online_mirror {
            return self.document.is_some();
        }
        self.dek.is_some() && self.document.is_some() && self.file.is_some()
    }

    /// 内存里有没能落盘的改动:锁定会连它们一起丢掉(见 [`dirty`](Self) 字段说明)。
    pub fn has_unsaved_changes(&self) -> bool {
        self.dirty
    }

    pub fn document(&self) -> Option<&Document> {
        self.document.as_ref()
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn unlocked_with_recovery(&self) -> bool {
        self.unlocked_with_recovery
    }

    pub fn lock(&mut self) {
        self.dek = None;
        self.document = None;
        self.file = None;
        self.path = None;
        self.unlocked_with_recovery = false;
        self.online_mirror = false;
        // 内存里的改动已经随 document 一起没了,标记要一起清掉,
        // 否则重新解锁后会误报一条根本不存在的内容。
        self.dirty = false;
    }

    /// 读取文件头(不需要解锁),用于判断本机免密缓存是否可用。
    pub fn peek_header(path: &Path) -> Result<VaultHeader> {
        VaultFile::read_header(path)
    }

    /// 只校验主密码是否正确,不改变当前解锁状态。
    ///
    /// 只读文件头与主密码槽(105 + 48 字节),不把整份载荷读进内存 ——
    /// 解一个 48 字节的密钥槽用不到后面那几 MB。
    /// `Ok(false)` 是「能读到头部与槽、但主密码槽没能解开」—— 密码不对,
    /// 或者槽本身被篡改(AEAD 区分不了这两者);读不了(文件被删、被占、
    /// 损坏)则返回具体错误 —— 把两者混成同一种结果会把用户往错误的方向引,
    /// 「当前登录密码不正确」只应在槽真的解不开时出现。
    pub fn verify_master_password(path: &Path, master_password: &str) -> Result<bool> {
        let (header, wrapped) = VaultFile::read_header_and_password_slot(path)?;
        let result = unwrap_with_secret(
            master_password.as_bytes(),
            &header.password_salt,
            &header.password_nonce,
            &wrapped,
            &header.password_slot_aad(),
            header.m_cost_kib,
            header.t_cost,
            header.p_cost,
        );
        match result {
            Ok(_) => Ok(true),
            Err(VaultError::WrongSecret(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    // ---------- 创建与解锁 ----------

    /// 创建新密码本,返回一次性恢复码(Zeroizing 容器,离开作用域即清零)。
    pub fn create_new(path: &Path, master_password: &str) -> Result<Zeroizing<String>> {
        Self::create_new_with_params(
            path,
            master_password,
            crypto::DEFAULT_M_COST_KIB,
            crypto::DEFAULT_T_COST,
            crypto::DEFAULT_P_COST,
        )
    }

    /// 指定 KDF 参数创建密码本(仅测试会用到非默认参数)。
    pub fn create_new_with_params(
        path: &Path,
        master_password: &str,
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
    ) -> Result<Zeroizing<String>> {
        let header = VaultHeader::generate_with(m_cost_kib, t_cost, p_cost)?;
        let dek = Zeroizing::new(crypto::random(KEY_LEN)?);
        // 恢复码等同于主密码的找回凭证,同样随作用域清零。
        let recovery_code = recovery::generate()?;
        let normalized = recovery::normalize(&recovery_code)
            .ok_or_else(|| VaultError::Crypto("恢复码生成失败。".into()))?;

        let document = Document::default();
        // 整份库的明文(JSON)在堆上只活这一小会儿,用完立刻抹掉。
        let plain = Zeroizing::new(serde_json::to_vec(&document)?);
        let payload = crypto::seal(&dek, &header.payload_nonce, &plain, &header.payload_aad())?;

        let password_wrapped = wrap_with_secret(
            master_password.as_bytes(),
            &header.password_salt,
            &header.password_nonce,
            &dek,
            &header.password_slot_aad(),
            header.m_cost_kib,
            header.t_cost,
            header.p_cost,
        )?;

        let recovery_wrapped = wrap_with_secret(
            normalized.as_bytes(),
            &header.recovery_salt,
            &header.recovery_nonce,
            &dek,
            &header.recovery_slot_aad(),
            header.m_cost_kib,
            header.t_cost,
            header.p_cost,
        )?;

        VaultFile {
            header,
            password_wrapped,
            recovery_wrapped,
            payload,
        }
        .write_atomic_create_new(path)?;

        Ok(recovery_code)
    }

    pub fn open(&mut self, path: &Path, master_password: &str) -> Result<()> {
        let file = VaultFile::read(path)?;
        let dek = unwrap_slot(master_password.as_bytes(), &file, Slot::Password)?;
        self.adopt(path, file, dek, false)
    }

    pub fn open_with_recovery_code(&mut self, path: &Path, code: &str) -> Result<()> {
        let normalized = recovery::normalize(code)
            .ok_or(VaultError::WrongSecret("恢复码格式不正确。"))?;

        let file = VaultFile::read(path)?;
        let dek = unwrap_slot(normalized.as_bytes(), &file, Slot::Recovery)?;
        self.adopt(path, file, dek, true)
    }

    /// 用本机快速解锁缓存中的数据密钥直接打开(已由 DPAPI 解出)。
    pub fn open_with_cached_key(&mut self, path: &Path, dek: Zeroizing<Vec<u8>>) -> Result<()> {
        let file = VaultFile::read(path)?;
        // 解密出来的是整份库的明文,用完立刻抹掉。
        let plain = Zeroizing::new(
            crypto::open(
                &dek,
                &file.header.payload_nonce,
                &file.payload,
                &file.header.payload_aad(),
            )
            .map_err(|_| VaultError::WrongSecret("免密缓存已失效，请输入登录密码。"))?,
        );
        let document: Document = serde_json::from_slice(&plain)?;
        self.install(path, file, dek, document, false);
        Ok(())
    }

    /// 解锁 / 取回密钥后的最后一步:把整份状态装进服务。
    fn install(
        &mut self,
        path: &Path,
        file: VaultFile,
        dek: Zeroizing<Vec<u8>>,
        document: Document,
        via_recovery: bool,
    ) {
        self.file = Some(file);
        self.dek = Some(dek);
        self.document = Some(document);
        self.path = Some(path.to_path_buf());
        self.unlocked_with_recovery = via_recovery;
        // 刚从磁盘读出来,内存与磁盘天然一致。
        self.dirty = false;
        self.online_mirror = false;
    }

    fn adopt(&mut self, path: &Path, file: VaultFile, dek: Zeroizing<Vec<u8>>, via_recovery: bool) -> Result<()> {
        // 解密出来的是整份库的明文,用完立刻抹掉。
        let plain = Zeroizing::new(crypto::open(
            &dek,
            &file.header.payload_nonce,
            &file.payload,
            &file.header.payload_aad(),
        )?);
        let document: Document = serde_json::from_slice(&plain)?;
        self.install(path, file, dek, document, via_recovery);
        Ok(())
    }

    // ---------- 保存 ----------

    pub fn save(&mut self) -> Result<()> {
        self.reject_online_write()?;
        let path = self.path.clone().ok_or(VaultError::Locked)?;
        let file = self.file.as_mut().ok_or(VaultError::Locked)?;
        let dek = self.dek.as_ref().ok_or(VaultError::Locked)?;
        let document = self.document.as_ref().ok_or(VaultError::Locked)?;
        let result = write_document(file, dek, &path, document);
        // 落盘成功才清标记;失败时保持为「未落盘」,由界面如实提示。
        if result.is_ok() {
            self.dirty = false;
        }
        result
    }

    /// 「先改内存再落盘」的那批改动统一走这里收尾。
    ///
    /// 这些 API 改的是 `self.document`,失败时无法(也不打算)把内存退回去 ——
    /// 见 [`dirty`](Self) 字段里为什么不各自克隆一份文档。这里只负责:
    /// 落盘成功清标记,失败留下标记。
    fn commit_in_place(&mut self) -> Result<()> {
        let result = self.save();
        if result.is_err() {
            self.dirty = true;
        }
        result
    }

    /// 取出给本机免密缓存用的材料:(vault_id, key_generation, DEK 副本)。
    pub fn quick_unlock_material(&self) -> Option<([u8; 16], u32, Zeroizing<Vec<u8>>)> {
        let file = self.file.as_ref()?;
        let dek = self.dek.as_ref()?;
        Some((
            file.header.vault_id,
            file.header.key_generation,
            Zeroizing::new(dek.to_vec()),
        ))
    }

    /// 只重包密钥槽的三个路径(改主密码 / 重设密码 / 重生成恢复码)会**直接落盘
    /// `file.payload`** —— 它们不经过 [`save`],所以 `file.payload` 里还是上一次
    /// 成功落盘时的内容。若此刻内存里攒着没能落盘的改动,这次写盘会把它们悄悄
    /// 丢掉(界面提示过一次「保存失败」,用户以为只是这一次没存上)。
    ///
    /// 所以先试着把待写内容落盘:成功就顺手把标记清掉,之后写密钥槽写出去的
    /// payload 就是最新的;失败则照常继续(密钥槽改密本身不依赖待写内容),
    /// 标记保持不动。
    fn flush_pending_before_slot_write(&mut self) {
        if self.dirty {
            let _ = self.save();
        }
    }

    /// 重包一个密钥槽并原子落盘(改主密码 / 重设密码 / 重生成恢复码共用)。
    ///
    /// 先在临时头部上把新槽位算好,中途任何一步失败都不碰 `self.file` ——
    /// 否则内存头部会与磁盘对不上,之后一次 save() 就把半成品写出去,槽再也解不开。
    /// 写盘失败时头部与该槽成对回滚。
    ///
    /// 密码槽会把 `key_generation` 加一(换了密钥,本机免密缓存随之失效);
    /// 恢复码槽不动它 —— 重生成恢复码不改变数据密钥。
    fn rewrite_slot(&mut self, slot: Slot, secret: &[u8]) -> Result<()> {
        let path = self.path.clone().ok_or(VaultError::Locked)?;
        let dek = Zeroizing::new(self.dek.as_ref().ok_or(VaultError::Locked)?.to_vec());
        let file = self.file.as_mut().ok_or(VaultError::Locked)?;

        let mut header = file.header.clone();
        let (salt, nonce, aad) = match slot {
            Slot::Password => {
                header.password_salt = crypto::random_array()?;
                header.password_nonce = crypto::random_array()?;
                // u32 回绕需要 40 亿次改密 —— 现实里到不了。真回绕时世代变为 0,
                // 与本机缓存(停在此前的世代上,且每次解锁/改密都会重写)依然对不上:
                // 「对不上即失效」由 dpapi::load 的等值判断自动生效,无需额外处理。
                header.key_generation = header.key_generation.wrapping_add(1);
                (header.password_salt, header.password_nonce, header.password_slot_aad())
            }
            Slot::Recovery => {
                header.recovery_salt = crypto::random_array()?;
                header.recovery_nonce = crypto::random_array()?;
                (header.recovery_salt, header.recovery_nonce, header.recovery_slot_aad())
            }
        };
        let wrapped = wrap_with_secret(
            secret,
            &salt,
            &nonce,
            &dek,
            &aad,
            header.m_cost_kib,
            header.t_cost,
            header.p_cost,
        )?;

        // 到这里才落到 self.file;写盘失败则把头部与该槽一起回滚。
        let previous_header = std::mem::replace(&mut file.header, header);
        let previous_wrapped = match slot {
            Slot::Password => std::mem::replace(&mut file.password_wrapped, wrapped),
            Slot::Recovery => std::mem::replace(&mut file.recovery_wrapped, wrapped),
        };
        if let Err(e) = file.write_atomic(&path) {
            file.header = previous_header;
            match slot {
                Slot::Password => file.password_wrapped = previous_wrapped,
                Slot::Recovery => file.recovery_wrapped = previous_wrapped,
            }
            return Err(e);
        }

        // 主密码不再是最初解开它的那个:恢复码临时会话的标记随之清掉。
        if matches!(slot, Slot::Password) {
            self.unlocked_with_recovery = false;
        }
        Ok(())
    }

    // ---------- 登录密码 ----------

    pub fn change_master_password(&mut self, current: &str, new: &str) -> Result<()> {
        self.reject_online_write()?;
        let path = self.path.clone().ok_or(VaultError::Locked)?;
        if !Self::verify_master_password(&path, current)? {
            return Err(VaultError::WrongSecret("当前登录密码不正确。"));
        }
        self.flush_pending_before_slot_write();
        self.rewrite_slot(Slot::Password, new.as_bytes())
    }

    /// 恢复码流程专用:在已知数据密钥的前提下重设主密码,不校验旧密码。
    ///
    /// **失败即锁定**:出错就把库锁回去,不留明文 DEK 在内存里。
    /// `reset_master_password_inner` 已经按「先算好再一次提交」写,失败不会污染
    /// 内存头部,所以这里锁回去不再是替 `inner` 收拾残局,而是兜底:万一将来
    /// 有人又往 `inner` 里塞了半成品改动,锁回去也仍然把 DEK 抹干净。
    /// 那种「内存已解锁(DEK 仍在)、界面却仍认为锁定」的状态最危险 ——
    /// 空闲锁定与锁屏事件都会因 `mode != Unlocked` 而跳过 `vault.lock()`,
    /// 明文 DEK 会一直留到进程退出。
    pub fn reset_master_password(&mut self, new: &str) -> Result<()> {
        self.reject_online_write()?;
        let result = self.reset_master_password_inner(new);
        if result.is_err() {
            self.lock();
        }
        result
    }

    fn reset_master_password_inner(&mut self, new: &str) -> Result<()> {
        self.flush_pending_before_slot_write();
        self.rewrite_slot(Slot::Password, new.as_bytes())
    }

    /// 重新生成恢复码,返回新码(旧码立即失效;返回值为 Zeroizing 容器)。
    pub fn regenerate_recovery_code(&mut self) -> Result<Zeroizing<String>> {
        self.reject_online_write()?;
        self.flush_pending_before_slot_write();

        let code = recovery::generate()?;
        let normalized = recovery::normalize(&code)
            .ok_or_else(|| VaultError::Crypto("恢复码生成失败。".into()))?;
        self.rewrite_slot(Slot::Recovery, normalized.as_bytes())?;

        Ok(code)
    }

    // ---------- 条目 ----------

    pub fn active_entries(&self) -> impl Iterator<Item = &Entry> {
        self.document
            .iter()
            .flat_map(|d| d.entries.iter())
            .filter(|e| !e.is_deleted())
    }

    pub fn deleted_entries(&self) -> impl Iterator<Item = &Entry> {
        self.document
            .iter()
            .flat_map(|d| d.entries.iter())
            .filter(|e| e.is_deleted())
    }

    pub fn entry_count(&self) -> usize {
        self.active_entries().count()
    }

    pub fn deleted_count(&self) -> usize {
        self.deleted_entries().count()
    }

    pub fn known_categories(&self) -> Vec<String> {
        let Some(document) = self.document.as_ref() else {
            return Vec::new();
        };
        // 与标签一致:分类也按 ASCII 大小写不敏感去重,历史库里的 Work/work
        // 混写只显示一个页签。
        let mut out: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for category in document.categories.iter().chain(
            document
                .entries
                .iter()
                .filter(|e| !e.is_deleted())
                .map(|e| &e.category),
        ) {
            let trimmed = category.trim();
            if trimmed.is_empty() {
                continue;
            }
            if seen.insert(trimmed.to_ascii_lowercase()) {
                out.push(trimmed.to_string());
            }
        }
        out.sort();
        out
    }

    pub fn known_tags(&self) -> Vec<String> {
        let Some(document) = self.document.as_ref() else {
            return Vec::new();
        };
        // 标签忽略 ASCII 大小写去重:即使库内有历史的大小写混写,列表也只显示一个,
        // 否则筛选/重命名只作用到其中一个写法。
        let mut out: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for tag in document.tags.iter().chain(
            document
                .entries
                .iter()
                .filter(|e| !e.is_deleted())
                .flat_map(|e| e.tags.iter()),
        ) {
            let trimmed = tag.trim();
            if trimmed.is_empty() {
                continue;
            }
            if seen.insert(trimmed.to_ascii_lowercase()) {
                out.push(trimmed.to_string());
            }
        }
        out.sort();
        out
    }

    pub fn add_entry(&mut self, mut entry: Entry) -> Result<()> {
        // 调用方传入的 id 一律忽略:重复 id 会让 update 只改到第一条、
        // purge 的 retain 删掉所有同 id 条目、界面按 id 恢复选中错位。
        entry.id = Entry::new_id()?;
        entry.created = now_secs();
        entry.updated = entry.created;
        entry.deleted = None;

        self.reject_online_write()?;
        let document = self.document.as_mut().ok_or(VaultError::Locked)?;
        normalize_category(&mut document.categories, &mut entry.category);
        normalize_tags(&mut document.tags, &mut entry.tags);
        document.entries.push(entry);
        self.commit_in_place()
    }

    pub fn update_entry(&mut self, mut entry: Entry) -> Result<()> {
        self.reject_online_write()?;
        let document = self.document.as_mut().ok_or(VaultError::Locked)?;
        // 先确认目标存在,再做分类/标签规范化:NotFound 时不能把新标签/分类留在内存里。
        let target_index = document
            .entries
            .iter()
            .position(|e| e.id == entry.id)
            .ok_or(VaultError::NotFound)?;
        normalize_category(&mut document.categories, &mut entry.category);
        normalize_tags(&mut document.tags, &mut entry.tags);
        let target = &mut document.entries[target_index];

        target.title = entry.title;
        target.username = entry.username;
        target.password = entry.password;
        target.url = entry.url;
        target.api_key = entry.api_key;
        target.api_endpoint = entry.api_endpoint;
        target.notes = entry.notes;
        target.category = entry.category;
        target.tags = entry.tags;
        target.favorite = entry.favorite;
        target.updated = now_secs();

        self.commit_in_place()
    }

    pub fn move_to_bin(&mut self, id: &str) -> Result<()> {
        let now = now_secs();
        self.reject_online_write()?;
        let document = self.document.as_mut().ok_or(VaultError::Locked)?;
        let target = document
            .entries
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or(VaultError::NotFound)?;
        target.deleted = Some(now);
        self.commit_in_place()
    }

    /// 批量移入回收站(仅处理活跃条目,单次落盘),返回实际移动的条数。
    /// 未解锁时(含空列表)统一返回 `VaultError::Locked`。
    pub fn move_entries_to_bin(&mut self, ids: &[String]) -> Result<usize> {
        let now = now_secs();
        self.reject_online_write()?;
        let document = self.document.as_mut().ok_or(VaultError::Locked)?;
        if ids.is_empty() {
            return Ok(0);
        }
        let targets: HashSet<&str> = ids.iter().map(String::as_str).collect();
        let mut changed = 0usize;
        for entry in &mut document.entries {
            if !entry.is_deleted() && targets.contains(entry.id.as_str()) {
                entry.deleted = Some(now);
                changed += 1;
            }
        }
        if changed > 0 {
            self.commit_in_place()?;
        }
        Ok(changed)
    }

    pub fn restore_from_bin(&mut self, id: &str) -> Result<()> {
        self.reject_online_write()?;
        let document = self.document.as_mut().ok_or(VaultError::Locked)?;
        let target = document
            .entries
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or(VaultError::NotFound)?;
        target.deleted = None;
        self.commit_in_place()
    }

    /// 批量从回收站恢复(仅处理回收站条目,单次落盘),返回实际恢复的条数。
    /// 未解锁时(含空列表)统一返回 `VaultError::Locked`。
    pub fn restore_entries_from_bin(&mut self, ids: &[String]) -> Result<usize> {
        self.reject_online_write()?;
        let document = self.document.as_mut().ok_or(VaultError::Locked)?;
        if ids.is_empty() {
            return Ok(0);
        }
        let targets: HashSet<&str> = ids.iter().map(String::as_str).collect();
        let mut changed = 0usize;
        for entry in &mut document.entries {
            if entry.is_deleted() && targets.contains(entry.id.as_str()) {
                entry.deleted = None;
                changed += 1;
            }
        }
        if changed > 0 {
            self.commit_in_place()?;
        }
        Ok(changed)
    }

    /// 彻底删除一条**回收站中**的条目。
    ///
    /// 回收站判定是纵深防御:界面只在回收站页调它,但作为 lib API 也不该
    /// 允许绕过「先删除、再彻底删除」的产品语义直接抹掉活跃条目。
    /// 未知 id 维持「无事发生」的旧行为。
    pub fn purge(&mut self, id: &str) -> Result<()> {
        self.reject_online_write()?;
        let document = self.document.as_mut().ok_or(VaultError::Locked)?;
        if document.entries.iter().any(|e| e.id == id && !e.is_deleted()) {
            return Err(VaultError::Invalid("彻底删除只对回收站中的条目生效。".into()));
        }
        document.entries.retain(|e| e.id != id);
        self.commit_in_place()
    }

    /// 批量彻底删除**回收站中**的条目(单次落盘)。
    ///
    /// 若传入 id 中包含任意活跃条目,整体拒绝且不做任何修改。
    /// 未解锁时(含空列表)统一返回 `VaultError::Locked`。
    pub fn purge_entries(&mut self, ids: &[String]) -> Result<usize> {
        self.reject_online_write()?;
        let document = self.document.as_mut().ok_or(VaultError::Locked)?;
        if ids.is_empty() {
            return Ok(0);
        }
        let targets: HashSet<&str> = ids.iter().map(String::as_str).collect();
        if document
            .entries
            .iter()
            .any(|e| !e.is_deleted() && targets.contains(e.id.as_str()))
        {
            return Err(VaultError::Invalid("彻底删除只对回收站中的条目生效。".into()));
        }
        let before = document.entries.len();
        document
            .entries
            .retain(|e| !targets.contains(e.id.as_str()));
        let removed = before - document.entries.len();
        if removed > 0 {
            self.commit_in_place()?;
        }
        Ok(removed)
    }

    /// 批量将活跃条目移动到指定分类(空串表示未分类,单次落盘),
    /// 不复制条目密码/API 密钥。未解锁时(含空列表)统一返回 `VaultError::Locked`。
    pub fn move_entries_to_category(&mut self, ids: &[String], category: &str) -> Result<usize> {
        let now = now_secs();
        self.reject_online_write()?;
        let document = self.document.as_mut().ok_or(VaultError::Locked)?;
        if ids.is_empty() {
            return Ok(0);
        }
        let targets: HashSet<&str> = ids.iter().map(String::as_str).collect();
        let has_match = document
            .entries
            .iter()
            .any(|e| !e.is_deleted() && targets.contains(e.id.as_str()));
        if !has_match {
            return Ok(0);
        }
        let categories_before = document.categories.len();
        let mut target_category = category.to_string();
        normalize_category(&mut document.categories, &mut target_category);
        let categories_changed = document.categories.len() != categories_before;
        let mut changed = 0usize;
        for entry in &mut document.entries {
            if !entry.is_deleted()
                && targets.contains(entry.id.as_str())
                && entry.category != target_category
            {
                entry.category = target_category.clone();
                entry.updated = now;
                changed += 1;
            }
        }
        if changed > 0 || categories_changed {
            self.commit_in_place()?;
        }
        Ok(changed)
    }

    pub fn empty_bin(&mut self) -> Result<()> {
        self.reject_online_write()?;
        let document = self.document.as_mut().ok_or(VaultError::Locked)?;
        document.entries.retain(|e| !e.is_deleted());
        self.commit_in_place()
    }

    // ---------- 导入 / 导出 ----------

    /// 把当前库文件原样复制一份到旁边(默认为 `data.pkk.bak`)。
    ///
    /// 给导入这类会成批改写数据的操作留退路。副本仍是加密的,不额外泄露任何信息;
    /// 需要回滚时手工用它覆盖回 `data.pkk` 即可。
    pub fn backup_file(&self) -> Result<PathBuf> {
        let path = self.path.clone().ok_or(VaultError::Locked)?;
        let backup = path.with_extension(format!("{}.bak", crate::paths::VAULT_EXTENSION));
        // 先写临时文件、刷盘、再原子改名替换:直接 fs::copy 会先截断旧的 .bak,
        // 中途失败就把上一份可用备份也毁了。同时限制读取上限,避免外部超大文件打爆内存。
        let max_bytes = (crate::vaultfile::FIXED_LEN as u64)
            .saturating_add(crate::vaultfile::MAX_PAYLOAD_BYTES as u64);
        let file = std::fs::File::open(&path)?;
        if file.metadata()?.len() > max_bytes {
            return Err(VaultError::Invalid("密码本文件超过大小上限，无法创建备份。".into()));
        }
        let mut data = Vec::new();
        std::io::Read::read_to_end(&mut std::io::Read::take(file, max_bytes + 1), &mut data)?;
        if data.len() as u64 > max_bytes {
            return Err(VaultError::Invalid("密码本文件超过大小上限，无法创建备份。".into()));
        }
        crate::vaultfile::write_atomic_bytes(&backup, &data)?;
        Ok(backup)
    }

    /// 批量导入条目(单次落盘,不存在「导一半」的中间状态)。
    ///
    /// 去重按「标题 + 用户名」(忽略大小写与首尾空白);两者都为空时退化为网址。
    /// 覆盖策略下,导入项的密码或 API 密钥为空表示**保留原值** —— 一份不含凭据的
    /// 导出文件不应该把库里已有的凭据清掉。收藏状态同理:只置上,不清除。
    ///
    /// 无论文件里写的是什么 id,导入时一律分配新 id:否则来自同一个库的备份
    /// 会与库内条目撞 id,后续的编辑与彻底删除都会作用到错误的对象上。
    ///
    /// **在副本上导入,落盘成功后才提交到内存**(与改主密码那套「先算好再一次
    /// 提交」一致)。直接在 `self.document` 上改的话,`save()` 一旦失败(磁盘满、
    /// 杀软占住文件),磁盘没变而内存已经带上导入内容 —— 之后任意一次 `save()`
    /// 都会把它静默写回磁盘,而界面上告诉用户的却是「导入失败,可以用备份回滚」;
    /// 用户照着回滚,又会被下一次 `save()` 用内存态整份覆盖掉。
    pub fn import_entries(
        &mut self,
        incoming: impl Into<ImportData>,
        strategy: DuplicateStrategy,
    ) -> Result<ImportOutcome> {
        let ImportData {
            entries: incoming_entries,
            categories,
            tags,
        } = incoming.into();
        self.reject_online_write()?;
        let mut draft = self.document.as_ref().ok_or(VaultError::Locked)?.clone();
        let mut outcome = ImportOutcome::default();
        let now = now_secs();

        {
            let document = &mut draft;

            // 先给已有条目建一次索引,避免每条导入项都线性扫一遍全库 ——
            // 导入几千行 CSV 时,这是 O(n) 与 O(n²) 的差别。
            // `or_insert` 保留第一条同名条目,与「取第一个匹配项」的语义一致。
            let mut index: HashMap<String, usize> = HashMap::new();
            for (position, existing) in document.entries.iter().enumerate() {
                if existing.is_deleted() {
                    continue;
                }
                if let Some(key) = dedupe_key(existing) {
                    index.entry(key).or_insert(position);
                }
            }

            let mut category_index = build_name_index(&document.categories);
            let mut tag_index = build_name_index(&document.tags);

            for mut entry in incoming_entries {
                if is_blank_entry(&entry) {
                    continue;
                }
                entry.deleted = None;
                entry.category = entry.category.trim().to_string();

                let key = dedupe_key(&entry);
                let existing = match (strategy, &key) {
                    (DuplicateStrategy::Append, _) | (_, None) => None,
                    (_, Some(key)) => index.get(key).copied(),
                };
                if existing.is_some() && strategy == DuplicateStrategy::Skip {
                    outcome.skipped += 1;
                    continue;
                }

                normalize_category_indexed(
                    &mut document.categories,
                    &mut category_index,
                    &mut entry.category,
                );
                let mut tags = std::mem::take(&mut entry.tags);
                normalize_tags_indexed(&mut document.tags, &mut tag_index, &mut tags);
                entry.tags = tags;

                match existing {
                    Some(position) => {
                        let target = &mut document.entries[position];
                        target.title = entry.title;
                        target.username = entry.username;
                        if !entry.password.is_empty() {
                            target.password = entry.password;
                        }
                        target.url = entry.url;
                        if !entry.api_key.is_empty() {
                            target.api_key = entry.api_key;
                        }
                        // 端点与网址同级:无条件覆盖(空值也覆盖)。
                        target.api_endpoint = entry.api_endpoint;
                        target.category = entry.category;
                        target.tags = entry.tags;
                        // 收藏同理:CSV 没有收藏列,旧版 JSON 也没有这个字段,
                        // 它们解析出来一律是 false。直接赋值会把库里已有的收藏清空,
                        // 所以只「置上」不清除(代价:无法用导入取消收藏)。
                        target.favorite |= entry.favorite;
                        target.notes = entry.notes;
                        target.updated = now;
                        outcome.updated += 1;
                    }
                    None => {
                        entry.id = Entry::new_id()?;
                        entry.created = if entry.created > 0 { entry.created } else { now };
                        entry.updated = if entry.updated > 0 {
                            entry.updated
                        } else {
                            entry.created
                        };

                        let position = document.entries.len();
                        document.entries.push(entry);
                        // 同一份文件里的后续重复行也要能匹配上这一条。
                        if let Some(key) = key {
                            index.entry(key).or_insert(position);
                        }
                        outcome.added += 1;
                    }
                }

            }

            // JSON 备份顶层可能带有未被活跃条目引用的分类/标签(先建后用,或只被
            // 回收站条目使用);它们也要合并,否则完整备份恢复后会丢。
            for category in &categories {
                outcome.taxonomy_changed |=
                    ensure_name_indexed(&mut document.categories, &mut category_index, category);
            }
            for tag in &tags {
                outcome.taxonomy_changed |=
                    ensure_name_indexed(&mut document.tags, &mut tag_index, tag);
            }
        }

        if outcome.changed() {
            let path = self.path.clone().ok_or(VaultError::Locked)?;
            let file = self.file.as_mut().ok_or(VaultError::Locked)?;
            let dek = self.dek.as_ref().ok_or(VaultError::Locked)?;
            write_document(file, dek, &path, &draft)?;
            // draft 是从 self.document 克隆的,所以这一次落盘把之前所有没能落盘的
            // 改动也一并写出去了 —— 标记可以清。
            self.dirty = false;
        }

        // 到这里磁盘上要么已经是新内容,要么本来就没有变化 —— 才动内存。
        // 上面那句 `?` 提前返回时,`draft` 直接丢弃并清零,`self.document` 仍是导入前的状态。
        self.document = Some(draft);
        Ok(outcome)
    }

    // ---------- 分类与标签(先建后用)----------

    pub fn add_category(&mut self, name: &str) -> Result<()> {
        let name = trimmed_name(name)?;
        self.reject_online_write()?;
        let document = self.document.as_mut().ok_or(VaultError::Locked)?;
        reject_duplicate(&document.categories, name, "该分类已存在。")?;
        document.categories.push(name.to_string());
        self.commit_in_place()
    }

    pub fn rename_category(&mut self, old: &str, new: &str) -> Result<()> {
        let old = old.trim();
        let new = trimmed_name(new)?;
        if old == new {
            return Ok(());
        }

        self.reject_online_write()?;
        let document = self.document.as_mut().ok_or(VaultError::Locked)?;
        // 排除旧名自身:允许仅大小写变更(Work → work),但拒绝与其它分类撞名
        // (同时检查列表与条目独有名称,防止静默合并)。
        let all_categories: Vec<String> = document
            .categories
            .iter()
            .chain(document.entries.iter().map(|e| &e.category))
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty())
            .collect();
        reject_duplicate_except(&all_categories, old, new, "该分类已存在。")?;
        for name in document.categories.iter_mut() {
            if name.trim().eq_ignore_ascii_case(old) {
                *name = new.to_string();
            }
        }
        dedup_names(&mut document.categories);
        for entry in document.entries.iter_mut() {
            if entry.category.trim().eq_ignore_ascii_case(old) {
                entry.category = new.to_string();
            }
        }
        self.commit_in_place()
    }

    /// 删除分类;用到它的条目退回「未分类」。
    pub fn remove_category(&mut self, name: &str) -> Result<()> {
        let name = name.trim();
        self.reject_online_write()?;
        let document = self.document.as_mut().ok_or(VaultError::Locked)?;
        document
            .categories
            .retain(|c| !c.trim().eq_ignore_ascii_case(name));
        for entry in document.entries.iter_mut() {
            if entry.category.trim().eq_ignore_ascii_case(name) {
                entry.category.clear();
            }
        }
        self.commit_in_place()
    }

    pub fn add_tag(&mut self, name: &str) -> Result<()> {
        let name = trimmed_name(name)?;
        reject_tag_separators(name)?;
        self.reject_online_write()?;
        let document = self.document.as_mut().ok_or(VaultError::Locked)?;
        reject_duplicate(&document.tags, name, "该标签已存在。")?;
        document.tags.push(name.to_string());
        self.commit_in_place()
    }

    pub fn rename_tag(&mut self, old: &str, new: &str) -> Result<()> {
        let old = old.trim();
        let new = trimmed_name(new)?;
        reject_tag_separators(new)?;
        if old == new {
            return Ok(());
        }

        self.reject_online_write()?;
        let document = self.document.as_mut().ok_or(VaultError::Locked)?;
        // 与分类同口径:允许仅大小写变更,排除旧名自身后再查重(含条目独有标签)。
        let all_tags: Vec<String> = document
            .tags
            .iter()
            .chain(document.entries.iter().flat_map(|e| e.tags.iter()))
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        reject_duplicate_except(&all_tags, old, new, "该标签已存在。")?;
        for tag in document.tags.iter_mut() {
            if tag.trim().eq_ignore_ascii_case(old) {
                *tag = new.to_string();
            }
        }
        dedup_names(&mut document.tags);
        for entry in document.entries.iter_mut() {
            let mut changed = false;
            for tag in entry.tags.iter_mut() {
                if tag.trim().eq_ignore_ascii_case(old) {
                    *tag = new.to_string();
                    changed = true;
                }
            }
            if changed {
                dedup_names(&mut entry.tags);
            }
        }
        self.commit_in_place()
    }

    /// 删除标签;同时把它从所有条目上摘掉。
    pub fn remove_tag(&mut self, name: &str) -> Result<()> {
        let name = name.trim();
        self.reject_online_write()?;
        let document = self.document.as_mut().ok_or(VaultError::Locked)?;
        document
            .tags
            .retain(|t| !t.trim().eq_ignore_ascii_case(name));
        for entry in document.entries.iter_mut() {
            entry.tags.retain(|t| !t.trim().eq_ignore_ascii_case(name));
        }
        self.commit_in_place()
    }

    /// 更新库内的设置(设置与条目一起加密保存)。
    pub fn update_settings(&mut self, settings: crate::model::Settings) -> Result<()> {
        self.reject_online_write()?;
        let document = self.document.as_mut().ok_or(VaultError::Locked)?;
        document.settings = settings;
        self.commit_in_place()
    }

    /// 清理回收站中超过保留期的条目,返回删除数量。
    pub fn purge_expired_bin_entries(&mut self, retention_days: i64) -> Result<usize> {
        // 在线镜像下写接口一律 ReadOnly:先拒绝,再谈保留期,免得和其他写接口
        // 行为不一致(只有这里会在 retention<=0 时静默返回 Ok(0))。
        self.reject_online_write()?;
        if retention_days <= 0 {
            return Ok(0);
        }
        // 饱和运算:库里的保留天数被改坏成天文数字时,普通乘法回绕会算出
        // 一个「所有条目都已过期」的 cutoff,把回收站静默清空。
        self.purge_bin_entries_older_than(
            now_secs().saturating_sub(retention_days.saturating_mul(86_400)),
        )
    }

    /// 清理删除时间早于 `cutoff`(Unix 秒)的回收站条目。
    pub fn purge_bin_entries_older_than(&mut self, cutoff: i64) -> Result<usize> {
        let removed = {
            self.reject_online_write()?;
            let document = self.document.as_mut().ok_or(VaultError::Locked)?;
            let before = document.entries.len();
            document
                .entries
                .retain(|e| !matches!(e.deleted, Some(d) if d < cutoff));
            before - document.entries.len()
        };

        if removed > 0 {
            self.commit_in_place()?;
        }
        Ok(removed)
    }

    // ---------- 收藏 ----------

    /// 切换条目的收藏状态,返回切换后的值。
    pub fn toggle_favorite(&mut self, id: &str) -> Result<bool> {
        self.reject_online_write()?;
        let document = self.document.as_mut().ok_or(VaultError::Locked)?;
        let target = document
            .entries
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or(VaultError::NotFound)?;
        target.favorite = !target.favorite;
        target.updated = now_secs();
        let favorite = target.favorite;
        self.commit_in_place()?;
        Ok(favorite)
    }

    /// 批量设置活跃条目的收藏状态(单次落盘),返回实际改变状态的条数。
    /// 未解锁时(含空列表)统一返回 `VaultError::Locked`。
    pub fn set_favorites(&mut self, ids: &[String], favorite: bool) -> Result<usize> {
        let now = now_secs();
        self.reject_online_write()?;
        let document = self.document.as_mut().ok_or(VaultError::Locked)?;
        if ids.is_empty() {
            return Ok(0);
        }
        let targets: HashSet<&str> = ids.iter().map(String::as_str).collect();
        let mut changed = 0usize;
        for entry in &mut document.entries {
            if !entry.is_deleted()
                && targets.contains(entry.id.as_str())
                && entry.favorite != favorite
            {
                entry.favorite = favorite;
                entry.updated = now;
                changed += 1;
            }
        }
        if changed > 0 {
            self.commit_in_place()?;
        }
        Ok(changed)
    }
}

/// 密钥槽身份:主密码槽与恢复码槽的结构与加解密路径完全对称。
#[derive(Clone, Copy)]
enum Slot {
    Password,
    Recovery,
}

/// 解开一个密钥槽,得到数据密钥(DEK)。
fn unwrap_slot(secret: &[u8], file: &VaultFile, slot: Slot) -> Result<Zeroizing<Vec<u8>>> {
    let h = &file.header;
    let (salt, nonce, wrapped, aad) = match slot {
        Slot::Password => (
            h.password_salt,
            h.password_nonce,
            &file.password_wrapped,
            h.password_slot_aad(),
        ),
        Slot::Recovery => (
            h.recovery_salt,
            h.recovery_nonce,
            &file.recovery_wrapped,
            h.recovery_slot_aad(),
        ),
    };
    unwrap_with_secret(secret, &salt, &nonce, wrapped, &aad, h.m_cost_kib, h.t_cost, h.p_cost)
}

/// 用给定文档重建载荷并原子落盘。
///
/// **不碰 `VaultService::document`** —— 调用方负责在写盘成功之后才提交内存状态:
/// 这样「内存超前于磁盘」这个中间态在批量操作里根本不存在(见 `import_entries`)。
///
/// 失败时连 `file` 里的载荷与随机数也要放回去。这一步不能省:`file.payload` 若在写盘
/// 失败后仍停在「这次没写成功」的内容上,它就超前于 `self.document`,而改主密码 /
/// 重设密码 / 重生成恢复码这三条路径**只重包密钥槽、直接落盘 `file.payload`** ——
/// 会把这份没写成功的内容真的写出去(实测:失败的导入会在随后一次改主密码时进磁盘)。
fn write_document(file: &mut VaultFile, dek: &[u8], path: &Path, document: &Document) -> Result<()> {
    // 随机数与明文先算好:这两步失败时 file 还一个字节都没动。
    let nonce = crypto::random_array()?;
    // 待加密的明文同样只活这一小会儿。
    let plain = Zeroizing::new(serde_json::to_vec(document)?);

    // 旧载荷用 take 挪出来(不复制密文),失败时原样放回。
    let previous_nonce = file.header.payload_nonce;
    let previous_payload = std::mem::take(&mut file.payload);

    file.header.payload_nonce = nonce;
    let aad = file.header.payload_aad();
    let sealed = crypto::seal(dek, &nonce, &plain, &aad);

    match sealed {
        Ok(payload) => file.payload = payload,
        Err(e) => {
            file.header.payload_nonce = previous_nonce;
            file.payload = previous_payload;
            return Err(e);
        }
    }

    if let Err(e) = file.write_atomic(path) {
        // 载荷与随机数必须成对回滚:payload_aad() 里含 payload_nonce,
        // 只回滚其一,下次落盘写出的就是一个解不开的文件。
        file.header.payload_nonce = previous_nonce;
        file.payload = previous_payload;
        return Err(e);
    }
    Ok(())
}

/// 名称校验:去首尾空白,空名称按统一文案报错。返回去空白后的名字。
pub(crate) fn trimmed_name(name: &str) -> Result<&str> {
    let name = name.trim();
    if name.is_empty() {
        return Err(VaultError::Invalid("名称不能为空。".into()));
    }
    Ok(name)
}

/// 标签名不允许含 CSV 往返会拆开它的字符(`;` / `|` / 换行)。
///
/// 导出 CSV 时一个条目的标签是用 `;` 拼进一个单元格的,导入再按 `;` `|` 换行拆开;
/// 含这些字符的标签往返一次会悄悄变成两个。
///
/// 只在**分类/标签管理入口**(`add_tag` / `rename_tag`)拦,其余路径刻意放行:
/// - `import_entries`:旧 JSON 备份必须能原样恢复,否则用户会丢数据;
/// - `add_entry` / `update_entry`:条目只能引用已有标签,而已有标签可能正是从旧备份
///   导入进来的;在这里拦会让这类条目**完全无法保存**,比留着坏标签更糟。
///
/// 兜底在导出侧:含这种标签时 CSV 导出直接报错,不会悄悄把它们拆散。
pub(crate) fn reject_tag_separators(name: &str) -> Result<()> {
    if crate::export_import::tag_name_breaks_csv(name) {
        return Err(VaultError::Invalid(
            "标签名不能包含 ; | 或换行（导出为 CSV 时会被拆成多个标签）。".into(),
        ));
    }
    Ok(())
}

/// 列表里已有同名项(ASCII 大小写不敏感)则按调用方给的文案报错。
pub(crate) fn reject_duplicate(names: &[String], name: &str, message: &str) -> Result<()> {
    if names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
        return Err(VaultError::Invalid(message.into()));
    }
    Ok(())
}

/// 同 [`reject_duplicate`],但允许与 `exclude` 同名 —— 重命名时旧名自身不该算冲突。
fn reject_duplicate_except(
    names: &[String],
    exclude: &str,
    name: &str,
    message: &str,
) -> Result<()> {
    if names
        .iter()
        .any(|n| !n.eq_ignore_ascii_case(exclude) && n.eq_ignore_ascii_case(name))
    {
        return Err(VaultError::Invalid(message.into()));
    }
    Ok(())
}

/// 列表内按 ASCII 大小写不敏感去重,保留首次出现的拼写/位置。
fn dedup_names(names: &mut Vec<String>) {
    let mut seen: HashSet<String> = HashSet::with_capacity(names.len());
    names.retain(|name| seen.insert(name.to_ascii_lowercase()));
}

fn build_name_index(existing: &[String]) -> HashMap<String, String> {
    let mut index = HashMap::with_capacity(existing.len());
    for name in existing {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            index
                .entry(trimmed.to_ascii_lowercase())
                .or_insert_with(|| name.clone());
        }
    }
    index
}

fn normalize_category_indexed(
    existing: &mut Vec<String>,
    index: &mut HashMap<String, String>,
    category: &mut String,
) {
    let trimmed = category.trim();
    if trimmed.is_empty() {
        category.clear();
        return;
    }
    let key = trimmed.to_ascii_lowercase();
    if let Some(found) = index.get(&key) {
        *category = found.clone();
    } else {
        let fresh = trimmed.to_string();
        existing.push(fresh.clone());
        index.insert(key, fresh.clone());
        *category = fresh;
    }
}

fn normalize_tags_indexed(
    existing: &mut Vec<String>,
    index: &mut HashMap<String, String>,
    tags: &mut Vec<String>,
) {
    let mut out: Vec<String> = Vec::with_capacity(tags.len());
    let mut out_seen: HashSet<String> = HashSet::with_capacity(tags.len());
    for raw in tags.drain(..) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let key = trimmed.to_ascii_lowercase();
        let canonical = if let Some(found) = index.get(&key) {
            found.clone()
        } else {
            let fresh = trimmed.to_string();
            existing.push(fresh.clone());
            index.insert(key.clone(), fresh.clone());
            fresh
        };
        if out_seen.insert(key) {
            out.push(canonical);
        }
    }
    *tags = out;
}

fn ensure_name_indexed(
    list: &mut Vec<String>,
    index: &mut HashMap<String, String>,
    name: &str,
) -> bool {
    let name = name.trim();
    if name.is_empty() {
        return false;
    }
    let key = name.to_ascii_lowercase();
    if index.contains_key(&key) {
        return false;
    }
    let owned = name.to_string();
    list.push(owned.clone());
    index.insert(key, owned);
    true
}

/// 归一化单个条目的分类:去空白、ASCII 大小写不敏感匹配已有分类并规范成已有拼写;
/// 新分类补进 `document.categories`。
fn normalize_category(existing: &mut Vec<String>, category: &mut String) {
    let mut index = build_name_index(existing);
    normalize_category_indexed(existing, &mut index, category);
}

/// 归一化条目标签:去空白/空项、ASCII 大小写不敏感去重,并规范成已有拼写;
/// 新标签同时补进 `document.tags`(标签列表与条目始终一致)。
fn normalize_tags(existing: &mut Vec<String>, tags: &mut Vec<String>) {
    let mut index = build_name_index(existing);
    normalize_tags_indexed(existing, &mut index, tags);
}

#[allow(clippy::too_many_arguments)]
fn wrap_with_secret(
    secret: &[u8],
    salt: &[u8],
    nonce: &[u8],
    dek: &[u8],
    aad: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Vec<u8>> {
    let kek = crypto::derive_key(secret, salt, m_cost_kib, t_cost, p_cost)?;
    let wrapped = crypto::seal(&kek[..], nonce, dek, aad)?;
    if wrapped.len() != crypto::WRAPPED_KEY_LEN {
        return Err(VaultError::Crypto("包裹后的密钥长度异常。".into()));
    }
    Ok(wrapped)
}

#[allow(clippy::too_many_arguments)]
fn unwrap_with_secret(
    secret: &[u8],
    salt: &[u8],
    nonce: &[u8],
    wrapped: &[u8],
    aad: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<Vec<u8>>> {
    let kek = crypto::derive_key(secret, salt, m_cost_kib, t_cost, p_cost)?;
    match crypto::open(&kek[..], nonce, wrapped, aad) {
        Ok(key) if key.len() == KEY_LEN => Ok(Zeroizing::new(key)),
        _ => Err(VaultError::WrongSecret("登录密码或恢复码不正确。")),
    }
}
