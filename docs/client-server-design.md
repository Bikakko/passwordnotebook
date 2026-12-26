# PasswordNotebook 客户端 + 远程服务端技术方案

> 文档状态：技术设计基线（只记录技术规则、约束与设计决策，不记录开发进度）  
> 文档位置：`docs/client-server-design.md`（在线版开发唯一设计基线；协议、接口、表结构、目录、依赖、CI、日志或阶段范围有调整时必须同步更新本文档）  
> 文档日期：2026-12-21  
> 现有版本基线：PasswordNotebook 0.4.0，提交 `02a07c7`  
> 目标形态：服务端权威数据、多地登录、实时同步、客户端端到端加密  
> 当前修订：保留多端同时在线，采用 OPAQUE 单密码登录并解锁  

---

## 1. 执行摘要

建议将 PasswordNotebook 改造为**在线优先、端到端加密（E2EE）的多客户端密码本服务**：

- 服务端是数据的权威来源，但只保存密钥槽、密文记录、版本号和必要的账号元数据。
- 保险库主密码、KEK、DEK 和条目明文均不发送给服务端。
- 每条记录独立加密，服务端不再保存整份 `.pkk` 快照。
- 使用经过审查的 OPAQUE 实现：同一个主密码同时完成账号认证和本地 DEK 解锁，服务端不接收密码明文，也不保存传统密码哈希。
- 所有写操作通过 HTTPS + 数据库事务 + CAS 版本检查完成。
- WebSocket 只发送“保险库已变化”的版本通知，客户端通过 HTTPS 拉取增量密文；WebSocket 不是数据正确性的来源。
- 第一期只支持在线修改，不支持离线编辑后自动合并；断网时允许保留当前内存中的只读视图。
- 仓库采用 Cargo workspace，保留 Win32 客户端和可移植加密核心，新增 `pnb-protocol`、`pnb-server`、`pnb-client-core` 三个 crate。

这一路线可以复用现有 Win32 UI、AES-256-GCM、Argon2id、条目模型、搜索排序和恢复码思想，但必须重构 `VaultService` 的整库读写与提交模型。主要工作量在**数据协议、并发语义、密钥生命周期和客户端状态机**，而不是 HTTP 接口本身。

粗略估算：一名熟悉 Rust 的开发者全职完成已包含 OPAQUE 的可用 Beta 通常需要 **12–19 周**（主要不确定性在 Win32 同步 UI 的异步化改造，见 §17）；面向公网多用户的生产版本还需要额外加固、恢复演练和安全审计。业余开发应按数月安排，不宜按“小同步功能”估算。

---

## 2. 建设目标与非目标

### 2.1 一期目标

1. 服务端为唯一权威数据源，客户端启动后从服务端同步。
2. 同一账号可在多台 Windows 设备登录并同时在线；一期保留多端实时同步，不采用“新登录挤掉旧登录”的单点在线策略。
3. 一端新增、修改、收藏、移动分类、回收或彻底删除后，其它在线端自动刷新。
4. 服务端数据库、数据库备份或只读快照泄露时，不直接暴露条目标题、账号、密码、API 密钥、网址、备注、分类和标签。
5. 防止跨用户越权、跨条目密文替换、静默并发覆盖和重复请求造成重复条目。
6. 同一个主密码完成 OPAQUE 登录与本地解锁；保留恢复码、Windows Hello/DPAPI 免密解锁的产品能力。
7. 支持从现有 `.pkk` 库迁移，迁移前保留原文件作为加密备份。
8. 网络或服务器故障不得向用户虚假显示“保存成功”。

### 2.2 一期非目标

- 离线创建/修改后自动合并。
- 浏览器、macOS、Linux GUI 或移动端客户端。
- 多人共享保险库、组织权限和团队协作。
- 服务端明文搜索或排序。
- 隐藏记录数量、访问时间、IP、流量大小等全部元数据。
- 在恶意服务端完全控制写入和响应时，彻底防止数据删除、回滚、拒绝服务或可用性攻击。
- 多地域容灾和高可用集群。
- DEK 轮换与全库重加密（移至二期，一期只保留 `key_version` 扩展点）。

上述能力可以在后续迭代，但不应混入首个可用版本。

---

## 3. 现有项目可复用与必须改造的部分

| 现有模块 | 处理方式 | 原因 |
|---|---|---|
| `src/crypto.rs` | 直接复用并补协议测试 | AES-256-GCM、Argon2id、随机数和 Zeroizing 已独立可测试 |
| OPAQUE / PAKE | 新增经过审查的协议库，禁止自写 | 让同一主密码完成认证并产生客户端独享的 KEK 派生材料 |
| `src/header.rs` | 复用密钥槽/AAD 思路，重新定义在线协议结构 | 当前头部绑定整文件载荷，不能原样表达条目版本 |
| `src/model.rs` | 复用 `Entry` 大部分字段；新增密文信封与同步 DTO；拆分 `SharedSettings`/`LocalSettings` | 条目已有稳定随机 ID 和删除时间字段；`Entry.id` 是 32 位 hex 字符串，需要与 16 字节 `record_id` 明确定义互转 |
| `src/search.rs` | 基本不变 | 解密后在客户端内存中筛选、评分和排序 |
| `src/vault.rs` | 核心重构 | 当前每次改动都序列化、加密并整库覆盖写盘 |
| `src/vaultfile.rs` | 保留用于旧库导入、加密备份和紧急导出 | 不再作为在线模式的权威存储 |
| `src/win/main_ui.rs` 等 | 保留界面主体，但写路径需改为异步命令/草稿态/`PostMessage` 回调，并新增登录、同步状态、冲突、迁移和设备管理界面 | 现有 Win32 层约 94 处同步 `vault.*` 调用（`main_ui.rs` 66 处），不能只用门面包装而不改 UI 交互 |
| `src/paths.rs` | 缩小职责 | 在线模式下只管理日志、临时缓存和可选本地备份（导入导出见 §15.3 规划） |
| DPAPI / Windows Hello | 保留并扩展绑定版本 | 本地缓存的是 DEK/会话材料，不是明文数据库 |

关键结论：**不能只把 `save()` 替换成 HTTP 上传**。当前所有修改最终汇入整份 `Document` 并调用 `commit_in_place()`，如果继续整库覆盖，多端并发仍会回到“后写覆盖先写”的问题。

---

## 4. 总体架构

```text
┌──────────────────────┐          ┌──────────────────────┐
│ Windows 客户端 A      │          │ Windows 客户端 B      │
│                      │          │                      │
│ Win32 UI             │          │ Win32 UI             │
│ VaultService 门面     │          │ VaultService 门面     │
│ 内存 Document/搜索    │          │ 内存 Document/搜索    │
│ E2EE 密钥与记录编解码 │          │ E2EE 密钥与记录编解码 │
│ HTTPS + 同步状态机    │          │ HTTPS + 同步状态机    │
└──────────┬───────────┘          └───────────┬──────────┘
           │ TLS：REST + WebSocket             │
           └────────────────┬─────────────────┘
                            │
                 ┌──────────▼──────────┐
                 │ API / Sync Service  │
                 │ Rust + Axum         │
                 │                    │
                 │ 账号认证/会话       │
                 │ 授权与限流          │
                 │ CAS 写入/事务       │
                 │ 变更通知            │
                 └──────────┬──────────┘
                            │
                 ┌──────────▼──────────┐
                 │ PostgreSQL          │
                 │ 密钥槽/密文记录     │
                 │ 当前版本/变更日志   │
                 │ 会话/幂等请求       │
                 └──────────┬──────────┘
                            │
                 ┌──────────▼──────────┐
                 │ 加密备份 + 恢复演练 │
                 └─────────────────────┘
```

### 4.1 技术选型建议

- 服务端：Rust、Tokio、Axum、SQLx、PostgreSQL。
- 单密码认证：固定协议版本和密码套件的 OPAQUE 实现；OPRF 服务端秘密放在真正独立的秘密管理/KMS/HSM 中，不与数据库及其备份同处。
- 客户端网络：后台 Tokio 任务 + `reqwest`（Rustls/webpki-roots）+ `tokio-tungstenite` WebSocket 客户端；网络、TLS、WebSocket 与 Argon2id 均不得阻塞 Win32 UI 线程（见 §11.2、§12.2）。
- API：带版本前缀的 HTTPS JSON API；二进制随机数、密文使用 Base64 编码。
- 实时通知：WebSocket；如后续证明运维成本不合适，可替换为 SSE + 客户端写请求，协议语义不变。
- 部署：单区域 Linux 主机或容器、Caddy/Nginx 终止 TLS、数据库仅监听私网或本机。
- 仓库：同仓 workspace，服务端与客户端共享版本化协议 crate，但不共享任何明文业务写入捷径。

不建议第一期引入微服务、Kubernetes、Kafka 或多数据库；单个事务型服务已经足够支撑个人及小规模用户。

---

## 5. 威胁模型与安全边界

### 5.1 要防御的场景

- 数据库文件、SQL 导出、只读副本或备份被泄露。
- 网络中间人窃听或篡改。
- 普通服务端漏洞导致越权读取其它账号数据。
- 服务端替换、拼接或重放密文记录。
- 两端同时编辑造成静默覆盖。
- 请求超时后客户端重试造成重复创建。

### 5.2 明确不能完全防御的场景

- 已解锁客户端被恶意软件控制、读取进程内存或截屏。
- 弱主密码仍可能遭到在线猜测；当 OPAQUE 的 OPRF 服务端秘密也泄露时，攻击者可能进一步实施离线字典攻击，PAKE 不是弱密码许可。
- 恶意服务端或完全失陷的主机自身掌握 OPRF 秘密与数据库，可以对弱主密码实施离线字典猜测；OPAQUE 保证的是“单独拖库/诚实但好奇的服务端”下不直接暴露密码或 KEK，而不是完全不信任服务端时的弱密码防护。
- **KEK/export key 泄露与离线字典攻击是不同事件**：前者可直接尝试解开对应 DEK，不需要逐字猜测密码；DEK 已泄露则可直接解密其保护的全部记录。
- 恶意服务端可以删除数据、拒绝服务、隐瞒新记录或整体回滚到旧状态。
- 服务端观察 IP、账号、设备名、记录数量、记录 ID、操作类型、密文大小、修改频率和访问模式。
- 已被撤销设备此前复制走的明文、export key、KEK 或 DEK。
- DPAPI `CurrentUser` 缓存同时保存 DEK 免密材料与 refresh token 时，二者受同一 Windows 账户下的任意进程威胁；更改 Windows 登录密码不保证该缓存失效，只能依赖锁定/退出清理、可选 Windows Hello 与服务端会话校验。
- 单台主机部署时，如果数据库、OPRF 秘密和 KMS 客户端凭据都落在同一主机/root 边界内，则主机完全失陷等价于这些秘密同时失陷，不能宣称具有独立拖库防护。

### 5.3 “拖库防护”的准确口径

数据库泄露后，攻击者仍可能获得：

- 账号名、OPAQUE 注册凭据记录和会话令牌哈希。
- 加密后的 DEK 密钥槽、凭据/包裹世代、套件和 OPRF key ID。
- 每条记录的当前及历史密文、随机数、版本号、操作类型和长度。
- 记录数量、时间、变更频率、vault ID、设备名等元数据。

OPAQUE 的 OPRF 服务端秘密（服务端密钥）、数据库凭据和备份密钥必须放在真正独立的秘密管理/KMS/HSM 或独立账户/主机中，**不得与业务数据库及其备份放在同一泄露边界**。在这些秘密未同时泄露、协议实现和参数正确的前提下，数据库中的 OPAQUE 记录不应等价于传统密码哈希或直接“密码 → KEK”的离线爆破材料。

但 E2EE/OPAQUE 仍不能保证绝对安全：

- 弱密码仍面临在线猜测，服务端秘密一并泄露时安全结论必须重新评估。
- 已泄露的 export key、KEK、DEK、已解锁设备或有效会话不受 PAKE 保护。
- 恢复码也必须保持高熵并受到与主密码同级的保护。
- 服务端仍可以看到账号元数据、记录数量、操作类型、密文长度和访问模式。

因此，发布说明应写“**服务端不接收保险库密码明文、不持有 DEK，单独拖库不直接泄露条目明文**”，不应写成“绝对不怕拖库”。磁盘加密、数据库 TDE 和备份加密只是第二层防护，不能替代客户端 E2EE 和真正的秘密隔离。


---

## 6. 密钥与加密协议设计

### 6.1 密钥层级与 OPAQUE 单密码登录

```text
同一个主密码 ── OPAQUE 登录 ──> 服务端认证成功并签发会话
                    │
                    └─> 客户端 export_key ── HKDF ──> 主密码 KEK ─┐
                                                                  ├─> Vault DEK
恢复码 ── 独立 OPAQUE 凭据 ──> 客户端 export_key ── HKDF ──> 恢复 KEK ─┘
                                                                  │
                                       AES-256-GCM 加密每条记录 <──┘
```

约束：

- 用户只输入一次主密码：同一次 OPAQUE 登录同时获得服务端会话和客户端 export key，随后在本地解开 DEK，不再要求第二次“保险库密码”。
- 主密码和恢复码分别对应 `master` / `recovery` 两条独立 OPAQUE 凭据及各自的 DEK 包裹槽；恢复码也可以完成认证和解锁，避免忘记主密码后只能解数据却无法登录账号。
- 服务端保存 OPAQUE 注册记录，不保存传统密码哈希，不接收主密码、恢复码、export key、KEK 或 DEK 明文。
- KEK 只能从**客户端 export key**经 HKDF 派生；不能使用每次登录都会变化的会话密钥充当长期 KEK。
- HKDF 的域分离信息至少包含协议版本、`vault_id`、槽类型、`key_version` 和 `slot_generation`。
- 选用维护中、经过安全评审的 OPAQUE 实现并固定密码套件；禁止自行拼接 OPRF、Diffie–Hellman 和密钥槽来“实现类似 OPAQUE”。
- OPAQUE 不替代 TLS：TLS 仍用于服务端身份认证、元数据保护、API 安全和会话传输。
- OPAQUE 的 OPRF 服务端秘密（服务端密钥）必须与业务数据库隔离，并纳入可恢复备份、轮换和泄露应急响应。
- 现有 Argon2id `.pkk` 解锁能力继续用于旧库迁移和加密备份；在线模式不再额外设计一条“主密码直接派生 KEK”的旁路。OPAQUE 内部 KSF 使用固定参数的 Argon2id（64 MiB / t=3 / p=4、零盐，见 §13.2），但禁止在客户端 export key 上再套 Argon2id。


### 6.2 版本号与密钥世代必须分开

| 版本号 | 何时递增 | 用途 |
|---|---|---|
| `key_version` | DEK 真正更换时 | 选择解密密钥，进入记录 AAD；更换时需要重加密记录 |
| `password_generation` / `recovery_generation` | 对应主密码或恢复码密钥槽重包时 | 区分包裹世代；主密码世代同时使旧 DPAPI/Hello 缓存失效，只重包 DEK，不重加密条目 |
| `record_version` | 单条记录每次变化时 | 单条 CAS、冲突检测、绑定密文 |
| `vault_revision` | 保险库任意变化时，由服务端分配 | 全局增量同步游标和实时通知 |
| `restore_epoch` | 管理员执行灾难快照恢复时更换 | 区分合法灾备回滚与旧 revision，触发客户端显式恢复流程 |

每个密钥槽还保存独立的 `slot_generation`：主密码槽对应 `password_generation`，恢复码槽对应 `recovery_generation`。密钥槽 AAD 必须绑定协议/schema 版本、`vault_id`、槽类型、`credential_generation`、`key_version`、`slot_generation`、`suite_id`、`oprf_key_id`、KSF/HKDF 参数、随机盐和 nonce；协议使用 `PNBS/1` + `key-slot` 域标签并在 AAD 元数据中绑定 `slot_type`（主密码槽与恢复码槽字段整体对调必须认证失败），不单独使用旧式双域标签。密钥清单的 schema、DEK 版本和包裹世代只能按协议前进，客户端拒绝降级；密钥槽更新使用自身世代 CAS，不与条目 revision 混用。密钥槽记录必须冗余保存全部 AAD 绑定元数据（`suite_id`、`oprf_key_id`、`ksf_params`、`hkdf_params` 等），不能靠跨表拼接；`salt` 仅供 HKDF 使用，在线模式禁止在 export key 上再套一层 Argon2id（Argon2id 仅用于 OPAQUE 内部固定 KSF 以及旧 `.pkk` 导入/应急备份）。客户端必须校验服务端返回的套件、KSF 参数和 OPRF key 不低于本地基线，拒绝未知或降级值；解锁 DEK 前必须校验槽的 `vault_id`、`slot_type`、`credential_generation`、`key_version`、`slot_generation` 与本地期望完全一致（`KeySlot::open_dek_checked`），拒绝同槽旧世代回滚。

当前项目的 `key_generation` 主要承担“改密后使本机缓存失效”的职责。在线协议不能把它同时当作 DEK 版本和同步游标，否则会出现“只改主密码就导致全部旧密文无法解密”或“并发客户端无法预知全局版本”的问题。

### 6.3 记录密文信封

```text
EncryptedRecord {
    schema_version: u16,
    vault_id: 16 bytes,
    record_id: 16 bytes,
    record_kind: Entry | Manifest | PurgeTombstone,
    operation: Upsert | Purge | ManifestUpdate,
    mutation_id: 16 bytes,
    key_version: u64,
    record_version: u64,
    nonce: 12 bytes,
    ciphertext: bytes       // 明文 + 16 字节 GCM 标签
}
```

AAD 使用长度前缀的规范二进制编码，至少绑定：

```text
"PNBS/1" + schema_version + vault_id + record_id
       + record_kind + operation + mutation_id
       + key_version + record_version
```

要求：

- 每次加密使用新的随机 96 位 nonce。
- AAD 禁止采用未编码长度的字符串直接拼接。
- 解密后再次校验明文内 ID、记录类型与信封一致。
- 跨保险库、跨条目、跨记录类型或跨版本替换必须认证失败。
- 协议层必须共享校验记录信封：`key_version` 与 `record_version` 不得为 0，`record_kind`/`operation` 必须为合法配对，`Manifest` 必须使用固定 `MANIFEST_RECORD_ID` 且其他类型不得使用该 ID；`seal`、`validate_envelope` 与 `open` 均须执行校验，服务端不得只依赖自身重复检查。
- `vault_revision` 不进入记录 AAD：它是服务端在提交事务时分配的全局游标，客户端加密前无法预知。
- 服务端返回的 `vault_revision` 必须与数据库事务结果一致，不能由客户端时间戳代替。
- 客户端 v1 明文负载经 `record_codec` 与信封绑定校验：`open_record(&VaultKeys, &EncryptedRecord)` 依次校验信封（`validate_envelope`）、`vault_id`/`key_version` 与 `VaultKeys` 一致、AEAD/AAD 认证、明文 `schema_version`/`record_kind`/`id` 与信封一致；编解码只借用 `&VaultKeys`，不暴露或 `Clone` DEK。
- 明文、请求体与序列化缓冲使用 `Zeroizing`；`EntryPayload` 不实现 `Clone`，其 `Debug` 隐藏 `password`/`api_key`；解码/校验错误只返回固定安全文案或协议错误码，不包含明文、密文、serde 原始错误或令牌。

### 6.4 条目、清单与删除

- `Entry`：完整条目内容加密，包括标题、账号、密码、API 密钥、网址、备注、分类、标签、收藏和时间。
- `Manifest`：分类列表、标签列表和库级共享策略单独版本化；一期仅 `bin_retention_days` 进入共享设置，由已解锁客户端按密文内删除时间执行清理，服务端不读取删除时间。回收站自动清理只在完成一轮全量/增量同步后执行，使用服务端 HTTP `Date` 响应头校准的时间（缺失或偏差不可信时不自动清理），并静默忽略并发已 Purge 导致的 409，避免本地时钟偏快或旧设置提前永久删除其它端仍在保留期内的条目。
- 一期为控制改造范围，分类/标签先沿用名称引用；唯一性由客户端在 Manifest CAS 下校验，服务端不尝试检查密文内的重名或引用。分类/标签的新增、重命名、删除和引用它们的 Entry 写入必须携带 `base_manifest_version`，服务端校验其等于当前 Manifest 的 `record_version`；任一分类/标签变更递增 Manifest 版本，从而使并发基于旧 Manifest 的条目写入（如新建/改到刚被删除或改名的分类）返回冲突而不是产生悬挂名称。
- 名称重命名/删除仍需原子批量改写引用条目；一期限制单次原子批次（§9.2，最多 1,000 条/8 MiB）能覆盖的引用条目数，超过上限时拒绝操作并明确提示（不拆批、不留下部分更新）。这是个人小规模下的明确取舍；规模和并发增大后应升级为稳定随机 ID（Entry 引用 ID，Manifest 保存 ID→名称映射），避免重命名放大和跨表引用问题，不引入泄露等值关系的盲索引。
- 在线写入沿用现有 ASCII 大小写不敏感判重与规范化、去首尾空白，以及分类/标签管理入口的 `reject_tag_separators` 规则（`;`、`|`、换行不得进入新标签名）；迁移须把 `document.categories/tags` 与条目独有名称合并规范化进 Manifest，旧库已有含分隔符标签按现有兼容策略保留。
- 其它现有 Settings 字段均按 §11.4 保存在设备本地，不进入共享 Manifest。
- 回收与恢复：都作为普通 `Entry/Upsert`，删除时间只在密文内，operation 不向服务端暴露 Trash/Restore 语义；客户端在 AEAD 通过后校验 `deleted` 与编辑意图一致。
- 彻底删除：用下一 `record_version` 写入固定最小明文结构的加密 `PurgeTombstone`（仅含 schema 版本/类型等元字段，绝不含旧条目的标题、账号、密码、备注等任何内容），并写入永久 `record_tombstones` 防复活标记，其它客户端验证后移除本地内存条目；客户端在内存中维护墓碑集合（record_id + 最后版本），断线重连或增量期间拒收任何更低版本的重放。
- `trash`、`restore`、`purge` 必须沿同一 `record_id` 的版本线递增，禁止低版本更新或旧客户端重新 `create` 来复活已删除条目。一期永久保留防复活标记。
- 历史清理受 `min_retained_revision` 和 §10.3 的基线不变量约束，过期游标必须要求全量同步，不能静默留下幽灵条目。
- 数据库备份、副本和日志中的旧密文不会因墓碑立即物理消失；删除承诺必须结合备份保留周期描述，不能宣称立即完成所有介质上的物理擦除。
- 客户端 v1 明文负载严格 JSON（拒绝未知/缺失字段，`deleted` 必须出现且可为 `null`）：`EntryPayload{schema_version,record_kind,id,title,username,password,url,api_key,api_endpoint,notes,category,tags,favorite,created,updated,deleted}` 与现有条目字段名/类型对齐，`password`/`api_key` 使用 `Zeroizing<String>`；`ManifestPayload{schema_version,record_kind,categories,tags,settings: SharedSettings{bin_retention_days}}` 无 `id`，仅固定 `MANIFEST_RECORD_ID` 与 `Manifest/ManifestUpdate`，`SharedSettings` 严格拒绝未知/缺失字段且默认 `bin_retention_days=30`；`PurgeTombstonePayload` 仅含 `schema_version`/`record_kind`/`id` 三字段并拒绝任何额外或旧条目字段。
- 明文 `schema_version` 必须等于 `SCHEMA_VERSION` 且与信封一致，`record_kind` 与信封一致并满足固定操作配对；除 Manifest 外 `id` 必须为 32 位小写 hex 且等于信封 `record_id`；`PurgeTombstone` 不得使用 `MANIFEST_RECORD_ID`。
- Manifest 分类/标签规范化与校验：构造新负载时去首尾空白、按 ASCII 大小写不敏感去重并保留首次拼写；校验拒绝空名、未 trim 和 ASCII 大小写重复；解码只校验不静默改写。记录编解码层必须保留旧库可能含 `;`/`|`/换行的既有标签，不得把管理入口的 `reject_tag_separators` 规则施加到存储/传输编解码；只有新增或重命名标签的管理层入口拒绝这些分隔符（迁移兼容见 §14）。

### 6.5 主密码、恢复码与二期 DEK 轮换

**修改主密码：**

1. 使用旧主密码通过 `/v1/auth/reauth/start|finish` 重新完成 OPAQUE 认证，服务端签发短有效期、限定用途和 `vault_id` 的维护会话（不能仅凭 access/refresh token 获得）。
2. 为新主密码执行暂存态 OPAQUE 注册，客户端得到新 export key，派生新 KEK 并重新包裹同一个 DEK。
3. `rotate/start` 返回 `rotation_id`；客户端在一次 `rotate/finish` 中携带 `rotation_id`、新 OPAQUE registration、新 `wrapped_dek` 和期望的 `credential_generation`、`slot_generation`、`key_version`；激活响应丢失时通过 `GET /v1/auth/opaque/credentials/{slot_type}/rotate/{rotation_id}` 查询结果并幂等返回第一次响应。
4. 服务端在同一数据库事务中校验维护会话和所有世代，原子激活新 OPAQUE 主凭据及新主密码密钥槽；`password_generation + 1`，`key_version` 不变。中间失败时旧凭据和旧槽保持不变。
5. 激活成功时撤销对应旧认证会话：改主密码递增 `accounts.session_epoch`、撤销该账号全部会话并消费其维护会话（含当前会话），客户端随后用新主密码重新登录建立新会话；改恢复码仅撤销使用 recovery 槽的会话及其维护会话，master 会话保留。本机 DPAPI/Hello 缓存按新世代重建；条目密文不变。

`rotate/start` 生成 `rotation_id` 与 OPAQUE RegistrationResponse，并记录当前 `credential_generation`/`slot_generation`/`key_version` 期望值；同一 `(vault_id, slot_type)` 的新 start 会把先前 staged 操作标记为 aborted。`rotate/finish` 必须匹配三个期望世代、新槽 `credential_generation` 与 `slot_generation` 各 +1 且 `key_version` 不变；旧凭据置 revoked，新凭据与新槽同事务激活，active 后清空 `staged_registration`/`staged_wrapped_dek`，仅保留 finish 请求哈希与结果 JSON（不保存 session token）；对已 active 的同一 `rotation_id`，在维护会话与 access token 仍有效时重复 finish（请求哈希必须与首次完全一致）或由同账号 access token 调 `GET .../rotate/{rotation_id}` 返回第一次响应，请求哈希不一致或 staged/aborted 查询返回 `409 operation_state_conflict`（主密码轮换后旧 access token 已撤销，客户端应重新登录后再 GET）。`rotate/start|finish` 需要 access token 与 `purpose=credential_rotation` 的维护会话；结果 GET 只需同账号 access token，跨账号按操作不存在处理。

**重新生成恢复码：**走同一维护事务，同时重新注册 `recovery` OPAQUE 凭据并替换恢复码密钥槽，旧恢复凭据被撤销，DEK 和条目不变。恢复码生成、注册上传和密钥槽激活属于同一个可恢复轮换流程；**新恢复码只在服务端确认原子激活成功后展示**，若激活响应丢失则按操作 ID 查询结果后展示客户端安全暂存的同一新码；本地暂存丢失时，用户仍可用主密码登录后重新生成。

**改密码或改恢复码不等于密码学撤销：**如果攻击者已经取得旧 export key、KEK 或 DEK，重包密钥槽无法追回秘密；只要记录仍使用同一个 DEK，已泄露 DEK 就能继续解密。怀疑这些材料已经泄露时必须执行真正的 rekey；但一期不提供 DEK 轮换，用户应立即导出独立 `.pkk` 应急备份，新建账号/vault/随机 DEK 并通过迁移/导入重建数据，随后停用旧 vault。改密码或重生成恢复码不能替代该操作，此限制必须在界面和发布说明中明确，直到二期 DEK 轮换上线。

**恢复访问：**用户使用恢复码通过 `recovery` OPAQUE 凭据完成登录并在本地解开 DEK，随后强制设置新主密码，原子替换主 OPAQUE 凭据和主密钥槽。主密码与恢复码都丢失时，服务端无法恢复明文。恢复码既是解锁秘密也是认证秘密，必须只展示一次并要求用户确认已安全保存。

**DEK 轮换移到二期：**一期只保留 `key_version` 扩展点，不提供 DEK 轮换 API、UI 或上线承诺。二期实施前必须另行定稿维护 lease、分块暂存、CAS 原子启用、崩溃续传、旧版本拒绝写入、其他设备重新 OPAQUE 认证及 DPAPI 缓存失效流程。历史备份和被撤销设备已经复制的数据不可能通过轮换擦除。

### 6.6 OPRF 秘密生命周期

**密钥标识与存放：**

- `opaque_key_metadata` 只保存 `oprf_key_id`、套件、状态和起止时间，实际秘密保存在外部 KMS/HSM。
- 每条 OPAQUE 凭据显式记录 `suite_id`、`oprf_key_id`、KSF 参数和 `credential_generation`，登录不得隐式使用“当前最新秘密”解释旧凭据。
- 同机环境变量、同机配置文件或与数据库相同备份中的秘密不构成独立泄露边界；单机部署必须明确降级该安全承诺。

**正常轮换：**

1. 在 KMS 创建新 `oprf_key_id`，新注册凭据默认使用新键，旧键保持可用。
2. 使用旧键的客户端先正常 OPAQUE 登录并取得原 export key、解开 DEK。
3. 客户端在线使用新键重新注册同一凭据（需要用户输入主密码；若该凭据是恢复码槽则需要恢复码），得到新 export key，派生新 KEK 并重包同一 DEK。
4. 通过 §6.5 的单一维护事务原子激活新凭据和新包裹槽，旧凭据随后撤销；`key_version` 不变。
5. 所有存量凭据迁移完成前保留旧秘密，完成后才能 retire。后台轮换与并发改密必须经过同一代际 CAS。

**秘密丢失：**

- 首选要求 OPRF 秘密本身可恢复（独立 KMS/HSM 的加密备份与 break-glass 流程，并定期演练）；正常运行中不应把秘密做成一次性、不可恢复的单点。
- 若旧 OPRF 秘密确实不可恢复，存量凭据无法完成旧 OPAQUE 登录，**不能依赖重新做旧 OPRF 认证来换取维护会话**。紧急重注册必须同时满足：(a) 事故前已建立、未撤销且未过期的设备/维护会话（以 `created_at < lost_at` 判定，`last_refreshed_at` 仅用于审计，不因事故后普通 refresh 自动取消资格）；(b) 仍可信、已解锁并持有 DEK 的设备；(c) 由运维/管理员通过服务端本地管理 CLI 或控制台人工核发的一次性短时恢复票据（写入 `oprf_recovery_tickets`，绑定 account/vault/session、仅存哈希、单次消费、全程审计，不通过公网批量发放）。满足后调用 `POST /v1/auth/oprf-recovery/start|finish`：用户输入主密码（以及必要的恢复码或由客户端新生成恢复码），客户端分别用新 OPRF key 重新注册 `master`/`recovery` 两套凭据并以新 KEK 重包同一 DEK，服务端原子替换两套凭据/密钥槽并撤销其他会话；新恢复码仍在激活成功后展示。该流程无法验证旧密码，恢复票据是防被窃事故前会话单独劫持/锁死账号的必需因子；无法取得票据时只能走独立 `.pkk` 应急备份或新建 vault。
- 没有上述事故前有效会话与可信设备时，不能只凭本地 DPAPI 缓存绕过服务端认证；应使用独立、离线的 `.pkk` 应急备份恢复，或新建账号/vault 重新导入。既没有可信在线密钥持有者又没有独立备份时，数据无法恢复。
- 计划内的正常轮换需要用户输入主密码（仅 Hello/DPAPI 解锁的设备必须提示输入主密码）完成 OPAQUE 重新注册；轮换和丢失都必须做恢复演练，不能只检查 KMS 中存在一个密钥名称。

**实现定稿要求：**选定维护中且经过安全评审的 OPAQUE 实现、版本、密码套件和 KSF 参数；通过标准测试向量，并测试同一凭据注册后多次登录的 export key 稳定性、错误密码、并发轮换和旧 key ID 兼容性。


---

## 7. 账号、会话与多设备登录

### 7.1 OPAQUE 注册、认证与初始设置

- 注册和登录采用版本化 OPAQUE 消息流程；服务端只保存注册记录，不设置另一份账号密码哈希。
- **初始 setup 流程（统一两种模式）：**公开 `register/start` 创建 `setup_operations` 记录，返回 `setup_id` 和一次性 setup token（绑定 `setup_id`、短 TTL、服务端只存哈希；同一 setup 后续的 `register/start`（注册 recovery）、`register/finish`、`GET`、`finish`、`abort` 都需携带它；`finish`/`abort` 首次成功即消费写权限，过期前仍可用同一 token 查询幂等结果）。客户端在同一 setup operation 下分别以 `setup_id + slot_type` 完成 `master` 和 `recovery` 两套 OPAQUE 注册，`register/finish` 只把 staged 凭据写入 `staged_credentials`，不产生可登录 active 凭据；客户端本地生成新的 `vault_id` 与随机 DEK，分别用两套 export key 派生 KEK 包裹 DEK；`empty` 模式还需构造初始加密 Manifest。
- `setup/finish`（由 setup token 授权，而非既有账号的维护会话）在单一事务中校验 setup operation 未过期、两套 staged 凭据、两条密钥槽和 DEK 世代（`empty` 模式连同初始加密 Manifest），创建账号、vault、两条 active 凭据/密钥槽，并按 `mode` 决定 vault 状态：`empty` 模式同时将初始 Manifest 作为版本 1 写入 `record_revisions`/当前物化状态并分配初始 revision，将 vault 置为 `active`；`migration` 模式将 vault 置为 `provisioning`（不写入业务记录/Manifest，不向普通客户端暴露可用空库），等待 §14 的迁移激活。`migration` 模式成功时可同时签发仅用于该 vault 迁移的短时维护会话，避免注册后立刻再次要求输入密码。失败可凭 setup ID/token 幂等查询、续传或放弃。
- 用户名规则：公开 `register/start` 不暴露用户名是否已存在；`accounts.username_normalized` 的 `UNIQUE` 约束只在 `setup/finish` 事务中最终检查并占用，不提前占用用户名；匿名 `register/start|finish` 与 `setup/finish` 按 IP/子网限流，活跃 `setup_operations` 总数设上限，过期记录由后台周期清理（请求路径不在验令牌前批量删除，只可在验明过期后清理当前记录），降低批量抢注和枚举风险。
- 新恢复码在客户端生成并安全暂存（DPAPI 等）：`empty` 模式在 `setup/finish` 成功响应确认后展示；`migration` 模式保持暂存，直到 `migration/activate` 成功确认后展示。若响应丢失，按 setup/migration operation 查询结果；本地暂存丢失时，用户仍可用主密码登录后重新生成恢复码。
- 主密码与恢复码使用不同凭据 ID 和独立世代。每个 `(account_id, slot_type)` 至多一条 active 凭据，staged 凭据不能登录。setup 阶段依靠一次性 setup token 授权；账号创建后，改密、换恢复码、迁移、OPRF 轮换等维护操作使用重新 OPAQUE 认证签发的维护会话。
- 登录 start 对存在与不存在的账号返回一致的外部错误和资源形态；不存在账号由 OPAQUE 服务端以 dummy 伪凭据完成等价流程（外部响应形态与计算量一致），日志不得通过不同错误文案帮助枚举用户。
- 全部认证流量强制 TLS；OPAQUE 消息、注册记录、密码、恢复码、export key、OPRF 秘密和令牌原文不得进入日志。
- 登录和 refresh 分别限流，登录失败与账号是否存在使用统一错误码。

### 7.2 新设备进入流程

1. 用户输入账号和同一个主密码，通过 OPAQUE 完成登录，服务端签发会话，客户端获得 export key。
2. 下载保险库协议参数、主密码凭据世代和加密密钥槽。
3. 客户端校验凭据/密钥槽世代一致，用 export key 派生 KEK 并解开 DEK，无需第二次密码输入。
4. 从一致性历史快照全量同步并在本地认证、解密。
5. 建立内存 `Document` 和同步游标，再建立 WebSocket。
6. 任一世代不匹配、AEAD 失败、维护状态不允许读取或旧异步结果到达都必须终止解锁。

### 7.3 Access/Refresh Token、设备与 WebSocket 票据

- Access Token 使用高熵随机不透明 Bearer 值（服务端只存 SHA-256 哈希及短有效期，不使用 JWT 签名载荷）；服务端按 token 哈希查出 session 并**每个请求都检查会话状态及 `sessions.session_epoch == accounts.session_epoch`**（会话创建时写入账号级阈值）。`accounts.session_epoch` 是账号级失效阈值，改密、恢复重设、全局退出等只需 O(1) 递增即可使全部旧 access token 失效；单设备撤销则直接标记该 session 的 `revoked_at`。
- Refresh Token 使用高熵随机值，服务端只存哈希，并按 `family_id` 旋转；相同旧令牌的短暂并发重试可使用数秒宽限，宽限截止时间绑定首次轮换、重试不得延长宽限；宽限重试最多接受一次并消费 `previous_refresh_token_hash`。因服务端只存哈希，宽限重试会再次轮换并返回新的 access/refresh token（首次轮换返回的 refresh token 随之失效），客户端必须采用最后一次成功响应；已消费旧令牌再次重放返回 `invalid_token`（不再触发族撤销），未消费的 previous 在零宽限同秒或超过固定截止时间（严格按 `now < refresh_grace_until` 判定）重放视为令牌泄露并撤销整个会话族。`sessions` 同时保存前一个令牌哈希、宽限截止时间与 `last_refreshed_at`（每次 refresh 成功时更新，用于审计，不因事故后 refresh 取消 OPRF 恢复资格）。
- `sessions` 保存 `device_id`、`family_id`、`access_token_hash`、`access_token_expires_at`、`refresh_token_hash`、`previous_refresh_token_hash`、`refresh_grace_until`、`reauth_at`、`last_refreshed_at`、`session_epoch`、撤销原因和过期时间。维护操作另要求近期 `reauth_at` 或独立维护会话。未完成的 OPAQUE login/reauth 中间态保存在单实例进程内存中并设容量上限，进程重启或多实例切换后按 `invalid_login` 处理、客户端重新开始登录。
- 维护会话由 `/v1/auth/reauth/start|finish` 通过主密码或恢复码重新完成 OPAQUE 认证后签发，绑定账号、`vault_id`、用途（`migration`/`import`/`credential_rotation`）、签发 `session_id`、账号 `session_epoch` 和短有效期；未完成的 reauth 中间态同样绑定发起会话 `session_id`，必须由同一会话完成；校验时必须同时匹配当前 access token 所属会话与 epoch，不能仅凭 access/refresh token 获得，签发会话登出后也不可换用其它 access token 使用。`setup/finish(mode=migration)` 随附的迁移维护令牌没有签发会话，`session_id` 为空但同样绑定账号 epoch。设备接口以 `sessions.id` 作为设备会话标识：`GET /v1/devices` 返回当前账号仍有效（未撤销、未过期、`session_epoch` 与当前凭据世代匹配）的会话条目（`session_id`/`device_id`/`device_name`/`slot_type`/`current`/`created_at`/`last_refreshed_at`/`expires_at`），按创建时间倒序最多返回 1,000 条；`DELETE /v1/devices/{session_id}` 仅撤销同账号该会话（标记 `device_removed`，重复删除幂等，跨账号或不存在返回 `404 session_not_found`），撤销后 access/refresh token 立即失效。
- 普通 `token_expired` 先刷新一次；明确 `session_revoked`、`credential_generation_changed` 或刷新失败时清空 DEK、断开 WebSocket 并锁定，不能继续展示“已解锁”的旧状态；错误响应使用稳定机器码区分这三类，客户端不依赖文案分支。
- WebSocket 一次性短寿命票据放在握手 `Authorization: Bearer` 请求头，**不得放在 URL query**（`/ws` 与 `/ws-ticket` 只要出现 query 分隔符 `?` 即返回 `400 invalid_input`，包括裸 `?` 或空 query；query 校验先于票据校验/消费，拒绝的尝试不得消费票据）。客户端先通过已认证的 `POST /v1/vault/{vault_id}/ws-ticket` 取得 `{ticket, expires_at}`：ticket 为高熵不透明随机字符串（64 位小写 hex 编码 32 字节随机值），服务端只在 `ws_tickets` 保存 `SHA-256(ticket)` 哈希，不保存或记录原文；默认 TTL 为 60 秒（`ServerConfig.ws_ticket_ttl_seconds` 必须为正且不超过 10 年），过期时间 `expires_at` 为 Unix 秒。票据必须绑定当前 `account_id`、`vault_id` 与签发它的 `session_id`；`POST /ws-ticket` 使用普通 access token 鉴权，vault 必须属于该账号（跨 vault/账号返回 `404 vault_not_found`，不泄露存在性），缺少/无效 access token 返回 `401 unauthorized`。
- 票据是严格的一次性凭据：`GET /v1/vault/{vault_id}/ws` 完成 WebSocket 升级握手时，以 `Authorization: Bearer <ticket>` 单一请求头携带票据（缺失、格式错误、重复 Authorization 头、未知、已过期、已消费或跨 vault 一律返回 `401 ws_ticket_invalid`，且拒绝的尝试不消费票据）。消费票据时必须在同一事务/临界区内重新校验：票据未过期且未消费；绑定的会话仍存在、未撤销、未过期；`sessions.session_epoch == accounts.session_epoch`（否则 `401 session_revoked`）；`sessions.credential_generation` 等于该 slot 的 active 凭据世代（否则 `401 credential_generation_changed`）；`key_slots.credential_generation` 等于 active 凭据世代且 `key_slots.key_version == vaults.key_version`（否则 `401 credential_generation_changed`）。校验成功后原子写入 `consumed_at`，重放返回 `401 ws_ticket_invalid`；并发升级同一票据最多一个成功。票据原文、access/refresh token、密码、恢复码、OPAQUE 消息与密钥材料均不得进入日志。
- 会话绑定、票据清理与撤销关闭：`ws_tickets.session_id` 绑定签发会话，WebSocket 订阅在 `NotificationHub` 中同样记录该 `session_id`。所有显式会话失效路径（`logout`、`delete_device`、refresh token 重放触发的会话族撤销、凭据轮换、`delete_account`）在成功提交/原子状态变更后，由存储层在同一事务/临界区内删除被撤销会话关联的 `ws_tickets`（PostgreSQL 的 `logout`/`delete_device`/refresh 族撤销/轮换/`delete_account` 以集合 SQL 删除，账号删除同时由外键级联；内存后端用 `retain` 清理），并调用通知 hub 主动关闭绑定连接：`close_sessions` 精确关闭被撤销的 `session_id`（`master` 轮换撤销并关闭账号下全部会话，`recovery` 轮换只撤销并关闭 `slot_type=Recovery` 会话并保留 master 会话与其连接），`delete_account` 同时按账号关闭连接并记录全部已删除会话；校验失败、冲突或事务回滚不得关闭任何连接或删除票据。refresh token 族重放会在提交撤销后返回 `401 session_revoked`，该已提交撤销仍触发关闭。成功路径向客户端发送 WebSocket Close 帧：关闭码 `1008`（Policy Violation），reason 为稳定机器码 `session_revoked`（logout/delete_device/refresh 族重放/delete_account）或 `credential_generation_changed`（master/recovery 凭据轮换），不得包含票据、令牌、账号或内部细节。连接处理收到关闭信号后及时发送 Close 帧、退出并释放订阅计数和空通道，不阻塞其它连接或广播。
- 最近撤销会话竞态保护：hub 在关闭/撤销时记录最近被撤销 `session_id` 的关闭原因（默认 300 秒时间窗、最多 10,000 条，随订阅/关闭操作清理过期项并按最旧记录淘汰）；订阅在占用连接槽前检查 tombstone，命中则返回对应的 `401 session_revoked` 或 `401 credential_generation_changed`，覆盖“票据已消费但尚未 subscribe 时会话刚好被撤销”的握手窗口，确保不会打开本应失效的长连接；新建会话使用新的随机 `session_id`，不受旧 tombstone 影响。
- PostgreSQL 消费票据锁序：`consume_ws_ticket` 先读取票据元数据（不锁票据），随后对绑定 session 行加 `FOR SHARE` 锁并按当前会话/账号 epoch、凭据与密钥槽世代重新校验，最后以 `UPDATE ... WHERE consumed_at IS NULL AND expires_at > now` 原子消费；撤销路径按 `session -> ticket` 顺序先更新/锁定 session 行再删除对应 `ws_tickets`，签发与清理事务不反向获取 session 锁，全链路统一锁序避免与消费并发死锁；消费事务提交后到订阅之间发生的撤销由上述 tombstone 拦截。
- 握手顺序与连接容量 429：升级端点先消费一次性票据再在 hub 中申请连接槽（保留先验票后占槽以避免两阶段票据消费竞态）。因此当全局/账号/vault 连接上限触发 `429 rate_limited`（`Retry-After: 5`）时，该票据已被消费且不可重放；客户端必须按 `Retry-After` 退避并重新调用 `POST /v1/vault/{vault_id}/ws-ticket` 获取新票据后再重连（不得复用旧票据）。hub 申请失败发生在 `on_upgrade` 之前：不会建立连接、不会注册订阅或增加连接计数，也不会留下半连接或 `101` 响应；先消费后占槽是避免两阶段消费竞态的明确设计取舍。票据签发容量受限同样返回 `429 rate_limited`（`Retry-After: 60`），与连接容量 `Retry-After: 5` 区分。
- `ws_tickets` 容量与清理：PostgreSQL 与内存后端统一强制执行全局 `10,000` 张、每账号 `64` 张上限（超限返回 `429 rate_limited`，`Retry-After: 60`）；签发时清理已过期票据，后台清理任务（PostgreSQL 每 60 秒、内存后端按清理间隔）删除 `expires_at <= now` 的过期行，账号/vault/会话删除时由外键级联清理。PostgreSQL 签发事务在过期清理、容量检查与插入前先取得专用事务级 advisory lock（`WS_TICKET_CAPACITY_ADVISORY_LOCK_KEY`，取值 `0x504e_4200_0003`，与 `MIGRATION_ADVISORY_LOCK_KEY`/`SETUP_CREATION_ADVISORY_LOCK_KEY` 隔离）串行化多连接/多实例签发，使容量检查与插入原子、与内存后端 core 锁语义一致；清理后以单条 `COUNT(*)` + `COUNT(*) FILTER (WHERE account_id = $1)` 聚合查询同时取得全局与账号票据数，减少远程往返；限流、校验失败或异常时事务回滚，且只以 `token_hash` 入库、不存票据原文。`POST /v1/vault/{vault_id}/ws-ticket` 的限流 class 为 `ws_ticket`，`GET /v1/vault/{vault_id}/ws` 的限流 class 为 `ws`（与其他受限接口共用每 IP 分类的 60 次/60 秒窗口，IPv6 按 `/64` 分组）。限流 class 与访问日志“不查会话”仅严格匹配 `/v1/vault/{32 位小写 hex vault_id}/ws-ticket` 与 `/v1/vault/{32 位小写 hex vault_id}/ws`（恰好一段 32 位小写 hex，无额外斜杠或段；大写/非 hex/长度不符/多余段均不匹配）；相似路径按普通路由返回 `404`/`400`，不进入 ws 限流桶也不跳过会话查询。

### 7.4 锁定、断线与撤销

- 手动锁定、空闲锁定、锁屏、退出登录和明确会话撤销时，清除内存中的 DEK、明文 `Document`、敏感控件和待处理解密任务；沿用现有 `dpapi::invalidate_on_lock()` 的 fail-closed 语义：未要求 Windows Hello 时锁定即删除 DPAPI 缓存，要求 Hello 时仅标记锁定并保留缓存。退出登录或移除设备时无条件删除 DPAPI 中的 DEK/refresh token。在线解锁仍必须验证服务端会话，DPAPI 只负责本地材料。
- **一期锁定或进程重启后的解锁一律执行全量同步**，因为本地没有持久明文/密文缓存；只有未锁定的短暂断线重连才能按旧游标增量补偿。
- DPAPI/Hello 只解开本地 DEK 材料，不代替服务端会话。解锁时必须在线刷新/验证会话；会话失效时要求重新 OPAQUE 登录，不能仅凭 Hello 继续访问远端数据。
- 锁定时停止实时消息和后台写入；旧任务携带的会话代次在新解锁、换账号或维护操作后一律失效。
- 收到 `session_revoked` 或 `credential_generation_changed` 需要清空并锁定前，若存在未保存编辑草稿，必须提示用户原因并提供复制草稿/查看入口，不能静默丢弃；用户确认后再执行清空。
- 服务端主动关闭 WebSocket 的 Close 帧（`1008`，reason `session_revoked`/`credential_generation_changed`）与 HTTP 稳定错误码语义一致；客户端收到后按会话失效处理（重新校验并不得把连接关闭误当作可静默重连的网络断线），刷新后仍无效则清空 DEK 并锁定。`1008` + `unexpected_data_frame` 表示客户端发送了协议外的 `Text`/`Binary` 数据帧，按连接级协议错误处理并重连，不视为会话失效。


---

## 8. 服务端数据模型

一期限定“一个账号一个保险库”，但所有表保留 `vault_id` 作为隔离边界。

### 8.1 主要表

```text
accounts
- id / username_normalized / session_epoch / created_at

auth_credentials
- id / account_id / slot_type             // master / recovery
- opaque_registration / credential_generation
- suite_id / oprf_key_id / ksf_params
- status                                // staged / active / revoked
- created_at / updated_at

opaque_key_metadata                       // 不含任何秘密材料
- oprf_key_id / suite_id / status / created_at / retired_at / lost_at   // status: active / retiring / retired / lost

sessions
- id / account_id / device_id / device_name / family_id
- access_token_hash / access_token_expires_at
- refresh_token_hash / previous_refresh_token_hash / refresh_grace_until
- session_epoch / slot_type / credential_generation / reauth_at / last_refreshed_at
- expires_at / revoked_at / revoked_reason / created_at

maintenance_sessions
- id / session_id / session_epoch / account_id / vault_id / purpose / slot_type / credential_generation   // purpose: migration / import / credential_rotation
- token_hash / reauthenticated_at / expires_at / consumed_at

vaults
- id / account_id / state                 // provisioning / migrating / active / restoring
- current_revision / min_retained_revision / restore_epoch
- key_version / password_generation / recovery_generation / created_at

key_slots
- vault_id / slot_type / credential_id / credential_generation
- key_version / slot_generation
- suite_id / oprf_key_id / ksf_params / hkdf_params
- salt / nonce / wrapped_dek / schema_version   // salt 仅供 HKDF；在线模式无 Argon2id

records                                  // 当前物化状态，仅用于查询优化
- vault_id / record_id / record_kind / operation / mutation_id
- key_version / record_version / change_revision
- nonce / ciphertext / server_created_at / server_updated_at

record_revisions                         // 追加式不可变历史，同步的事实来源
- vault_id / record_id / record_kind / operation / mutation_id
- key_version / record_version / change_revision
- nonce / ciphertext / server_created_at

record_tombstones                        // 永久防复活标记，一期不 GC
- vault_id / record_id / last_record_version / purged_revision / created_at

outbox
- vault_id / revision / published_at / created_at   // 每库每 revision 一条，未发布索引用于提交后唤醒派发与 2 秒低频兜底扫描

vault_state_events
- id / vault_id / state / latest_revision / restore_epoch
- published_at / created_at                        // 状态转换事件，与状态更新同事务写入

ws_tickets
- token_hash / account_id / vault_id / session_id  // token_hash 为 SHA-256，主键；其余外键级联
- created_at / expires_at / consumed_at            // 一次性消费，成功升级时写 consumed_at

idempotency_keys
- account_id / vault_id / key / request_hash / status_code / response_body
- created_at / expires_at

setup_operations
- id / username_normalized / mode          // empty / migration
- setup_token_hash / state                 // provisioning / completed / aborted
- vault_id / created_at / expires_at / consumed_at

staged_credentials
- setup_operation_id / slot_type
- opaque_registration / credential_generation
- suite_id / oprf_key_id / ksf_params
- created_at / updated_at

credential_rotations
- id / account_id / vault_id / slot_type
- state                                  // staged / active / aborted
- expected_credential_generation / expected_slot_generation / expected_key_version
- staged_registration / staged_wrapped_dek               // 兼容列, active 后清空为 NULL
- request_hash                                           // finish 请求规范化哈希, active 幂等重试比对
- result                                                 // active 后保存首个 RotateFinishResponse JSON
- created_at / updated_at / consumed_at

oprf_recovery_tickets
- id / account_id / vault_id / session_id
- token_hash / created_by / expires_at / consumed_at / created_at

maintenance_operations
- id / account_id / vault_id / kind       // migration / import；credential_rotation 用独立表；dek_rotation 仅二期保留
- state                                 // staged / uploading / activating / completed / aborted
- owner_session_id / lease_expires_at / expected_revision
- final_revision / revisions_written / records_written // 激活结果幂等查询
- staged_payload / has_manifest / created_at / updated_at

staged_records
- operation_id / vault_id / sequence / chunk_hash / chunk_payload / created_at

staged_record_ids                         // 已暂存记录 ID 索引，用于 O(1) 查重
- operation_id / record_id

pnb_schema_migrations                     // 内置迁移版本记录
- version / applied_at / checksum
```

### 8.2 约束与不变量

- `accounts` 对 `username_normalized` 设唯一约束，只在 `setup/finish` 事务中检查并占用；`setup_operations` 不提前锁定用户名，过期清理。
- `UNIQUE(account_id, slot_type, credential_generation)`；每个 `(account_id, slot_type)` 至多一条 active 凭据。
- `key_slots` 使用 `UNIQUE(vault_id, slot_type)`，并通过 `credential_id`/`credential_generation` 绑定 active 凭据。
- `UNIQUE(vault_id, record_id)`；`UNIQUE(vault_id, record_id, record_version)`。
- `record_revisions` 另有 `UNIQUE(vault_id, change_revision, record_id)`；历史行只允许插入，不允许 UPDATE/DELETE（经授权的 GC 任务除外）；受控账号级联删除只允许在事务内通过局部 GUC `pnb.allow_record_history_delete=on` 放行 DELETE，UPDATE 始终拒绝。
- 一个逻辑写入或原子批次只分配一个 `vault_revision`，同批记录共享该 revision；outbox 每库每 revision 一条。**每个 revision 的记录数与字节数受批次硬上限约束**；迁移/导入激活超过上限时必须拆分为同一事务内的多个有界 revision（每库 revision 顺序递增）。
- `idempotency_keys` 使用 `UNIQUE(account_id, vault_id, key)`；一期至少保留 30 天，过期清理只释放快速重试记录，客户端晚于该期限必须先查询权威状态。
- `staged_records` 使用 `UNIQUE(operation_id, sequence)`，保存 `chunk_hash` 以支持幂等重传/接管核对，且 operation 必须处于有效维护 lease 内；`staged_record_ids(operation_id, record_id)` 主键索引避免上传分块时反复反序列化全部历史分块查重，`maintenance_operations.has_manifest` 记录初始 Manifest 是否已暂存；激活或 abort 时同时清理两张暂存表。
- `setup_operations` 通过 `setup_token_hash` 授权并短 TTL/一次性写消费；`staged_credentials` 使用 `UNIQUE(setup_operation_id, slot_type)`；`credential_rotations` 每个 `(vault_id, slot_type)` 同时至多一个 staged（新的 start 先把旧 staged 标记 aborted），active 行仅保存请求哈希与首次完成响应供幂等查询并清空暂存凭据材料；终态与过期 staged 行保留 24 小时后由周期清理删除，内存后端另设账号 64/全局 10,000 上限且 PostgreSQL 单账号上限 64（超限返回 `429 rate_limited`）；`oprf_recovery_tickets` 一次性消费且必须绑定 account/vault/session。
- `ws_tickets` 以 `token_hash`（32 字节 SHA-256）为主键，保存 `account_id`/`vault_id`/`session_id`/`created_at`/`expires_at`/`consumed_at`；触发器 `pnb_ws_tickets_consistent` 校验插入/更新的 `account_id` 同时匹配 `vault_id` 所属账号与 `session_id` 所属账号，外键 `ON DELETE CASCADE` 随账号、vault、会话删除清理；PostgreSQL 与内存后端均强制全局 10,000 张、每账号 64 张上限并周期清理过期行（内存后端在清理间隔内回收，PostgreSQL 每 60 秒清理）。`vault_state_events(id BIGSERIAL, vault_id, state, latest_revision, restore_epoch, published_at, created_at)` 与状态更新同事务写入，触发器/CHECK 约束限定 `state` 为 `provisioning/migrating/active/restoring`；`outbox` 与 `vault_state_events` 的已发布行（`published_at IS NOT NULL`）保留 24 小时后由周期清理按 `published_at` 部分索引分批（每张表每轮 10,000 行）删除，防止远程库无界增长；未发布行由派发任务消费（业务提交成功后唤醒立即派发，另有 2 秒低频兜底扫描）。
- 通知事件完整性与清理：每次 vault 当前状态或 `current_revision` 变化必须在同一事务写入对应 `vault_state_events`（状态转换）或 `outbox`（每个新 revision 一条，含 setup empty 初始 revision 1 以及 migration 激活拆分的每个 revision）；幂等重放、冲突/校验失败和回滚不得写入事件。`setup/finish` 创建 vault 时同时写入初始状态事件（`active` 或 `provisioning`）和 empty 模式的初始 outbox 行；`migration/start` 写入 `migrating`、`migration/activate` 写入各 revision 的 outbox 与 `active`、`migration/abort` 从 `migrating` 回退写入 `provisioning`。内存后端在成功修改后把对应 `NotificationEvent` 入队，仅在业务操作整体成功且解锁后广播；错误路径丢弃未发布事件，不能泄漏到后续请求。
- Manifest 使用保留的固定单例 `MANIFEST_RECORD_ID = [0u8; 16]`（16 字节全零），普通 Entry 不得使用该 ID；只能由 setup/finish 初始创建或 `ManifestUpdate` 修改，其他 `record_id` 不得声明为 Manifest。
- 所有查询先验证账号、会话、vault 归属和状态，再按记录 ID 查询；外键包含 `vault_id` 或等效复合约束。
- `pnb_schema_migrations(version, applied_at, checksum)` 记录已应用的内置迁移与 schema 校验和；启动时在单个事务内持有事务级 `pg_advisory_xact_lock` 检查并执行未应用迁移，schema 变更与版本/校验和记录同事务提交，失败整体回滚、异常断开自动释放锁，重试幂等；已应用版本校验和不匹配或缺失时拒绝启动（包括 `0001_init.sql` 新增的 `vault_state_events`/`ws_tickets`/通知清理索引变更）。预发布阶段（尚未发布 v1 schema）允许直接修改 `0001_init.sql`，已有开发库必须重建空库后再启动，不能手工忽略校验和不匹配；正式发布后已发布迁移文件不原地修改，新 schema 变更追加新版本。
- 数据库触发器兜底一致性：`key_slots` 的凭据必须属于同一 vault 账号、槽类型和凭据世代；`maintenance_operations.owner_session_id` 必须属于同一 account/vault；`staged_records.vault_id` 必须与 operation 的 vault 一致；`record_revisions` 禁止 UPDATE/DELETE（事务内受控级联删除守卫除外）。
- 硬上限具体值建议：单条明文 ≤ 192 KiB（密文 ≤ 256 KiB）；普通批次 ≤ 1,000 条且序列化请求体 ≤ 8 MiB；单个 revision ≤ 1,000 条且正文 ≤ 8 MiB；单页响应硬上限 ≥ 最大 revision 加响应包装余量（如 16 MiB，软目标 500 条/8 MiB；服务端配置校验要求 `max_page_bytes ≥ max_batch_body_bytes + 4096`）；迁移分块 ≤ 8 MiB；暂存总量和用户配额按部署配置。服务端不得把单页硬上限配置得小于单 revision 上限。

### 8.3 服务端状态迁移

| 当前状态 | 允许操作 | 结果 |
|---|---|---|
| 无记录且无墓碑 | `base_version=0` + `Entry/Upsert` | 创建版本 1 |
| 当前 Entry | `base_version=当前版本` + `Entry/Upsert` | 普通修改、回收或恢复，版本 +1 |
| 当前 Entry | `base_version=当前版本` + `Purge` | 写入 PurgeTombstone 和永久防复活标记 |
| PurgeTombstone 或存在永久墓碑 | 任何 Entry 写入，包括 `base_version=0` 或再次 `Purge` | 拒绝，禁止复活/重写终态 |
| 无 Manifest（setup/finish(empty) 或迁移激活专用） | 仅 setup/finish(empty) 或 migration/activate 内置初始 Manifest | 创建版本 1；普通客户端不可新建 |
| 当前 Manifest | 固定 ID + `ManifestUpdate` + 正确 base version | 清单版本 +1 |
| 非 active vault | 普通记录读取/写入 | `409 vault_not_active` 或 `423 maintenance_in_progress`，附 `Retry-After`；仅对应 setup/migration/restore 维护接口可用；vault 摘要与 key-slots 元数据读取可继续用于迁移/恢复解锁 |

服务端必须统一校验：路由与信封的 `vault_id`/`record_id` 一致、`record_version == base_version + 1`、`key_version == vaults.key_version`、记录类型/操作/枚举/nonce/密文长度合法、Manifest 单例正确、墓碑不可复活。`setup/finish` 只接受绑定 setup operation 的 staged 凭据、请求携带并经校验的两条密钥槽/初始 Manifest 和一次性 setup token；`migration/activate` 只接受对应 migration operation 的暂存分块与维护会话，二者不能绕过普通记录状态机直接写入任意条目。所有 Entry 单条/批次写入还必须携带 `base_manifest_version`；服务端校验其等于当前 Manifest 的 `record_version`（批次包含 `ManifestUpdate` 时该字段同时等于其 `base_version`），不匹配返回 `409 manifest_conflict`，防止并发分类/标签变更产生悬挂名称。

`operation` 在一期只使用 `Upsert`、`Purge`、`ManifestUpdate`。回收与恢复都是 `Entry/Upsert`，服务端不根据 operation 推断回收站状态；客户端在 AEAD 通过后校验密文内 `deleted` 与本次编辑意图一致。`PurgeTombstone` 是不可逆终态。


---

## 9. 写入、冲突与幂等协议

### 9.1 单条写入

```http
PUT /v1/vault/{vault_id}/records/{record_id}
Authorization: Bearer <access-token>
Idempotency-Key: <mutation-id>
Content-Type: application/json

{
  "base_manifest_version": 3,
  "base_version": 7,
  "record": {
    "schema_version": 1,
    "record_kind": "entry",
    "operation": "upsert",
    "mutation_id": "...",
    "key_version": 1,
    "record_version": 8,
    "nonce": "...",
    "ciphertext": "..."
  }
}
```

新记录使用 `base_version = 0`、`record_version = 1`。所有单条写入都携带 `base_manifest_version`（当前 Manifest 的 `record_version`），由服务端 CAS 校验。`mutation_id` 与 `Idempotency-Key` 相同；重试复用原始请求字节，不重新生成 nonce 或密文。

服务端在一个事务中：

1. 验证账号、会话、vault 归属/active 状态、维护状态和字段约束。
2. 锁定 vault 行，串行化 revision 分配。
3. 先检查幂等键；相同原始请求直接返回第一次响应，相同键不同请求哈希则拒绝。
4. 对首次请求先检查 `base_manifest_version == Manifest.record_version`（不匹配返回 `409 manifest_conflict`），再判永久墓碑（返回 `409 record_purged`），再检查 `key_version` 与记录 `base_version`（不匹配返回 `409 version_conflict`）。
5. 分配一个 `vault_revision`，同时写入当前 `records`、追加式 `record_revisions`、幂等结果和 outbox。
6. 提交成功后唤醒 outbox 派发任务广播通知（提交前或回滚不广播）；派发失败、崩溃或其它实例写入的事件由 2 秒低频兜底轮询从未发布 outbox 补发。

### 9.2 原子批次 DTO

```http
POST /v1/vault/{vault_id}/batches
Authorization: Bearer <access-token>
Idempotency-Key: <batch-mutation-id>

{
  "mutation_id": "batch-mutation-id",
  "base_manifest_version": 3,
  "changes": [
    {
      "record_id": "...",
      "base_version": 7,
      "record": { "record_version": 8, "mutation_id": "batch-mutation-id", "...": "完整加密信封" }
    }
  ]
}
```

- 批次的 `Idempotency-Key` 等于顶层 `mutation_id`，批次内所有记录共享该 mutation ID，以 `record_id` 区分 AAD。
- 批次同样携带 `base_manifest_version`；若包含 `ManifestUpdate`，其 `base_version` 必须与该字段相等，服务端在同一事务校验。
- 请求哈希为原始请求体的 SHA-256，不包含 `Authorization` 或其他 HTTP 头；服务端必须在 JSON 解析前对原始字节计算，重试使用完全相同的字节。`Idempotency-Key` 由 16 字节 mutation_id 编码（固定 32 位小写 hex 或 22 位 base64url，ASCII 长度 ≤ 64，拒绝其它字符）。
- 一期普通批次硬上限：1,000 条、序列化请求体 ≤ 8 MiB、单条密文 ≤ 256 KiB（明文 ≤ 192 KiB）；服务端配置必须同时给出记录数、字节数和单条密文上限，单个 revision 不得超过该上限。更大的导入/迁移使用 §14 的暂存操作并拆分为多个有界 revision，不能靠绕过上限拼出半批提交。
- 幂等记录只保存进入业务事务并产生终态结果的请求（2xx 以及 409/终态业务冲突）；JSON/鉴权/参数校验失败和未进入事务的 5xx 不写入。409 后客户端若形成新逻辑操作（重新编辑/保留副本）必须生成新的 mutation_id/Idempotency-Key；只有重试同一原始请求才复用原键与原字节。
- 所有 `base_version` 与 `base_manifest_version` 在同一事务检查，任一冲突整批不提交；一个批次只分配一个 revision。
- 成功响应包含 `mutation_id`、`vault_revision` 和每项 `{record_id, record_version}`；409 包含冲突记录 ID、当前版本和当前 revision。
- `GET /v1/vault/{vault_id}/records/{record_id}` 返回当前加密信封，供冲突后重新编辑；客户端也可选择完整增量同步。

### 9.3 冲突规则

- 不同条目并发修改可以都成功；同一条目只有一个基于旧版本的写入成功。
- 默认不静默覆盖、不按客户端时间做 LWW；提供“重新编辑最新版本”“保留为副本”“放弃本次修改”。
- 分类/标签变更与引用它们的条目写入通过 `base_manifest_version` 串行化；不匹配返回 `manifest_conflict`。分类重命名、批量收藏和批量移动使用原子批次；冲突后先重新读取再决定。
- 回收/恢复/彻底删除沿用同一版本线；任何旧版本编辑都不能覆盖较新的 purge。
- 服务端单条写入的判定顺序是：先 `base_manifest_version`（不匹配返回 409 `manifest_conflict`），再永久墓碑（返回 409 `record_purged`），最后记录 `base_version`（不匹配返回 409 `version_conflict`）。所以已 purge 且 Manifest 也已变化的记录会先收到 `manifest_conflict`。客户端把 `record_purged` 当作独立的终态冲突类（与 `version_conflict`/`manifest_conflict` 并列），读取当前记录得到的是墓碑负载，提示用户并放弃本次编辑，绝不重试同一内容。
- 冲突报告必须基于本次操作实际写入的记录：冲突响应若夹带其它 `record_id` 的明细，忽略之，只按自己的记录 ID 重新读取。否则草稿会被错误地 rebase 到另一条记录的版本上。读回若发现该记录已是永久墓碑（例如 409 之后、GET 之前被其它设备彻底删除），无论 409 是 `version_conflict` 还是 `record_purged`，统一归一为 `ConflictKind::Purged`（负载为 Tombstone），不得把墓碑版本写回草稿或暂存覆盖重试。
- 创建草稿（`base_version=0`）的 `base_version` 在任何冲突后都不 rebase：把 "创建" 变成 "覆盖同 ID 的现有记录" 是静默数据丢失。创建草稿遇记录版本冲突是终态（`CreateBlocked`），不会被覆盖重试；Manifest 冲突也只允许按服务器当前 Manifest 版本重新合并。

### 9.4 幂等与重试边界

- 幂等键至少保留 30 天，原始响应一起保存；相同键不同原始请求哈希必须报错。只对已进入事务的 2xx/终态 4xx（含 409）做幂等缓存；校验错误/鉴权失败/未进入事务的 5xx 不缓存。客户端在 409 后形成新逻辑操作时必须生成新的 mutation_id，不能复用旧键。
- 只有明确网络错误、408、429 和适当 5xx 自动重试，使用指数退避、随机抖动并尊重 `Retry-After`。
- 解密失败、认证失败、409 和参数错误不得盲目重试。
- 未持久化“待提交意图”时，只保证进程内及正常重试幂等，不宣称进程崩溃后的 exactly-once 自动续传；重启后先查询记录/游标再决定。
- 客户端写入原语：本地校验通过后才发起网络，错误快速返回。单条检查 `record.vault_id == vault_id`、`record.validate_envelope()`、`base_version + 1 == record_version`（checked_add 防溢出）、`ManifestUpdate` 的 `base_version == base_manifest_version`；批次检查 `changes` 非空且不超过 `MAX_BATCH_RECORDS`、顶层 `mutation_id == Idempotency-Key`、所有 change 共享该 `mutation_id`、`change.record_id == change.record.record_id` 且不重复、各记录信封与 `vault_id` 合法一致、`base_version + 1 == record_version`、`ManifestUpdate` 的 `base_version == request.base_manifest_version`；单条与批次精确序列化请求体均不超过 `MAX_BATCH_BODY_BYTES`（8 MiB，含边界），单条明文/密文限制由协议信封保证；请求序列化必须经有界零化写入器，超过上限立即中止并安全失败，不得先无界序列化再检查；批次构造在累计已封存密文字节超过 8 MiB 时提前拒绝（base64/json 封装只会更大）；本地错误文案不含密文、令牌或请求体。
- 写入请求体精确序列化一次为 `Zeroizing<Vec<u8>>`，`Idempotency-Key` 必须等于 `encode_id_hex(record.mutation_id)`（批次等于顶层 `mutation_id`）。`PreparedMutation` 保存 `vault_id`、`mutation_id`、幂等键与不可变请求体，不实现 `Clone`，`Debug` 只显示标识与字节数；同一调用内的自动重试与对同一对象的重复 `submit`（网络错误、超时、408、429、5xx 等失败后）始终复用完全相同的请求体字节与幂等键；内容变化或 409 冲突后的新逻辑必须新建 `PreparedMutation` 并由协议 CSPRNG 生成新的随机 `mutation_id`（随机失败安全返回）。
- 门面草稿级幂等缓存：`Draft`/`ManifestDraft` 记住上一次 `PreparedMutation` 及**封存时的负载与基准版本**。可重试失败后内容未变的草稿重试复用同一 mutation_id/幂等键（崩溃或丢响应后的重放语义）；负载或基准版本发生变化则丢弃缓存、重新构造并换新随机 mutation_id——用旧键重放旧字节会被 `idempotency_key_reused` 拒绝，或在服务端幂等缓存过期后静默写入旧内容。冲突、成功、不可重试失败都清空缓存。
- `PreparedMutation` 构造帮助覆盖 Entry 创建/更新（`base_version=0` 写入版本 1，`base_version>0` 写入 `base_version+1`，checked_add）、Purge（写最小墓碑）、Manifest 更新（固定 `MANIFEST_RECORD_ID`，`base_manifest_version == base_version == 旧 Manifest 版本`，新版本加 1）以及原子批次（共享一个随机批次 `mutation_id`，每个 change 用各自 `base_version` 计算下一版本，并执行批次上限、重复记录、Manifest 基准与字节数本地校验）。
- 写入结果映射：2xx（含服务端幂等重放）返回 `WriteOutcome::Applied(T)`；仅 HTTP 409 的稳定码 `version_conflict`/`manifest_conflict`/`record_purged` 返回 `WriteOutcome::Conflict(WriteConflict)`，含种类、合并 `conflict`/`conflicts` 并去重的 `Vec<ConflictDetail>` 与状态码/稳定码/安全消息/请求 ID，不含密文、令牌或原始响应体；其它 409（如 `idempotency_key_reused`）及其它 4xx/错误返回 `Err(ClientError::Api)` 或对应错误。409 与内容冲突绝不自动重试或覆盖内容；客户端通过 `GET /v1/vault/{vault_id}/records/{record_id}` 取得当前密文并用 `open_record` 校验解码后，基于当前版本构造新的 `PreparedMutation` 与新 `mutation_id` 重试；原子批次冲突整批不提交，同样重新读取当前密文后再决定。
- 写响应关联校验：2xx 写入响应在返回 `WriteOutcome::Applied` 前必须与请求精确关联。单条响应要求 `mutation_id == record.mutation_id`、`record_id == record.record_id`、`record_version == record.record_version`；批次响应要求 `mutation_id == request.mutation_id`，且 `results` 必须与 `changes` 按 `record_id` 一一对应（不依赖结果顺序：无缺失、无多余、无重复、无未知 `record_id`，每项 `record_version == 对应 change.record.record_version`）。错配属于非法响应，返回固定安全文案的 `ClientError::InvalidResponse`（不含密文、明文、令牌或原始响应体），不得视为成功、不得自动重试，且不改变 409 冲突或其它 4xx/5xx 语义。`RemoteClient::put_record`/`write_batch` 与 `PreparedMutation::submit` 的所有 2xx `Applied` 路径都必须经过该校验；`PreparedMutation` 构造时保存轻量期望元数据（`record_id`/`record_version` 列表，不保存明文/请求体、不新增 `Clone`、`Debug` 不输出 body），校验失败后仍可对同一对象再次 `submit`，复用完全相同的请求体字节与 `Idempotency-Key` 以支持幂等重放。


---

## 10. 全量同步、增量同步与实时通知

### 10.1 基于不可变历史的一致性全量快照

一期采用 **`record_revisions` 追加式完整密文历史**，不依赖跨 HTTP 请求持有数据库事务，也不使用只有当前行的伪快照。

全量同步开始：

1. 客户端先调用 `GET /v1/vault/{vault_id}` 取得 `state`、`current_revision`、`min_retained_revision` 和 `restore_epoch`；只有 `active` 状态可同步。
2. 客户端以该 `current_revision` 作为 `snapshot_revision=R` 请求 `GET /records/snapshot?snapshot_revision=R&after_record_id=...&limit=500`；服务端在 PostgreSQL `REPEATABLE READ READ ONLY` 事务（内存后端在同一临界区）中校验 vault 仍为 active、R 不早于 `min_retained_revision` 且 R 不超过当前 head，并返回固定的 R/`restore_epoch`/`min_retained_revision`；校验失败时返回 `snapshot_required` 让客户端重新读取。
3. 服务端对每个 `record_id` 选择 `change_revision <= R` 的最后一条历史，按 `record_id` 做 keyset 分页；后续并发写入只会追加 `> R` 的历史，不会改变本轮结果。
4. 每页都返回相同的 `snapshot_revision`、`restore_epoch` 和 `min_retained_revision`，客户端发现任一页不一致立即放弃整轮。
5. 客户端验证 ID、类型、版本和 AEAD，在新的内存 `SyncedVault` 上完整构建；全部成功后原子替换旧状态，并把游标设为 R。
6. 客户端在请求快照前校验摘要：只有 `active` 可同步；`vault_id`、`key_version` 必须与当前解锁会话/密钥一致，`current_revision >= min_retained_revision`，且 active 的 `current_revision > 0`。非 active 状态进入 `Inactive(VaultState)` 且不读取快照；`restoring` 且与同绑定检查点的 `restore_epoch` 不同或其它 active 摘要 epoch 变化进入 `RestoreRequired`。
7. 快照分页全部写入临时 `SyncedVault`：每页必须保持固定的 `snapshot_revision`/`restore_epoch`/`min_retained_revision`；记录在页内和跨页均按 `record_id` 严格递增；`has_more=true` 必须给出与末条相等的 `next_after_record_id`，`has_more=false` 不得携带 `next_after_record_id`；快照必须包含恰好一条固定 ID 的 Manifest，记录 ID 不得重复（条目与墓碑也不得同 ID），总数受 `MAX_SYNC_CHECKPOINT_RECORDS` 约束；任何页校验/AEAD/结构失败都丢弃临时文档，旧内存文档与已存检查点保持不变。
8. 服务端对无效快照参数返回的 `409 snapshot_required` 允许有界重试（重新读取摘要并重建快照，最多 3 次），超过上限按错误返回；不得在半成品上继续拼接。
9. 全量快照完成且全部记录校验通过后，先计算并原子写入新检查点，写入成功后才安装新 `SyncedVault`；检查点写失败时旧文档和旧检查点都不被替换。

**快照不变量：**快照中每条记录的状态恰好是其在 R 时的最后状态；`> R` 的信封不得混入，R 之后被修改的记录也不能从快照消失。
实现上从 `records` 取候选 record_id（Purge 墓碑仍保留在当前行，不会漏；R 之后新建的记录在历史查询中因没有 `change_revision <= R` 的行被跳过），再用 `record_revisions(vault_id, record_id, change_revision DESC)` 复合索引按记录点查 <=R 的最后一行，避免每页对全历史做 `DISTINCT ON` 全表扫描；delta 使用 `(vault_id, change_revision, record_id)` 索引。

### 10.2 精确增量游标

```json
{
  "restore_epoch": "...",
  "records": [],
  "next_cursor": 130,
  "latest_revision": 138,
  "has_more": true,
  "snapshot_required": false
}
```

规则：

- 服务端从 `record_revisions` 返回 `cursor < change_revision <= head_revision` 的完整历史，按 `(change_revision, record_id)` 排序；一期不在响应中折叠多个版本。PostgreSQL 实现将 vault 摘要、历史缺口检查与分页查询放在同一个 `REPEATABLE READ READ ONLY` 事务中以保证同页一致性。
- 页大小是软限制，同一 revision 的全部记录必须一起返回，且**每个 revision 的记录数/字节数不超过 §8.2 的硬上限**（正常批次与迁移/导入激活都必须遵守）；`next_cursor` 永远是本页最后一个**完整返回**的 revision。`latest_revision` 只表示服务端当前头部，不表示客户端已应用到该处。
- delta 单页至少完整返回 1 个 revision；当 `limit` 小于该 revision 的记录数时，服务端必须忽略软 limit 返回该完整 revision（仍不得超过 §8.2 单 revision 硬上限），不能返回空页 + `has_more=true` 造成客户端死循环。
- 客户端按顺序验证并应用每个完整 revision，只有状态更新成功后才推进游标；本地状态和游标原子更新。
- **响应不变量：应用完一页后的本地状态必须恰好对应 `next_cursor`，不得混入任何更高 revision 的记录。**
- `cursor < min_retained_revision`、历史缺口、restore epoch 变化或密钥世代不明时停止增量并执行相应恢复/全量流程。
- 客户端拒绝版本倒退、同版本不同密文、AAD 失败和不符合当前密钥环的记录，不得跳过错误后推进；并在内存中保留墓碑集合（record_id + 最后版本）直到锁定或下一次全量重建，拒收任何更低版本的重放。
- 增量响应先做结构校验：`next_cursor` 不得小于 `since` 或大于 `latest_revision`；`has_more` 必须等于 `next_cursor < latest_revision`；仅当 `has_more=false` 且无记录时允许不前进；游标前进必须返回记录，`change_revision` 必须从 `since+1` 连续覆盖到 `next_cursor`（不得有缺口或越界），同一 revision 内记录按 `record_id` 严格递增且不重复，末条 revision 必须等于 `next_cursor`。`restore_epoch` 与本地已加载文档/检查点不一致进入 `RestoreRequired`；`snapshot_required=true` 时若 `latest_revision < max(cursor, 检查点 applied_revision)` 按高水位回退进入 `RestoreRequired`，否则进入 `SnapshotRequired` 并由同步入口执行全量同步。
- 增量开始前必须验证已加载文档、`bound_generation` 与检查点的绑定（`origin`/`account_id`/`vault_id`）、`key_version`、凭据世代、`restore_epoch`、`applied_revision` 以及所有记录版本映射一致；不一致返回安全错误或进入对应恢复状态，不得带病推进。
- 每个增量页按 `(change_revision, record_id)` 顺序整体解码并校验：已存在 Manifest/Entry 的版本必须恰好 `+1`，新 Entry 必须从版本 1 开始，PurgeTombstone 只能删除已存在 Entry 且版本恰好 `+1`；与现有记录（含同页覆盖后的状态）同版本且密文完全相同的记录去重，同版本但密文不同、版本倒退、版本跳跃、墓碑后复活写入、非 Manifest 使用固定 Manifest ID、Manifest 冲突或重复均拒绝。只有整页所有记录通过校验后，才先按最终记录版本写入下一检查点（`applied_revision=next_cursor`），再原子应用整页覆盖层并推进游标；存储失败时本页不应用，之前已成功页面保持其已提交游标。AAD/解码失败同样不推进游标且不应用半页。
- 每库最高 revision、每记录最高版本（含固定 Manifest ID）、绑定信息、密钥/包裹世代与 `restore_epoch` 保存在本地防篡改检查点存储；全新设备仍无法仅凭 AEAD 识别恶意服务端整体回滚，但同绑定检查点可检出 epoch/世代/key version 回退与 revision 倒退。

### 10.3 历史保留与 GC

- 一期个人规模默认保留全部 `record_revisions` 和全部永久 `record_tombstones`，`min_retained_revision = 0`，避免过早引入压缩复杂度。
- 将来若启用 GC，必须先在每个记录的历史中保留一个 `<= min_retained_revision` 的基线版本，使任意允许游标的快照/增量仍能重建；永久防复活标记不得随密文历史清理。
- GC、设备确认和保留期只能共同缩短可用历史，不能改变“响应恰好对应 next_cursor”的不变量；不满足条件时只增加存储或要求全量同步，不能删除必要基线。

### 10.4 WebSocket

通知 DTO 只包含以下两种严格 JSON 形态（二进制 16 字节字段使用带填充的标准 RFC 4648 Base64，`deny_unknown_fields` 拒绝任何额外字段/未知类型/未知 `state` 值）：

```json
{"type":"vault_changed","vault_id":"<base64-16>","latest_revision":42,"restore_epoch":"<base64-16>"}
{"type":"vault_state_changed","vault_id":"<base64-16>","state":"provisioning|migrating|active|restoring","latest_revision":42,"restore_epoch":"<base64-16>"}
```

- 通知不含条目明文、密文、mutation ID、token 或账号标识；`vault_changed` 对应每个实际提交的新 revision（包括 setup empty 初始 revision 1 和迁移激活拆分的每个 revision），`vault_state_changed` 对应实际 vault 状态变化（setup 初始 `active`/`provisioning`、`migration/start` → `migrating`、`migration/activate` → `active`、`migration/abort` 从 `migrating` → `provisioning`）。幂等重放、失败写入、冲突和事务回滚不得产生通知；提交前不得发送。
- 通知只是提示，客户端仍通过 HTTPS `GET /v1/vault/{vault_id}`、快照和增量拉取并验证，按 mutation ID、记录 ID 与版本去重；服务端通知可重复、乱序或丢失，自己的推送可能先于 HTTP 响应。客户端先取得快照游标再连接；断线用原游标补偿，重复通知忽略，票据过期重新获取新票据；保留 30–60 秒低速轮询兜底，网络超时、服务重启和通知丢失均为正常可恢复场景。`restore_epoch` 变更或状态非 `active` 时按 §10.1–§10.2 重新同步/拒绝读取。
- PostgreSQL 派发机制：业务事务在同一事务中写入 vault 当前状态、revision 历史、幂等结果、`outbox`（每库每 revision 一条）以及状态转换的 `vault_state_events`；提交后才可能被派发：同一进程内所有成功写入 outbox/状态事件的事务仅在事务提交成功后唤醒 publisher（错误、回滚与提交前绝不唤醒、不广播）。publisher 通过 `tokio::select!` 等待提交后唤醒通知或低频兜底间隔（`OUTBOX_PUBLISH_FALLBACK_INTERVAL_MS = 2000` 毫秒）触发；每次触发后循环执行一条集合 SQL（对 `outbox` 与 `vault_state_events` 各用 `WHERE published_at IS NULL` 的部分索引 + `ORDER BY` + `LIMIT 256` 的 `FOR UPDATE ... SKIP LOCKED` CTE，紧接 `UPDATE ... SET published_at = $now ... FROM claimed ... RETURNING` 并连接 `vaults` 取 `account_id`；`outbox` 行本身无 `restore_epoch` 列，`vault_changed` 使用当前 `vaults.restore_epoch`，而 `vault_state_events` 的 `RETURNING` 与广播使用事件行自身的 `e.restore_epoch`，后续灾备恢复修改 `vaults.restore_epoch` 不会把旧未发布状态事件改写成新 epoch），单次语句原子 claim/标记并要求提交成功后才向本进程 `NotificationHub` 广播；单批上限各 256 条、排序确定（outbox 按 `(vault_id, revision)`，状态事件按 `id`）。集合 SQL 返回本轮广播事件数量；publisher 在唤醒后连续分批 drain 直到某批返回 0 条事件，批次间让出调度并在单轮连续 16 批后重新进入 `select!` 自动续排，避免单批 256 条导致剩余事件等待兜底。低频兜底轮询用于进程崩溃/重启后的补发、多实例写入、直接数据库写入及唤醒遗漏或派发失败后的恢复，空闲时每 2 秒仅扫描一次（启动后先执行一次）；为 best-effort 提示语义，提交后广播前崩溃仍可能丢失提示（客户端依赖 HTTPS 快照/增量与轮询兜底）。**单实例边界**：当前 WebSocket 实时通知仅支持单实例本地广播——`NotificationHub`、连接表、广播通道与最近撤销会话 tombstone 都只在单进程内存中。多实例部署下，PostgreSQL outbox 的 `SKIP LOCKED` 会把事件标记为已发布，但只广播到 claim 到该事件的实例，连接在其它实例上的 WS 客户端可能错过通知（也收不到其它实例触发的撤销主动断开），只能依赖客户端 30–60 秒低速轮询与 HTTPS 快照/增量兜底；多实例 WebSocket 需要未来引入 PostgreSQL `LISTEN/NOTIFY` 或外部 Pub/Sub（或按实例广播/多监听），当前不实现；若无本地订阅者则直接丢弃。publisher 任务在 `shutdown`/`close`/Drop 时随后台任务一起中止（被 abort，不等待已关闭资源）。派发错误连续发生时 `notification_publish_failed` 日志最多每 5 秒记录一次错误码并在成功后恢复。内存后端不维护持久 outbox 派发队列，而是在业务操作成功后把事件放入待发布队列，成功解锁后同步广播（错误路径丢弃未发布事件）。
- 内存与 PostgreSQL 均须覆盖同一组状态路径：`setup/finish` 写初始状态事件（`active`/`provisioning`，empty 模式另有初始 revision 1 的 `vault_changed`）；记录单条/批量写每个成功 revision 产生 `vault_changed`；`migration/start`、`migration/activate`、`migration/abort` 在成功点产生对应 `vault_state_changed` 与 revision 通知；`delete_account` 只允许 `provisioning` 账号，事务/临界区级联清理账号、vault、`outbox`、`vault_state_events`、`ws_tickets` 及相关会话/维护/暂存记录，不产生通知。
- 连接与队列约束：每个本地 hub 全局最多 `10,000` 条已订阅连接、每账号最多 `64` 条、每 vault 最多 `64` 条（超限返回 `429 rate_limited`，`Retry-After: 5`）；每 vault 广播通道容量 `64` 条通知，慢消费者发生 lag 时由传输层关闭连接（不无限缓冲、不阻塞派发）；心跳间隔 `30` 秒（`WS_PING_INTERVAL_SECONDS`）、空闲超时 `90` 秒（`WS_IDLE_TIMEOUT_SECONDS`）、写超时 `10` 秒（`WS_WRITE_TIMEOUT_SECONDS`）；仅客户端 `Pong` 帧刷新 `last_seen`，`Ping` 由底层 WebSocket 自动排队回复 `Pong` 但不刷新 `last_seen`（不能靠 Ping 续命），`Close` 断开；连接 guard 在断开/出错时归还计数并清理空通道。WebSocket 升级时通过 Axum `WebSocketUpgrade::max_message_size`/`max_frame_size` 设置入站上限 `WS_MAX_MESSAGE_BYTES = 4096`（4 KiB）与 `WS_MAX_FRAME_BYTES = 4096`（4 KiB）（常量定义于 `server/src/notify.rs`）；服务端只向客户端发送文本通知帧，客户端入站 `Text`/`Binary` 数据帧不参与业务：收到任意合法数据帧立即以 Close `1008`、reason `unexpected_data_frame`（`WS_CLOSE_REASON_UNEXPECTED_DATA_FRAME`）主动断开并释放订阅计数，不刷新空闲计时；超限帧/消息由底层 WebSocket 报错并关闭连接（断开后释放订阅计数）。
- 会话绑定与主动关闭：每个 hub 订阅记录 `session_id`，撤销/轮换/删账号提交成功后由 `close_sessions`/`close_account` 精确关闭受影响连接（不误关其它设备或新登录会话），发送 `1008` Close 帧，reason 为稳定机器码 `session_revoked`（logout、delete_device、refresh 族重放、delete_account）或 `credential_generation_changed`（master/recovery 轮换）；master 轮换关闭账号下全部会话，recovery 轮换只关闭 recovery slot 会话并保留 master 会话及其 WS。被撤销会话的 `ws_tickets` 在同一撤销事务/临界区删除；失败、冲突与回滚不关闭连接。hub 对最近撤销的 `session_id` 保留有界 tombstone（默认 300 秒、最多 `10,000` 条，清理过期并按最旧淘汰），订阅前命中则拒绝，覆盖票据已消费但尚未订阅的竞态；新建会话使用新 `session_id` 不受影响。
- 握手顺序与 429 票据语义：升级路径先消费票据（会话/epoch/凭据/密钥槽校验并原子写入 `consumed_at`）再在 hub 申请连接槽；若因连接上限返回 `429 rate_limited`，票据已经消费且不能重放，客户端退避后必须重新申请 `ws-ticket`；申请失败发生在 `on_upgrade` 之前，不建立连接、不增加订阅计数、不留半连接；不得为省票据改成先占槽后消费或分两阶段消费。PostgreSQL 消费票据按“读票据元数据 → 锁 session `FOR SHARE` → 原子更新 ticket”顺序，撤销按“锁/更新 session → 删除 ticket”顺序，统一 `session -> ticket` 锁序避免死锁。
- `POST /v1/vault/{vault_id}/ws-ticket` 与 `GET /v1/vault/{vault_id}/ws` 的请求/响应、票据生命周期与错误码见 §7.3、§12 与 §12.1；握手成功返回 `101 Switching Protocols`，其余错误统一为 JSON 错误响应（`400 invalid_input` 包括握手带任何 query（含裸 `?`）、非法升级请求与未知请求字段；`401 ws_ticket_invalid`/`unauthorized`/`session_revoked`/`credential_generation_changed`；`404 vault_not_found`；`429 rate_limited` 带 `Retry-After`）。握手 `http_request` 访问日志不把票据当 access token 查询会话，也不记录 `account_id`/`vault_id`/`device_id`；`ws_ticket_issue` 成功日志记录 `request_vault_id` 与会话派生字段（`account_id`/`vault_id`/`device_id`）用于审计，任何日志都不得包含票据/令牌原文或密码/恢复码。
- 清理：PostgreSQL 清理任务每 60 秒执行：删除 `ws_tickets.expires_at <= now`（被撤销会话的票据已在撤销事务中即时删除，清理任务只处理过期或历史残留）；删除 `outbox`/`vault_state_events` 中已发布且 `published_at <= now - 24h` 的行，每张表每轮最多删除 `10,000` 行（按 `published_at` 部分索引排序分批），清理失败记录 `cleanup_failed`（错误码）；内存后端按清理间隔删除过期 `ws_tickets` 并裁剪 in-memory outbox 历史。未发布事件由 publisher 消费；长时间派发故障或关闭自己连接期间的提示允许丢失并由 HTTPS 兜底。


---

## 11. 客户端改造设计

### 11.1 保持 UI 门面，替换数据实现

```text
Win32 UI
   │
   ▼
VaultService / RemoteVaultService 门面
   ├── 密钥环：KEK / DEK / key_version / password_generation
   ├── 内存 Document：列表、详情、搜索、排序
   ├── RecordCodec：Entry <-> EncryptedRecord
   ├── RemoteRepository：认证、读写、分页、CAS
   └── SyncEngine：状态机、通知、重连、冲突、后台任务
```

仓库现有 Win32 层约 94 处 `vault.*` 同步调用（其中 `src/win/main_ui.rs` 66 处），全部假设同步返回 `Result<T>`；**不能在同步调用里 `block_on` 网络（会卡死 Win32 UI 线程）**。保留 `VaultService` 门面名称可以用来承载只读查询，但所有写操作必须改为“构造变更/草稿 → 后台任务提交 → 自定义 `PostMessage` 回调结果 → 成功后才更新权威内存”的异步状态机；内部也不能再把每次修改转换成整库 `save()`，每个修改 API 必须产生明确的记录级变更集。不能在同步 UI 调用点外面包一层假同步，UI 层交互、编辑草稿保护、冲突/迁移/撤销提示都必须一起改造，这是客户端主要工作量。

### 11.2 后台任务与 UI 通信

- 网络、TLS、WebSocket 和 Argon2id 不得阻塞 Win32 UI 线程。
- 后台同步任务通过有界 channel 接收命令。
- 回传 UI 只发送记录 ID、版本和状态，不在跨线程消息中无约束复制秘密。
- UI 更新通过现有自定义 `PostMessage` 模式派发到主窗口线程。
- 锁定、退出和对话框销毁必须取消或忽略过期的后台结果，防止旧结果重新填充已锁定界面。
- 所有任务携带会话代次；退出登录、凭据轮换、restore epoch 变化或二期 DEK 轮换后，旧代次结果一律丢弃。

Windows 接入的固定绑定：

- 后台线程名为 `pnb-online`，持有 Tokio current_thread 运行时；`RemoteVaultService` 在该线程内构建并驱动全部异步调用，UI 线程只做 `try_send`/`try_recv`，不得 `block_on`。
- 命令经 `tokio::sync::mpsc::channel(16)` 下发，事件经 `std::sync::mpsc::sync_channel(256)` 回传（阻塞 send 作背压，关键事件不丢）；每次投递结果后用 `PostMessage(hwnd, WM_APP + 32, 0, 0)`（`WM_ONLINE_NOTIFY`）唤醒主窗口，UI 必须在每条通知里清空队列。
- 打开、同步、接受恢复各自作为独立 Tokio 任务运行；`Logout` 也作为独立任务（网络部分带超时，不阻塞命令循环）。`Lock`/`Shutdown` 在命令循环内同步处理，先于排队命令生效；UI 侧的锁定另有一层 fail-closed 同步路径（见下条）。每条事件携带会话代次，UI 只接受 `generation == 当前代次` 的结果（不再给 `Locked`/`LoggedOut` 开特例，避免队列里残留的旧代次锁定事件清掉新会话镜像）。
- 跨线程事件只含状态、记录 ID、版本与安全错误分类；命令中的主密码/恢复码用零化字节缓冲单次传递，不做复制，事件永不携带秘密。
- 关闭（窗口销毁/`Drop`）停实时驱动并以 `Manual` 锁定（保留快速解锁缓存与高水位检查点）；真正的登出只有显式 `Logout` 命令，由 `SessionManager` 无条件清缓存。
- 本地受保护存储（DPAPI `CurrentUser`，不同用途使用独立 entropy）：会话缓存与同步检查点放在数据目录下的 `cache\` 子目录，即 `%LOCALAPPDATA%\PasswordNotebook\cache\online-session.bin`（≤4 KiB 会话缓存）与 `cache\online-sync.bin`（≤4 MiB 同步检查点）；各账号的本机记录放在数据根目录的 `<账号>.pnb`（§11.4）。全部原子替换，不写明文密码/令牌。

### 11.3 客户端状态机

```text
SignedOut -> Authenticating -> Locked -> Unlocking -> FullSync -> Ready
Ready / Reconnecting / SnapshotRequired / RestoreRequired / Inactive / Error
  -> Locked / FullSync / Reconnecting
```

同步引擎状态为 `Locked`、`FullSync`、`Ready`、`Reconnecting`、`SnapshotRequired`、`RestoreRequired`、`Inactive(VaultState)` 与 `Error`；对外只暴露只读状态与安全错误，网络失败与检查点失败都不得伪装成成功。

建议行为：

- 首次启动、锁定后解锁和进程重启后均执行全量同步；一期没有可用于解锁后增量补偿的持久 Document 缓存。
- 只有保持解锁状态的短暂断网重连，才能沿用当前内存状态和旧游标做增量补偿。
- 已解锁后短暂断网可保留当前内存数据的只读视图，暂停编辑，不伪装成最新状态。
- 写入失败保留独立编辑草稿和未保存提示，由用户显式重试；不得先显示成功再后台慢慢同步。
- 网络失败不得自动改写本地 `.pkk` 作为隐形降级，也不能同时维护本地/远程双写。
- 普通 token 过期先刷新；明确撤销或刷新失败立即清空 DEK 并锁定。Hello/DPAPI 解锁也必须在线验证会话。
- 自动锁定会清除内存秘密，未成功写入的修改存在丢失风险，必须在 UI 持续提示；持久离线 outbox 不属于一期。
- 没有内存文档或绑定代次不匹配时只能全量同步；有同代次文档且状态为 `Ready`/`Reconnecting` 时走增量，遇到 `SnapshotRequired` 由 `sync_once` 切回全量；`RestoreRequired` 拒绝普通同步和通知驱动，只有显式 `accept_restore_snapshot` 才清除旧文档与旧检查点并重建。
- 网络/存储/协议错误分别保留安全错误分类：可重试失败可进入 `Reconnecting` 并保留当前文档只读视图，非致命非重试失败进入 `Error`；`RestoreRequired` 与 `Inactive` 保留原文档与检查点不变。锁定、会话致命错误或会话代次变化立即丢弃内存文档并清空绑定，检查点按会话/存储规则保留或显式清除；不持久保存明文文档缓存。
- 检查点存储读写失败、损坏编码或清除失败按安全错误返回，不得提前推进内存游标或替换文档；显式接受恢复时清除检查点失败保持 `RestoreRequired`、原文档与已存检查点不变，清除成功后全量同步失败保持空文档与对应可重试/失败状态，重试成功前不安装部分快照。


### 11.4 本地设置与敏感材料

| 设置 | 一期位置与同步语义 |
|---|---|
| `bin_retention_days` | 加密 Manifest 中共享；由已解锁客户端按密文内删除时间执行，服务端不自动判期 |
| `quick_unlock_enabled` / `require_windows_hello` | 设备本地安全策略；存入 DPAPI 保护/带认证的本地安全配置，不能只放明文 JSON |
| `idle_lock_minutes` / `clipboard_clear_seconds` | 设备本地安全策略；同上 |
| `logging_enabled` | 设备本地；在线版与单机版是两个独立产品，日志和开关都不共享：在线版固定写 `%LOCALAPPDATA%\PasswordNotebook\pnb.log`（与 `<账号>.pnb` 同处数据根目录），启动引导只读 `HKCU\Software\PasswordNotebookOnline\LoggingEnabled` 且缺键/非法值默认开启，在线版没有本地设置界面，解锁后也不读取 `.pkk` 里的 `logging_enabled`；单机版保持与库文件同目录写 `pnb.log` 和 `HKCU\Software\PasswordNotebook` 引导 |
| `column_widths` / `favorites_only` / 当前筛选 | 设备本地显示偏好 |
| Access/Refresh Token、DEK 免密材料 | DPAPI 或等效系统安全存储，不写明文配置 |

- 模型层拆分为 `SharedSettings { bin_retention_days }`（进入加密 Manifest）与 `LocalSettings`（其余字段本地）；同步修改设置模型逐字段拷贝、在线设置界面与迁移映射，并补拆分回归测试。`client-server` 分支已移除单机版设置对话框，在线设置界面与迁移映射需另行实现。
- 在线版本地数据目录布局（`%LOCALAPPDATA%\PasswordNotebook`）收敛为「**一账号一文件 + 缓存子目录**」：
  - 根目录只放：每个账号一个 `<账号>.pnb`（文件名主干由 `sanitize_username_stem` 规范化：保留中文等 Unicode 字符、替换 Windows 禁用字符、避开 Windows 保留设备名——按第一个 `.` 之前的段判定 `CON`/`PRN`/`AUX`/`NUL`/`COM1..9`/`LPT1..9`（忽略大小写、去段尾空格），故 `CON.txt`、`COM1.foo` 同样加 `_` 前缀变为 `_CON.txt.pnb`；并限长 48 UTF-8 字节；首选 `<主干>.pnb`，仅当该路径确实不存在（或本就属于本账号）时新建于此，已被另一个 `(origin, username)` 有效记录占用时落到带 8 位哈希后缀的备用 `<主干>-<hash>.pnb`（备用路径也必须确实不存在才新建），同名不同服务器/大小写折叠冲突不会互相覆盖）、运行日志 `pnb.log`、以及 `cache\` 子目录（本机遗留的单机版 `quickunlock.dat` 若已存在则保留不动，在线版从不读写它）。
  - 账号下拉历史**不再单独存明文历史 JSON**，而是直接扫描根目录 `*.pnb` 生成：读取并解开 DPAPI 后按绑定 `(origin, username)` 校验、按 `last_used_ms` 最近使用优先排序（平局按 origin/username 稳定字典序），按 `(origin, username)` 去重后取最多 12 条。**用户删除某个 `<账号>.pnb` 就等于删除该账号的全部本地记录**（下拉历史、默认预填、记住密码、自动登录、内嵌 vault-key 与快速解锁缓存随之一起消失）。
  - `cache\` 子目录存放跨账号本机缓存：`online-session.bin`（DPAPI `SESSION_ENTROPY`，≤4 KiB 会话缓存）、`online-sync.bin`（DPAPI `SYNC_ENTROPY`，≤4 MiB 同步检查点）、`device-id.txt`（设备 ID）与 `server.txt`（**仅开发版**使用的全局默认服务器地址缓存，不存凭据，缺失/非法时静默回退；正式版从不读取、从不写入该文件，且首次清理会直接删除它）。
- `<账号>.pnb` 本身是 **DPAPI `CurrentUser` 加密认证的 JSON 容器**（独立 entropy `PasswordNotebook.OnlineAccount.v1`，与单机免密缓存及所有旧散文件 entropy 不同），解密后的模型为 `OnlineAccountRecord`（`src/online_settings.rs`，纯模型/编解码在 Linux 可单测，DPAPI 落盘在 `src/win/online/store.rs`）：包含 `version=1`、`origin`（规范化服务器来源，**只用于安全一致性校验，绝不用于回填服务器地址框**）、`username`、`last_used_ms`、`auto_login`（自动登录开关）、`remembered_password`（「记住密码」登录密码，`Zeroizing<String>`）、`vault_key_sealed`（二级密码保护的 vault-key 密封字节）与 `quick_unlock`（`{vault_id, key_version, dek}` 快速解锁槽位，DEK 为 `Zeroizing<Vec<u8>>`）。**`.pnb` 与下拉条目 `OnlineAccountEntry` 均不再存 `server` 显示字段**，账号历史里只有账号名（以及用于校验的 `origin`）。约束与并发规则：
  - **账号与服务器地址解耦规则**：服务器地址是**全局连接设置**，不与账号绑定保存或回填——开发版全局只存一份于 `cache\server.txt`（登录页「服务器地址」框只显示/保存该全局设置），正式版来自编译期固化的 `PNB_OFFICIAL_SERVER_URL`。`origin` 只用于判定「这条 `.pnb` 是否属于当前全局服务器」：只有当 `.pnb` 内的 `origin` 与当前全局服务器地址的规范化 `origin`（小写主机、省略默认端口）逐字相等时，才采用该记录里的 `remembered_password`/`auto_login`/内嵌 vault-key/`quick_unlock`；`origin` 不一致时这些字段一律视为不适用（按无记住密码/无本机 key 处理）。登录页「预填上次账号」与「下拉选中账号」**只写账号框、密码框与勾选框，绝不修改服务器地址框**。
  - 二级密码不存明文：内嵌 vault-key 沿用 `online_vault_key::seal`/`open_bytes` 格式（Argon2id 参数带上下界校验 + AES-256-GCM，AAD 绑定 `origin`/`username`/`vault_id`/`key_version`，密封载荷 ≤4096 字节），随外层 `.pnb` 再做一层 DPAPI 保护；quick-unlock 的 DEK 直接放在外层 DPAPI 认证的 `quick_unlock` 槽位内，与 quick-unlock 同安全边界。
  - 所有 `.pnb` 的「读—改—原子写」都在进程内全局互斥锁内完成，且每次只更新目标字段（`record_login`/`forget_password`/`set_account_auto_login`/`store_vault_key`/`store_quick_unlock` 等字段级闭包），主线程更新记住密码/自动登录与后台 tokio 线程写入 vault-key/快速解锁不会互相覆盖其它字段（有 4 线程并发更新不丢字段、不生成重复文件的测试钉住）。`forget_password` 等清理接口只改已有文件字段，绝不新建空账号文件；`clear_all_auto_login` 逐个可读 `.pnb` 独立清 `auto_login`（单文件写失败不中断其余账号，最后返回首个 `Err` 供记 WARN；不可读文件按 fail-closed 不写）。**读失败绝不当作「文件不存在」（fail-closed）**：内部 `read_account_file` 返回 `Result<Option<Record>, StoreError>`，`Ok(None)` 严格只代表系统报 `NotFound`（文件确实不存在）；文件被占用/权限/I/O 错误返回 `Err(Io)`，DPAPI 解密失败返回 `Err(Crypto)`，超长或 JSON/字段校验失败返回 `Err(Corrupt)`。`find_account_file` 在首选不可读但备用已有本账号有效记录时返回备用；若所有候选都没有本账号有效记录但至少一个候选读取 `Err`，直接返回 `Err` 给 `update_account_locked` 中止写盘——`record_login`/`store_vault_key`/`store_quick_unlock`/`forget_password`/`clear_quick_unlock`/`set_account_auto_login` 均不覆盖不可读原文件、也不另建备用路径造成记录分叉；新建路径时若首选被其它账号有效占用，只在备用确实不存在时才写备用，备用也被其它记录占用或不可读则报错绝不覆盖（只读下拉扫描 `list_accounts`/`auto_login_target` 才跳过读失败的 `.pnb`，它们从不回写扫描结果以外的文件）。有 Windows NTFS 独占句柄模拟 I/O 错误与垃圾字节损坏两类测试钉住原文件字节完全不变且不产生备用文件。
  - 文件读取先做元数据与 `take(limit+1)` 硬截断有界读取（解密前文件上限 48 KiB、解密后 JSON 明文上限 32 KiB），JSON 解析后 `validate_account_record` 校验 `version`/`origin`/`username`/`remembered_password`（非空且 ≤1024 字节）/`vault_key_sealed`（32 字节至上限）及 serde 字段结构类型，**不在这里判 `quick_unlock` 的值域**（避免槽位值损坏把整条记录连同密码/vault-key 丢掉；槽位值域 `valid_quick_unlock_slot` 单独检查 DEK 恰 32 字节、`key_version != 0`、`vault_id` 非全零，见快速解锁条目）。`load_vault_key` 的 `VaultKeyError::NotFound` 严格只用于 `.pnb` 确实不存在或记录可读但 `vault_key_sealed` 为 `None`；容器读取 `Err` 经 `vault_key_store_error` 映射为 `Io`/`Crypto`/`Corrupt`，其中 `vault_key_failure` 把 `VaultKeyError::Io` 也映射为 `VaultFailureKind::Other`（不是 `KeyFileMissing`），解锁失败停在普通二级密码解锁页（`setup=false`，文案「解锁密码库失败，请稍后重试。」），绝不误送重登设置流程。登录后本地 key 探测使用三态 `local_key_probe`（调用返回 `Result<Option<VaultKeyHeader>, StoreError>` 的 `peek_account_vault_key_header`）：`Ok(Some(匹配头))` 为 `LocalKeyProbe::Usable`，`Ok(None)`（确认无 `.pnb` 或无 `vault_key_sealed` 或内嵌头不可解析）与绑定/`key_version` 不匹配为 `Missing`，容器读取 `Err`（记 WARN）为 `Unreadable`。`AccountOpened` 时只有 `Missing` 才置 `vault_setup=true` 进 `VaultSetup`，`Unreadable` 留在普通解锁页且不自动弹 Hello（`auto_hello_pending` 只在 `Usable` 时置位）；设置/锁回/设置失败收口走 `resolve_probe_setup_resolution`：`Usable`→`SwitchToUnlock`（此时通常显示 `SetupSavedSyncFailed`「已保存到本机」，但若原失败为 `KeyVersionChanged`/`BindingMismatch` 则经 `switch_to_unlock_failure` 保留原始具体失败文案而非误报已保存，并置 `vault_failure_setup=false`），`Missing`→按导出密钥是否仍在决定 `KeepSetup`/`Unavailable`，`Unreadable`→导出密钥仍在时 `KeepSetup`（保留原失败文案如「无法保存本地密码库密钥文件，请检查磁盘空间和权限后重试。」供重试，绝不把写失败误报成已保存），导出密钥已耗尽则 `Unavailable`（防死循环）。`OnlineAccountRecord` 与 `QuickUnlockSlot` 的 `Debug` 对密码与 DEK 脱敏，日志不写账号、服务器或明文载荷。
  - **不迁移旧格式、直接清空重来**：进程首次调用 `default_data_dir()` 时通过 `Once` 一次性清理旧在线散文件（根目录的 `online-remembered.bin`、`client-settings.json`、旧根目录 `online-session.bin`/`online-sync.bin`/`device-id.txt`/`server.txt`，以及 `online-vault-key-*.bin` / `online-quickunlock-*.dat`），删除后按新格式重建；正式版额外删除遗留的 `cache\server.txt` 且运行期永不重建它；清理明确跳过 `quickunlock.dat`、`pnb.log`、`*.pnb` 与 `cache\` 其它内容。
  - 「自动登录」全客户端最多一个目标：`set_account_auto_login(..., true)` 在互斥锁内清掉其它所有 `.pnb` 的 `auto_login` 后再置目标为 `true`；登出/超时/自动恢复失败走 `clear_all_auto_login` 清所有 `.pnb` 的 `auto_login`（不删文件）。本地安全策略校验失败或缺失时仍回退更保守默认值，不能通过改文件绕过 Windows Hello/二级密码解锁要求。
- DPAPI `CurrentUser` 只防其它 Windows 账户与离线篡改，不防同一账户下的恶意进程；缓存同时保存 DEK 与 refresh token 时按同一威胁边界说明，见 §5.2。
- 默认不在本地保存明文条目数据库或持久密文缓存；高水位、revision/记录版本映射、绑定信息、凭据/密钥世代与 `restore_epoch` 以严格二进制同步检查点保存到受保护存储（生产实现须认证加密并原子替换，如 DPAPI 或等效系统保护），不包含 DEK、令牌、条目明文、密文或负载。
- 搜索、排序和列表展示使用解密后的内存数据。
- 迁移时只有共享策略进入 Manifest；首台设备可显式选择带入本地显示/安全偏好，其它设备使用自己的默认值。
- **在线客户端运行日志（与单机版分家）**：
  - 位置固定为 `%LOCALAPPDATA%\PasswordNotebook\pnb.log`（与 `<账号>.pnb` 同处根目录，`cache\` 子目录放会话/检查点缓存）；不会写单机版 exe/文档目录的 `pnb.log`，也不会读写单机版 `data.pkk`/`quickunlock.dat`。
  - 开关为 `HKCU\Software\PasswordNotebookOnline\LoggingEnabled`（与单机版 `HKCU\Software\PasswordNotebook` 分开）。默认开启：只有显式 DWORD 0 才关闭，缺键、类型错误、读取失败都按开启；`diag::boot()` 在单实例检查前恢复该值。在线版当前没有本地设置界面，解锁后**不得**用 `.pkk` 中的 `logging_enabled` 覆盖在线开关。
  - 普通事件是单行键值，panic/SEH 崩溃记录包含多行栈信息。普通事件与稳态轮转的硬上限为 100 KiB，超限按整行丢弃最旧记录，不生成 `.old`/`.1`；轮转被占用时退回追加，下一次写入再尝试修剪（5 秒退避），写入失败静默忽略。`crash_bytes` 的异常过滤器路径不做轮转，满 100 KiB 时截断/丢弃新的崩溃记录，避免在崩溃路径上做重型 I/O。`write_atomic_create_new_bytes` 的预期“目标已存在”不单独记 ERROR，只有并发恢复回读也失败时由调用方记固定分类。
  - 覆盖范围：启动/退出与崩溃（版本、产品数据/日志路径、panic 位置与栈、未处理异常码/访问地址；原始 panic payload 不保证脱敏）、桥生命周期（strict-https/dev-loopback 模式、启动/停止/分离，**不记录服务器地址**）、记忆账号/记住密码/自动登录（仅布尔开关与缓存是否存在，不写账号）、登录/注册/恢复码重置的开始与结果/超时（含桥建立失败）、账号认证与二级密码库解锁/新建设置/Windows Hello 可用性与失败、同步/实时通知/服务状态变化（状态只在分类变化时记录，统一 `event=status_changed generation=… status=…`，含 `generation=0`；实时拉取到新修订号记 `event=mirrored_revision`）、CAS 写入开始/重试/成功/冲突/失败/刷新失败（UI 序号统一 `write_op=`）、恢复快照要求与接受、锁定（`session::lock()`/`lock_vault()` 在状态变化时按锁后代次记 `event=status_changed`；按钮/空闲/锁屏/会话结束路径另记 `online_lock reason=manual|idle|screen_lock|session_ended`；`OnlineCommand::Lock` 路径记录 `online_lock_requested reason=…`）/登出/退出、本地 DPAPI/`.pnb`（vault-key/快速解锁/记住密码/自动登录）/`cache\server.txt`/会话缓存写入失败与底层原子写失败（仅固定类别 `kind=` 与固定 `context=` token，不写路径或原始错误文本；`cache\server.txt` 与 `.pnb` 读失败、缺失或损坏按缺失/默认值静默回退，`DpapiSecretStore`/`DpapiSyncStateStore` 缓存读失败与 client-core best-effort 缓存写/清失败不逐条记日志）。
  - 事件名、状态名与写入操作名使用固定 ASCII token（见 `src/online_sync.rs` 与 `OnlineWrite::log_label`），不直接打印带结构细节的 `ServiceStatus`；`WriteApplied`/`WriteFailed`/`WriteConflict` 的 UI 序号字段为 `write_op=`。
  - 业务日志与错误上报严禁包含主密码、登录密码、恢复码、OPAQUE 消息、DEK、access/refresh/WS 票据、条目明文、完整密文、用户名/账号、服务器地址（含 origin）、原始错误响应体或请求载荷；原始 panic payload 由进程运行时提供，不作同等脱敏承诺。日志写入失败不得影响主程序。


### 11.5 搜索与大数据量

一期继续全量拉取并在客户端解密搜索，因此 `search.rs` 可复用，服务端也无法提供明文搜索。这与当前个人密码本规模相符，但会带来：

- 新设备首次同步需要下载全部记录。
- 解锁后内存中仍有完整明文 `Document`。
- 达到数万至十万条时，启动流量、解密时间和内存占用需要重新设定上限。

将来若需要离线能力或更大规模，再设计本地加密索引和持久缓存，不在一期预先实现。

### 11.6 Win32 接入分层（实现顺序与只读/写入边界）

在线模式接入拆成两层，避免一次改动同时触碰状态机与写入路径：

1. **骨架层（只读）**：
   - 在线版与本地版产品隔离（Win32 保留）：根包 feature `online-client` 默认启用（见 §13.2）。在线构建启动时固定进入在线登录页（`setup_state` 不检查 `vault_exists()`），不读取、不创建、不自动解锁本地 `data.pkk`，也不探测本地 Windows Hello 免密缓存；登录页采用 QQ 风格内联表单（可编辑账号历史下拉、登录密码、显示密码、记住密码、自动登录、服务器地址、登录/创建在线账号/使用恢复码重置），本地密码解锁、本地 Windows Hello、忘记密码、创建新密码本和本地路径展示均隐藏，命令层同时拦截这些入口。账号认证后进入二级密码库解锁/新设备设置页，之后主界面保留在线条目/回收站/搜索/排序/分类标签新增等在线能力。`client-server` 分支不再以本地-only 形态作为受支持产品，已直接移除单机版设置、导入/导出与分类标签管理对话框及对应按钮与命令；在线设置与在线导入导出待后续实现，分类/标签新增仍可通过页签与标签列表右键菜单完成，分类/标签重命名、删除与批量移动仍按在线写边界拦截。主界面在线模式提供「登出」（保留账号历史/记住密码、清自动登录），「锁定」只锁密码库并保留账号会话回到二级解锁页。在线版的窗口类 `PasswordNotebookOnlineMainWindow`、单实例互斥量 `PasswordNotebook.Online.SingleInstance.v1`、在线数据目录 `%LOCALAPPDATA%\PasswordNotebook`（配置、受保护缓存、同步检查点与 `pnb.log` 统一在此；`LOCALAPPDATA` 缺失或纯空白时在线文件日志停用而不回退单机目录；`--selftest` 在在线版下 scratch 与报告只写 `%TEMP%`（另探测一次在线数据目录可写性），不探测/不写入单机数据目录）、窗口位置与日志引导注册表键 `HKCU\Software\PasswordNotebookOnline`、窗口标题（`PasswordNotebook 在线版`）均与本地版分开，可与本地 `pnb.exe` 并行运行；`--selftest` 在线分支在主窗口完成 `WM_CREATE`/显示后才采样，验证启动页只出现在线入口，超时未观测到窗口或控件未就绪一律计 FAIL（fail-closed）。账号历史下拉按填充时快照映射条目（列表项文本由 `display_label()` 生成，**就是纯用户名、不带服务器后缀**；账号编辑框因此始终只显示纯用户名——无论预填、选中后系统回写列表项文本，还是布局 `MoveWindow` 触发 `WM_SIZE` 由 comctl32 同步内部列表文本，写进账号框的都是纯用户名，服务器地址只出现在下方独立的服务器框里，不会再出现「账号里拼着服务器地址」或「删掉账号尾巴连带清掉服务器框」）。由 `CBN_DROPDOWN`/`CBN_CLOSEUP` 自维护下拉展开标志（Windows 11 收起态方向键也会先发 `CBN_SELENDOK` 且 `CB_GETDROPPEDSTATE` 为假，不能靠它区分确认来源）：下拉展开期间浏览不改动服务器/密码/勾选，展开态 `CBN_SELENDOK` 按快照回填当前全局服务器下同 `origin` 账号的记住密码/自动登录并移焦点到密码框（**不动服务器框**）；下拉收起态方向键改选（`CBN_SELCHANGE`）同样只回填密码与勾选（**不动服务器框**）且不移焦点；`CBN_SELENDCANCEL` 忽略不清字段不移焦点；`CBN_EDITCHANGE` 在用户真实手输（非程序化回填，且文本已偏离当前选中项的纯用户名 `display_label()`）时**保留服务器框不动，只清空密码框并取消「记住密码」「自动登录」勾选**（避免手输新名字沿用旧密码误提交），程序化回填由 `online_account_programmatic` 与作用域守卫 `OnlineAccountWriteGuard` 屏蔽；提交时 `resolve_login_username` 只做去首尾空白兜底；下拉收起时在账号框或其内部编辑控件按回车执行登录，展开时回车交系统确认选择。**开发版（`dev-loopback-http`）与正式版（无 `dev-loopback-http`）服务器可见性严格区分**：开发版显示全局「服务器地址」输入框与标签（文本来自 `cache\server.txt` 或用户当前手输）；正式版在登录页把服务器标签与服务器输入框完全隐藏、禁用（`online_server` 创建时即置 `visible=false`/`enabled=false`，且 `apply_mode` 在 `online_editable` 启用循环之后才再次 `set_visible(false)`+`enable(false)`，布局 `WM_SIZE` 后仍保持不可见且不可编辑——不会被 `online_editable` 循环重新启用），布局不为其预留垂直间距，正式版二级解锁页账号标签只显示「账号：用户名」、不拼 `@ 服务器` 地址，正式版登录失败提示也不包含「检查服务器地址」字样，普通用户在正式版任何正常界面都看不到服务器地址或 URL。
   - **服务器地址来源（按构建形态分流，唯一规则）**：① 开发版（`dev-loopback-http`）由登录页全局服务器框读取，用户点登录/注册/恢复码重置且桥成功建立后把该全局地址原子写入 `cache\server.txt`（不存进 `.pnb`）；② 正式版只取编译期环境变量 `PNB_OFFICIAL_SERVER_URL`（`option_env!`）固化进二进制的 `https://host[:port]` 端点（`build.rs` 声明 `rerun-if-env-changed=PNB_OFFICIAL_SERVER_URL` 与 `rerun-if-changed=src/official_server_url.rs`，并通过 `#[path = "src/official_server_url.rs"]` 直接复用纯 std 校验函数 `official_server_url::is_valid_official_server_url`，与运行时 `online_settings::official_server_url` 是**同一个函数**、无新增 build 依赖：严格 `https://`、≤256 字节、无空白/控制字符/反斜杠/`?`/`#`/`@`、路径为空或 `/`、端口非空时必须 1..=65535（拒绝 `:0`/`:99999`/`:65536`，空尾缀 `:` 与 WHATWG `url` 一致视为无端口）、主机为合法 ASCII 域名标签（拒绝 `xn--` 前缀 A 标签——纯 std 不解 punycode，避免 `https://xn--9` 这类非法 punycode 构建期放行、运行期却被 `idna` 拒绝；IDN 域名用普通 ASCII 域名替代）或严格 IPv4（`Ipv4Addr`）或方括号 IPv6（`Ipv6Addr`）；该放行集合对拍 `RemoteEndpoint::parse(url, false)` 保证「构建期放行 ⇒ 运行时接受」，Windows 单测含 30 条正反语料逐条断言二者判定完全一致），**绝不读取服务器输入框，也绝不读取 `server.txt` / `cache\server.txt`**。打包正式客户端用 `PNB_OFFICIAL_SERVER_URL=https://你的域名 bash ./build.sh`；若未设置该变量编译正式包（如 CI/clippy 构建），正式包正常产出但运行期登录、创建账号、恢复码重置在点击/弹窗前即中止并只显示通用提示「当前客户端未配置可用的服务端连接，请使用官方发布版本。」，不回退任何手填入口。正式版自动登录也只使用固化端点（且仅当某 `.pnb` 的 `auto_login=true` 且其 `origin` 与固化端点 `origin` 一致才触发），不读 `server.txt`。
   - 在线账号登录与两阶段认证（方案 C）：登录页提交 `start_login` 发送 `OnlineCommand::OpenAccount`（服务器取上述规则解析的地址，正式版只取固化端点），后台复用 `flows::login_account` 与 `SessionManager::authenticate_with_password(..., persist_cache)`，OPAQUE 成功后停在 `SessionStatus::VaultLocked`（只保留账号令牌、`VaultSummary` 与 export key，不安装 DEK/不装镜像），事件 `AccountOpened { vault_id, key_version }`/`AccountOpenFailed` 驱动 UI `OnlineStage::{Login, VaultLocked, VaultSetup}`。登录密码不参与二级解锁；账号登录密码仍是唯一 OPAQUE 主凭据，二级密码只保护内嵌在账号 `.pnb` `vault_key_sealed` 字段中的 DEK（密封字节格式见 `src/online_vault_key.rs` 的 `seal`/`open_bytes`：默认 Argon2id 参数并带 KDF 上下界校验、AES-256-GCM、AAD 绑定完整头部与盐/nonce，外层再由 `.pnb` 做 DPAPI 保护并原子替换，DEK 用 `Zeroizing` 且 Debug 脱敏）。确认本机无可用内嵌 key（`Ok(None)`：`.pnb` 不存在/无 `vault_key_sealed`/密封头损坏，或头部 `origin`/`username`/`vault_id`/`key_version` 不匹配）时进入 `VaultSetup`；而 `.pnb` 容器读取失败（`Err`，如被外部程序临时锁定）时按「未知而非缺失」处理，留在普通二级密码解锁页不强送 `VaultSetup`：用第一阶段保留的 export key 经 `derive_pending_vault_keys` 派生 `VaultKeys`，先把二级密码密封的 vault-key 写进该账号 `.pnb` 再 `install_pending_vault_keys` 安装并首次全量同步，成功后才发 `Opened`；若首次同步失败自动锁回 `VaultLocked`，UI 按本机 key 是否可用与 export key 是否仍存在收口：key 已写出则切回二级解锁页并提示直接用刚设密码解锁，key 缺失且 export key 不可用则标为不可用页（只允许登出重新登录），key 缺失但 export key 仍在才保留设置页重试。自动登录恢复的会话缺少本机内嵌 vault-key 且无 export key 时显示不可用页，只允许登出重新登录或恢复码重置。`start_vault_unlock_password`/`start_vault_cached`/`start_vault_setup` 命令与 `VaultUnlockFailed { kind, setup }` 事件、固定中文分类文案集中在 `online_sync.rs`；所有后台 vault 操作核对命令起始代次，锁定/超时后不会安装镜像、写快速解锁缓存或发出可被 UI 接受的迟到 `Opened`。
   - 本机快速解锁与自动登录：密码解锁/设置成功后把 DEK 写进该账号 `.pnb` 的 `quick_unlock` 槽位（外层 DPAPI `ACCOUNT_ENTROPY` 保护，槽位绑定 `vault_id`/`key_version`），仅在 Windows Hello 可用且当前账号 `.pnb` 中存在匹配 `(origin, username, vault_id, key_version)` 的快速解锁槽位时显示 Hello 按钮；Hello 验证通过后发 `UnlockVaultCached`，由后台读取并校验槽位后 `unlock_vault_with_dek`，`load_quick_unlock` 先用 `valid_quick_unlock_slot` 判槽位值域：DEK 长度非 32、`key_version=0` 或 `vault_id` 全零等损坏槽位会在**同一把 `ACCOUNT_STORE_LOCK` 锁内**完成「读最新记录→校验→只把该账号 `quick_unlock` 字段清为 `None` 原子落盘」（不影响 `remembered_password`、`vault_key_sealed`、`auto_login` 与下拉历史等其它字段；无放锁重进窗口，不会清掉并发新写的健康槽位），随后返回 `Ok(None)`（后台直接发 `QuickUnlockUnavailable` 提示改输二级密码）；若 `load_quick_unlock` 返回 `Err`（容器读取 I/O/DPAPI/JSON 失败或清理写回失败），后台只记 WARN 并发 `QuickUnlockUnavailable`，**绝不再二次调用 `clear_quick_unlock`**（瞬时 I/O 抖动不能抹掉健康槽位，过期代次任务也不落盘清槽）；槽位值域有效但 `vault_id`/`key_version` 不匹配当前请求时原样保留槽位只返回 `Ok(None)`。`quick_unlock_exists` 也叠加 `valid_quick_unlock_slot` 防损坏槽位点亮 Hello 按钮；`store_quick_unlock` 拒绝写入 `key_version=0` 或全零 `vault_id`（`Err(Corrupt)`）。登录页账号历史来自根目录 `*.pnb` 扫描（`online_settings.rs` 纯模型 + `store.rs` DPAPI 读写，按 `last_used_ms` 最近优先去重后最多 12 条，损坏记录跳过）；「记住密码」在账号认证成功后写入该账号 `.pnb` 的 `remembered_password` 字段（按 `origin+username` 绑定），未勾选（非自动恢复）或重置成功后清除该字段；「自动登录」开关只在密码库成功解锁后持久化到对应 `.pnb` 的 `auto_login` 字段（账号认证成功时先把该账号 `auto_login` 置 false 且 `remember_password` 按勾选更新，待密码库解锁成功后再写入本次勾选状态并互斥清掉其它账号的 `auto_login`）。启动时自动登录读取 `.pnb` 中带 `auto_login=true` 的目标与 `cache\online-session.bin` 缓存，经 `restore_account_from_cache` 只恢复账号会话并停在 `VaultLocked`（缓存缺失/失效则清自动登录并提示重新登录）；若本机内嵌 vault-key 可用、Windows Hello 可用且快速解锁槽位存在，则自动弹出一次 Hello 验证，否则停在二级解锁页等待密码。登出 `session::logout()` 发送 `Logout`、清会话缓存与所有 `.pnb` 的 `auto_login`，但保留账号 `.pnb`（下拉历史、记住密码、内嵌 vault-key 与快速解锁槽位），并回到登录页预填最近使用的账号与记住的密码；锁定按钮、空闲与锁屏在已认证账号下走 `session::lock_vault()` 保留账号会话回二级解锁页，未认证/登出/取消恢复/超时走 `session::lock()` 完全锁回。
   - 恢复码重置：登录页与二级解锁页的「使用恢复码重置…」打开 `dlg_online_recovery.rs`（开发版含服务器行；**正式版隐藏并禁用服务器标签与输入框（隐藏输入框同时 `enabled=false`）**，窗口逻辑高由 640 缩为 582、其余行整体上移且隐藏控件文本为空，内部直接用固化服务器地址；另有用户名、恢复码、新登录密码与确认、新密码库解锁密码与确认；恢复码与密码框均默认遮蔽、拦复制、禁用输入法，显示复选框统一切换）；校验服务器地址、用户名与两次新密码后，`start_recovery_reset` 规范化恢复码并发送 `ResetAccountWithRecovery { ..., cancel }`。`client-core/src/recovery_reset.rs::reset_account_password_with_recovery` 用恢复码完成 OPAQUE 登录、重认证并轮换 master 槽，返回不变的 DEK 与新世代元数据；后台用新二级密码重写该账号 `.pnb` 的内嵌 `vault_key_sealed` 并无条件清除该账号旧 `quick_unlock` 字段。成功/失败事件 `RecoveryResetDone`/`RecoveryResetFailed { kind, account_password_changed }` 驱动登录页提示；若登录密码已改变则同步清除记住密码与自动登录并记录账号历史，失败文案固定且明确区分「仅重置失败」与「登录密码已重置但解锁密码保存失败」。恢复任务使用独立 watch 取消令牌：UI 60 秒超时、锁屏、空闲、手动锁定、登出、切换桥或关闭桥都会取消任务并清 pending 凭据（Drop 零化）；取消后不发事件、不再写 `.pnb` 的内嵌 vault-key（若在 `.pnb` 写入期间被取消，字段可能已落盘但不会发出成功事件），且不会跳过旧快速解锁槽位清理或因取消产生迟到日志；超时锁回并保守清除该账号记住密码/自动登录，提示结果未知需用原或新登录密码尝试。
   - `AppState` 增加 `online: Option<OnlineBridge>`；桥绑定服务端地址（`OnlineBridge::endpoint`），地址变化时先关旧桥再新建，绝不把凭据发给旧服务器。开发版服务器地址输入缓存暂存 `%LOCALAPPDATA%\PasswordNotebook\cache\server.txt`（不存凭据）；正式版不存任何服务器地址文件；账号历史（来自 `.pnb` 扫描）、自动登录开关、记住的密码、内嵌 vault-key 与快速解锁槽位统一按 §11.4 保存在各账号 `<账号>.pnb` 中。
   - 在线注册闭环：登录页「登录」旁提供「创建在线账号…」（`dlg_online_register.rs`，两个按钮并排并适配 320 逻辑宽最小面板；在线操作进行中禁用/拦截，同时互斥本地密码/Windows Hello/找回/新建入口）。开发版对话框收集服务器地址、用户名与两次登录密码；正式版对话框**完全隐藏「服务器地址」行**（窗口逻辑高由 520 缩为 456，其余控件整体上移不留空档，隐藏控件文本为空），内部直接使用编译期固化服务器地址，用户看不到也改不了。提交后校验 `https://` 前缀（开发版含回环放行）、用户名去空白后 1–64 字节且无空白/控制字符、登录密码与确认一致；两个密码框默认遮蔽、拦复制并禁用输入法。提交后调用 `pnb_client_core::register_new_account`：客户端本地生成 `vault_id`、随机 DEK 与空 Manifest（`ManifestPayload::new(vec![], vec![], SharedSettings::default())` 序列化后以 `ManifestUpdate` 封为 v1 Manifest），复用 `begin_setup`/`StagedSetup::finish(Empty)` 创建 master/recovery 两套 OPAQUE 凭据与密钥槽。`setup/finish` 响应丢失时必须经 `GET /v1/setup/{id}` 对账：已提交且 summary 校验通过才算成功；可重试的未提交错误最多尝试 3 次（首次 + 最多 2 次重试）；明确的 4xx/已中止结果尝试 `abort` 并判为未创建；状态查询失败或完成摘要不匹配等无法确认的情形判为 `Unknown`（不 abort、不报告成功），UI 固定提示「注册结果未能确认，账号可能已创建；请用该用户名和主密码尝试在线登录」，禁止盲目重试注册。
   - 注册恢复码在客户端本地生成（20 字节随机、Base32 分组显示；OPAQUE 使用规范化 32 字符值），**仅在 `setup/finish` 成功确认后**由 `dlg_recovery::show_code(..., true)` 一次性展示：「完成」按钮需先勾选「我已妥善保存恢复码」，未勾选直接关闭/按 ESC 会二次警告确认放弃；`show_code` 返回是否已确认保存。未确认放弃时账号保持已创建，但不自动登录，并在登录页提示改用刚设置的用户名和主密码登录（在线版暂未提供重生成恢复码入口）；仅在确认保存后弹窗结束才转入在线登录第一阶段（`start_login`/`OpenAccount`，成功后进入 `VaultSetup` 强制设置本机二级密码），因此自动登录失败/超时不会丢失恢复码。自动登录失败/超时使用「账号已创建，但自动登录失败/超时；请用刚才的用户名和主密码登录」专属文案；注册超时（独立 50ms × 3600 约 180 秒，不能复用 30 秒登录超时）调用 `session::lock()` 取消在途任务并提示「无法确认账号是否已创建；请检查网络后用该用户名和主密码尝试登录」，不自动重试。恢复码重置提交 OPAQUE 前也按 `recovery::normalize` 规范化为同一 32 字符形式（分组连字符/小写输入同样匹配恢复凭据）；主密码不做转换。
   - 开发版回环 HTTP（仅本地联调）：根包编译期 feature `dev-loopback-http` 默认关闭；启用时在线桥设置 `TransportConfig.allow_loopback_http=true`，登录页、注册与恢复码重置对话框及 `cache\server.txt` 读取统一经 `RemoteEndpoint::parse` 校验，除 `https://` 外只额外接受精确回环 `http://127.0.0.1[:port]`/`http://[::1][:port]`/`http://localhost[:port]`（WebSocket 派生为同源 `ws://`），其它 `http://` 仍拒绝。默认/正式构建不启用该 feature，保持严格 HTTPS（只信 WebPKI 根）；该路径仅用于 WSL 本机 PG+server 联调，不验证 TLS/WSS。`build.sh` 默认构建正式版 `pnb-online.exe`（无 `dev-loopback-http`：严格 HTTPS + 服务器信息完全隐藏 + `PNB_OFFICIAL_SERVER_URL` 编译期固化端点）；`bash ./build.sh --dev-loopback` 额外产出开发版 `pnb-online-dev.exe`（显示并手填全局服务器框、允许回环 HTTP），并随后重建正式版 `pnb-online.exe`。
   - 注册命令/事件：`OnlineCommand::Register { registration_id, start_generation, username, master_password, recovery_code, cancel }`（手写 Debug 对两个凭据字段输出 `<redacted>`）；`OnlineEvent::Registered { registration_id, generation }` 与 `OnlineEvent::RegistrationFailed { registration_id, generation, kind, account_may_exist }` 只更新注册 UI，不安装/清除在线镜像、不刷新在线状态栏。后台 `run_registration` 与 `watch` 取消信号竞速，完成时再次核对会话代次、未解锁与未取消才发事件；`Lock`/`Logout`/`shutdown`/`session::lock()`/`clear_login_state()`/切换桥都取消注册令牌并清除 UI 侧 pending 凭据（Drop 零化）与提示队列。`OnlineUiState` 增加 `registration_in_progress`/`registration_pending`/`post_registration_login`；恢复码弹窗用 `REGISTRATION_PROMPT_OPEN` 防重入，锁屏/空闲/手动锁定先取消注册、清 pending 与弹窗状态；恢复码展示后仍复核同一注册 id、`Mode::Unlock` 且本地未解锁，才取走用户名/密码启动自动登录。固定错误文案（含账号可能已创建的优先提示、超时与自动登录失败文案）放在可移植的 `src/online_sync.rs`，Linux 测试覆盖。
   - `main_window` 在 `WM_ONLINE_NOTIFY` 里循环 `try_recv` 直到空，丢弃 `generation` 不匹配的旧事件。登录态用显式字段跟踪，**不得用 `!active` 反推失败**（复用同地址旧桥重登会被误判）：
     - `login_in_progress`：UI 50ms 轮询进行中；UI 侧 30 秒超时后归零。
     - `login_pending`：后台 Open 命令已发出、尚未收到终态；**跨 UI 超时存活**，锁屏/空闲的锁判据必须同时包含它和 `backend_unlocked()`，不能只看 `vault.is_unlocked()`。
     - UI 30 秒超时即调 `session::lock()` 取消在途后台登录并递增代次；不允许超时后迟到的成功自动进入主界面。
     - 状态指示映射 `ServiceStatus` → 状态栏文案（规则在 `src/online_sync.rs`，Linux 可测）。
   - 锁定期间（含登录在途被锁屏/空闲/手动锁定）用 `auto_unlock_blocked` 阻止后台成功结果自动装回界面：`session::lock()` 无条件锁定后台并递增代次，`start_login`/`start_auto_login`/`accept_restore` 才解除；锁定期间迟到的 `Opened` 只锁后台、不装镜像。
   - 本地/在线解锁互斥：`login_busy()`（登录、注册、密码库解锁/设置、恢复码重置任一进行中或后台在途）期间禁用并拦截本地密码解锁、Windows Hello、静默免密、找回与新建；`install_mirror` 不得覆盖已解锁的本地库；`clear_online_mirror` 仅在在线镜像态生效（否则迟到的在线失败事件会清掉本地已解锁文档与 DEK）；本地库已解锁时收到在线成功事件只锁后台会话（`lock_online_backend_only`），不动本地会话。
   - 恢复确认框不得在 50ms 定时器/WM_ONLINE_NOTIFY 泵里重入堆叠（`ui::confirm` 是裸 MessageBoxW，不登记 `MODAL_DEPTH`）：用 `RESTORE_PROMPT_OPEN` 防重入；取消恢复必须显式 `session::lock()` 并提示「在线会话已锁定」。
   - 列表/回收站/详情/搜索/排序从 `RemoteVaultService::with_document()` 的 `SyncedVault` 映射为只读 `Entry` 视图（复用 `search.rs`）。骨架阶段本层是只读基线；开启写入层后条目新建/编辑/删除（移入回收站）/收藏/恢复/彻底删除与分类/标签新增走后台草稿，分类/标签重命名与删除、批量移动及导出/导入仍拦截；本分支不保留单机版设置保存逻辑。
   - 实时驱动把远端改动拉进引擎但不 `PostMessage`：UI 用 1s 定时器比对门面修订号（`session::poll_realtime`），变化即重装镜像；`RestoreRequired` 时弹确认框并经 `AcceptRestore` 继续。会话撤销/登出/锁定（含 `StatusChanged(Locked|SignedOut)`）立即清镜像并退回解锁界面。
   - 锁屏、空闲、手动锁定在已认证账号下走 `session::lock_vault()`（同步停实时并保留账号会话回到 `VaultLocked`，fail-closed，不依赖可能失败的命令队列），未认证/登出/取消恢复/登录超时走 `session::lock()` 完全锁回并递增代次；窗口销毁走 `OnlineBridge::shutdown`。这些路径保留本机 DPAPI 快速解锁缓存，显式登出才清会话缓存；空闲/锁屏判据包含所有登录/注册/密码库解锁/恢复码重置的在途标记与 `backend_unlocked()`。
2. **写入层（草稿/冲突）**：
   - 所有写操作先构造 `Draft`/`ManifestDraft`，命令提交后事件回传 `Applied` 或 `ConflictReport`；内存文档只在成功后由引擎增量刷新，不得先乐观更新。
   - 在线写路径规则集中在可移植的 `online_write.rs`（Linux 可测）：`EntryIntent` 区分「新建 / 整条替换 / 收藏 / 移入回收站 / 恢复 / 彻底删除」——**只有彻底删除写终态墓碑**，回收站与恢复都是普通 `Entry/Upsert`（只改密文内的 `deleted`）；`should_stage_retry` 仅允许「非创建的记录版本冲突」暂存草稿，`conflict_advice`/`conflict_message` 把冲突映射为「覆盖重试（仅确有暂存草稿）/ 创建阻断 / 重新载入 Manifest / 墓碑终态 / 刷新后重做」及对应提示——收藏、回收站、恢复、彻底删除、批量与 Manifest 冲突绝不承诺覆盖；`merge_names` 把本地意图叠加到服务器最新分类/标签集合。
   - Win32 侧 `win/online/write.rs` 在 `pnb-online` 线程按值接管草稿：写入用 `tokio::sync::Mutex` 串行化（并发写都以旧 `base_version` 出发必然冲突，串行让后一个看到前一个提交换来的新文档）。`Write`/`RetryWrite` 命令携带提交时的 `start_generation`：出队时先比对会话代次，任务拿到串行锁后、构造草稿后及批量每一步之前都核对仍解锁且代次一致；锁定/登出同步清空暂存草稿并 abort 在途写任务，尚未出队的旧写命令直接丢弃。只有版本冲突且非创建时才把已 rebase 的草稿按 `op` 存入 `WriteState`（暂存时在同一把锁内再次核对草稿代次等于当前已解锁会话），事件用 `retry_staged` 明确告知 UI；用户选「覆盖」后用 `RetryWrite` 带同一草稿重试，放弃或发送失败立即同步丢弃该草稿。创建/墓碑/Manifest 冲突是终态，不暂存草稿。重试前用服务器当前负载回填 `created`/`deleted` 并刷新 `updated`，避免把其它设备刚移入回收站的条目复活。彻底删除通过 `purge_record_expected` 绑定起始代次，关闭代次竞争窗口。
   - `ConflictReport` 回传记录 ID、版本、标题与本次实际写入记录的当前负载（`ConflictPayload::{Entry, Manifest, Tombstone}`，`Debug` 脱敏且不打印条目标题）；门面只读一份记录、不做二次明文拷贝。读回为墓碑时种类统一归一为 `Purged`，不把墓碑版本写回草稿或暂存；UI 用它展示/合并，重试仍经 `save_draft`/`save_manifest_draft`（草稿已被 rebase）。
   - 写入结果以事件 `WriteApplied`/`WriteFailed`/`WriteConflict` 回传，事件代次统一使用命令的 `start_generation`（不回读完成时的新会话代次）；会话失效类错误（`SessionLocked`/`SessionChanged`/会话状态错）吞掉不伪造失败。写任务结束补发一条当前 `StatusChanged`。**写入冲突与提交后失败（本地参数校验失败与缺暂存草稿的纯本地失败除外）在回传前先直接调用门面 `sync_once` 向服务器同步最新文档**：成功则先发 `Synced` 事件（UI 重装镜像并刷新列表）并在冲突事件带 `refreshed=true`；失败则 `refreshed=false`，文案如实说明尚未取得服务器最新版本、不宣称列表已刷新，引擎通常处于 `Reconnecting` 使编辑入口保持只读，UI 再次请求 `SyncOnce` 等待恢复，避免用户立刻基于旧版本重做再撞同一冲突。UI 在事件泵后由 `handle_write_notices` 统一处理（成功重装镜像并刷新、失败弹错误、冲突按建议处理），用独立重入标志防 `MessageBoxW` 消息泵重入叠加；写入结果仅在当前在线镜像且未锁定时入队，锁定/重登/登出清空提示与暂存草稿。当前不允许弹框（锁屏/解锁页/已有模态）时保留队首，由 1s 刷新定时器与登录轮询稍后重试，不丢弃；覆盖确认框返回后再次核对允许弹框且仍是在线镜像，否则只丢弃暂存草稿静默返回。成功但引擎尚未回到 `Ready`（写后增量刷新失败）时状态栏提示「已保存，正在同步最新状态」；终态/无草稿冲突在已同步后再用单按钮提示；覆盖重试投递失败或后台找不到草稿时回传明确失败提示，不空等。
   - 门面写后刷新：写成功后的增量刷新失败不把已提交写入报成失败（`vault_revision` 回退服务端响应 revision，引擎状态进入 `Reconnecting`/`SnapshotRequired` 并在必要时补偿一次 `sync_once`）；写或刷新期间代次变化则返回 `SessionLocked`/`SessionChanged` 丢弃结果。`token_expired` 触发刷新时，即使刷新失败是 503/网络错（`SessionManager` 会锁定会话），也经代次校验归为 `SessionLocked`，不报告为可重试网络错误。
   - `Reconnecting` 期间编辑入口禁用（与 `ensure_editable` 一致）；`session::writable()` 仅在镜像已装好、`active` 且 `ServiceStatus::Ready` 时为真。未保存草稿在锁定/退出/切换条目前必须确认；详情弹窗的「编辑…」在在线模式走与列表编辑相同的 `Replace` 提交流程并关闭详情，由主窗口统一处理结果提示。
   - Manifest 写入（分类、标签、`bin_retention_days`）走 `begin_manifest`/`save_manifest_draft`，基准数据取自门面最新 Manifest。在线**新增分类/标签**只改共享 Manifest、不级联条目，可直接走在线写路径；空名、重名与标签 `;`/`|`/换行分隔符按本地同一套规则在提交前拒绝，集合无变化时不发无操作 Manifest 写入。**重命名/删除会级联改写多条条目**，在批量原子批次接入前整体拦截（`block_online_write`），不静默半改。
   - 条目级批量操作（收藏、移动、恢复、彻底删除）按记录串行提交，不构成协议层原子批次：中途某条冲突/失败即停止后续记录，界面按服务器真实状态刷新（已知边界）。
   - `purge_record` 冲突提示刷新后重试，不自动覆盖；`record_purged`（记录已被他端彻底删除）是终态，提示后放弃。
   - 创建草稿冲突后不得 rebase 成覆盖；冲突报告只读回本记录，UI 不采用响应里其它记录的版本。

---

## 12. API 边界建议

一期最小接口组：

```text
GET    /v1/protocol/params                     // 公开：套件/当前 oprf_key_id/KSF 参数上限/最低客户端版本
POST   /v1/auth/opaque/register/start          // 首次返回 setup_id 与一次性 setup token；同 setup 内按 slot_type 注册 master/recovery
POST   /v1/auth/opaque/register/finish         // 将 staged 凭据挂到 setup operation
GET    /v1/setup/{operation_id}                // 查询 setup 状态/幂等结果
POST   /v1/setup/{operation_id}/finish         // 单事务激活账号+vault+双凭据+双槽；mode=empty 含初始 Manifest，mode=migration 置 provisioning
POST   /v1/setup/{operation_id}/abort          // 放弃未完成的 provisioning setup
POST   /v1/auth/opaque/login/start
POST   /v1/auth/opaque/login/finish
POST   /v1/auth/reauth/start                   // 为当前账号重新发起 OPAQUE 认证，签发短时维护会话
POST   /v1/auth/reauth/finish
POST   /v1/auth/opaque/credentials/{slot_type}/rotate/start   // 返回 rotation_id 与 OPAQUE RegistrationResponse
POST   /v1/auth/opaque/credentials/{slot_type}/rotate/finish  // 提交 upload/slot/期望世代并原子激活
GET    /v1/auth/opaque/credentials/{slot_type}/rotate/{rotation_id} // active 后幂等返回首次 finish 响应
POST   /v1/auth/oprf-recovery/start             // 用新 OPRF key 发起紧急 OPAQUE 注册（需恢复票据+事故前会话）
POST   /v1/auth/oprf-recovery/finish           // 提交新凭据+重包同一 DEK 的密钥槽并原子替换
POST   /v1/auth/refresh
POST   /v1/auth/logout
GET    /v1/devices
DELETE /v1/devices/{id}

GET    /v1/vault                               // 当前账号唯一 vault 摘要（vault_id/state/current_revision/min_retained_revision/restore_epoch/key_version/password_generation）
GET    /v1/vault/{vault_id}                    // state/current_revision/min_retained_revision/restore_epoch/key_version/password_generation
GET    /v1/vault/{vault_id}/key-slots
DELETE /v1/account                             // 注销/清理账号（至少支持 provisioning 账号释放用户名；需维护会话与显式确认）

GET    /v1/vault/{vault_id}/records/snapshot?snapshot_revision=&after_record_id=&limit=
GET    /v1/vault/{vault_id}/records/delta?since=&limit=
GET    /v1/vault/{vault_id}/records/{record_id}
PUT    /v1/vault/{vault_id}/records/{record_id}
POST   /v1/vault/{vault_id}/batches

POST   /v1/vault/{vault_id}/migration/start
POST   /v1/vault/{vault_id}/migration/{operation_id}/heartbeat
GET    /v1/vault/{vault_id}/migration/{operation_id}
POST   /v1/vault/{vault_id}/migration/{operation_id}/takeover
PUT    /v1/vault/{vault_id}/migration/{operation_id}/chunks/{sequence}
POST   /v1/vault/{vault_id}/migration/{operation_id}/activate
POST   /v1/vault/{vault_id}/migration/{operation_id}/abort

POST   /v1/vault/{vault_id}/ws-ticket
GET    /v1/vault/{vault_id}/ws
```

约束：

- `setup/finish` 由 `register/start|finish` 发放的一次性 setup token 和 setup operation 授权，不要求既有账号的维护会话；请求体携带客户端生成的 `vault_id`、两条 `wrapped_dek`/槽元数据、`mode`，`mode=empty` 另带初始加密 Manifest（可无业务记录），`mode=migration` 只创建 provisioning vault 和已激活凭据/槽，不暴露可用空库。setup token 语义见 §7.1；公开 setup 不泄露用户名占用状态。
- `rotate/start|finish`、OPRF 正常轮换和迁移/导入维护接口都要求通过 `/v1/auth/reauth/start|finish` 近期 OPAQUE 重认证签发的维护会话（绑定账号、vault、用途和短有效期）；轮换的 `{slot_type}` 取 `master` 或 `recovery`，start 请求体 `{request}` 返回 `{rotation_id, message}`，finish 请求体 `{rotation_id, upload, slot, expected_credential_generation, expected_slot_generation, expected_key_version}` 返回 `{rotation_id, slot_type, vault, slot}`；轮换结果可通过 `GET .../rotate/{rotation_id}` 幂等查询。`oprf-recovery/start|finish` 仅限 OPRF 秘密丢失事故，要求事故前会话（`created_at < lost_at`）+ 可信已解锁设备持有的 DEK + 运维/管理员人工核发的一次性恢复票据（`oprf_recovery_tickets`），并经显式用户确认与审计；不能由新签发或普通 access token 单独调用。
- `rotate/finish` 的请求体同时包含新 OPAQUE registration、新 wrapped DEK、期望凭据/密钥槽/key version；服务端在单事务激活。**不存在通用 `PUT key-slots`**，普通 Bearer 会话和被窃 access token 不能直接写密钥槽。
- `snapshot` 必须指定固定 R 并按 record ID keyset 分页；`delta` 按完整 revision 分页，二者不共用含混的 `records?since` 语义；每个 revision 的大小受 §8.2 上限约束，迁移/导入激活按上限拆成多个 revision。
- 迁移/导入的 `heartbeat`、状态查询和 `takeover` 都需要维护会话；`takeover` 还要通过重新 OPAQUE 认证并返回缺失序号/已接收 `chunk_hash`。`GET /v1/setup/{operation_id}` 和 `GET /v1/vault/{vault_id}/migration/{operation_id}` 提供幂等续传/激活结果查询。
- `GET /v1/vault` 返回当前账号唯一 vault 的 `vault_id` 与摘要，用于登录/重启或 setup 响应丢失后取得 vault_id；`GET /v1/vault/{vault_id}` 返回 `state`、`current_revision`、`min_retained_revision`、`restore_epoch`、`key_version` 和 `password_generation`，供快照引导与状态检查。
- `DELETE /v1/account` 至少支持清理 `provisioning` 账号并释放 `username_normalized`，要求维护会话与显式确认，级联清理未激活数据与会话。
- `GET /v1/protocol/params` 只返回公开的协议/套件/当前 `oprf_key_id`/KSF 上限与最低客户端版本；客户端必须校验响应不低于本地基线，拒绝降级或未知值。
- 认证与刷新错误响应必须用稳定机器码区分 `token_expired`、`session_revoked`、`credential_generation_changed`；前者可刷新一次，后两者清空 DEK 并锁定（见 §7.3）。
- 保险库 API 只接受密文信封；认证 API 只接受选定 OPAQUE 套件消息，禁止密码明文、额外密码哈希或直接 KEK 旁路。
- `POST /v1/vault/{vault_id}/ws-ticket` 使用 `Authorization: Bearer <access-token>`，请求体可省略或为严格空对象 `{}`（`WsTicketRequest`，拒绝未知字段），最大 64 KiB；禁止 query 参数（只要出现 query 分隔符即返回 `400 invalid_input`，包括裸 `?`；拒绝发生在票据校验/消费前，不得消费票据）；成功响应为严格 JSON `{"ticket":"<opaque>","expires_at":<unix-seconds>}`。`GET /v1/vault/{vault_id}/ws` 为 WebSocket 升级端点，票据只能放在单一 `Authorization: Bearer <ticket>` 请求头（不得放 URL query），禁止 query 参数（含裸 `?`，且拒绝不消费票据）；握手失败返回稳定错误码（见 §7.3、§10.4）。
- 所有错误使用稳定机器码 + 可展示信息；非 active vault 返回 `vault_not_active` 或 `maintenance_in_progress` 和 `Retry-After`。
- 所有列表有固定上限；认证、授权、输入长度、Base64、历史信封和密文大小在进入数据库前校验。
- DTO 与数据库模型分离，协议、AAD、密钥槽和记录 schema 分别版本化，未知版本明确拒绝。
- 登录 start 的统一错误、伪凭据和日志策略不得泄露账号是否存在。

### 12.1 HTTP 传输与 DTO 约定

- URL 路径中的 16 字节 ID（`vault_id`、`record_id`、迁移 `operation_id` 等）使用严格 32 位小写 hex，拒绝含百分号编码的路径段；JSON 请求/响应中的二进制字段（ID、salt、nonce、ciphertext、chunk_hash、wrapped_dek 等）统一使用带填充的标准 RFC 4648 Base64，固定长度字段解码前先校验精确 Base64 字符长度；请求 DTO（含嵌套信封/密钥槽/参数结构）拒绝未知字段与未知枚举值。
- 普通 API 使用 `Authorization: Bearer <access-token>`；setup 续传、状态查询、finish 与 abort 使用 `Authorization: Bearer <setup-token>`；维护接口在访问令牌之外还必须通过 `X-Maintenance-Token: <maintenance-token>` 携带维护会话令牌。Authorization、维护令牌与 `Idempotency-Key` 请求头重复出现时按无效/缺失拒绝，三者含空格、制表符或控制字符时均拒绝；首次 `register/start`（无 `setup_id`）携带 Authorization 时拒绝而不是静默忽略；`register/finish` 先验证 setup token 再解析请求体。所有令牌均为高熵不透明字符串，不得进入 URL、日志或响应缓存。
- `POST /v1/auth/opaque/register/start` 首次匿名请求省略 `setup_id` 与 setup token；同一 setup 内后续 `master`/`recovery` 注册在请求体携带 `setup_id` 并在 Authorization 携带 setup token；`register/finish` 请求体包含 `setup_id/slot_type/upload`，同样以 setup token 授权。`setup/finish` 首次成功返回 vault 摘要（`mode=migration` 可返回仅用于该 vault 迁移的短时维护令牌）；服务端只存维护令牌哈希，重复 finish 只返回已完成的 vault 摘要，不重放维护令牌原文；`GET /v1/setup/{operation_id}` 在过期前可凭同一 setup token 查询状态。
- `Idempotency-Key` 必须等于请求体/信封中的 16 字节 `mutation_id`，支持 32 位小写 hex 或 22 位无填充 Base64url 两种规范编码（拒绝其它长度、字符或非规范尾比特）；幂等请求哈希是原始 HTTP 请求体字节的 SHA-256，不包含任何请求头。
- 枚举线上编码统一使用 snake_case（如 `entry`、`upsert`、`purge_tombstone`、`manifest_update`），嵌套信封/密钥槽/参数结构同样拒绝未知字段；未知枚举值返回参数错误。
- `DELETE /v1/account` 请求体为 `{"confirm": true}`（拒绝未知字段），要求 access token 与 `X-Maintenance-Token` 维护会话；仅允许删除 `provisioning` 账号，成功后释放用户名并清理账号/vault/凭据/会话/setup 与维护中间状态，非 provisioning 账号返回 `400 invalid_input`。`setup/finish` 遇到已占用 `vault_id` 返回 `409 vault_id_taken`。
- 所有错误响应统一为 JSON `{code, message, retry_after_seconds?, conflict?, conflicts?}`（包括 405/路径解析错误）；`conflict` 至少包含 `record_id/current_version/current_revision`（Manifest 冲突填实际 vault head revision）。`Io` 内部错误对外只返回稳定通用文案 `internal server error`，不泄露数据库约束或表结构；所有 HTTP 响应带 `Cache-Control: no-store` 与 `X-Content-Type-Options: nosniff`，需要重试的错误（`rate_limited`、`vault_not_active`、`maintenance_in_progress`）都带 `Retry-After`（包括重放的缓存冲突响应）。成功写入与 409 终态冲突响应都按幂等键缓存并原样重放；参数校验、鉴权和未进入事务的 5xx 不缓存。请求体按路由分层限制：认证/控制/setup 注册接口 64 KiB，`setup/finish` 512 KiB，记录/批次/迁移分块使用配置的批上限。
- 单条写入响应包含 `mutation_id/vault_revision/record_id/record_version`；批次响应包含 `mutation_id/vault_revision/results[{record_id, record_version}]`。批次内同一 revision 的写入共享 `vault_revision` 与 mutation ID。
- 快照响应包含 `snapshot_revision/restore_epoch/min_retained_revision/records/has_more/next_after_record_id?`；增量响应包含 `restore_epoch/records[{change_revision, record}]/next_cursor/latest_revision/has_more/snapshot_required`。快照参数越界返回 409 `snapshot_required`；增量对过旧或超前游标返回 `snapshot_required=true` 的空记录响应；`limit=0` 为参数错误，超过服务端页上限按上限截断，单个 revision 永不跨页拆分。
- 记录分页 query 仅允许固定参数名和严格类型值：`snapshot` 为 `snapshot_revision=<十进制 u64>`、可选 `after_record_id=<32 位小写 hex>`、`limit=<正整数>`；`delta` 为 `since=<十进制 u64>`、`limit=<正整数>`。重复/未知参数、空值、非十进制数字、非严格 hex 返回 `400 invalid_input`；`limit=0` 为参数错误；大于服务端页上限的正 `limit` 在服务端按 `max_page_limit` 截断，客户端本地拒绝 `limit=0`。通用请求路径仍拒绝 `?`/`#` 等查询与片段字符，不提供公开任意 query/raw URL API；令牌只放请求头，query 与日志不含令牌或秘密。
- 迁移分块请求体为 `{records: [EncryptedRecord...]}`，`chunk_hash` 为原始请求体字节的 SHA-256（服务端存储并在状态/接管响应中以 Base64 返回）；序号从 0 开始且激活时不得有缺口。重复上传同一序号按 `chunk_hash` 幂等，不同哈希返回 409 `chunk_hash_mismatch`。激活时初始 Manifest 固定写入 revision 1，其余记录按 §8.2 上限拆分为多个有界 revision；激活响应包含 vault 摘要与 `final_revision/revisions_written/records_written`，重复激活返回同一结果。
- 公开参数接口 `GET /v1/protocol/params` 返回现有 `ProtocolParams` 字段与 `min_client_version`；客户端拒绝低于本地基线或未知值。
- HTTP 访问日志事件为 `http_request`，至少包含 `request_id`、`method`、`path`（不含 query，超过 256 字符截断）、`status`、`latency_ms` 以及由 access token 解析出的 `account_id/vault_id/device_id`（若已认证）；响应头回传 `X-Request-Id`。429/404/405/413、百分号编码路径的 400、`/v1/auth/opaque/credentials/` 路径参数校验失败的 400、协议参数、refresh、OPAQUE 注册登录、setup 路由以及 WebSocket 升级路由（`/v1/vault/{vault_id}/ws`）不查询会话表，避免伪造 Bearer/握手票据触发额外数据库查询；`/ws` 的 101 访问日志不得包含账号/会话/vault/设备标识。`ws_ticket_issue` 日志按现有安全日志风格记录 `request_vault_id`、会话派生审计字段（`account_id`/`vault_id`/`device_id`）、`outcome` 与错误码（失败时按现有字段规则），绝不记录 ticket 原文、access/refresh token、密码、恢复码、OPAQUE 消息或密钥材料。
- `/ws-ticket` 路由使用 auth 请求体限制（64 KiB）和限流 class `ws_ticket`，`/ws` 使用限流 class `ws`；两者按客户端 IP 每 60 秒最多 60 次限流窗口（IPv6 聚合 `/64`，受限接口共用 `RateLimiter` 桶上限与清理策略）。仅严格匹配 `/v1/vault/{32 位小写 hex vault_id}/ws-ticket` 或 `/v1/vault/{32 位小写 hex vault_id}/ws`（恰好一段 32 位小写 hex，无额外斜杠或段）的路径应用对应限流 class 与访问日志跳过会话查询；其它相似路径按普通路由处理（`404`/`400`），不进入 ws 限流桶也不跳过会话查询。HTTP 层继续对所有响应（含 WS 握手错误）设置 `Cache-Control: no-store` 与 `X-Content-Type-Options: nosniff`，JSON 错误带稳定 `code` 与可选 `retry_after_seconds`/`Retry-After` 头。

### 12.2 客户端网络层与 WebSocket 约定

- 依赖与 TLS：`pnb-client-core` 正式依赖使用 `reqwest 0.12`（`default-features = false`，仅启用 `rustls-tls-webpki-roots`）、`tokio-tungstenite 0.29`（`default-features = false`，启用 `connect`、`handshake`、`rustls-tls-webpki-roots`）、`futures-util 0.3`（`default-features = false`，启用 `std`、`sink`，仅用于驱动 WebSocket `Stream`/`Sink`）以及最小 features 的 `tokio 1`（`rt`、`sync`、`time`、`macros`）。`rustls` 与根证书由上述 crate 的特性统一提供（Rustls 0.23 + ring + `webpki-roots`），不直接声明 `rustls`/根证书依赖，不引入 `native-tls`/OpenSSL，也不启用 `json`、`gzip`、`cookies`、`multipart`、HTTP/2 等非必要特性（精确版本/features 见 §13.2）。客户端核心不依赖 Win32，可同时在 Linux 与 Windows 目标构建。
- 端点强制 HTTPS：base URL 仅接受 `https://host[:port]`，拒绝 userinfo、query、fragment 以及非空且非 `/` 的 base path。默认不启用 HTTP；仅当显式配置 `allow_loopback_http`（默认 false，只用于本地测试/开发）时允许 `http://` 且主机必须精确为 `127.0.0.1`、`::1` 或 `localhost`，其它 `http://` 一律返回 `InsecureEndpoint`。WebSocket 端点由同一 base URL 派生为同主机的 `wss://`（回环测试下为 `ws://`），不额外接受 URL。
- 请求与响应：JSON 请求体先序列化一次为字节并在重试间原样复用；路径 ID 使用协议 `encode_id_hex`，`slot_type` 路径固定映射为 `master`/`recovery`；通用传输路径必须以 `/` 开头且只含可见 ASCII，拒绝空白、控制字符、`#`、`?`、反斜杠、`://` 与 `..`，不得通过通用传输路径把令牌或秘密放入 query 字符串；每个请求设置至多一个 `Authorization: Bearer <token>`、至多一个 `X-Maintenance-Token`、可选 `Idempotency-Key`（按 §12.1 规范校验）、`Content-Type: application/json` 与 `Accept: application/json`。所有令牌/头值必须在本地校验为非空可见 ASCII（不含空格、制表符、控制字符或 `0x7f`），重复头按无效拒绝；令牌只放请求头，不放 URL/query。非 2xx 响应解析 `ErrorResponse` 与 `Retry-After`/`X-Request-Id`，错误 JSON 缺失或非法时使用稳定 fallback `http_error` 与 `HTTP status <code>` 文案，原始响应体永不进入错误 Display/Debug/日志。3xx 一律不跟随并映射为 `RedirectBlocked`；成功响应体必须流式累计并受上限约束（默认 16 MiB 页上限 + 1 MiB 余量，可配置），超过上限返回 `ResponseTooLarge`，不得信任 `Content-Length` 后无界分配。错误/重试相关响应头按 fail-closed 解析：`Retry-After` 与 `X-Request-Id` 必须恰好出现一次，重复出现（即使值相同）一律视为缺失而不是静默取首个值；`Retry-After` 的 HTTP-date 仅接受严格 IMF-fixdate（时 00–23、分 00–59、秒 00–59，拒绝闰秒 60 与非法日历日期），非法值不产生自动重试等待。连接、单次请求与 WebSocket 握手超时均必须为正且可配置。
- 错误与稳定码：`ClientError` 区分 `Api(ApiError)`（HTTP 状态、稳定 `code`、安全 `message`、`retry_after_seconds`、`retry_after_header`、`conflict(s)`、`request_id`）、传输/超时分类、无效/不安全端点、响应过大、非法 JSON、重定向拒绝、协议错误与 WebSocket 错误。分类 helper 仅按稳定码/状态工作：`token_expired` 允许刷新一次；`session_revoked`、`credential_generation_changed` 与会话致命错误必须清空 DEK 并锁定，不依赖文案分支（§7.3）；`is_retryable()` 仅对网络/超时传输错误、HTTP 408、429 与 5xx 为真，解密失败、400/401/403/404/409、响应过大、非法响应、不安全端点与重定向均不自动重试。会话管理器新增本地安全变体 `SessionLocked`、`SessionState(&'static str)` 与 `CacheUnavailable(&'static str)`（只含固定静态文案，不含令牌、载荷或底层错误文本；均非会话致命、非可重试，语义见 §12.4）。
- 重试边界：仅 `GET` 与调用方显式标记为安全幂等的原始请求（例如携带相同 `Idempotency-Key` 的 `PUT`/批次重放）自动重试；注册/登录/refresh/logout/reauth/rotation 的 start/finish、ws-ticket、设备删除与账号删除等有状态 POST/DELETE 一律不盲目自动重试，由调用方按协议查询幂等结果或重新开始流程（§9.4）。重试使用指数退避 + 随机抖动（默认最多 3 次尝试、base 250 ms、max 4 s；`SysRng` 失败时退回固定保守退避，不 panic），并遵守 `Retry-After` 头（整数秒或 IMF-fixdate）与 `ErrorResponse.retry_after_seconds` 的较大值；若请求的等待超过配置的单次 `max_retry_after` 或总等待预算 `max_total_delay`，客户端不睡眠、不再重试，直接返回带 `retry_after` 的 `ApiError` 供调用方调度。重试必须复用同一份已序列化请求字节与同一幂等键，不得重新生成 nonce、密文或 mutation ID。
- 数据面客户端 API：`RemoteClient` 提供 `get_record`、`snapshot`、`delta`（默认安全 GET 重试）与 `put_record`、`write_batch`（返回 `Result<WriteOutcome<T>, ClientError>`）；快照/增量只能通过固定类型参数和 crate 内部 `DataQuery` 生成（参数顺序固定，`after_record_id` 缺省时省略，不暴露任意 query 字符串）；传输层内部已序列化字节入口只接受内部校验后的请求体，保留响应大小上限、3xx 拒绝、安全错误映射与零化边界，不新增公开 raw URL/query 或任意 body 接口。
- 写入请求在本地完成 §9 校验并一次序列化为 `Zeroizing<Vec<u8>>`，`put_record`/`write_batch` 与 `PreparedMutation::submit` 使用 `RetryMode::Idempotent`，自动重试和重复提交复用完全相同的请求体字节与 `Idempotency-Key`；409 `version_conflict`/`manifest_conflict`/`record_purged` 映射为 `WriteOutcome::Conflict` 且不自动重试，其它 409/4xx/5xx 保持 `ClientError::Api` 或原错误分类；本地校验失败在任何网络请求前返回安全错误。
- 响应关联校验：`get_record` 收到 `EncryptedRecord` 后必须校验 `record.vault_id == vault_id` 且 `record.record_id == record_id`，不匹配返回固定安全文案的 `ClientError::InvalidResponse`（不含密文或令牌）；`read_current_record` 在解码前防御性重查 `record.vault_id == keys.vault_id()` 与 `record.record_id == record_id`，不得把同库另一条合法记录或错误 vault 的合法密文当作请求记录返回或交给 `open_record`。写入响应关联规则见 §9.4，校验帮助集中在 `write.rs` 并由 `RemoteClient::put_record`/`write_batch` 与 `PreparedMutation::submit` 共用，所有 2xx `Applied` 路径返回前执行；错配不自动重试、不泄露响应体，同一 `PreparedMutation` 仍可复用原字节与原幂等键重新提交。
- 敏感值与日志：客户端不得记录或打印令牌、WS 票据、密码、恢复码、OPAQUE 消息、密文或请求/响应体；`ApiError`/`TransportError`/`WsError`/`RequestOptions` 的 Debug 与 Display 不包含密钥头或原始错误体。返回调用方的登录结果、刷新结果、setup 结果、reauth 结果与 WS 票据均使用不 Clone、字段私有、以 `Zeroizing<String>` 包装秘密的专用类型，并提供完全脱敏（redacted）Debug（令牌/票据/OPAQUE 消息不出现）；不含 bearer 的普通 DTO 可直接返回但不得打印。请求 JSON 与成功响应缓冲使用零化缓冲；但传输栈所有权边界如下：序列化后的 `Zeroizing<Vec<u8>>` 是本 crate 唯一保证零化的请求副本，交给 `reqwest` 的 owned body（每次尝试均按需构造以支持原字节重试）以及底层 HTTP/TLS 连接缓冲中的副本不受本 crate 的零化保证，令牌/请求体在传输栈内的库拥有副本无法全部由本 crate 控制。因此请求体只允许包含协议必需内容且不得写入或记录日志（请求/响应体与令牌均不打印）；密码与恢复码原文不得直接进入 HTTP 请求体，只能按协议作为 OPAQUE 注册/登录/重认证/轮换消息参与认证（OPAQUE 消息同样不得记录）；access/refresh/维护令牌只放请求头，不进入 URL 或请求体。
- WebSocket 客户端：握手 URL 为 `/v1/vault/{32 位小写 hex vault_id}/ws` 且不带任何 query；一次性票据只放单一 `Authorization: Bearer <ticket>` 握手头。握手设置独立超时，拒绝 3xx、不做自动重连或用旧票重试；非 101 响应按与 HTTP 相同的错误模型映射为 `ApiError`（含 `Retry-After`；尤其 `429 rate_limited` 时票据已被服务端消费，调用方必须重新调用 `POST /v1/vault/{vault_id}/ws-ticket` 取新票后再连，见 §7.3、§10.4）。依赖边界与二次上限：`tokio-tungstenite 0.29`/`tungstenite 0.29` 在客户端握手中以内部 `AttackCheck` 限制读取（单次读取 4 KiB 缓冲；总读取超 64 KiB、读取次数超 512 或 64 次后平均每次不足 128 字节均报 `AttackAttempt` 并终止握手），本 crate 将 `AttackAttempt` 映射为安全的握手错误；非 101 响应由 tungstenite 在解析完响应头后以 `Error::Http` 返回已缓冲在头部之后的尾部字节（不继续排空完整响应体；无尾字节时 body 为空并按稳定 fallback 处理），所以响应体读取已受依赖 64 KiB 总握手读取上限约束，本 crate 在其返回的受限切片上再以 `max_response_bytes` 做二次长度检查后再映射状态、头与可用 body（错误正文永不进入日志或错误 Debug/Display）。入站 `max_frame_size` 与 `max_message_size` 均设为 64 KiB（`MAX_WS_MESSAGE_BYTES`），超限帧/消息由底层协议栈以容量错误拒绝并映射为非会话致命、可重连的 `WsError::InvalidMessage`，不得无界分配或 panic。连接后客户端不发送任何 Text/Binary 数据帧，仅由底层协议栈自动回复 Ping/Pong 与 Close；读取由 `next_notification` 主动轮询驱动，调用方必须持续轮询且单次等待超时短于服务端心跳/空闲窗口（服务端 `Ping` 间隔 30 秒、空闲超时 90 秒；例如单次等待不超过 30 秒），以便排队的自动 `Pong` 回复在下一次读取轮询时写出并刷新；不得让已连接套接字长期无人轮询。读取循环把严格解析失败的文本帧、Binary 帧、连接断开与超时映射为可重连的 `WsError`（非会话致命）。Close 帧映射与 §7.4 一致：代码 `1008` 且 reason 为 `session_revoked` → `ClientError::SessionRevoked`；`credential_generation_changed` → `ClientError::CredentialGenerationChanged`（两者 `is_session_fatal()`，必须清空 DEK 并锁定）；`unexpected_data_frame` 与其他 Close/EOF/协议错误 → 非致命的可重连分类，不当作静默重连或会话失效处理；收到 Close 后、返回上述映射错误前，先对底层排队的自动 Close 回复执行一次有界（约 1 秒）尽力刷新并忽略刷新错误，不发送任何 Text/Binary 数据帧，刷新失败不得改写映射错误；Close reason 字符串不得进入 Display/Debug/日志。

- 同步引擎与本地检查点：`SyncEngine` 是可克隆 `Arc` 句柄，暴露 `full_sync`/`sync_incremental`/`sync_once`/`accept_restore_snapshot`/`clear`/`clear_checkpoint`/`with_vault` 与只读状态/安全错误；同步网络/存储操作经独立异步闸门串行化，通知处理与全量/增量同步共用闸门，避免通知恢复状态被在途同步提交覆盖；`RestoreRequired`、`Error` 与 `Locked` 为通知终态，`VaultChanged` 与 `VaultStateChanged` 均不得改写其状态或恢复元数据（分别返回安全错误并保持原文档/检查点），仅非终态允许 `Inactive` 与 `Ready`/`FullSync` 往返。`SyncedVault` 不可 `Clone`、`Debug` 脱敏，条目明文、密文与墓碑在丢弃时零化；`SyncCheckpoint` 只含 origin/account/vault 绑定、key/凭据世代、`restore_epoch`、`applied_revision` 与每个记录最高版本（含固定 Manifest），不含 DEK、令牌、条目明文、密文或负载；编解码缓冲零化并严格拒绝损坏、截断、尾部、超限、乱序重复与零世代/零版本，硬上限 4 MiB 与 100,000 条记录；`SyncStateStore` 的同步 load/store/clear 在状态锁内调用并在失败、损坏或清除失败时返回固定安全错误，不得提前推进内存游标或替换文档。提交前在状态锁内复核会话代次，`token_expired` 至多刷新并原请求重放一次，二次过期或会话致命错误清空内存文档并锁定，代次变化丢弃在途结果与旧明文/墓碑；`RestoreRequired` 与 `Inactive` 保留已有文档/检查点，只有显式 `accept_restore_snapshot` 才清除检查点并全量重建。实时驱动先确保可用文档/游标，再为每次连接尝试申请新 WS 票据并连接，断线/可重连的票据/连接失败与限流错误指数退避重连并保留低速轮询兜底，配置/端点/协议等永久性错误直接返回退出，单次读取等待不超过 30 秒以冲刷自动 Pong；通知仅作提示并经 HTTPS 增量/快照验证，重复/乱序/错误库通知忽略，epoch 变化进入 `RestoreRequired` 不自动接受，非 active 状态进入 `Inactive`，会话锁定/致命 Close 立即清理文档并退出，手动停止协作结束驱动并保留当前文档。

### 12.3 客户端密钥解锁、凭据流程与本地安全缓存

**VaultKeys 校验与解锁规则**

- 解锁只允许 `state=active` 的 vault；服务端摘要与密钥槽清单的 `vault_id` 必须一致，`key_version` 必须非零且两处相等，`password_generation`、`recovery_generation` 必须非零。
- 密钥槽清单必须恰好包含一条 `master` 和一条 `recovery` 槽；每条槽先通过协议元数据校验，且 `vault_id`、`key_version` 与摘要一致，`master` 槽的 `credential_generation` 等于摘要 `password_generation`，`recovery` 槽的 `credential_generation` 等于摘要 `recovery_generation`。槽数量、类型、世代或套件/KSF/HKDF 参数任一不符即返回无效密钥槽，不打开 DEK。
- 选定槽必须使用带期望值的校验解开：期望绑定至少包含 `vault_id`、`slot_type`、`credential_generation`、`key_version`、`slot_generation`；调用方已有本地期望（例如缓存恢复或上次解锁记录）时五元组必须全部精确匹配，否则拒绝同槽旧世代回滚。不得使用不带世代检查的裸解包。
- DEK 仅在零化固定长度缓冲中持有；密钥类型不可 `Clone`，`Debug` 不包含 DEK 或任何导出密钥，错误信息不包含密钥材料。只允许通过显式复制接口取得同样零化的 DEK 副本供加解密使用。
- 本地缓存的 DEK 复解锁路径不需要 OPAQUE export key，但必须先用与正常解锁完全相同的摘要/双槽校验，再将缓存绑定（五元组，含 `slot_generation`）与当前槽精确比较；绑定不一致、摘要或槽缺失时返回安全错误并且不返回 DEK。

**初始 setup**

- `master` 与 `recovery` 两套 OPAQUE 注册必须在同一 setup operation 和同一一次性 setup token 下暂存完成；客户端只在零化且不可 `Clone`、`Debug` 脱敏的暂存对象中保留 token 与两套 export key。
- 取得 setup 标识与一次性 setup token 后，后续 `register/start|finish` 任一步骤失败（服务端拒绝、响应标识变化、令牌异常重发或响应校验失败）时，客户端在返回原始错误前尽力调用 `/v1/setup/{operation_id}/abort` 清理已暂存的 setup 操作；abort 自身的失败必须忽略且不得覆盖原始错误，秘密仍按零化/脱敏规则释放。
- `setup/finish` 由调用方提供 `vault_id` 与 DEK，客户端固定构造一条 master 和一条 recovery 的 Generation 1 密钥槽（`credential_generation=1`、`key_version=1`、`slot_generation=1`）并用各自 export key 包裹同一个 DEK。`empty` 模式必须携带初始加密 Manifest；`migration` 模式禁止携带 Manifest，服务端将 vault 置为 provisioning。finish 属于有状态请求，传输层不得自动重试。
- finish 返回后必须校验摘要：`vault_id` 与请求一致，`key_version`、`password_generation`、`recovery_generation` 均为 1，`current_revision` 在 `empty` 模式必须为 1、在 `migration` 模式必须为 0；`empty` 为 active，`migration` 为 provisioning/migrating；只有 `migration` 允许返回迁移维护会话。
- setup 结果与 Debug 输出不得回显恢复码；`empty` 模式仅在 finish 响应确认 active 后展示新恢复码，`migration` 模式仅在迁移激活成功确认后展示。若 finish 响应丢失，客户端必须凭同一 setup token 查询 setup 状态并复用服务端幂等结果，不能自行假定成功。完成后的 setup 不能 abort；未完成时 abort 幂等，已 abort 后不能 finish。

**登录、重认证与轮换**

- 登录使用一次 OPAQUE 流程（master 或 recovery）；`login/finish` 成功后，客户端必须用得到的会话拉取当前 vault 摘要和完整密钥槽清单，并按上述规则完成 VaultKeys 校验与解锁，才能向调用方返回会话和 DEK。任何后续步骤失败都必须尽力 logout、零化并丢弃已取得的会话/export key/DEK，返回错误时不得携带部分会话或密钥。
- 重认证在现有 access token 上重新发起 OPAQUE 认证，并声明维护用途；只有 finish 成功才返回短有效期、绑定账号/vault/会话/用途/凭据世代的维护令牌。重认证不改变 DEK，也不自动延长普通会话失效判定。
- 已解锁的 VaultKeys 必须保留完整密钥槽清单校验得到的两个槽的 `slot_generation` 以及摘要中的两个凭据世代（`password_generation`/`recovery_generation`），并在 `validate_cached`/`from_cached_dek` 恢复路径同样携带；除选中槽的绑定外，必须能给出任一槽的五元组期望（`vault_id`、该 `slot_type`、摘要中对应的 `credential_generation`、`key_version` 与该校验后槽的 `slot_generation`）。
- 轮换可以以 `master` 或 `recovery` 任一槽为目标，不要求目标 `slot_type` 与解锁时使用的槽相同；开始轮换时必须使用目标槽的五元组期望，并要求目标 `credential_generation`、`slot_generation`、`key_version` 均非零（同时摘要两个世代非零）；客户端随后为新凭据执行暂存 OPAQUE 注册并调用 `rotate/start` 取得 `rotation_id`，服务端记录当前世代快照。
- 准备 finish 时必须确认传入的 VaultKeys 仍属于开始轮换时的同一个已解锁 vault 快照（`vault_id`、`key_version`、`password_generation`、`recovery_generation` 以及目标槽的五元组期望全部一致）；新槽固定为原 `credential_generation + 1`、`slot_generation + 1`、`key_version` 不变、槽类型和 `vault_id` 不变，并用新凭据的 export key 包裹同一个 DEK。客户端只保留一个可直接重放的不可变 finish 请求；新明文凭据、export key 和 DEK 不得保留在准备结果中，`Debug` 必须脱敏。
- 提交 finish 不得由传输层自动重试。响应必须校验 `rotation_id`、`slot_type`、`vault_id`、`state=active`、`key_version` 不变、目标槽完整内容与提交槽一致、目标 `credential_generation` 与 `slot_generation` 均恰好 +1、vault 中对应目标 generation 也恰好 +1；非目标 generation 不得低于开始时的快照（允许并发轮换另一凭据导致其前进）。
- master 轮换会撤销该账号全部会话与维护会话并递增账号级会话阈值：旧 access token 与旧维护令牌立即失效，响应丢失时必须用新主密码重新登录后再按 `rotation_id` 查询状态，不能用旧 token 查询。recovery 轮换只撤销 recovery 槽会话及其维护会话，master 会话保持有效，可直接查询状态或重放同一 finish 请求。
- 同一 `rotation_id` 的相同 finish 请求可幂等重放并返回首次结果；状态查询仅在操作 active 后返回同一结果，staged/aborted 返回状态冲突，请求内容不同也返回冲突。同一 `(vault_id, slot_type)` 的新 `rotate/start` 会使先前 staged 操作失效。客户端只能在 submit 或幂等状态查询确认激活后展示新恢复码；激活确认前只能在本机受保护暂存中保留，不得提前展示或写入日志。

**SecretStore 与版本化会话缓存**

- `SecretStore` 是同步、对象安全的本地受保护存储边界：`load`/`store`/`clear` 必须是线程安全的；生产实现必须以系统受保护存储（如 DPAPI CurrentUser）认证加密、原子替换并在 clear 时删除；错误只能是固定的安全分类或固定文本，不能包含载荷字节、令牌或底层错误文本。
- 缓存载荷必须带 magic 与版本号（当前版本 1），编码后总长度硬上限 4 KiB；只允许包含：服务端 origin、账号 ID、vault ID、设备 ID、会话 ID、槽类型、`credential_generation`、`slot_generation`、`key_version`、`password_generation`、`recovery_generation`、refresh token、refresh 过期时间和 DEK。严禁包含 access token、主密码、恢复码、条目明文/密文或其它保险库数据。
- 绑定规则：origin 只能是 `https` 或回环 `http`，不得含 userinfo、路径、query、fragment、控制字符或 0 端口；缓存 origin 必须与当前配置端点的规范化 `RemoteEndpoint::origin()` 输出逐字节精确一致（小写主机、省略默认端口，例如 `https://example.com:8443`），不得把大小写或默认端口不同的手工等价写法视为匹配，任何不等价即按 `InvalidCache` 清除缓存并锁定（fail-closed），不做宽松归一化；账号/vault/会话 ID 与设备 ID 必需，设备 ID 有字符集和长度上限；所有世代与 `key_version` 必须非零且在平台整数范围内；master 槽的 `credential_generation` 必须等于 `password_generation`，recovery 槽必须等于 `recovery_generation`；refresh token 必须非空、长度有界且为可见 ASCII；DEK 必须恰好 32 字节。
- 编码/加载缓冲必须零化；缓存类型不可 `Clone`，`Debug` 必须隐藏 refresh token 与 DEK。解码必须严格拒绝：magic/版本不符、长度超限、任意截断、尾部多余字节、长度字段为零或超过字段上限、ID/字段长度不符、非 UTF-8、字段字符非法、世代或 `key_version` 为零、master/recovery 世代不匹配；失败只返回安全错误，绝不返回部分解出的秘密。
- 缓存只能用于本地免密/快速解锁的受保护 DEK 与 refresh token 暂存，不代替服务端会话校验：恢复缓存 DEK 时必须先用当前摘要和完整密钥槽清单重新执行 VaultKeys 校验，并要求缓存五元组绑定与当前槽精确一致；任何世代、`key_version`、槽类型或 vault 不一致都必须丢弃缓存并回到 OPAQUE 登录。缓存不保存 access token，普通 token 过期仍按 §7.3 刷新，明确撤销或凭据世代变化时清除缓存并锁定。

### 12.4 SessionManager 会话生命周期与并发规则

**状态、代次与访问器**

- `SessionManager` 是可克隆的 `Arc` 句柄（`Send + Sync`），配置包含 `RemoteClient`、可选 `Arc<dyn SecretStore>` 与 `keep_cache_on_lock`（本地快速解锁/Hello 策略）；仅提供脱敏 `Debug`，不得输出令牌或密钥。初始状态为 `Locked`（内存无会话，可有受保护缓存）；`SignedOut` 由登出或账号删除等显式清理产生；`Unlocked` 表示令牌与已校验的 `VaultKeys`/DEK 同时在内存。
- `SessionInfo` 只携带非秘密元数据：`account_id`、`session_id`、`device_id`、`vault_id`、`slot_type`、`credential_generation`、`slot_generation`、`key_version`、`password_generation`、`recovery_generation`、`restore_epoch`、`current_revision`。`access_token()` 返回带脱敏 Debug 的 `SecretString` 副本；`copy_dek()` 返回零化 DEK 副本；锁定时两者与 `info()` 均为 `None`。`access_token_with_generation()` 在同一状态锁内返回 `(SecretString, u64)`，即访问令牌副本与它所属的当前 `generation`，锁定时返回 `None`；后台 HTTP/WebSocket 任务必须在开始请求或打开连接时捕获当时的 `generation`（需要访问令牌时用该方法成对取得令牌与代次），不得在处理错误时重新读取代次。
- 内存状态由短临界区 `Mutex` 保护，并维护单调递增 `generation: u64`：登录/缓存解锁安装、锁定、致命清理、凭据轮换与密钥元数据变更均递增；普通 access/refresh 令牌刷新保持代次不变，以免令仍有效的后台任务失效。任何跨网络等待都不得持有状态锁。
- 在途标记分别统计认证变更（密码登录/缓存在线解锁）与令牌刷新，并用取消安全的守卫在完成/出错时递减。锁定据此判断是否存在可能已经轮换服务端令牌的操作。

**异步闸门与锁定非阻塞**

- 密码登录与缓存在线解锁共用独立 `auth_gate` 串行化；令牌刷新使用独立 `refresh_gate`。锁定、致命清理、登出与状态访问不获取任何网络闸门，必须立即完成，不得等待在途网络请求。
- 登录/缓存解锁在入口捕获 `start_generation`，取得闸门后、发起网络前与安装前都重新核对代次；代次变化即丢弃结果（密码登录对已取得的新会话尽力 `logout`，缓存解锁对刷新得到的新令牌尽力登出、零化，并仅在当前没有任何已安装会话时清除旧缓存），不得覆盖新会话、清除较新会话的缓存或写入缓存。等待闸门期间发生锁定/登出/致命清理时同样按过期结果拒绝。
- `login_with_password` 在状态为 `Unlocked` 时必须拒绝并返回安全 `SessionState`，不得替换或登出当前会话；该拒绝既有 OPAQUE/网络工作前的快速预检，也有取得 `auth_gate` 后的状态与代次复检，因此并发第二次密码登录不会发起 OPAQUE/网络请求，当前会话、令牌、DEK 与缓存保持不变，也不会创建新的服务端会话或设备。`unlock_with_cached_secret` 在状态为 `Unlocked` 时同样必须在入口快速拒绝并返回安全 `SessionState`，该检查位于解析 `SecretStore`、加载缓存、递增认证在途计数与取得 `auth_gate` 之前，且取得闸门后仍复检状态与代次；因此已解锁时的拒绝不读取或修改存储、不增加在途认证计数，也不会迫使并发的 `lock(Manual/Idle/ScreenLock)` 清除保留缓存。
- `SecretStore` 的 `load`/`store`/`clear` 同步调用一律在状态锁内执行，锁内不进行网络 `await`；纯内存的解码/编码可计算但结果必须在状态锁内复核代次后才安装或写回。锁定/致命清理与缓存更新因此由同一状态锁线性化：要么清理先发生且旧操作随后因代次不符丢弃，要么操作先安装且锁定随后按在途标记强制清除缓存。由于同步存储调用发生在会话状态互斥锁内，未来 Win32/DPAPI 集成不得在 Win32 UI 线程直接调用任何会触碰会话状态或缓存的操作（登录、缓存在线解锁、刷新、锁定、登出、设备/账号删除、致命清理与轮换应用等）；这些操作必须从后台工作线程发起，避免同步存储调用阻塞 UI 线程或与 UI 线程互锁。

**单飞刷新语义与调用方规则**

- `refresh_after_token_expired(failed_access_token)`：状态非 `Unlocked` 返回 `SessionLocked`；当前 access token 已不同于参数时直接返回当前令牌的新 `SecretString` 副本（零网络）。否则在 `refresh_gate` 内二次核对状态与令牌；仅当当前令牌仍等于失败令牌时，使用当前 refresh token 恰好调用一次 `POST /v1/auth/refresh`（传输层 Never 重试）。后到调用者取得闸门后若令牌已更新直接返回当前令牌，因此多个相同失败令牌的并发调用只产生一次刷新请求。
- 刷新成功且代次/状态/当前 access token 均未变化：原地替换 access/refresh token 与过期时间（旧 `SecretString` 显式零化后释放），用新 refresh token/过期时间与当前密钥元数据重写缓存；返回新 access token 的脱敏 `SecretString` 副本。缓存写入失败时尽力清除旧存储（避免留下已被消费的 refresh token），但保持会话 `Unlocked`。
- 刷新成功但代次/状态已变化或当前令牌已被替换：丢弃并零化新令牌，仅清除属于旧令牌的存储缓存（不得清除较新登录写入的缓存，也不得覆盖新会话），对刷新得到的新 access token 尽力 `logout`，返回 `SessionState` 安全错误；若旧会话本身仍驻留（例如并发元数据变更），则按刷新失败清空并锁定。
- 任意刷新失败：在当前代次未变化时无条件清除 DEK/密钥/令牌与缓存、状态置 `Locked` 并递增代次；等待同一闸门的调用者取得闸门后看到非 `Unlocked` 即返回 `SessionLocked`（或安全状态错误），不得触发第二次刷新请求。调用方规则：使用返回的新令牌把原请求重试恰好一次；若再次收到 `token_expired`，调用方必须调用 `lock` 清理，管理器绝不自动循环刷新。

**致命错误、锁定、登出与设备/账号删除**

- `handle_session_error(observed_generation, error)`：仅当 `error.is_session_fatal()` 为真（HTTP 稳定码 `session_revoked`/`credential_generation_changed`，或 WebSocket `1008` 关闭映射的 `ClientError::SessionRevoked`/`CredentialGenerationChanged`）且当前 `state.generation == observed_generation` 时，清除内存令牌、`VaultKeys`/DEK 与缓存，状态置 `Locked`，递增代次并返回 `true`；代次不一致表示错误来自更早的请求或连接（期间已发生锁定、登出、致命清理、新登录或元数据更新），必须返回 `false` 且不修改状态或缓存。其它错误（`unexpected_data_frame`、普通断开、超时、`token_expired` 等非会话致命）始终返回 `false` 且不改变状态。调用方必须在开始 HTTP 请求或打开 WebSocket 时捕获当时的代次（例如经 `access_token_with_generation()` 成对取得），并在收到会话致命错误时把该代次传给本方法；所有后台 HTTP/WS 任务不得使用处理时刻重新读取的代次，旧代次的致命错误必须被忽略。
- `lock(reason)`：立即清空内存令牌与 DEK/密钥、递增代次、状态置 `Locked`（`Logout`/`AccountDeleted` 原因或独立登出/删除方法置 `SignedOut`）。缓存保留规则：仅手动/空闲/锁屏原因且 `keep_cache_on_lock` 为真、并且认证与刷新在途计数均为 0 时可保留；其余原因（登出、移除设备、删除账号、会话撤销、凭据世代变化、刷新失败、无效缓存）一律清除；手动/空闲/锁屏期间若有任何在途认证或刷新操作，也强制清除缓存，避免留下可能已被轮换的旧 refresh token。在途操作返回时若发现代次变化，同样必须自行清除旧缓存且不得写回。
- `logout()`：捕获当前 access token 后先清空内存与缓存、状态置 `SignedOut`、递增代次，再尽力调用一次（Never 重试）`/v1/auth/logout` 并返回其结果；即便原本已锁定/登出也清除缓存并返回 `Ok`，迟到的登出结果不得清除并发产生的新会话。`delete_device(session_id)` 要求 `Unlocked`，并在同一状态锁内原子捕获 `(access_token, observed_generation, is_self)`；删除当前会话时在调用前即无条件清空内存+缓存、置 `SignedOut`（即使 API 失败）；删除其它会话成功时保持当前会话不变，API 返回错误且 `error.is_session_fatal()` 时以捕获的 `observed_generation` 调用 `handle_session_error`（代次已被较新会话改变时不得清除它）并原样返回该错误。`delete_account(maintenance_token)` 在发起网络请求前捕获当前代次；成功时仅当当前 `state.generation` 仍等于该捕获代次才清空内存+缓存、置 `SignedOut` 并记录 `AccountDeleted`，若期间已发生锁定/重新登录等代次变化则保持较新会话与缓存不变并返回 `Ok`；返回会话致命错误时以该捕获代次调用 `handle_session_error`，期间若已安装更新的会话则不得清除它；非致命错误（例如活动账号被拒绝删除）保持解锁状态不变。

**缓存在线解锁序列与 fail-closed 清理**

1. 入口在解析 `SecretStore` 或递增在途认证计数前先检查状态，已 `Unlocked` 立即返回 `SessionState` 且不触碰存储/缓存；否则需配置 `SecretStore`，在 `auth_gate` 内的状态锁中加载载荷（仍复检状态与代次）。加载失败或没有缓存返回 `CacheUnavailable`，不改变状态、不解锁。
2. 严格解码 `SecretCache` 并逐字节校验 `origin == client.endpoint().origin()`（必须是规范化 origin，不做等价归一化；见 §12.3）；任何格式、绑定或来源不匹配按 `InvalidCache` 清除存储、置 `Locked` 并递增代次。
3. 使用缓存 refresh token 调用一次 `POST /v1/auth/refresh`（Never 重试）；失败按 fail-closed 清除缓存与内存、置 `Locked` 并递增代次。
4. 使用刷新后的 access token 拉取当前 vault 摘要与完整密钥槽清单，并调用 `SecretCache::restore_vault_keys` 执行与 §12.3 一致的摘要/双槽/五元组绑定校验；刷新后的任一获取或恢复失败都 fail-closed 清空缓存与内存、置 `Locked` 并递增代次，返回安全错误，同时对已轮换的新会话尽力 `logout`。锁定原因按错误分类：`is_session_revoked()` 为 `SessionRevoked`，`is_credential_generation_changed()` 为 `CredentialGenerationChanged`，`InvalidCache`/`Protocol`/`InvalidResponse` 为 `InvalidCache`，其余获取/传输/API 失败为 `RefreshFailure`。
5. 用缓存中的 account/session/device 身份与刷新得到的令牌构造不可克隆、字段私有、零化且 Debug 脱敏的 `LoginSession`；安装为 `Unlocked` 并递增代次；使用新 refresh token 与过期时间、最新密钥元数据重写缓存（写入失败清除旧存储但保持解锁）。
6. 安装或写缓存前复核 `start_generation`；并发 lock/logout/fatal 之后到达的旧结果一律丢弃并零化，不得安装令牌/密钥、写缓存或复活旧缓存。刷新成功后若发现代次已变化：仅当当前没有任何已安装会话（`state.session.is_none()`）时才清除缓存（避免留下已被消费的旧 refresh token），存在较新会话时不得清除其缓存；始终尽力登出刚刷新得到的令牌、零化并返回安全状态错误。

**缓存策略汇总**

- `keep_cache_on_lock=false`：任何锁定都清除缓存。`keep_cache_on_lock=true`：仅手动/空闲/锁屏且无在途认证变更/刷新时保留缓存。
- 登录成功以 `client.endpoint().origin()` 绑定并写入缓存；缓存构造/编码/存储失败时尽力清除旧缓存，但不得使成功登录或解锁失败，也不得留下解锁状态与缓存不一致的内存。
- 刷新失败、缓存解码/来源/元数据/密钥槽校验失败、致命会话错误与凭据轮换撤销一律 fail-closed 清除存储；缓存格式与字段绑定规则、不保存 access token 的约束沿用 §12.3。

**凭据轮换应用规则**

- `apply_rotation(completed)` 要求当前 `Unlocked`，并在状态锁内校验 `RotationCompleted` 与当前已解锁状态：vault 仍为 active、`vault_id` 与 `key_version` 一致、目标槽类型匹配、目标 `credential_generation` 与 `slot_generation` 均恰好为当前对应目标槽 +1、摘要中目标世代同步 +1 且非目标世代不回退（保留 master 会话的 recovery 轮换要求 `password_generation` 不变）。校验失败返回安全状态错误且不改变会话。
- 目标为 master，或当前解锁槽类型等于轮换目标（例如 recovery 会话遇到 recovery 轮换）：该轮换已撤销当前会话，清空内存与缓存、置 `Locked`、递增代次并返回 `Ok`（原因 `CredentialGenerationChanged`）。
- 目标为 recovery 且当前为 master 会话（会话保留）：更新内存 `VaultKeys` 元数据中的新 `recovery_generation` 与 recovery `slot_generation`（保留原 DEK，`VaultKeys` 仍不可 `Clone`），递增代次使旧任务失效；使用同一会话、同一 DEK 与新绑定重写缓存，写入失败时清除旧缓存但保持解锁；access token 保持不变。

**安全错误变体**

- `ClientError` 新增 `SessionLocked`（当前没有已解锁会话）、`SessionState(&'static str)`（无效会话操作或并发代次变化）、`CacheUnavailable(&'static str)`（缓存缺失、受保护存储不可用或加载/写入失败）。三者只携带固定静态文案，不包含令牌、载荷字节或底层错误文本；`is_session_fatal()` 与 `is_retryable()` 对它们均为 `false`，不改变既有错误分类与重试语义。

---

## 13. 仓库与工程结构

### 13.1 仓库布局、分支与文档规则

仓库采用 Cargo workspace，不拆分多仓库。目录布局如下：

```text
PasswordNotebook-rs/
├── Cargo.toml                 # workspace + 现有客户端包（default-members = ["."]）
├── Cargo.lock
├── src/
│   ├── crypto.rs
│   ├── model.rs
│   ├── search.rs
│   ├── online_settings.rs     # 在线账号 .pnb 记录纯模型/文件名规范化/有界编解码(不含 DPAPI)
│   ├── online_vault_key.rs    # 二级密码密封 DEK 的 vault-key 格式(密封字节内嵌于 .pnb)
│   ├── vault.rs               # 单机版核心；在线适配逐步拆分
│   └── win/                   # 保留 Win32 UI
│       ├── dlg_online_register.rs  # 在线注册对话框
│       └── dlg_online_recovery.rs  # 恢复码重置登录/解锁密码对话框
├── protocol/                  # pnb-protocol：共享协议、HTTP DTO 与加密信封
│   ├── src/{lib,api,base64_serde,envelope,keyslot,opaque}.rs
│   └── tests/{rfc9807_vectors.rs,fixtures/rfc9807_ristretto255.json}
├── server/                    # pnb-server：服务端核心与 HTTP 传输
│   ├── src/{lib,main,backend,error,http,logging,notify}.rs
│   ├── src/core/{mod,records,migration,rotation,ws}.rs   # 内存后端状态机
│   ├── src/db/{mod,records,migration,rotation,ws,events}.rs  # PostgreSQL 后端与 outbox 派发
│   └── migrations/0001_init.sql  # PostgreSQL 迁移
├── client-core/               # pnb-client-core：OPAQUE 客户端 helper
│   ├── src/lib.rs
│   ├── src/register.rs        # 空库注册 helper 与 setup 对账
│   ├── src/recovery_reset.rs  # 恢复码重置登录密码并返回不变 DEK
│   ├── tests/{vertical_slice,stage2,http,postgres,websocket,register,two_stage}.rs
│   ├── tests/common/mod.rs    # 原始 WebSocket/测试服务辅助
│   └── examples/vertical_slice.rs
├── tests/
└── docs/
    ├── client-server-design.md  # 本文档（在线版唯一设计基线）
    ├── limitations.md
    └── security.md
```

分支策略：

- `main`：单机版稳定维护，继续发布 0.4.x/0.5.x。
- `client-server`：在线版长期集成分支；在线/workspace 代码落在此分支（及短期功能分支）。
- `cloud/<feature>`：短期功能分支，通过 PR 合入 `client-server`。
- 通用修复优先落 `main`，再定期 `main -> client-server` 合并；合并方向保持 `main -> client-server`，除非明确决定回迁；在线版预发布标签与单机版区分。

文档规则：

- 本文档是在线版开发的唯一设计基线，只记录技术规则、约束与设计决策；开发进度、完成状态、测试通过数量和个人环境信息不写入本文档。
- 开发不得脱离文档；协议/AAD/字段、API、数据表、目录、依赖/版本、构建与 CI、日志、测试口径或阶段范围有调整时，必须在同一次变更中更新本文档对应章节。
- 不得只改代码不更新文档；未同步文档的调整视为未完成。

原则：

- 先让根包在 `client-server` 分支构建在线版 `pnb-online.exe`（单机版 `pnb.exe` 留在 `main`，两者产物名区分，避免混淆），不要为“目录漂亮”一次性移动全部现有文件。
- `protocol` 只共享密文信封、版本、分页和错误码，不把服务端数据库实体直接暴露给客户端。
- 服务端可以复用常量或格式定义，但不得因此获得任何解密能力。
- `client-server` 分支不再以本地-only 产品形态为支持目标；正式单机版 `pnb.exe` 由 `main` 分支构建，在线远程实现与本地 `.pkk` 应急备份的边界见 §15.3。在线客户端内置的本地导入/导出与设置入口暂不提供。在线客户端与单机版不共享运行日志、日志开关、窗口状态或任何本地数据文件：在线版只使用 `%LOCALAPPDATA%\PasswordNotebook` 与 `HKCU\Software\PasswordNotebookOnline`（`LOCALAPPDATA` 缺失或纯空白时在线文件日志停用，不回退单机目录），单机版继续使用 `.pkk` 同目录与 `HKCU\Software\PasswordNotebook`；`src/paths.rs::product_data_dir()` 与 `src/logging.rs` 的默认路径按 `online-client` feature 分流。唯一显式例外：`--selftest` 在在线版下 scratch 与报告只使用 `%TEMP%`，并另探测一次在线数据目录可写性（不探测/不写入单机数据目录，也不写真实日志/注册表）。
- Workspace 设置 `default-members = ["."]`，`build.sh` 和现有双目标 clippy 显式使用 `-p password-notebook`（需要时另加协议包），避免 Windows 交叉构建被服务端依赖拖累；默认成员只含根包，裸 `cargo test`/`clippy` 不会检查 `protocol`/`server`/`client-core`，因此 CI 必须显式执行 `cargo test --workspace`（或按包执行）并分别运行服务端 PostgreSQL 集成测试与 Windows 目标检查。
- 根 `[profile.release]` 的 `opt-level="z"`、fat LTO、CGU1、`panic="abort"` 和 strip 是客户端体积取向，不能直接视为服务端最优。服务端必须使用独立自定义 profile，例如 `[profile.server] inherits="release"`，设置 `opt-level=3`、thin LTO、多 CGU、`panic="unwind"` 和保留必要调试信息；`panic` 等不能按包覆盖的项通过独立构建 profile 处理。
- 服务端正式构建使用 Linux 目标的 `cargo build --profile server -p pnb-server`；客户端 Windows release、服务端测试/构建和 PostgreSQL 集成测试分别设置 CI job。
- 服务端有独立部署团队、权限边界或发布周期后，再拆仓库。
- 依赖基线：`protocol` 使用 `base64 0.22`、`opaque-ke =5.0.0-pre.0`、`aes-gcm 0.11.1`、`argon2 0.6.0`、`hkdf 0.13`、`sha2 0.11`、`zeroize 1.9`；`server` 使用 `axum 0.8`（启用 `ws` feature，引入 `tokio-tungstenite 0.29` 及其纯 Rust 依赖）、`sqlx 0.8`（`runtime-tokio` + `postgres`）、`tokio 1`、`async-trait 0.1`、`futures-util 0.3`、`serde/serde_json`、`sha2 0.11`；`client-core` 测试使用 `axum/tower/sqlx/tokio`（`tokio` 额外启用 `net`、`io-util` 供原始 TCP WebSocket 测试辅助）。

### 13.2 Workspace、协议基线与依赖约束

- 根 `Cargo.toml` 使用 `members = [".", "protocol", "server", "client-core"]`、`default-members = ["."]`、`resolver = "3"`；全部 crate 使用 `edition = "2024"`。根包 `password-notebook` 在 `client-server` 分支构建在线版 `pnb-online.exe`（单机版 `pnb.exe` 保留在 `main`）；新 crate 为 `pnb-protocol`、`pnb-server`、`pnb-client-core`。
- 开发期设置 `[profile.dev.package.argon2] opt-level = 3`，避免 OPAQUE/Argon2id 单元测试在 debug 下过慢；客户端 `[profile.release]` 保持原体积优化配置不变。
- 根包 feature `online-client` 默认启用，决定在线产品形态（启动页、入口可见性、命令拦截、窗口身份与注册表键）；`client-server` 分支不再支持 `--no-default-features` 作为完整本地功能形态，测试与构建使用默认 `online-client`，正式本地 `pnb.exe` 由 `main` 分支构建。根包 feature `dev-loopback-http` 默认关闭，仅供本地回环 HTTP 联调，正式发布构建不得启用；`build.sh` 默认构建正式版 `pnb-online.exe`（严格 HTTPS、服务器信息完全隐藏、端点由 `PNB_OFFICIAL_SERVER_URL` 编译期固化，详见 §13.1 服务器地址来源规则），`bash ./build.sh --dev-loopback` 生成开发版 `pnb-online-dev.exe`（显示全局服务器输入框、允许回环 HTTP，服务器全局存 `cache\server.txt`）并重建正式版 `pnb-online.exe`。
- 固定协议参数：`PROTOCOL_VERSION=1`、`SCHEMA_VERSION=1`、`SUITE_ID=1`、`OPRF_KEY_ID=1`；记录明文上限 192 KiB、密文上限 256 KiB；记录 AAD 域标签为 `PNBS/1`。
- 固定 OPAQUE 套件为 `Ristretto255 + TripleDh<Ristretto255, Sha512> + PnbKsf`，协议标识符为 `pnb-client/0.0.0` / `pnb-server/0.0.0`，凭据标识符前缀为协议常量 `CREDENTIAL_IDENTIFIER_PREFIX = b"pnb-cred/0.0.0:"`（协议升级必须同步提升版本）；`PnbKsf` 使用 Argon2id V0x13，参数固定为 `m=65536 KiB`、`t=3`、`p=4`，使用 16 字节零盐。
- 密钥槽固定参数：HKDF-SHA256 的 KEK info 使用 `PNBS/1` + `key-slot-kek` + 完整元数据；密钥槽 AAD 使用 `PNBS/1` + `key-slot` + 元数据 + salt + nonce。元数据包含 `schema_version`、`suite_id`、`oprf_key_id`、`vault_id`、`slot_type`、`credential_generation`、`key_version`、`slot_generation`、`ksf_params`、`hkdf_params`；`credential_generation`、`key_version`、`slot_generation` 均不得为 0；默认 KSF/HKDF 参数固定，客户端必须拒绝未知或篡改的参数。
- OPAQUE 依赖固定为 `opaque-ke = "=5.0.0-pre.0"`（features：`ristretto255`、`std`；自定义 `PnbKsf` 直接使用 `argon2 0.6.0`，不启用 opaque-ke 的 `argon2` feature），以匹配 workspace 的 RustCrypto 代际（`argon2 0.6` / `digest 0.11` / `hkdf 0.13` / `sha2 0.11` / `rand 0.10` / `zeroize 1.9`）。该版本为 pre-release，生产启用前必须重新评估维护/安全审计状态、官方标准测试向量、体积与替换方案，不得直接视为生产选型批准。
- `hkdf = "0.13"` 用于从客户端 export key 派生 KEK；`aes-gcm 0.11.1`、`argon2 0.6.0`、`getrandom 0.4.3` 继续复用现有代际。
- 客户端网络依赖基线：`reqwest = "0.12"`（锁定 `0.12.28`；`default-features = false`，features 仅 `rustls-tls-webpki-roots`，不启用 `json`、`gzip`、`cookies`、`multipart`、`http2`、`native-tls`/OpenSSL）、`tokio-tungstenite = "0.29"`（锁定 `0.29.0`，与 `axum 0.8` 的 WebSocket 依赖同版；`default-features = false`，features `connect`、`handshake`、`rustls-tls-webpki-roots`）、`futures-util = "0.3"`（`default-features = false`，features `std`、`sink`）、`tokio = "1"`（`default-features = false`，正式依赖最小 features `rt`、`sync`、`time`、`macros`；测试 dev-dependency 另含 `rt-multi-thread`、`net`、`io-util`）、`serde 1.0.229`（`derive`）、`serde_json 1.0.157`、`rand 0.10`、`zeroize 1.9.0` 与 `pnb-protocol`。`client-core` 不直接声明 `rustls` 或根证书依赖：TLS 实现与 `webpki-roots` 根由 `reqwest`/`tokio-tungstenite` 的特性统一提供（Rustls 0.23 + ring），确保 Linux 与 `x86_64-pc-windows-gnu` 均可构建；正式依赖不得加入 multipart/cookies/gzip/native-tls 等非必要特性。客户端测试使用 `axum`（`ws` feature）、`pnb-server`、`tokio`、`tower` 与 `sqlx`。
- CI 必须覆盖：
  - 触发分支至少包含 `main`、`client-server`；
  - `cargo test --locked --workspace` 与 `cargo clippy --locked --workspace --all-targets -- -D warnings`；
  - 根包 Windows 目标检查与 release 构建：`cargo clippy --locked -p password-notebook --all-targets --target x86_64-pc-windows-gnu -- -D warnings`、`cargo build --locked --release --target x86_64-pc-windows-gnu -p password-notebook`；
  - 新 crate 的 Windows 目标检查：`cargo check --locked -p pnb-protocol -p pnb-server -p pnb-client-core --target x86_64-pc-windows-gnu`（包含 `pnb-client-core` 的网络/TLS/WS 依赖；`cargo clippy --locked --workspace --all-targets --target x86_64-pc-windows-gnu` 同样必须零警告）；
  - 服务端自定义 profile 构建：`cargo build --locked --profile server -p pnb-server`；PostgreSQL 集成测试使用独立 CI job，启动 `postgres` 服务并通过 `PNB_TEST_DATABASE_URL` 指向测试库，执行 `cargo test --locked -p pnb-client-core --test postgres`。


---

## 14. 现有 `.pkk` 数据迁移与维护状态机

### 14.1 迁移流程

1. 确认原 `.pkk` 可解锁并保留只读副本；原库在迁移期间不双写。一期迁移仅支持在新账号的 provisioning setup 中建立目标 vault；已有 active vault 不能原地迁移，需新建账号/vault 或走导出导入。
2. 客户端解锁旧库，在本地生成新的服务端 `vault_id` 和随机 DEK；默认沿用旧库主密码作为在线主密码，若用户选择不同口令，客户端需分别提示输入旧库口令和在线主密码，不能静默混用。**在线恢复码新生成，不沿用旧 `.pkk` 恢复码**，并在客户端安全暂存（可用 DPAPI）。
3. 客户端通过统一 setup 流程完成 `master`/`recovery` 两套 OPAQUE 注册，携带两条包裹槽和 `mode=migration` 调用 `setup/finish`；服务端原子创建账号/vault、激活两套凭据/密钥槽，并将 vault 置为 `provisioning`。普通客户端不能把 provisioning vault 当作正式空库读取/写入。若 setup/finish 响应丢失，用 `GET /v1/setup/{operation_id}` 查询；中断后可正常登录 provisioning 账号继续。
4. 客户端优先使用 `setup/finish(mode=migration)` 响应随附的短时迁移维护会话调用 `migration/start`；若会话过期或客户端重启，再通过 `/v1/auth/reauth/start|finish` 重新 OPAQUE 认证取得。服务端创建 `migration_id`、owner session、expected revision 和短期 lease，目标状态置为 `migrating`。
5. 目标库为空且为受信首次迁移时保留条目 ID：现有 32 位小写 hex `Entry.id` 与 16 字节 `record_id` 一一互转；非 32 位 hex 的遗留 ID 由迁移分配新的 16 字节随机 ID 并维护迁移映射，不截断/哈希。使用专用迁移路径，保留活跃/回收站条目、收藏、原始显示时间、未引用分类标签（合并条目独有名称）及 ASCII 大小写规范化语义；旧时间不参与冲突排序。
6. 按 §11.4 映射共享/本地设置，把每条 Entry 和 Manifest 加密为暂存信封；Manifest 作为初始 Manifest 暂存，激活前不进入正式历史。
7. 通过 `chunks/{sequence}` 幂等上传，服务端写入 `staged_records`（含 `chunk_hash`）与 `staged_record_ids` 查重索引（含 `has_manifest` 标记），并校验 operation、序号、请求哈希、配额和 lease；查重通过主键索引完成，不再扫描/反序列化全部历史分块；暂存数据不参与正式快照、增量或 WebSocket。
8. 客户端通过 `heartbeat` 续租。执行端崩溃后，原 owner 可在 lease 内续传；lease 过期后，同账号另一设备必须重新取得维护会话，调用 `takeover` 接管同一 migration ID，服务端返回缺失序号和已接收 `chunk_hash`；`GET /v1/vault/{vault_id}/migration/{operation_id}` 可随时查询进度。
9. 上传完成后，核对分块完整性、Manifest 和凭据/密钥槽世代；新恢复码继续保持客户端安全暂存，直至激活结果确认。失败或放弃的未激活尝试可调用 `abort` 丢弃暂存并重新开始，不影响旧库。
10. `migration/activate` 在一个事务中复查维护会话、lease、expected revision、全部分块数量/摘要、凭据与密钥槽世代，完成校验后消费/移出暂存记录（内存后端 drain 而非克隆全量记录），按 §8.2 的有界 revision 分批写入 `record_revisions`/当前物化状态（若尚无 Manifest 则创建初始 Manifest 版本 1），将 vault 置为 `active`、写 outbox、清理暂存表并返回最终 head revision。
11. 客户端从最终 head revision 的一致性快照重新解密，核对条数、回收站、分类标签和规范化语义摘要，成功后才切换远程权威。**只有激活成功后才展示新在线恢复码**；若激活成功但响应丢失，客户端用 `GET /v1/vault/{vault_id}/migration/{operation_id}` 查询结果并展示安全暂存的同一恢复码。若本地暂存码丢失，主密码仍可登录并重新生成恢复码。若激活成功但客户端核对失败（条数/摘要/AEAD 不一致），服务端 vault 已是 active，不能 abort 回滚；客户端必须保持未信任/只读并重试全量同步，持续失败则提示用户保留原 `.pkk` 重新创建 vault/迁移或联系管理员执行恢复，不得静默切换权威或展示部分数据。
12. 原 `.pkk` 保持只读备份，旧恢复码只对旧备份有效；用户另行确认何时删除。

### 14.2 维护期与故障语义

- `provisioning/migrating/restoring` 状态拒绝普通读写，返回 `vault_not_active` 或 `maintenance_in_progress` 与 `Retry-After`；状态变化通过 `vault_state_changed` 通知和轮询可见。
- 维护操作只允许一个 active owner；lease 是崩溃接管机制，不是依赖客户端时钟的冲突排序；`heartbeat`、`takeover`、状态查询均为维护会话授权的接口。
- `abort` 只删除未激活暂存，不影响旧库或已激活状态；激活后不能通过 abort 回滚成空库；`provisioning` 账号的清理/重试需显式操作（可用 `DELETE /v1/account` 释放用户名，需维护会话与确认），不能自动变成 active 空库。
- 其它已登录设备在激活后收到维护状态变化，锁定旧状态并执行全量同步，不能把半截暂存当成正式库。
- 大型普通导入使用 `maintenance_operations.kind=import` 复用同一暂存/激活机制；激活写入与迁移一样必须按 §8.2 的 revision 上限拆分成多个有界 revision，不能把所有导入记录塞进单个 revision；小批量编辑使用 §9 的单事务批次。当前阶段服务端维护接口仅启用 `kind=migration`，未开放 `kind=import` 时明确拒绝请求而不静默忽略。
- 迁移、导入的暂存总量、分块数、单块大小和激活后 revision 数量都受硬上限约束，超出时提前拒绝而不是在激活阶段部分提交。
- 二期 DEK 轮换可复用维护框架，但一期不开放其 operation 类型、接口或 UI。


---

## 15. 部署、备份与运维安全

### 15.1 部署基线

- 全站强制 HTTPS，数据库不直接暴露公网；服务进程使用非 root 用户并限制文件/网络权限。
- OPRF 服务端秘密、数据库凭据和备份密钥放在真正独立的 KMS/HSM、账户或主机中。若实际部署把数据库和这些秘密放在同一台主机/root 边界，文档和 UI 必须明确“不具备独立泄露边界”，不能声称等同外部 KMS。
- 配置请求体、密文、批次、历史快照、暂存、页面、连接数和执行时间上限；登录、刷新、同步和 WebSocket 分别限流。实时通知当前按单实例本地广播设计（§10.4）：多实例部署时连接在非处理实例上的客户端可能错过 WS 通知或撤销主动关闭，必须依赖客户端轮询与 HTTPS 同步兜底，或保持单实例部署；多实例 WebSocket 推送需要后续引入 `LISTEN/NOTIFY` 或外部 Pub/Sub。`pnb-server` 对认证/setup/refresh、设备接口 `/v1/devices*` 以及 WebSocket 票据/升级路径（`ws_ticket`/`ws` 限流 class）按客户端 IP 实施 60 秒固定窗口、每类 60 次的内存限流，超限返回 `429 rate_limited` 与 `Retry-After`：直连使用 peer IP，本机 loopback 反向代理读取 `X-Forwarded-For` 最右侧一项（要求代理覆写或追加该头，不能信任客户端提供的左侧值）；IPv4-mapped IPv6（`::ffff:a.b.c.d`）在判断 loopback 与归并限流前缀前先规范化为 IPv4，避免所有映射地址落入同一桶；纯 IPv6 按 /64 前缀归并，限流桶总数设 4,096 硬上限并按窗口时间淘汰最旧桶。待处理 login/reauth 中间态全局各设 10,000 条硬上限，单用户名 pending login 与单账号 pending reauth 各设 64 条上限，检查与插入在同一锁内完成；活跃 setup operation 上限 10,000。PostgreSQL 后端启动及周期清理过期 `setup_operations`、`idempotency_keys`、未被维护引用的过期 `maintenance_sessions`、过期/已撤销会话、终态操作残留的 `staged_records`/`staged_record_ids`、超过 24 小时保留期的终态 `maintenance_operations` 与 `credential_rotations`、过期 `ws_tickets`、已发布超过 24 小时的 `outbox`/`vault_state_events`（已发布事件按 `published_at` 部分索引分批，每表每轮最多删除 10,000 行；`sessions(expires_at)`、`sessions(revoked_at)`、`maintenance_sessions(expires_at)`、`outbox/vault_state_events(published_at)` 建索引支撑清理），清理任务错误写入日志，优雅关闭时中止清理与派发后台任务、关闭本地通知 hub 并关闭连接池。内存后端仅在已认证 HTTP 请求记录日志或创建维护会话时按 60 秒间隔惰性清理过期会话、维护会话、幂等缓存、过期 `ws_tickets` 并裁剪 in-memory outbox 历史，以及终态迁移（终态迁移保留 24 小时），并限制 setup/session/maintenance session 总数；删除 provisioning 账号时同步清理该账号的 pending login/reauth、ws_tickets 与迁移状态。边缘代理仍需独立限流与连接数限制。
- 安全日志只记录请求 ID、账号/库 ID、版本、状态码、延迟、设备 ID 和必要操作类型；不记录 OPAQUE 消息体、注册记录、密码/恢复码/export key、令牌、WS 票据、密钥材料、密文正文或条目明文。账号是否存在不得通过日志差异泄露。
- **服务端后端与配置**：`pnb-server` 在设置 `PNB_SERVER_DATABASE_URL`（或 `DATABASE_URL`）时连接 PostgreSQL 并启用持久化后端；两者都未设置时回退到内存后端（每次启动随机生成临时 `ServerSetup` 且状态易失），仅供本地开发/测试，不得用于生产。PostgreSQL 后端的 OPAQUE `ServerSetup` 不写入数据库，必须通过 `PNB_SERVER_SETUP_HEX`（hex 编码）或 `PNB_SERVER_SETUP_FILE`（原始序列化字节文件，当前套件为 128 字节）提供：`pnb-server --generate-setup` 输出 256 个 hex 字符（可直接作为 `PNB_SERVER_SETUP_HEX`，或写入后自行解码备份），`pnb-server --generate-setup-raw` 输出 128 字节可直接重定向到 `PNB_SERVER_SETUP_FILE` 的原始字节（与 256 字符 hex 解码后同长，均用完显式 flush；各次调用独立随机生成）；空环境变量视为未设置以允许回退到另一种来源，文件必须是普通文件（Unix 打开时使用 `O_NOFOLLOW | O_NONBLOCK` 拒绝符号链接且避免 FIFO 阻塞，打开后再按文件句柄校验类型/属主/权限/大小）、大小不超过 64 KiB、属主必须是当前进程有效用户且权限不向组或其他用户开放（`mode & 0o077 == 0`，例如 `chmod 600`；含组或其他权限的 `560` 会被拒绝），读取与 hex 解码字节用零化缓冲保存；该秘密须持久备份并独立于数据库及其备份，重启或换机时更换会导致存量凭据无法登录。监听地址由 `PNB_SERVER_BIND` 配置（默认 `127.0.0.1:8080`）；TLS 由反向代理终止。PostgreSQL 连接启用 `tls-rustls-ring-webpki`，可使用 `sslmode=verify-ca`/`verify-full`（WebPKI 根证书校验证书链，`verify-full` 另校验主机名）或仅强制加密的 `sslmode=require`（与 libpq 一致，`require` 不校验证书链），本机/Unix socket/可信私网也可用 `sslmode=disable`。启动时在单事务事务级 advisory lock 保护下按 §8.2 规则执行内置迁移并记录版本与校验和；PostgreSQL 后端启动时同时启动周期清理任务与 outbox/状态事件派发任务（所有构造路径一致）：写入 outbox/`vault_state_events` 的事务成功提交后向进程内 `Notify` 发唤醒通知，publisher 立即按批 drain 待发布事件（单批各 256 条、连续批次上限内让出调度）；另以 2 秒间隔（`OUTBOX_PUBLISH_FALLBACK_INTERVAL_MS`）执行低频兜底轮询，覆盖进程崩溃/重启后的补发、多实例或直接数据库写入以及唤醒遗漏，空闲时不再高频查询异地数据库；`shutdown`/`close`/Drop 时中止后台任务（包括等待唤醒的 publisher 与清理任务）、关闭本地通知 hub 并关闭连接池（避免任务泄漏与池关闭竞态）；进程处理 Ctrl-C 与 SIGTERM，优雅停止时执行上述清理并记录 `server_stopped`。服务端配置校验 TTL/租约/保留期上限（10 年）及分页包装余量，避免时间戳或版本号在数据库边界回绕。PostgreSQL 可能部署在异地，连接池必须保持长连接复用（`min_connections=2`、`idle_timeout` 不淘汰空闲连接、最长生命周期 24 小时、取连接前检测并限制最大连接数），业务路径禁止在循环内逐条查库造成 N+1：批量写入先按记录 ID 集合一次性预取现存记录与墓碑、再按行数与字节数有界分组多行插入 records/history/tombstones/outbox；`setup/finish` 的凭据与密钥槽用多行插入；迁移激活按分块一次性批量写入全部记录与 outbox；快照/增量路径使用集合查询和受控分页/流式读取，不在行循环内发起查询。
- **服务端运行日志**：`pnb-server` 以 JSON Lines 写入独立目录（默认 `logs/`，可用环境变量 `PNB_SERVER_LOG_DIR` 覆盖）。HTTP 访问日志使用事件名 `http_request`，字段包含 `request_id/method/path/status/latency_ms` 和已认证会话的 `account_id/vault_id/device_id`；`path` 仅记录路径不含 query，响应头返回 `X-Request-Id`。按 **UTC 日期**每天一个文件 `server-YYYY-MM-DD.log`，暂不设单文件大小上限，跨 UTC 日自动切换并逐行 flush；默认保留 **7 天**（当天 + 前 6 天），启动及跨日时只清理文件名严格匹配 `server-YYYY-MM-DD.log`（除两个连字符外均为 ASCII 数字）且日期早于保留窗口的旧文件，不影响无关文件；Unix 上新日志文件以 `0600` 权限创建。日志事件覆盖服务启动/停止、注册/登录、vault 初始化、密钥槽读取、记录读写及错误结果（`outcome=error` + 稳定错误码）；仅写入通过校验并规范化的用户名、账号/库/记录 ID、槽/记录/操作类型、版本和结果等非敏感元数据，用户名校验失败时不得记录原始输入（仅标记 `username_valid=false`）；记录写入日志必须保留会话归属的 `vault_id`，请求携带的 `vault_id` 只能作为单独的 `request_vault_id`，成功写入时记录服务端分配的 `vault_revision`；禁止写入 OPAQUE 消息、密码、会话令牌、登录 ID、密钥槽 `wrapped_dek`、记录密文/明文。启动/跨日清理旧日志时，单个文件删除失败不得阻止清理其余过期文件：初始化时返回 IO 错误，跨日运行期将错误输出到 stderr 且不得反向中断业务操作；单次运行期写入失败同样不得反向中断业务操作。HTTP 层日志必须补充请求 ID、状态码、延迟、设备 ID 并沿用脱敏规则。

### 15.2 数据库备份与合法回滚

- PostgreSQL 定期基础备份，条件允许时启用 WAL/PITR；备份独立加密并放在不同故障域，定期真实恢复演练。
- 个人小规模部署可先设 RPO 不超过 15 分钟、RTO 不超过 4 小时，再按成本调整。
- E2EE 不防服务端删除、错误同步或勒索破坏；备份、历史版本和客户端独立导出才提供可用性。

**合法灾难恢复不能直接回退 revision 后开放服务：**

1. 管理员将 vault 置为 `restoring`，恢复数据库后生成新的 `restore_epoch`，再允许客户端进入恢复流程。
2. 已见更高 revision 的客户端检测到 epoch 变化后停止同步，不自动清除高水位；先提示用户导出当前可用的本地数据/应急备份。
3. 用户显式确认接受服务端恢复快照后，客户端清除旧高水位并执行全量同步；未确认前保持只读/锁定。
4. 全新设备无法判断恶意整体回滚的边界仍然保留；restore epoch 只解决合法灾备与既有客户端的协议冲突。
5. 恢复演练必须覆盖“旧备份恢复 + 新高水位客户端 + 用户确认 + 全量重建”。

### 15.3 在线模式的独立 `.pkk` 应急备份（规划，未实现）

- 设置/安全页提供“导出加密应急备份”，入口与明文 CSV/JSON 导出分开。
- 导出目标由用户显式选择（保存对话框默认独立文件名，如 `pnb-backup-YYYYMMDD.pkk`），不得默认写入或覆盖现有 `.pkk`（`src/paths.rs` 的 `data.pkk` 常量只用于本地模式，不能复用为导出目标）；写盘沿用临时文件+刷盘+原子替换，并在写回后验证。
- 导出在本地完成，**不依赖 OPAQUE 或服务器在线**：用户输入备份口令（可与主密码相同，但只在本地使用），客户端生成新的备份 `vault_id`、随机备份 DEK、Argon2id 参数/盐及备份口令槽和备份恢复码密钥槽。
- 备份恢复码独立生成并在文件写回验证成功后展示；整个 Document 包括回收站、分类标签和收藏按现有 `.pkk` 格式（`FORMAT_VERSION=2` / `src/header.rs`）原子写入，保留条目 ID。
- 备份口令/恢复码、备份 DEK 与在线凭据解耦；在线改密或 OPRF 轮换不会使旧备份失效，也不会更新旧备份内容，UI 应提醒定期重新导出。
- 每次导出后执行独立解锁验证，并定期用单机版/离线恢复入口做真实恢复测试。该文件是 OPRF 秘密丢失、账号不可用或服务终止时的最后逃生通道。

### 15.4 升级与兼容

- 数据库迁移必须可回滚或有前向兼容窗口；客户端先识别新协议，再开放新字段写入。
- 密钥格式、AAD、OPAQUE 套件、OPRF key ID 和记录 schema 升级分别版本化。
- 二期 DEK 轮换、全量重加密和协议升级不得与普通实时写入并发执行；一期不宣称已具备该能力。


---

## 16. 测试与验收设计

### 16.1 加密与协议测试

- OPAQUE 标准测试向量、选定版本/套件/KSF 参数固定；同一凭据多次登录 export key 稳定，错误密码不能得到会话或 DEK。
- 主密码/恢复码凭据分别对应正确密钥槽；凭据世代、包裹世代和 key version 不一致必须拒绝。
- 改主密码后旧记录仍可解密，旧 DPAPI 缓存失效；恢复码路径能认证、解锁并重设主密码。
- 跨库、跨记录、跨类型、跨版本交换密文/AAD 必须失败；同版本不同密文必须拒绝；密钥槽 AAD 绑定 `suite_id`/`oprf_key_id`/KSF 参数与世代，错配必须失败。
- 客户端拒绝服务端返回低于本地基线的套件/KSF/OPRF key 参数或未知值；`PurgeTombstone` 解密结果只允许最小固定字段，夹带旧条目内容/额外字段必须拒绝。
- 空记录、超长记录、非法 Base64、截断数据、未知枚举和未知版本有界拒绝。
- 敏感结构、OPAQUE 消息、WS 票据和调试输出不泄露秘密；登录错误与伪凭据流程不增加用户枚举侧信道。
- 客户端 v1 负载编解码：Entry/Manifest/PurgeTombstone 严格 JSON 往返、缺失/未知字段拒收、`deleted` 显式 `null`、Purge 夹带旧条目字段拒收、Manifest 名称 trim/ASCII 大小写判重与首次拼写（含 `;`/`|`/换行的旧标签必须原样保留并可往返，管理入口分隔符规则不属于编解码层）；信封与明文的 `schema_version`、`record_kind`、`operation`、`id`/`record_id` 不一致必须拒绝；错误密钥/库/`key_version`、AAD 字段篡改、截断、超限与非法 JSON 均安全失败；密码/API 密钥字段与编解码缓冲使用 `Zeroizing`，`EntryPayload`/`PreparedMutation` 不 Clone 且 Debug 脱敏，错误 Debug/Display 不含明文、密文、serde 原始错误或令牌。
- 客户端数据面与原语：`snapshot`/`delta` 精确固定 query（含/不含 `after_record_id`）、`limit=0` 本地拒绝、通用路径仍拒绝 `?`、URL/query 不含令牌、安全 GET 重试保持 query 一致且响应正确解码；`put_record`/`write_batch`/`PreparedMutation` 成功、`Idempotency-Key == encode_id_hex(mutation_id)`、自动重试与重复 `submit` 复用完全相同字节和幂等键、服务端幂等重放返回相同结果且只分配唯一 revision；本地校验拒绝空批、超过记录/字节上限、重复 `record_id`、`mutation_id`/`vault_id`/信封/Manifest 基准不匹配、`base_version` 溢出与超过 8 MiB 的精确请求体且不发起网络请求；新 PreparedMutation 使用不同随机 `mutation_id`；PreparedMutation 帮助覆盖 Entry 创建/更新、Purge、Manifest 更新和原子批次；409 `version_conflict`/`manifest_conflict`/`record_purged` 映射类型化 `WriteConflict`（合并 `conflict`/`conflicts`、安全诊断字段）且不自动重试，其它 409/4xx 仍为错误；批次冲突整批无提交，按 `record_id` 读取当前密文解码后以新 `mutation_id`/新字节重试成功。
- 客户端响应关联回归：`get_record` 与 `read_current_record` 收到同库另一条合法记录的 200 JSON 或错误 vault 的合法密封记录时必须拒绝为固定安全 `InvalidResponse`，不得返回或解码错配记录；`put_record`/`write_batch`/`PreparedMutation` 收到 200 但 `mutation_id`/`record_id`/`record_version` 不匹配，或批次 `results` 缺失、多余、重复、未知 `record_id`、版本不符时必须返回安全错误且只发出一次请求，错误 Display/Debug/文案不含令牌、明文或密文；合法响应（批次结果乱序）正常通过；错配后同一 `PreparedMutation` 再次 `submit` 复用相同请求体字节与 `Idempotency-Key` 并成功（模拟响应丢失/错配后的幂等重放）。

- 客户端同步状态机与检查点：多页全量快照固定 `snapshot_revision`/`restore_epoch`/`min_retained_revision`、页内跨页记录严格排序与 `next_after_record_id` 校验、缺失/重复 Manifest 拒绝、同版本不同密文拒绝、不同绑定检查点按新基线、所有失败保留旧文档与旧检查点；`SyncCheckpoint` 严格二进制往返、截断/尾部/超限/乱序重复/零世代拒绝与大小/记录数上限、绑定与世代 helper、`MemorySyncStateStore` 替换/清除/脱敏与固定错误文本；增量页版本规则（已有记录恰好 +1、新条目从 1、墓碑仅删除现有条目、同版本相同密文去重、同版本不同密文/版本倒退/跳号/墓碑后复活/固定 Manifest 非 Manifest 冲突/重复 Manifest 拒绝）、`next_cursor`/`latest_revision`/`has_more`/`change_revision` 连续性与记录排序、整页校验后先写检查点再原子应用、存储失败不推进且已提交页面保留；`snapshot_required` 高水位回退进入 `RestoreRequired`、否则自动回退全量、历史缺口与 `min_retained_revision`；`RestoreRequired` 对 epoch/世代/key version/revision 倒退/检查点记录缺失保留高水位与文档且必须显式接受，清除检查点失败保持 `RestoreRequired`，清除后全量失败保持空文档可重试；会话集成覆盖 `token_expired` 原请求刷新重放一次与二次过期锁定清理、致命错误代次感知清理、旧代次在途成功/致命错误不覆盖新会话、代次变化清空旧明文/墓碑、手动锁定保留检查点；实时驱动覆盖先同步再取票、每次连接新票、可重连票务/连接失败退避恢复、永久性票务错误不重试直接退出、WS 与轮询兜底互补、WS 通知触发增量、重复/乱序/错误 vault 通知忽略、终态 `RestoreRequired`/`Error` 不被状态通知改写、状态/epoch 变化不自动接受恢复、手动锁定与撤销 Close 清理退出及可停止。

### 16.2 服务端集成测试

- PostgreSQL 集成测试由 `PNB_TEST_DATABASE_URL` 启用，未设置时跳过；每个用例创建并清理独立临时数据库（异常 panic 时也需守卫清理），角色需具备 `CREATEDB`，结束时使用 `DROP DATABASE ... WITH (FORCE)`。真实数据库用例必须覆盖迁移版本记录与校验和幂等、`record_revisions` append-only 与一致性触发器、受控级联删除守卫、setup/登录/刷新单次宽限重试与固定截止时间/宽限外重用族撤销/重认证会话绑定、幂等回放与请求哈希冲突、并发 CAS 单赢、快照隔离与分页期间并发修改、`min_retained_revision`/历史缺口、跨账号拒绝、重复 vault_id、provisioning 账号删除、墓碑防复活、迁移暂存记录 ID 查重与 Manifest 标记、abort owner/lease 过期 takeover/`chunk_hash_mismatch`/并发激活拆分及服务重启后的数据持久化。
- 客户端 `client-core` 高层会话管理（`SessionManager`/`SecretCache`）的缓存解锁、在线刷新、单飞刷新与凭据轮换必须在内存后端用例之外同时具备真实 PostgreSQL 集成覆盖：通过真实回环 HTTP 服务完成初始化与登录并写入版本化缓存；手动锁定保留缓存后，`unlock_with_cached_secret()` 经真实刷新恢复同一 DEK 且更新缓存中的 refresh token（再次锁定后仍可缓存解锁）；由 master 会话经主密码重认证及高层 `begin_rotation`/`prepare_finish`/`submit` 发起 recovery 跨槽轮换，`apply_rotation` 保持 master 会话 Unlocked、access token 与 DEK 不变并更新 recovery 世代、槽世代与缓存绑定，轮换后缓存解锁仍恢复同一 DEK；由解锁中的 master 会话经主密码重认证发起 master 槽凭据轮换并调用 `apply_rotation` 后，当前 master 会话、内存密钥与缓存被清除并置 `Locked`（`CredentialGenerationChanged`），旧 access token 被真实服务端拒绝（`session_revoked`）、旧缓存（含重新放回的旧缓存副本）不能再用于解锁，旧主密码失效而新主密码/新主槽可重新登录并恢复同一 DEK；解锁会话上多个并发任务携带同一过期 access token 同时调用 `refresh_after_token_expired()` 时，真实 `/v1/auth/refresh` 只发出一次，全部调用取得同一新 access token 而代次不变且缓存 refresh token 同步更新，之后可直接再次过期刷新并在零宽限下用缓存解锁验证新 refresh token 有效（证明真实 PostgreSQL 旋转/宽限语义与内存后端一致）；会话撤销或登出后刷新/缓存解锁失败并清空缓存与内存 DEK。
- 跨账号访问凭据、密钥槽、当前/历史记录、维护操作、设备会话和 WebSocket 均被拒绝；`GET /v1/devices` 返回当前有效会话（`current` 标记当前会话、最多 1,000 条），`DELETE /v1/devices/{session_id}` 幂等撤销同账号会话并使 access/refresh 立即失效，跨账号/不存在返回 `session_not_found`。
- WebSocket 真实 PostgreSQL 与内存后端集成测试必须覆盖：`POST /ws-ticket` 请求/响应严格 DTO（未知字段、非法 JSON、query 拒绝（含裸 `?` 且不消费票据）、缺失/无效 access token、跨 vault/账号）；票据一次性消费、重放拒绝、过期、全局/每账号容量与限流（真实 PostgreSQL 并发签发严格上限：70 并发下仅 64 张成功、其余 `429 rate_limited` 且库内恰 64 行）、连接后握手 `Authorization` 校验与 query 拒绝（含裸 `?` 且不消费票据）、缺票据/重复头/未知票据/跨 vault 拒绝、票据过期；消费时重新校验会话撤销/过期、`session_epoch` 失配（`session_revoked`）、凭据世代与 key slot 世代/key version 失配（`credential_generation_changed`）；所有成功写入提交后经 outbox publisher 收到 `vault_changed`，迁移 `start`/`activate`/`abort` 收到 `vault_state_changed`，幂等重放/冲突/失败/未提交事务不产生通知；`vault_state_events` 广播使用事件行自身记录的 `restore_epoch`（`outbox` 使用 vault 当前 `restore_epoch`）；慢消费者 lag 与连接上限（全局/账号/vault）触发关闭或 `429 rate_limited`（`Retry-After`）；入站超过 4 KiB 的帧/消息触发连接关闭并释放订阅计数，合法小 `Text`/`Binary` 数据帧直接以 `1008 unexpected_data_frame` 断开并释放订阅计数，`Ping` 自动应答但不刷新空闲、仅 `Pong` 刷新 `last_seen`；断线期间缺失通知通过 HTTPS delta/快照与轮询补偿，重连使用新票据；SQL 触发器拒绝 account/vault/session 不一致的 `ws_tickets` 行，`delete_account` 级联清理相关行；日志不泄漏票据/令牌/密码/恢复码，握手访问日志不查询会话表或记录账号字段；WebSocket 路径严格匹配 `/v1/vault/{32 位小写 hex}/ws` 与 `/ws-ticket`，相似路径不进入 ws 限流桶也不跳过会话查询。
- 会话撤销主动断开与票据清理回归：logout、delete_device、refresh token 族重放、master 轮换（关闭账号下全部 master/recovery 会话）、recovery 轮换（仅关闭 recovery 会话并保留 master 会话及其连接）、delete_account 提交成功后，已建立连接收到 `1008` Close 帧且 reason 为稳定机器码 `session_revoked`/`credential_generation_changed`，hub 计数归零或仅保留未受影响会话并清理空通道，被撤销会话的未用 `ws_tickets` 被删除/升级拒绝；其它设备连接保持并可继续收到通知，新登录会话可正常建立 WS；失败校验、冲突、回滚、跨账号或不存在目标不关闭任何连接；票据已消费但尚未订阅时的撤销竞态由有界 session tombstone 拒绝（旧票据重放/旧 session 订阅失败），tombstone 过期与容量上限有界清理；连接容量 `429` 时拒绝升级不遗留连接/订阅计数、票据已消费、重新申请新票据后可连接；PostgreSQL 校验对应 `ws_tickets` 行已删除且 consume/撤销并发锁序无死锁。
- **并发写入下的快照分页**：记录在第 1 页后修改/删除，后续页仍精确属于 R；响应应用后恰好对应 next_cursor。
- 增量不混入大于 next_cursor 的记录；同批 revision 不跨页，历史缺口/过旧游标/min_retained_revision 正确要求全量。
- 同一记录 CAS 只能成功一个；不同记录并发写入 revision 不重复、不倒退；purge 后 create/update 永远拒绝。
- 响应丢失后的原字节重试返回第一次结果；相同幂等键不同请求哈希失败；Authorization 不参与请求哈希。
- 批量冲突整批无提交，409 后可按 record ID 重新读取当前密文。
- 被窃取普通 access token 调密钥槽写入不存在/被拒绝；无近期 OPAQUE 重认证或 maintenance purpose 不匹配不能 rotate，改密与并发轮换 CAS 只有一个成功；master/恢复码轮换分别推进对应 credential/slot generation 与 vault generation，旧凭据失效、旧凭据槽不能解开，master 轮换撤销全部会话、恢复码轮换保留 master 会话及并发中的 master 登录/重认证 pending、仅撤销 recovery 会话，GET rotation 结果幂等且 active 重试请求不一致返回冲突，新 start 使旧 staged 变 aborted。
- OPAQUE registration 与 wrapped DEK 在 rotate/finish 原子激活；初始 setup/finish 的 empty/migration 两种模式、双凭据注册、setup token 授权、失败幂等查询/续传/放弃，以及不会暴露正式空库均正确。
- 恢复码只在激活成功后展示：普通改密/重生成恢复码、setup 和 migration 三条路径在激活响应丢失/本地暂存丢失时的处理正确；activate 后不能通过 abort 回滚。
- OPRF 正常轮换保留旧 key 直至存量迁移完成，需要用户输入主密码；轮换中途失败可重试，旧 key 被提前 retire 会阻止上线。OPRF 丢失分别测试“事故前会话（`created_at < lost_at`，事故后普通 refresh 不取消资格）+ 可信解锁设备 + 人工一次性恢复票据”的紧急重注册、“缺票据被拒绝”“无有效会话时只能走独立 `.pkk` 恢复”“不可恢复时的明确失败”，并验证 `last_refreshed_at` 只作审计。
- 迁移 lease 内续传、heartbeat、状态查询、过期重认证 takeover、缺失分块、重复分块、并发激活和激活响应丢失均正确；`chunk_hash` 不匹配被拒绝；半截迁移对普通客户端不可见。
- 大型迁移/导入激活拆分为多个不超过 §8.2 上限的 revision，已有客户端 delta 可分页拿到完整 revision 且不超响应限制；迁移激活后核对失败分支保持未信任/只读且不可 abort。
- refresh token 旋转宽限用前一个哈希/宽限截止时间实现，宽限重试最多消费一次且不延长固定截止时间，消费后再次重放旧令牌返回 `invalid_token`（不触发族撤销），未消费 previous 在零宽限同秒或宽限外重放才撤销整个会话族；`/auth/reauth` 才能取得维护会话并绑定签发会话与 epoch，access token 单独不能调用 rotate/迁移激活。
- setup token 在多次 `register/start|finish`、GET、finish/abort 间的绑定/消耗/TTL/幂等语义、已完成 setup 的 mode 一致性、活跃 setup 数量上限；双凭据注册、并发 setup/finish 的用户名唯一约束、匿名限流与过期清理；`GET /v1/vault`、`GET /v1/protocol/params`、`rotate/{rotation_id}` 结果查询和 `DELETE /v1/account` 的 provisioning 清理及 pending/迁移状态清理。
- 分类/标签 `base_manifest_version` 冲突（并发新建/改名/删除引用）、超过 1,000 条引用的重命名拒绝且不部分提交、标签分隔符与 ASCII 大小写规范化、回收站自动清理使用服务端 Date/校准时间并忽略并发 Purge 409。
- 幂等键对 2xx/409/校验错误/5xx 的缓存规则、不同请求哈希拒绝、`Idempotency-Key` 格式限制；delta 的 `limit` 小于单 revision 时至少返回一个完整 revision（不空转死循环）；单条 256 KiB/单批 8 MiB/单页硬上限边界。
- access token 为不透明随机值且仅存哈希，账号级 `session_epoch` 递增 O(1) 使旧 token 失效；墓碑集合拒收低版本重放；DPAPI 锁定策略与安全设置拆分回归。
- 通知只在提交后发生；通知丢失/乱序/自己推送先到/token 过期可恢复，WS 票据不出现在 URL 或日志。
- 合法数据库回滚生成 restore epoch；已有高水位客户端不会永久卡死，也不会未经用户确认自动接受旧快照。
- 客户端 `SyncEngine` 与真实 PostgreSQL 组合覆盖：严格 v1 Manifest 建立空库后，多页全量快照与增量在真实服务端上核对条目/墓碑/Manifest 版本、游标与本地检查点；`PreparedMutation` 版本冲突必须返回类型化 409，随后 `read_current_record`（`get_record` 完整流程）重读当前密文并按新版本重试成功；`restore_epoch` 变更使全量/增量进入 `RestoreRequired` 且整份文档（Manifest、全部条目与墓碑、密文与应用修订）和检查点逐字节不变，只有显式 `accept_restore_snapshot` 才重建；同绑定高水位高于服务端 head 触发 `RevisionRegression`；抬高 `min_retained_revision` 使增量返回 `snapshot_required` 并由同步入口安全回退全量，失败阶段整份文档与检查点不变；新建引擎的全量结果必须与增量引擎的完整文档指纹及完整检查点版本表一致。
- 服务端日志按 UTC 日切分、7 天保留窗口清理且不误删无关文件、JSON 保留字段不可被业务字段覆盖，日志中不得出现密码、OPAQUE 消息、会话令牌、密钥材料、密文正文或条目明文。
- 一期不包含 DEK 轮换测试或上线承诺；其二期测试另行立项。

### 16.3 Windows 真机验收

1. A 新增/修改，B 无需手动刷新显示正确结果；并发同条编辑产生冲突而不静默覆盖。
2. B 未锁定断网重连可增量补偿；**锁定后或进程重启后的解锁执行全量同步**。
3. 会话撤销/改密后旧 access token 立即失效；普通过期可刷新，明确撤销会清空 DEK 并锁定。
4. A 修改不同条目时 B 的当前编辑不被刷新打断；旧后台任务不能填回已锁定界面。
5. 批量收藏、回收站、彻底删除、分类标签和冲突后重新读取均保持多端一致。
6. 迁移中断续传、激活后新恢复码展示、旧 `.pkk` 备份可打开；规划中的在线独立 `.pkk` 导出在实现后还应可离线解锁。
7. DPI、窗口锁定、剪贴板清空与本地版 Windows Hello 无回归；在线版 Windows Hello 仅用于二级密码库解锁，账号会话失效或重新登录仍需 OPAQUE 认证。
8. 在线版产品隔离：首次启动（无本地 `data.pkk`）不出现创建/解锁本地密码本页面，只显示 QQ 风格在线登录页；主界面不显示导入/导出与设置入口；本地 `pnb.exe` 与在线版可同时运行且窗口位置/单实例互不干扰；`--selftest` 在线启动页检查通过。
9. 在线注册闭环：登录页可完成 OPAQUE 注册创建空库；成功后一次性展示恢复码，未确认关闭有警告且放弃保存时不自动登录而提示手动登录，确认后自动登录先完成账号认证，再因新设备强制设置二级密码后进入空主界面；重名、非法输入、限流/服务器错误、断网、finish 响应丢失分别给出固定分类提示，无法确认结果时不诱导重复注册；注册中锁屏/空闲/手动锁定会取消在途任务、清除凭据与恢复码弹窗且不会自动进入主界面；注册超时与注册后自动登录失败提示账号可能/已创建并引导改用在线登录核对；互斥锁定与剪贴板/Hello 设置无回归。
10. 两阶段登录与 QQ 登录页：账号历史下拉项与账号编辑框均只显示纯用户名（不带服务器后缀，窗口缩放/选中后也不混入服务器）；**开发版**：服务器框来自全局 `cache\server.txt`，预填账号/下拉选中账号/手输改账号均不改动服务器地址框，记住密码与自动登录勾选只在该账号 `.pnb` 的 `origin` 与当前服务器框规范化 `origin` 一致时才带出；展开态只浏览不改表单，收起态方向键改选回填密码与勾选但不移焦点，收起态回车执行登录；手输改账号保留服务器框并清掉密码与勾选。**正式版（`pnb-online.exe`）**：登录页、创建账号对话框、恢复码重置对话框以及二级解锁页全程看不到任何服务器输入行、服务器地址文字或服务器 URL（含 `https://` 字样），`%LOCALAPPDATA%\PasswordNotebook` 下不存在也不生成 `server.txt`/`cache\server.txt`（已有 `cache\server.txt` 首启即删）；用 `PNB_OFFICIAL_SERVER_URL="https://..."` 打包后登录、注册、恢复码重置均连该固化地址（未固化时只提示通用「未配置服务端连接」文案且不弹手填框）。登录后停在二级解锁/设置页，新设备首次登录必须设置二级密码（而 `.pnb` 被临时独占锁定导致读取 I/O 失败时，登录页不写坏原 `.pnb`、不生成备用分叉文件，二级解锁仍留在普通密码解锁页提示重试，不进入强制设置页）；错误二级密码、确认缺失的本机内嵌 vault-key、绑定/密钥版本变化均有固定分类提示；正式版服务器框任何布局/缩放后均同时满足 `IsWindowVisible=false` 与 `IsWindowEnabled=false`；`CON.txt` 等带点保留名账号可正常建档为 `_CON.txt.pnb` 且登录读写正常；损坏（DEK 长度错/`key_version=0`）的 `quick_unlock` 槽位读取后仅该字段被清空、账号记住密码与内嵌 vault-key 保留；Windows Hello 仅在 Hello 可用且快速解锁缓存存在时显示并可进入主界面；主界面「锁定」、空闲与锁屏保留账号会话回到二级解锁页，登出保留账号历史与记住密码、清除自动登录并回到预填的登录页；删除 `%LOCALAPPDATA%\PasswordNotebook\<账号>.pnb` 后重启，该账号从下拉历史与预填消失且不再自动登录，其它 `.pnb` 不受影响；首次启动清理旧 `client-settings.json`/`online-remembered.bin`/`online-vault-key-*`/`online-quickunlock-*` 等散文件，但保留 `quickunlock.dat` 与 `pnb.log`；所有超时/锁屏/手动锁定取消在途任务、清除凭据且不会自动进入主界面。
11. 自动登录与恢复码重置：勾选自动登录并完成密码库解锁后重启，账号会话自动恢复但停在二级解锁页；Hello 可用且快速缓存存在时自动弹出一次验证，否则等待二级密码；会话缓存失效会清除自动登录并提示重新登录；恢复码可同时重置登录密码与本机二级解锁密码，旧登录密码失效、新登录密码与新的二级密码均可使用，记住密码/自动登录/快速解锁缓存被清除（即使重置任务在落盘期间被取消也不跳过旧快速解锁缓存清理）；恢复码无效、重置失败、登录密码已重置但解锁密码保存失败均有固定提示；重置超时/锁屏/登出取消后不会产生迟到成功。

### 16.4 一期上线门槛

- 阶段 0 OPAQUE crate 依赖 spike 必须在现有依赖与 Windows 交叉目标通过，并完成官方标准测试向量、体积评估与 pre-release 维护/审计状态复核（见 §13.2）。
- 自动化测试、PostgreSQL 集成测试和上述并发/故障测试全绿。
- 独立安全审查覆盖 OPAQUE、OPRF 生命周期、密钥槽维护会话、授权、CAS、快照历史和日志。
- 完成备份恢复、合法回滚、OPRF 轮换/丢失、服务端重装、迁移续传和独立 `.pkk` 恢复演练。
- 明确展示元数据、恶意服务端回滚和弱密码在复合泄露下的剩余风险；不宣称未执行的真机/生产验证。


---

## 17. 分阶段实施与工期估算

以下为一名熟悉 Rust、能够全职投入开发者的粗估，不是承诺工期：

| 阶段 | 内容 | 粗略工期 |
|---|---|---:|
| 0. 协议定稿与依赖 Spike | 威胁模型、OPAQUE crate/依赖兼容 spike、套件与凭据流程、密钥世代、信封、CAS、错误码 | 1–2 周 |
| 1. 核心改造 | `EncryptedRecord`、OPAQUE 集成、export key/HKDF 密钥槽、RecordCodec、篡改测试 | 2–3 周 |
| 2. 服务端 MVP | OPAQUE/会话、PostgreSQL、不可变历史、快照/增量、setup/维护状态机、幂等 | 2–3 周 |
| 3. 客户端远程化与异步 UI 改造 | 后台网络、写路径异步/草稿/PostMessage、VaultService 门面调整、全量/增量同步、锁定状态机 | 3–5 周 |
| 4. 实时、冲突与迁移 UI | WebSocket、重连、冲突 UI、批量事务、迁移向导、撤销/草稿提示 | 2–3 周 |
| 5. 加固与 Beta | 真机双端测试、备份恢复、限流、文档、安全复核 | 2–3 周以上 |

合计约 **12–19 周到可用 Beta**；其中 Win32 写路径异步化、草稿态、PostMessage 回调、冲突与迁移界面约占 5–8 周（现有 `src/win/main_ui.rs` 约 138 KB、94 处同步 `vault.*` 调用是主要风险），其余为服务端/协议/OPAQUE KMS/同步与测试。如果增加以下需求，应单独追加评估：

- **二期 DEK 轮换**（维护 lease、分块暂存、原子启用及其他设备重新认证）。
- 离线编辑与自动合并。
- Passkey/MFA。
- 多保险库与团队共享。
- 强抗回滚的透明日志或客户端联合签名。
- 浏览器/移动端。
- 公网多用户运营、计费和高可用。

生产公网服务建议在 Beta 后另留 **4–8 周或更多**进行压力测试、故障演练、运维完善和外部安全审计。

---

## 18. 主要风险与应对

| 风险 | 应对 |
|---|---|
| 直接把整库 `save()` 搬到 HTTP，继续静默覆盖 | 从第一期就使用记录级 CAS 和全局同步游标 |
| 主密码改密与 DEK 版本混用 | 分离 `password_generation`、`key_version`、`record_version`、`vault_revision` |
| 为单密码体验把密码明文交给服务端，或自写 PAKE | 使用经过评审的 OPAQUE；仅以客户端 export key 派生 KEK，禁止额外密码哈希/直接 KEK 旁路 |
| OPAQUE 凭据与 DEK 包裹槽世代错配或非原子轮换 | 独立凭据世代、AAD 绑定、暂存注册与维护态 CAS 原子激活 |
| 当前行无法提供历史一致快照或游标混入未来状态 | 追加式不可变 `record_revisions`，快照/增量均满足 next_cursor 精确不变量 |
| 仅靠 WebSocket 推送造成丢更新 | 通知只是提示，HTTPS 游标同步才是权威 |
| 超时重试生成重复条目 | 全链路幂等键和请求哈希 |
| 彻底删除被其它端复活 | 加密墓碑、版本检查、过期游标全量重同步 |
| 拖库与 OPAQUE 服务端秘密同时泄露后弱密码被离线爆破 | 强主密码建议、登录限流、OPRF 服务端秘密独立保管且可恢复备份，禁止额外直接密码 KEK 旁路 |
| OPRF 轮换/丢失导致存量凭据无法解开 DEK | 秘密可恢复备份、key ID 多密钥并存、在线重注册重包、事故前有效会话 + 人工一次性恢复票据的紧急重注册（不可验证旧密码的风险受控）和独立 `.pkk` 恢复演练 |
| 被窃会话滥用 OPRF 紧急重注册或 setup 用户名抢注/枚举 | 一次性人工恢复票据绑定 account/vault/session + 审计；匿名限流、setup 过期清理、用户名只在 setup/finish 唯一约束占用、注册与登录响应防枚举 |
| 分类/标签大批量重命名或并发悬挂引用 | `base_manifest_version` CAS、原子批次单分类/标签引用上限、拒绝拆批、二期稳定 ID |
| Win32 同步 UI 改造成本低估 | 阶段 0 依赖 spike、写路径异步/草稿/PostMessage 改造、独立估算与真机 UI 验收 |
| 初始化/迁移/导入状态错乱暴露空库或部分库 | setup token 与维护会话分离、provisioning/migrating/restoring 拒绝普通读写、单一激活事务与 abort/续传测试 |
| 大型导入/迁移激活 revision 过大破坏 delta 游标/页上限 | 每个 revision 受硬上限约束，激活按上限拆成多个有序 revision |
| 误认为 E2EE 能防删除和整体回滚 | 备份、高水位、restore epoch 与用户确认，并公开剩余边界 |
| 网络调用阻塞 Win32 UI | 后台同步任务、有界 channel、代次取消、主窗口消息派发 |
| 一次同时重写 UI、存储和部署 | 保留 UI，以门面替换数据层，分阶段验收 |

---

## 19. 推荐的一期最终范围

建议正式立项时把一期冻结为：

1. 单账号单保险库，多 Windows 设备同时登录。
2. PostgreSQL 保存密钥槽、当前密文、**追加式不可变 `record_revisions`**、永久防复活标记、版本和 outbox；一期不做历史自动 GC。
3. 使用经过评审的 OPAQUE：同一主密码登录即解锁，主密码/恢复码使用独立凭据槽；密码、export key 和 DEK 不发送服务端。
4. OPRF key ID、套件/KSF 参数、外部秘密隔离、多密钥轮换和丢失恢复流程进入一期验收；OPRF 秘密要求可恢复备份，紧急重注册仅限事故前有效会话 + 人工一次性恢复票据并明确残余风险。
5. 每条记录 AES-256-GCM 独立加密；回收/恢复为 Entry Upsert，purge 为不可逆加密墓碑。
6. 快照和增量都以不可变历史为依据，应用结果恰好对应 next_cursor；WebSocket 仅通知，HTTPS 为事实来源。
7. 在线写入、记录级 CAS、原子批次（含 `base_manifest_version` 与分类/标签引用上限）、幂等重试规则、冲突提示/保留副本及按记录重新读取；Access Token 采用不透明随机值。
8. 凭据与 DEK 包裹槽只能通过近期 OPAQUE 重认证后的单一维护事务变更，无通用密钥槽写接口。
9. 初始 setup 与旧 `.pkk` 迁移统一使用 `setup_operations`/`staged_credentials`、provisioning setup、setup token/维护会话分离、provisioning/migrating/restoring 状态、lease、心跳/接管/查询、暂存分块、断点续传和原子激活；新恢复码仅激活成功后展示；一期迁移仅支持新账号 provisioning vault。
10. 断网只读、无离线编辑队列；锁定/重启后全量同步，未锁定短暂断线才增量补偿。
11. 共享/本地设置分离（安全本地策略由 DPAPI 保护）、restore epoch 灾难恢复、独立 Argon2id `.pkk` 应急备份及恢复演练。
12. 同仓 workspace、阶段 0 OPAQUE 依赖 Spike、客户端/服务端独立构建 profile、Win32 写路径异步化/草稿态改造纳入一期；**DEK 轮换明确移到二期**，一期只保留 key version 扩展点。



这套范围能实现“数据在服务端、单密码登录即解锁、多地同时在线、实时同步、拖库不直接泄露明文”，同时避免在第一期同时承担离线 CRDT、团队共享和恶意服务端强抗回滚的复杂度。
