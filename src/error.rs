use std::fmt;

#[derive(Debug)]
pub enum VaultError {
    /// 文件读写失败。
    Io(std::io::Error),
    /// 文件结构损坏，或不是密码本文件。
    Format(String),
    /// 加解密失败（除「密码错误」外的技术性失败）。
    Crypto(String),
    /// 登录密码或恢复码不正确。
    WrongSecret(&'static str),
    /// 处于锁定状态。
    Locked,
    /// 在线模式下只能通过后台命令写入，本地写接口一律拒绝。
    ReadOnly,
    /// 找不到目标条目。
    NotFound,
    /// 输入不合法。
    Invalid(String),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultError::Io(e) => write!(f, "文件操作失败（{e}）"),
            VaultError::Format(m) => write!(f, "{m}"),
            VaultError::Crypto(m) => write!(f, "{m}"),
            VaultError::WrongSecret(m) => write!(f, "{m}"),
            VaultError::Locked => write!(f, "密码本已锁定。"),
            VaultError::ReadOnly => write!(
                f,
                "在线模式下不能在本地直接修改，请通过同步命令操作。"
            ),
            VaultError::NotFound => write!(f, "找不到该条目。"),
            VaultError::Invalid(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for VaultError {}

impl From<std::io::Error> for VaultError {
    fn from(value: std::io::Error) -> Self {
        VaultError::Io(value)
    }
}

impl From<serde_json::Error> for VaultError {
    fn from(value: serde_json::Error) -> Self {
        VaultError::Format(format!("内容解析失败（{value}）"))
    }
}

pub type Result<T> = std::result::Result<T, VaultError>;
