//! 路径与设置读写。
//!
//! 本分支的在线版与单机版是两个独立产品:
//!
//! - 单机版 `.pkk` 数据库仍在 exe 所在目录(不可写时回退「文档」);
//! - 在线版的数据、配置与运行日志统一放在 `%LOCALAPPDATA%\PasswordNotebook`,
//!   不读取也不写入单机版的 `data.pkk`、`quickunlock.dat` 或同目录 `pnb.log`。

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// 数据库文件扩展名。
pub const VAULT_EXTENSION: &str = "pkk";

/// 数据库文件名(固定,避免出现多个库)。
pub const VAULT_FILE_NAME: &str = "data.pkk";

pub fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn documents_dir() -> PathBuf {
    if let Ok(profile) = std::env::var("USERPROFILE") {
        return PathBuf::from(profile).join("Documents");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join("Documents");
    }
    PathBuf::from(".")
}

fn is_writable(dir: &Path) -> bool {
    let probe = dir.join(".pkk-write-probe");
    match std::fs::write(&probe, b"") {
        Ok(()) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// 数据库与设置文件存放目录(结果只探测一次并缓存)。
pub fn data_dir() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let exe = exe_dir();
        if is_writable(&exe) {
            exe
        } else {
            documents_dir()
        }
    })
    .as_path()
}

/// 数据库文件的唯一路径。
pub fn vault_path() -> PathBuf {
    data_dir().join(VAULT_FILE_NAME)
}

/// 在线版数据目录:`%LOCALAPPDATA%\PasswordNotebook`。
///
/// 与本地单机版按 exe/文档目录定位的 `data.pkk` 彻底分离,避免两个产品
/// 共用同一份 `pnb.log` 或客户端设置。
///
/// 从 `LOCALAPPDATA` 解析在线目录（纯函数，供单测独立覆盖）。
pub(crate) fn online_data_dir_from(base: Option<&str>) -> Option<PathBuf> {
    let value = base?.trim();
    if value.is_empty() {
        return None;
    }
    Some(PathBuf::from(value).join("PasswordNotebook"))
}

/// 取不到或为空白时返回 `None`，绝不回退到单机版 `data_dir()`。
pub fn online_data_dir() -> Option<PathBuf> {
    online_data_dir_from(std::env::var("LOCALAPPDATA").ok().as_deref())
}

/// 当前产品形态使用的数据目录。
///
/// 在线版固定使用 [`online_data_dir`],单机版使用 [`data_dir`]。取不到
/// `%LOCALAPPDATA%` 时在线版返回 `None`(不写日志、不碰单机版目录)。
pub fn product_data_dir() -> Option<PathBuf> {
    #[cfg(feature = "online-client")]
    {
        online_data_dir()
    }
    #[cfg(not(feature = "online-client"))]
    {
        Some(data_dir().to_path_buf())
    }
}

/// 运行日志文件的唯一路径。
///
/// 在线版固定落在 `%LOCALAPPDATA%\PasswordNotebook\pnb.log`;单机版仍与
/// `.pkk` 数据库同目录(程序目录不可写时回退文档目录)。
pub fn log_path() -> Option<PathBuf> {
    product_data_dir().map(|dir| dir.join(crate::logging::FILE_NAME))
}

/// 界面上显示的数据库路径。
///
/// 正常情况下只显示**文件名**:界面上出现 `C:\Users\...` 这种绝对路径,
/// 会让人以为路径是写死的。只有真的回退到程序目录之外时才显示完整路径 ——
/// 那种情况你需要知道文件到底在哪。
pub fn vault_display_path() -> String {
    if data_dir() == exe_dir() {
        VAULT_FILE_NAME.to_string()
    } else {
        vault_path().to_string_lossy().into_owned()
    }
}

/// 数据库是否已存在。
pub fn vault_exists() -> bool {
    vault_path().is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_dir_is_writable() {
        assert!(is_writable(data_dir()));
    }

    #[test]
    fn display_path_hides_directory_in_normal_case() {
        // 测试环境里程序目录可写,所以只显示文件名。
        assert_eq!(vault_display_path(), VAULT_FILE_NAME);
    }

    #[test]
    fn vault_path_is_fixed_and_inside_data_dir() {
        let path = vault_path();
        assert!(path.starts_with(data_dir()));
        assert_eq!(path.file_name().unwrap(), VAULT_FILE_NAME);
        assert_eq!(path.extension().unwrap(), VAULT_EXTENSION);
        // 固定文件名:重复调用结果一致。
        assert_eq!(path, vault_path());
    }

    #[test]
    fn log_path_is_single_file_in_the_expected_directory() {
        let Some(log) = log_path() else {
            // 非 Windows 测试环境通常没有 LOCALAPPDATA；在线版按设计不写日志，
            // 也不得回退到单机版目录。
            #[cfg(feature = "online-client")]
            {
                assert!(online_data_dir().is_none());
                return;
            }
            #[cfg(not(feature = "online-client"))]
            panic!("单机版日志路径必须始终可用");
        };
        assert_eq!(
            log.parent(),
            product_data_dir().as_deref(),
            "日志必须落在当前产品的数据目录"
        );
        #[cfg(feature = "online-client")]
        assert!(
            log.starts_with(online_data_dir().expect("测试环境应设置 LOCALAPPDATA"))
        );
        #[cfg(not(feature = "online-client"))]
        assert!(log.starts_with(data_dir()));
        assert_eq!(log.file_name().unwrap(), crate::logging::FILE_NAME);
        assert_eq!(log.extension().unwrap(), "log");
        assert_eq!(Some(log), log_path());
    }

    #[test]
    fn online_data_dir_requires_non_empty_base_and_trims_whitespace() {
        assert_eq!(online_data_dir_from(None), None);
        assert_eq!(online_data_dir_from(Some("")), None);
        assert_eq!(online_data_dir_from(Some("   ")), None);
        assert_eq!(
            online_data_dir_from(Some("  C:\\Users\\a\\AppData\\Local  ")),
            Some(PathBuf::from("C:\\Users\\a\\AppData\\Local").join("PasswordNotebook"))
        );
    }
}
