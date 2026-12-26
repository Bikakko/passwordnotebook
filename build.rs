//! 把 manifest 作为资源编进 exe。
//!
//! 没有它,Windows 会让通用控件走 comctl32 v5(Windows 95 风格),
//! 按钮、列表边框、标签页都会是那种扁平灰的老样子。

#[path = "src/official_server_url.rs"]
mod official_server_url;

fn main() {
    println!("cargo:rerun-if-changed=app.rc");
    println!("cargo:rerun-if-changed=app.manifest");
    println!("cargo:rerun-if-changed=app.ico");
    println!("cargo:rerun-if-changed=src/official_server_url.rs");
    println!("cargo:rerun-if-env-changed=PNB_OFFICIAL_SERVER_URL");
    // 正式版编译期固化端点(PNB_OFFICIAL_SERVER_URL)若显式提供,在构建期用与运行时同一函数严格拦截,
    // 避免把非法地址打进正式包;CI/开发未设置时允许构建(运行时正式形态只给通用未配置提示)。
    if let Ok(raw) = std::env::var("PNB_OFFICIAL_SERVER_URL") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !official_server_url::is_valid_official_server_url(trimmed) {
            panic!(
                "PNB_OFFICIAL_SERVER_URL 必须是不含路径/query/用户信息的 https://host[:port] 地址(端口 1..=65535)"
            );
        }
    }

    // 只有给 Windows 目标编译时才需要 windres。
    if std::env::var("CARGO_CFG_WINDOWS").is_err() {
        return;
    }

    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR");
    let resource = format!("{out_dir}/app.res");

    let status = std::process::Command::new("x86_64-w64-mingw32-windres")
        .args(["app.rc", "-O", "coff", "-o", &resource])
        .status()
        .expect("需要 x86_64-w64-mingw32-windres(mingw-w64 的一部分)");

    assert!(status.success(), "windres 编译资源失败");
    println!("cargo:rustc-link-arg={resource}");
}
