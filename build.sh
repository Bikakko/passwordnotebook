#!/usr/bin/env bash
#
# 在 WSL 中交叉编译 Windows 原生程序。
# 前置条件(WSL 内,一次性):
#   apt-get install -y gcc-mingw-w64-x86-64
#   rustup target add x86_64-pc-windows-gnu
#
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

# Rust 已是系统级安装(见 /etc/profile.d/rust.sh):cargo 在 /usr/local/bin,
# 工具链在 /usr/local/rustup。登录 shell 会自动注入 RUSTUP_HOME,这里为
# 未经过 profile 的环境(非登录 shell、脚本调用)兜底。
export RUSTUP_HOME="${RUSTUP_HOME:-/usr/local/rustup}"

# 可复现构建:PE 头会写入构建时间戳,同样的源码每次产出的字节都不同。
# 零掉时间戳,让同源码 = 同产物(便于比对「部署的那份到底是哪次构建」)。
export RUSTFLAGS="${RUSTFLAGS-} -C link-arg=-Wl,--no-insert-timestamp"

MODE="${1:-release}"
case "$MODE" in
  release | --release) ;;
  --dev-loopback) ;;
  *)
    echo "用法: $0 [--dev-loopback]" >&2
    exit 2
    ;;
esac

EXE="target/x86_64-pc-windows-gnu/release/pnb-online.exe"
DEV_EXE="target/x86_64-pc-windows-gnu/release/pnb-online-dev.exe"

if [ "$MODE" = "--dev-loopback" ]; then
  cargo build --locked --release --target x86_64-pc-windows-gnu -p password-notebook --features online-client,dev-loopback-http
  cp -f "$EXE" "$DEV_EXE"
  # 保持 pnb-online.exe 为严格 HTTPS 版,开发版单独落到 pnb-online-dev.exe。
  cargo build --locked --release --target x86_64-pc-windows-gnu -p password-notebook --features online-client
  echo
  echo "已生成(开发版·回环 HTTP):$DEV_EXE"
  ls -la "$DEV_EXE"
  echo "已生成(严格 HTTPS,正式版形态·服务器信息完全隐藏):$EXE"
  ls -la "$EXE"
  echo
  echo "真机本地联调请运行 pnb-online-dev.exe,服务器地址填 http://127.0.0.1:8080(或 localhost/[::1])。"
  echo "运行:把该 exe 拷到 Windows 盘符上的任意目录(UNC 路径下无法直接运行),双击即可。"
else
  cargo build --locked --release --target x86_64-pc-windows-gnu -p password-notebook --features online-client
  echo
  echo "已生成(正式版形态·服务器信息完全隐藏):$EXE"
  ls -la "$EXE"
  echo "正式版说明:正式包编译期通过环境变量 PNB_OFFICIAL_SERVER_URL 固化服务端地址;打包正式端请运行 PNB_OFFICIAL_SERVER_URL=\"https://你的域名\" bash ./build.sh(正式包不显示也不读取服务器输入或 server.txt)。"
  echo
  echo "运行:把该 exe 拷到 Windows 盘符上的任意目录(UNC 路径下无法直接运行),双击即可。"
fi
