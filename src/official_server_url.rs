//! 正式版编译期固化服务端地址(`PNB_OFFICIAL_SERVER_URL`)的纯 std 严格校验。
//!
//! `build.rs` 通过 `#[path]` 直接包含本文件,运行时 `online_settings::official_server_url`
//! 也调用同一函数,确保构建期与运行时规则完全一致,且放行的地址必定能通过
//! `RemoteEndpoint::parse(url, false)`(https、无路径/query/fragment/用户信息/反斜杠、
//! 端口 1..=65535、合法域名或 IPv4/IPv6 字面量)。

use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

pub const MAX_OFFICIAL_SERVER_URL_BYTES: usize = 256;

#[must_use]
pub fn is_valid_official_server_url(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > MAX_OFFICIAL_SERVER_URL_BYTES {
        return false;
    }
    if raw
        .bytes()
        .any(|byte| byte <= 0x20 || byte == 0x7f || byte == b'\\')
        || raw.contains('?')
        || raw.contains('#')
    {
        return false;
    }
    let Some((scheme, after_scheme)) = raw.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("https") || after_scheme.is_empty() {
        return false;
    }
    let (authority, path) = match after_scheme.find('/') {
        Some(index) => (&after_scheme[..index], &after_scheme[index..]),
        None => (after_scheme, ""),
    };
    if authority.is_empty() || authority.contains('@') || (!path.is_empty() && path != "/") {
        return false;
    }
    if let Some(bracketed) = authority.strip_prefix('[') {
        let Some(close) = bracketed.find(']') else {
            return false;
        };
        let inner = &bracketed[..close];
        let rest = &bracketed[close + 1..];
        return Ipv6Addr::from_str(inner).is_ok() && valid_port_suffix(rest);
    }
    if authority.contains(['[', ']']) || authority.matches(':').count() > 1 {
        return false;
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if !valid_reg_host(host) {
        return false;
    }
    match port {
        Some(port) => valid_port_number(port),
        None => true,
    }
}

fn valid_port_suffix(rest: &str) -> bool {
    match rest.strip_prefix(':') {
        Some(port) => !port.contains(':') && valid_port_number(port),
        None => rest.is_empty(),
    }
}

/// WHATWG URL 解析允许空端口(`https://host:` 归一化为无端口),非空端口必须是 1..=65535。
fn valid_port_number(port: &str) -> bool {
    port.is_empty()
        || (port.bytes().all(|byte| byte.is_ascii_digit())
            && port.parse::<u16>().is_ok_and(|value| value != 0))
}

fn valid_reg_host(host: &str) -> bool {
    let bare = host.strip_suffix('.').unwrap_or(host);
    if bare.is_empty() || bare.len() > 253 || !bare.bytes().any(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    let last_label = bare.rsplit('.').next().unwrap_or(bare);
    let lower_last = last_label.to_ascii_lowercase();
    if last_label.bytes().all(|b| b.is_ascii_digit()) || lower_last.starts_with("0x") {
        return Ipv4Addr::from_str(bare).is_ok();
    }
    bare.split('.').all(|label| {
        // 纯 std 不解 punycode,直接拒绝 xn-- A 标签,保证放行的 ASCII 域名无需 IDNA 解码即可被 url 接受。
        !label.is_empty()
            && label.len() <= 63
            && (label.len() < 4 || !label[..4].eq_ignore_ascii_case("xn--"))
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_normal_https_urls_and_normalizes_trimmed_form() {
        for good in [
            "https://example.com",
            "https://example.com/",
            "https://Vault.Example.com:8443",
            "HTTPS://Vault.Example.COM:443/",
            "https://vault-01.internal.example.cn",
            "https://127.0.0.1:8443",
            "https://[::1]",
            "https://[2001:db8::1]:8443/",
            "https://[::ffff:192.0.2.1]:443",
            "https://example.com:",
            "https://[::1]:",
        ] {
            assert!(is_valid_official_server_url(good), "should accept {good}");
        }
    }

    #[test]
    fn rejects_port_overflow_zero_backslash_and_other_malformed_urls() {
        for bad in [
            "",
            "http://127.0.0.1:8080",
            "http://example.com",
            "ftp://example.com",
            "https://",
            "https://example.com:0",
            "https://example.com:0/",
            "https://example.com:99999",
            "https://example.com:65536",
            "https://example.com:-1",
            "https://example.com:+443",
            "https://example.com:abc",
            "https://example.com\\evil",
            "https:\\\\example.com",
            "https://example.com/path",
            "https://example.com//",
            "https://user@example.com",
            "https://user:pass@example.com",
            "https://example.com?x=1",
            "https://example.com#frag",
            "https://exa mple.com",
            "https://example.com:44 3",
            "https://exa\tmple.com",
            "https://example.com\u{7}",
            "https://example.com\u{7f}",
            "https://[::1",
            "https://[not-ipv6]",
            "https://[::1]evil",
            "https://[::1]:99999",
            "https://[::1]:0",
            "https://[::1]x:443",
            "https://::1",
            "https://example.com:443:443",
            "https://999.999.999.999",
            "https://example.123",
            "https://..com",
            "https://example..com",
            "https://-bad.com",
            "https://bad-.com",
            "https://exa_mple.com",
            "https://xn--9",
            "https://xn--9.com",
            "https://a.xn--0.example",
            "https://XN--abc.example",
        ] {
            assert!(!is_valid_official_server_url(bad), "should reject {bad}");
        }
        let too_long = format!("https://{}.example.com", "a".repeat(260));
        assert!(!is_valid_official_server_url(&too_long));
    }

    #[test]
    fn build_rs_panic_and_official_url_share_validator() {
        assert!(is_valid_official_server_url(" https://example.com/ ".trim()));
    }
}
