//! Proxies between the miner and its RPC endpoints.
//!
//! The HTTP client follows the proxy environment variables (`HTTP_PROXY`, `HTTPS_PROXY`,
//! `ALL_PROXY`, `NO_PROXY`) and, on Windows, the user's own proxy setting (`HKCU\Software\
//! Microsoft\Windows\CurrentVersion\Internet Settings`: `ProxyEnable`, `ProxyServer`,
//! `ProxyOverride`), read once, when the client is built. Two rules on top:
//!
//! - **An endpoint on this machine is never proxied.** A node on this host needs no proxy, and
//!   Windows' own programs bypass one for loopback (WinINet does it implicitly), but the client
//!   library has no such rule: it passes WinINet's `<local>` on as a host name, so with "Use a
//!   proxy server" on, every request to `http://127.0.0.1:<port>` went to the proxy, in clear, and
//!   the proxy answered in the node's place.
//! - **A proxy that carries an endpoint's requests is said**: at start (a variable, or on Windows
//!   the system setting, with the proxy's address), on `zkminer doctor`'s `proxy` line, and in
//!   `PAGE: CHAIN-UNREACHABLE`, which also says when the system setting has changed since the miner
//!   started: the client keeps what it read then, so a proxy turned off or gone since leaves the
//!   miner without its RPC until it restarts.

use std::net::IpAddr;
use std::sync::OnceLock;

/// The user's Windows proxy setting, as the HTTP client reads it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemProxy {
    /// `ProxyEnable` is set and not 0.
    pub enabled: bool,
    /// `ProxyServer`: `host:port`, or one per protocol (`http=host:port;https=host:port`).
    pub server: String,
    /// `ProxyOverride`: hosts sent direct, `;`-separated.
    pub overrides: String,
}

/// The longest `ProxyServer` or `ProxyOverride` shown in a message.
const SHOWN: usize = 120;

impl SystemProxy {
    /// The setting now: Windows' for this user; none elsewhere (macOS's own setting is followed by
    /// the client too, and not read here).
    pub fn read() -> SystemProxy {
        #[cfg(windows)]
        {
            sys::read()
        }
        #[cfg(not(windows))]
        {
            SystemProxy::default()
        }
    }

    /// The proxy (its `ProxyServer` value) that the HTTP client sends requests for `url` through
    /// under this setting, given the environment `env` reads, as the client decides: `None` when
    /// it sends them direct or through a proxy variable instead, and always for an endpoint on
    /// this machine.
    pub fn carries(&self, url: &str, env: impl Fn(&str) -> Option<String>) -> Option<String> {
        if zkminer_config::rpc_on_loopback(url) || !self.enabled || env("REQUEST_METHOD").is_some()
        {
            return None;
        }
        let server = self.server.trim();
        // The per-protocol form is not a URI: the client cannot use it, and sends direct.
        if server.is_empty() || server.contains('=') {
            return None;
        }
        let u = zkminer_netguard::Url::parse(url).ok()?;
        // A variable for the scheme comes first; only an unset or empty one leaves the setting.
        let names: [&str; 2] = match u.scheme() {
            "http" => ["HTTP_PROXY", "http_proxy"],
            "https" => ["HTTPS_PROXY", "https_proxy"],
            _ => return None,
        };
        if first_env(&env, &names).is_some_and(|v| !v.is_empty()) {
            return None;
        }
        let no_proxy = match first_env(&env, &["NO_PROXY", "no_proxy"]) {
            Some(v) if !v.is_empty() => v,
            _ => overrides_as_no_proxy(&self.overrides),
        };
        let host = u.host_str()?;
        (!no_proxy_matches(&no_proxy, host)).then(|| shown(server))
    }

    /// The setting in a sentence.
    pub fn describe(&self) -> String {
        if !self.enabled || self.server.trim().is_empty() {
            return "off".to_string();
        }
        let mut s = format!("proxy {}", shown(self.server.trim()));
        if !self.overrides.trim().is_empty() {
            s.push_str(&format!(", bypassed for {}", shown(self.overrides.trim())));
        }
        s
    }
}

/// `text` as a message shows it: printable, and bounded.
fn shown(text: &str) -> String {
    let clean: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if clean.chars().count() > SHOWN {
        format!("{}…", clean.chars().take(SHOWN).collect::<String>())
    } else {
        clean
    }
}

/// The value of the first of `names` that is set (an empty one included, as the client reads
/// them).
fn first_env(env: &impl Fn(&str) -> Option<String>, names: &[&str]) -> Option<String> {
    names.iter().find_map(|n| env(n))
}

/// `ProxyOverride` as the client passes it on: split on `;`, each trimmed, `*.` removed. WinINet's
/// `<local>` stays a host name that nothing is.
fn overrides_as_no_proxy(overrides: &str) -> String {
    overrides
        .split(';')
        .map(str::trim)
        .collect::<Vec<_>>()
        .join(",")
        .replace("*.", "")
}

/// Whether the `NO_PROXY` list `list` exempts `host`, by the client's rules: an IP address or
/// network for an IP host; for a name, the name itself, a parent domain (`.example.com` and
/// `example.com` alike), or `*`.
fn no_proxy_matches(list: &str, host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let entries: Vec<&str> = list.split(',').map(str::trim).collect();
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return entries.iter().any(|e| ip_entry_matches(e, ip));
    }
    entries.iter().any(|d| {
        // Address entries are for address hosts only.
        if d.is_empty() || d.parse::<IpAddr>().is_ok() || cidr(d).is_some() {
            return false;
        }
        let bare_d = d.strip_prefix('.').unwrap_or(d);
        *d == "*"
            || bare_d.eq_ignore_ascii_case(bare)
            || bare.len() > bare_d.len()
                && bare.as_bytes()[bare.len() - bare_d.len() - 1] == b'.'
                && bare[bare.len() - bare_d.len()..].eq_ignore_ascii_case(bare_d)
    })
}

/// An IP address or network entry of a `NO_PROXY` list against `ip`.
fn ip_entry_matches(entry: &str, ip: IpAddr) -> bool {
    if let Ok(a) = entry.parse::<IpAddr>() {
        return a == ip;
    }
    match cidr(entry) {
        Some((IpAddr::V4(net), len)) => match ip {
            IpAddr::V4(a) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
                u32::from(a) & mask == u32::from(net) & mask
            }
            IpAddr::V6(_) => false,
        },
        Some((IpAddr::V6(net), len)) => match ip {
            IpAddr::V6(a) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
                u128::from(a) & mask == u128::from(net) & mask
            }
            IpAddr::V4(_) => false,
        },
        None => false,
    }
}

/// `a.b.c.d/len` or `v6/len`.
fn cidr(entry: &str) -> Option<(IpAddr, u8)> {
    let (addr, len) = entry.split_once('/')?;
    let addr: IpAddr = addr.parse().ok()?;
    let len: u8 = len.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    (len <= max).then_some((addr, len))
}

/// The process environment, as the client reads it.
fn process_env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// The setting when the miner's first RPC client was built (the HTTP client reads it then, and
/// keeps it), and the chain endpoint it was for.
static AT_START: OnceLock<(SystemProxy, String)> = OnceLock::new();

/// Records the setting the RPC clients are built with (the first call wins: the chain client's).
pub(crate) fn note_start(chain_url: &str) {
    AT_START.get_or_init(|| (SystemProxy::read(), chain_url.to_string()));
}

/// The proxy that carries the requests for an endpoint.
enum Carrier {
    /// The one set in this variable (its name only: a proxy URL may hold a password).
    Variable(&'static str),
    /// The one in Windows' setting (its `ProxyServer`, as shown).
    System(String),
}

/// Which proxy the HTTP client sends the requests for `url` through, under `setting` and the
/// environment `env` reads: Windows' setting comes before `ALL_PROXY`, and only the variable for
/// the URL's own scheme comes before the setting ([`SystemProxy::carries`]). `None` for an
/// endpoint on this machine, which no proxy carries.
fn carrier(
    url: &str,
    setting: &SystemProxy,
    env: impl Fn(&str) -> Option<String> + Copy,
) -> Option<Carrier> {
    if zkminer_config::rpc_on_loopback(url) {
        return None;
    }
    if let Some(proxy) = setting.carries(url, env) {
        return Some(Carrier::System(proxy));
    }
    let set = |name: &str| env(name).is_some_and(|v| !v.is_empty());
    crate::client::proxy_variable_for(url, set).map(Carrier::Variable)
}

/// The proxy that carries the requests for `url`, if one does, said once at start for `what`
/// (`[chain] rpc_url`).
pub(crate) fn warn_at_start(what: &str, url: &str) {
    let setting = AT_START
        .get()
        .map(|(s, _)| s.clone())
        .unwrap_or_else(SystemProxy::read);
    match carrier(url, &setting, process_env) {
        Some(Carrier::Variable(variable)) => tracing::warn!(
            "{what}: requests go through the proxy set in {variable} (unless NO_PROXY exempts the \
             endpoint's host): the proxy sees them, and for an http:// endpoint can read and answer \
             them. Unset it for the miner if that is not intended."
        ),
        Some(Carrier::System(proxy)) => tracing::warn!(
            "{what}: requests go through {proxy}, the proxy in Windows' proxy setting (\"Use a \
             proxy server\"): it sees which host is asked, and for an http:// endpoint reads every \
             request and can answer in the endpoint's place. The miner reads the setting at start \
             only. Set NO_PROXY to the endpoint's host for the miner if that is not intended."
        ),
        None => {}
    }
}

/// For `PAGE: CHAIN-UNREACHABLE`: the system proxy the chain requests go through, and whether the
/// setting has changed since the miner started (the client still uses the one it read then).
/// `None` when no system proxy is involved (an endpoint on this machine never is).
pub fn chain_unreachable_note() -> Option<String> {
    let (then, url) = AT_START.get()?;
    unreachable_note(then, &SystemProxy::read(), url, process_env)
}

fn unreachable_note(
    then: &SystemProxy,
    now: &SystemProxy,
    url: &str,
    env: impl Fn(&str) -> Option<String> + Copy,
) -> Option<String> {
    if zkminer_config::rpc_on_loopback(url) {
        return None;
    }
    let carried = then.carries(url, env);
    if now != then {
        return Some(format!(
            "Windows' proxy setting has changed since the miner started (then: {}; now: {}), and \
             the miner keeps the one it read at start: restart it to use the new one",
            then.describe(),
            now.describe()
        ));
    }
    carried.map(|proxy| {
        format!(
            "The chain requests go through {proxy}, the proxy in Windows' proxy setting: check \
             that it is running"
        )
    })
}

/// `zkminer doctor`'s `proxy` line for the endpoint `url` (`what` names it): `Ok` when no proxy
/// carries its requests (or it is on this machine, where none is used), `Err` when one does.
pub fn doctor_line(what: &str, url: &str) -> Result<String, String> {
    doctor_line_with(what, url, &SystemProxy::read(), process_env)
}

fn doctor_line_with(
    what: &str,
    url: &str,
    setting: &SystemProxy,
    env: impl Fn(&str) -> Option<String> + Copy,
) -> Result<String, String> {
    if zkminer_config::rpc_on_loopback(url) {
        return Ok(format!(
            "{what} is on this machine: no proxy is used for it (system setting: {})",
            setting.describe()
        ));
    }
    match carrier(url, setting, env) {
        Some(Carrier::Variable(variable)) => Err(format!(
            "{what}: requests go through the proxy set in {variable} (unless NO_PROXY exempts the \
             host); for an http:// endpoint it can read and answer them"
        )),
        Some(Carrier::System(proxy)) => Err(format!(
            "{what}: requests go through {proxy}, the proxy in Windows' proxy setting; for an \
             http:// endpoint it can read and answer them. Set NO_PROXY to the endpoint's host \
             for the miner if that is not intended"
        )),
        None => Ok(format!(
            "{what}: no proxy (system setting: {})",
            setting.describe()
        )),
    }
}

#[cfg(windows)]
mod sys {
    use super::SystemProxy;
    use std::ffi::c_void;

    const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
    const RRF_RT_REG_SZ: u32 = 0x0000_0002;
    const RRF_RT_REG_DWORD: u32 = 0x0000_0010;
    const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    #[link(name = "advapi32")]
    extern "system" {
        fn RegGetValueW(
            key: isize,
            subkey: *const u16,
            value: *const u16,
            flags: u32,
            kind: *mut u32,
            data: *mut c_void,
            size: *mut u32,
        ) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    fn dword(name: &str) -> Option<u32> {
        let (key, name) = (wide(KEY), wide(name));
        let mut value = 0u32;
        let mut size = 4u32;
        // SAFETY: NUL-terminated names; a 4-byte buffer for a DWORD.
        let rc = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_DWORD,
                std::ptr::null_mut(),
                (&mut value as *mut u32).cast(),
                &mut size,
            )
        };
        (rc == 0).then_some(value)
    }

    fn string(name: &str) -> Option<String> {
        let (key, name) = (wide(KEY), wide(name));
        let mut size = 0u32;
        // SAFETY: a size query: no buffer, `size` written.
        let rc = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut size,
            )
        };
        if rc != 0 || size == 0 || size > 64 * 1024 {
            return None;
        }
        let mut buf = vec![0u16; (size as usize).div_ceil(2)];
        let mut size = (buf.len() * 2) as u32;
        // SAFETY: a buffer of `size` bytes, owned here.
        let rc = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if rc != 0 {
            return None;
        }
        let text = &buf[..(size as usize / 2).min(buf.len())];
        let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
        Some(String::from_utf16_lossy(&text[..end]))
    }

    /// The user's setting, read as the HTTP client reads it.
    pub(super) fn read() -> SystemProxy {
        SystemProxy {
            enabled: dword("ProxyEnable").is_some_and(|v| v != 0),
            server: string("ProxyServer").unwrap_or_default(),
            overrides: string("ProxyOverride").unwrap_or_default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on(server: &str, overrides: &str) -> SystemProxy {
        SystemProxy {
            enabled: true,
            server: server.into(),
            overrides: overrides.into(),
        }
    }

    fn env(
        vars: &'static [(&'static str, &'static str)],
    ) -> impl Fn(&str) -> Option<String> + Copy {
        move |name: &str| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.to_string())
        }
    }

    const NONE: &[(&str, &str)] = &[];

    /// Which endpoints the system proxy carries, as the client decides: never one on this
    /// machine (WinINet's own rule, which the client does not have), never past a variable for
    /// the scheme, never for an exempt host.
    #[test]
    fn the_system_proxy_carries_what_the_client_would_send_it() {
        let p = on("10.0.0.9:3128", "<local>;*.corp.example;192.168.0.0/16");
        let c = |url: &str, vars| p.carries(url, env(vars));
        assert_eq!(
            c("http://10.0.0.5:8545", NONE).as_deref(),
            Some("10.0.0.9:3128")
        );
        assert_eq!(
            c("https://rpc.example.org/v1/KEY", NONE).as_deref(),
            Some("10.0.0.9:3128")
        );
        for local in [
            "http://127.0.0.1:8545",
            "http://localhost:8545",
            "http://[::1]:8545",
            "http://127.9.9.9:1",
        ] {
            assert_eq!(c(local, NONE), None, "{local}");
        }
        // `*.corp.example` becomes `corp.example`: the domain and its subdomains are exempt.
        assert_eq!(c("http://node.corp.example:8545", NONE), None);
        assert_eq!(c("http://corp.example:8545", NONE), None);
        assert!(c("http://notcorp.example:8545", NONE).is_some());
        assert_eq!(c("http://192.168.4.4:8545", NONE), None);
        // `<local>` is kept as a name that matches nothing: a single-label host is still proxied.
        assert!(c("http://nodebox:8545", NONE).is_some());
        // A variable for the scheme takes precedence (an empty one does not); NO_PROXY replaces
        // the override list.
        assert_eq!(
            c("http://10.0.0.5:8545", &[("HTTP_PROXY", "http://other:1")]),
            None
        );
        assert!(c("http://10.0.0.5:8545", &[("HTTP_PROXY", "")]).is_some());
        assert!(c("http://10.0.0.5:8545", &[("HTTPS_PROXY", "http://other:1")]).is_some());
        assert_eq!(
            c("https://rpc.example.org", &[("https_proxy", "http://o:1")]),
            None
        );
        assert_eq!(
            c("http://10.0.0.5:8545", &[("NO_PROXY", "10.0.0.0/8")]),
            None
        );
        assert!(c("http://192.168.4.4:8545", &[("NO_PROXY", "other.example")]).is_some());
        assert_eq!(
            c("http://10.0.0.5:8545", &[("REQUEST_METHOD", "GET")]),
            None
        );
        // Off, empty, or in the per-protocol form the client cannot use: nothing carries it.
        let off = SystemProxy {
            enabled: false,
            ..on("10.0.0.9:3128", "")
        };
        assert_eq!(off.carries("http://10.0.0.5:8545", env(NONE)), None);
        assert_eq!(on("", "").carries("http://10.0.0.5:8545", env(NONE)), None);
        let per_protocol = on("http=10.0.0.9:80;https=10.0.0.9:443", "");
        assert_eq!(
            per_protocol.carries("http://10.0.0.5:8545", env(NONE)),
            None
        );
    }

    #[test]
    fn no_proxy_lists_match_as_the_client_matches_them() {
        assert!(no_proxy_matches("example.com", "example.com"));
        assert!(no_proxy_matches("example.com", "rpc.Example.com"));
        assert!(no_proxy_matches(".example.com", "rpc.example.com"));
        assert!(no_proxy_matches(".example.com", "example.com"));
        assert!(!no_proxy_matches("example.com", "notexample.com"));
        assert!(no_proxy_matches("a, *", "anything.example"));
        assert!(no_proxy_matches("10.0.0.5", "10.0.0.5"));
        assert!(!no_proxy_matches("10.0.0.5", "10.0.0.6"));
        assert!(no_proxy_matches("10.0.0.0/8", "10.200.0.6"));
        assert!(no_proxy_matches("fd00::/8", "[fd12::1]"));
        assert!(!no_proxy_matches("<local>", "nodebox"));
        assert!(!no_proxy_matches("", "example.com"));
        assert_eq!(
            overrides_as_no_proxy("<local>; *.corp.example"),
            "<local>,corp.example"
        );
    }

    #[test]
    fn the_unreachable_page_says_a_changed_or_carrying_system_proxy() {
        let url = "https://rpc.example.org/v1/KEY";
        let p = on("10.0.0.9:3128", "");
        let off = SystemProxy::default();
        // Unchanged and carrying: named.
        let note = unreachable_note(&p, &p, url, env(NONE)).unwrap();
        assert!(
            note.contains("10.0.0.9:3128") && !note.contains("KEY"),
            "{note}"
        );
        // Changed since start: said, with both.
        let note = unreachable_note(&p, &off, url, env(NONE)).unwrap();
        assert!(
            note.contains("changed") && note.contains("now: off"),
            "{note}"
        );
        assert!(note.contains("restart"), "{note}");
        // Neither: nothing to add; and never for an endpoint on this machine.
        assert_eq!(unreachable_note(&off, &off, url, env(NONE)), None);
        assert_eq!(
            unreachable_note(&p, &off, "http://127.0.0.1:8545", env(NONE)),
            None
        );
    }

    #[test]
    fn the_doctor_says_which_proxy_carries_an_endpoint() {
        let p = on("10.0.0.9:3128", "");
        let what = "[chain] rpc_url";
        let line = |url: &str, vars| doctor_line_with(what, url, &p, env(vars));
        assert!(line("http://127.0.0.1:8545", NONE)
            .unwrap()
            .contains("no proxy is used"));
        let err = line("https://rpc.example.org/v1/KEY", NONE).unwrap_err();
        assert!(
            err.contains("10.0.0.9:3128") && !err.contains("KEY"),
            "{err}"
        );
        let err = line("http://10.0.0.5:8545", &[("HTTP_PROXY", "http://u:pw@p:1")]).unwrap_err();
        assert!(err.contains("HTTP_PROXY") && !err.contains("pw"), "{err}");
        let off = SystemProxy::default();
        assert!(
            doctor_line_with(what, "https://rpc.example.org", &off, env(NONE))
                .unwrap()
                .contains("no proxy")
        );
        // The proxy named is the one that carries the requests: Windows' setting comes before
        // ALL_PROXY, and only the variable for the URL's own scheme comes before the setting.
        let all = &[("ALL_PROXY", "http://other:1")];
        let err = line("https://rpc.example.org", all).unwrap_err();
        assert!(
            err.contains("10.0.0.9:3128") && !err.contains("ALL_PROXY"),
            "{err}"
        );
        let err = line(
            "https://rpc.example.org",
            &[("HTTPS_PROXY", "http://other:1")],
        )
        .unwrap_err();
        assert!(
            err.contains("HTTPS_PROXY") && !err.contains("10.0.0.9"),
            "{err}"
        );
        // A setting the client cannot use leaves ALL_PROXY to carry them.
        let per_protocol = on("http=10.0.0.9:80;https=10.0.0.9:443", "");
        let err =
            doctor_line_with(what, "https://rpc.example.org", &per_protocol, env(all)).unwrap_err();
        assert!(err.contains("ALL_PROXY"), "{err}");
    }

    #[test]
    fn a_setting_is_described_printable_and_bounded() {
        assert_eq!(SystemProxy::default().describe(), "off");
        assert_eq!(
            on("p:1", "<local>").describe(),
            "proxy p:1, bypassed for <local>"
        );
        let long = on(&"x\u{1b}".repeat(200), "");
        let d = long.describe();
        assert!(!d.contains('\u{1b}') && d.chars().count() < 200, "{d}");
    }
}
