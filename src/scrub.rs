//! Multi-pass privacy redaction for diagnostic summaries, error details, reports, and logs.
//! Pure standard-library implementation with zero external regex dependencies.

use std::collections::BTreeSet;

pub const REDACTED_USER_DIR: &str = "<USER_DIR>";
pub const REDACTED_HOST: &str = "<HOST>";
pub const REDACTED_SECRET: &str = "<REDACTED>";

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScrubContext {
    /// Longest-first deduplicated local user/home/temp directories.
    pub user_dirs: Vec<String>,
    /// Optional machine hostname (len >= 4, excluding localhost).
    pub host_name: Option<String>,
}

impl ScrubContext {
    /// Capture standard user directories and hostname from the current process environment.
    pub fn from_env() -> Self {
        let mut dirs = Vec::new();
        for key in ["USERPROFILE", "HOME", "LOCALAPPDATA", "APPDATA", "TEMP", "TMP"] {
            if let Ok(val) = std::env::var(key) {
                let trimmed = val.trim().trim_end_matches(['\\', '/']);
                if trimmed.len() >= 3 {
                    dirs.push(trimmed.to_string());
                }
            }
        }
        let host = std::env::var("COMPUTERNAME")
            .ok()
            .or_else(|| std::env::var("HOSTNAME").ok())
            .map(|v| v.trim().to_string())
            .filter(|v| v.len() >= 4 && !v.eq_ignore_ascii_case("localhost"));
        Self::with_dirs(dirs, host)
    }

    pub fn with_dirs(dirs: impl IntoIterator<Item = String>, host_name: Option<String>) -> Self {
        let mut set = BTreeSet::new();
        for raw in dirs {
            let trimmed = raw.trim().trim_end_matches(['\\', '/']);
            if trimmed.len() >= 3 {
                set.insert(trimmed.to_string());
            }
        }
        let mut user_dirs: Vec<String> = set.into_iter().collect();
        user_dirs.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        let host_name = host_name
            .map(|v| v.trim().to_string())
            .filter(|v| v.len() >= 4 && !v.eq_ignore_ascii_case("localhost"));
        Self {
            user_dirs,
            host_name,
        }
    }
}

/// Scrub user paths, hostnames/UNC paths, proxy credentials, auth headers, secrets,
/// known token prefixes, and email addresses from arbitrary diagnostic text.
pub fn scrub_text(input: &str, ctx: &ScrubContext) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut s = input.to_string();
    s = redact_pem_blocks(&s);
    s = redact_configured_dirs(&s, &ctx.user_dirs);
    s = redact_generic_user_paths(&s);
    s = redact_unc_and_host(&s, ctx.host_name.as_deref());
    s = redact_url_credentials(&s);
    s = redact_auth_headers_and_bearer(&s);
    s = redact_kv_secrets(&s);
    s = redact_known_tokens(&s);
    s = redact_standalone_jwts(&s);
    s = redact_emails(&s);
    s
}

/// Convenience wrapper using `ScrubContext::from_env()`.
pub fn scrub_text_env(input: &str) -> String {
    scrub_text(input, &ScrubContext::from_env())
}

fn is_path_terminator(b: Option<u8>) -> bool {
    match b {
        None => true,
        Some(c) => matches!(
            c,
            b'\\' | b'/' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b',' | b';' | b')'
                | b']' | b'}' | b'>' | b'|'
        ),
    }
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=' | b'~')
}

fn replace_ascii_ci_boundary(input: &str, needle: &str, replacement: &str, require_path_end: bool) -> String {
    if needle.is_empty() || input.len() < needle.len() {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let nbytes = needle.as_bytes();
    let nlen = nbytes.len();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut last = 0usize;
    while i + nlen <= bytes.len() {
        if bytes[i..i + nlen].eq_ignore_ascii_case(nbytes) {
            let start_ok = if require_path_end {
                i == 0 || !bytes[i - 1].is_ascii_alphanumeric()
            } else {
                i == 0 || !is_word_byte(bytes[i - 1])
            };
            let end_ok = if require_path_end {
                is_path_terminator(bytes.get(i + nlen).copied())
            } else {
                bytes.get(i + nlen).copied().is_none_or(|b| !is_word_byte(b))
            };
            if start_ok && end_ok {
                out.push_str(&input[last..i]);
                out.push_str(replacement);
                i += nlen;
                last = i;
                continue;
            }
        }
        // Advance to next valid UTF-8 char boundary.
        let ch_len = input[i..].chars().next().map_or(1, char::len_utf8);
        i += ch_len;
    }
    out.push_str(&input[last..]);
    out
}

fn redact_configured_dirs(input: &str, dirs: &[String]) -> String {
    let mut out = input.to_string();
    for dir in dirs {
        let mut variants = Vec::with_capacity(3);
        let double_bs = dir.replace('\\', "\\\\");
        if double_bs != *dir {
            variants.push(double_bs);
        }
        variants.push(dir.clone());
        let fwd = dir.replace('\\', "/");
        if fwd != *dir {
            variants.push(fwd);
        }
        variants.sort_by(|a, b| b.len().cmp(&a.len()));
        for v in variants {
            out = replace_ascii_ci_boundary(&out, &v, REDACTED_USER_DIR, true);
        }
    }
    out
}

fn is_generic_skip_user(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "public" | "default" | "default user" | "all users" | "shared" | "guest" | "<user_dir>"
    )
}

fn redact_generic_user_paths(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut last = 0usize;

    while i < len {
        // 1) Windows drive paths: C:\Users\<name>, C:\\Users\\<name>, C:/Users/<name>
        if i + 9 <= len
            && bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let rest = &bytes[i + 2..];
            let sep_len = if rest.starts_with(b"\\\\") {
                2
            } else if rest.starts_with(b"\\") || rest.starts_with(b"/") {
                1
            } else {
                0
            };
            if sep_len > 0 {
                let sep = &bytes[i + 2..i + 2 + sep_len];
                let after_first = i + 2 + sep_len;
                if after_first + 5 + sep_len <= len
                    && bytes[after_first..after_first + 5].eq_ignore_ascii_case(b"users")
                    && &bytes[after_first + 5..after_first + 5 + sep_len] == sep
                {
                    let name_start = after_first + 5 + sep_len;
                    let mut name_end = name_start;
                    while name_end < len && !is_path_terminator(Some(bytes[name_end])) {
                        name_end += 1;
                    }
                    if name_end > name_start {
                        let name = &input[name_start..name_end];
                        if !is_generic_skip_user(name) {
                            out.push_str(&input[last..i]);
                            out.push_str(REDACTED_USER_DIR);
                            i = name_end;
                            last = i;
                            continue;
                        }
                    }
                }
            }
        }

        // 2) POSIX paths: /Users/<name> or /home/<name>
        if bytes[i] == b'/' && (i == 0 || !is_word_byte(bytes[i - 1]) && bytes[i - 1] != b'/' && bytes[i - 1] != b'.') {
            let prefix_len = if i + 7 <= len && bytes[i..i + 7].eq_ignore_ascii_case(b"/users/") {
                7
            } else if i + 6 <= len && bytes[i..i + 6].eq_ignore_ascii_case(b"/home/") {
                6
            } else {
                0
            };
            if prefix_len > 0 {
                let name_start = i + prefix_len;
                let mut name_end = name_start;
                while name_end < len && !is_path_terminator(Some(bytes[name_end])) {
                    name_end += 1;
                }
                if name_end > name_start {
                    let name = &input[name_start..name_end];
                    if !is_generic_skip_user(name) {
                        out.push_str(&input[last..i]);
                        out.push_str(REDACTED_USER_DIR);
                        i = name_end;
                        last = i;
                        continue;
                    }
                }
            }
        }

        let ch_len = input[i..].chars().next().map_or(1, char::len_utf8);
        i += ch_len;
    }

    out.push_str(&input[last..]);
    out
}

fn redact_unc_and_host(input: &str, host_name: Option<&str>) -> String {
    // Pass A: UNC \\HOST\share and JSON-escaped \\\\HOST\\share (skip \\?\ and \\.\)
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut last = 0usize;
    while i < len {
        let unc_sep = if i + 4 <= len
            && &bytes[i..i + 4] == b"\\\\\\\\"
            && (i == 0 || bytes[i - 1] != b'\\')
        {
            Some(4usize)
        } else if i + 2 <= len
            && &bytes[i..i + 2] == b"\\\\"
            && (i == 0 || (bytes[i - 1] != b'\\' && !bytes[i - 1].is_ascii_alphanumeric()))
            && (i + 2 >= len || bytes[i + 2] != b'\\')
        {
            Some(2usize)
        } else {
            None
        };

        if let Some(sep_len) = unc_sep {
            let host_start = i + sep_len;
            let mut host_end = host_start;
            while host_end < len
                && (bytes[host_end].is_ascii_alphanumeric()
                    || matches!(bytes[host_end], b'-' | b'_' | b'.'))
            {
                host_end += 1;
            }
            let host_slice = &input[host_start..host_end];
            let trailing_sep = if sep_len == 4 { b"\\\\".as_slice() } else { b"\\".as_slice() };
            let has_trailing = host_end + trailing_sep.len() <= len
                && &bytes[host_end..host_end + trailing_sep.len()] == trailing_sep;
            if has_trailing
                && host_slice.len() >= 2
                && host_slice != "."
                && host_slice != "?"
                && !host_slice.eq_ignore_ascii_case("localhost")
            {
                out.push_str(&input[last..host_start]);
                out.push_str(REDACTED_HOST);
                i = host_end;
                last = i;
                continue;
            }
        }
        let ch_len = input[i..].chars().next().map_or(1, char::len_utf8);
        i += ch_len;
    }
    out.push_str(&input[last..]);

    // Pass B: Exact configured hostname on word boundaries.
    if let Some(host) = host_name {
        out = replace_ascii_ci_boundary(&out, host, REDACTED_HOST, false);
    }
    out
}

fn redact_url_credentials(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut last = 0usize;
    while i + 3 < len {
        if &bytes[i..i + 3] == b"://" {
            let cred_start = i + 3;
            let mut scan = cred_start;
            let mut at_pos = None;
            let mut has_colon = false;
            while scan < len {
                let b = bytes[scan];
                if matches!(
                    b,
                    b'/' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b'?' | b'#' | b'>' | b')' | b']'
                ) {
                    break;
                }
                if b == b':' {
                    has_colon = true;
                }
                if b == b'@' {
                    at_pos = Some(scan);
                    break;
                }
                scan += 1;
            }
            if let Some(at) = at_pos {
                if has_colon && at > cred_start {
                    out.push_str(&input[last..cred_start]);
                    out.push_str(REDACTED_SECRET);
                    i = at;
                    last = i;
                    continue;
                }
            }
        }
        let ch_len = input[i..].chars().next().map_or(1, char::len_utf8);
        i += ch_len;
    }
    out.push_str(&input[last..]);
    out
}

fn redact_pem_blocks(input: &str) -> String {
    const BEGIN_PREFIX: &str = "-----BEGIN ";
    const PRIVATE_KEY_MARKER: &str = "PRIVATE KEY-----";
    const END_PREFIX: &str = "-----END ";
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while let Some(rel) = input[cursor..].find(BEGIN_PREFIX) {
        let start = cursor + rel;
        let line_end = input[start..]
            .find('\n')
            .map(|o| start + o)
            .unwrap_or(input.len());
        let header = &input[start..line_end];
        if header.contains(PRIVATE_KEY_MARKER) {
            out.push_str(&input[cursor..start]);
            out.push_str(REDACTED_SECRET);
            if let Some(end_rel) = input[line_end..].find(END_PREFIX) {
                let end_pos = line_end + end_rel;
                let after_end = input[end_pos..]
                    .find("-----")
                    .and_then(|_| {
                        let tail = &input[end_pos + END_PREFIX.len()..];
                        tail.find("-----").map(|o| end_pos + END_PREFIX.len() + o + 5)
                    })
                    .unwrap_or(input.len());
                cursor = after_end;
            } else {
                // Truncated PEM block: redact through the rest of the base64 body.
                cursor = input.len();
            }
        } else {
            out.push_str(&input[cursor..line_end]);
            cursor = line_end;
        }
    }
    out.push_str(&input[cursor..]);
    out
}

fn redact_standalone_jwts(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut last = 0usize;
    let is_b64url = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-');

    while i + 26 <= len {
        if &bytes[i..i + 3] == b"eyJ" && (i == 0 || !is_word_byte(bytes[i - 1])) {
            let mut p1 = i + 3;
            while p1 < len && is_b64url(bytes[p1]) {
                p1 += 1;
            }
            if p1 - i >= 11 && p1 + 4 < len && bytes[p1] == b'.' && &bytes[p1 + 1..p1 + 4] == b"eyJ" {
                let mut p2 = p1 + 4;
                while p2 < len && is_b64url(bytes[p2]) {
                    p2 += 1;
                }
                if p2 - (p1 + 1) >= 11 && p2 + 1 < len && bytes[p2] == b'.' {
                    let mut p3 = p2 + 1;
                    while p3 < len && is_b64url(bytes[p3]) {
                        p3 += 1;
                    }
                    if p3 - (p2 + 1) >= 8 {
                        out.push_str(&input[last..i]);
                        out.push_str(REDACTED_SECRET);
                        i = p3;
                        last = i;
                        continue;
                    }
                }
            }
        }
        let ch_len = input[i..].chars().next().map_or(1, char::len_utf8);
        i += ch_len;
    }
    out.push_str(&input[last..]);
    out
}

fn redact_auth_headers_and_bearer(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut last = 0usize;

    const HEADERS: &[&[u8]] = &[
        b"proxy-authorization:",
        b"authorization:",
        b"set-cookie:",
        b"cookie:",
    ];

    while i < len {
        // HTTP-style headers: Authorization, Proxy-Authorization, Cookie, Set-Cookie
        let mut header_len = 0usize;
        if i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'-' && bytes[i - 1] != b'_' {
            for h in HEADERS {
                if i + h.len() <= len && bytes[i..i + h.len()].eq_ignore_ascii_case(h) {
                    header_len = h.len();
                    break;
                }
            }
        }
        if header_len > 0 {
            let mut vstart = i + header_len;
            while vstart < len && matches!(bytes[vstart], b' ' | b'\t') {
                vstart += 1;
            }
            // Do NOT stop at ';' so multi-cookie headers (`Cookie: a=1; b=2`) are fully scrubbed.
            let mut vend = vstart;
            while vend < len
                && !matches!(bytes[vend], b'\r' | b'\n' | b'"' | b'\'' | b'}')
            {
                vend += 1;
            }
            if vend > vstart && !input[vstart..vend].trim().eq_ignore_ascii_case(REDACTED_SECRET) {
                out.push_str(&input[last..vstart]);
                out.push_str(REDACTED_SECRET);
                i = vend;
                last = i;
                continue;
            }
        }

        // Standalone Bearer <token>
        if i + 7 <= len
            && bytes[i..i + 7].eq_ignore_ascii_case(b"bearer ")
            && (i == 0 || !is_word_byte(bytes[i - 1]))
        {
            let mut tstart = i + 7;
            while tstart < len && bytes[tstart] == b' ' {
                tstart += 1;
            }
            let mut tend = tstart;
            while tend < len && is_token_byte(bytes[tend]) {
                tend += 1;
            }
            if tend.saturating_sub(tstart) >= 12 {
                out.push_str(&input[last..tstart]);
                out.push_str(REDACTED_SECRET);
                i = tend;
                last = i;
                continue;
            }
        }

        let ch_len = input[i..].chars().next().map_or(1, char::len_utf8);
        i += ch_len;
    }

    out.push_str(&input[last..]);
    out
}

const SECRET_KEYS: &[&str] = &[
    "proxy-authorization",
    "authorization",
    "access_token",
    "refresh_token",
    "id_token",
    "session_token",
    "auth_token",
    "client_secret",
    "private_key",
    "signing_key",
    "x-api-key",
    "x_api_key",
    "api_key",
    "apikey",
    "password",
    "passwd",
    "secret",
    "set-cookie",
    "cookie",
];

fn redact_kv_secrets(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut last = 0usize;

    while i < len {
        let start_ok = i == 0 || !is_word_byte(bytes[i - 1]);
        let mut matched_key_len = 0usize;
        if start_ok {
            for key in SECRET_KEYS {
                let klen = key.len();
                if i + klen <= len && bytes[i..i + klen].eq_ignore_ascii_case(key.as_bytes()) {
                    // Key must be followed by quote/sep/whitespace, not another word char
                    if i + klen == len || !is_word_byte(bytes[i + klen]) {
                        matched_key_len = klen;
                        break;
                    }
                }
            }
        }

        if matched_key_len > 0 {
            let mut pos = i + matched_key_len;
            // Optional closing quote around JSON key: "access_token": "..."
            if pos < len && matches!(bytes[pos], b'"' | b'\'') {
                pos += 1;
            }
            while pos < len && matches!(bytes[pos], b' ' | b'\t') {
                pos += 1;
            }
            if pos < len && matches!(bytes[pos], b'=' | b':') {
                pos += 1;
                while pos < len && matches!(bytes[pos], b' ' | b'\t') {
                    pos += 1;
                }
                if pos < len {
                    let quote = if matches!(bytes[pos], b'"' | b'\'') {
                        let q = bytes[pos];
                        pos += 1;
                        Some(q)
                    } else {
                        None
                    };
                    let vstart = pos;
                    let mut vend = vstart;
                    if let Some(q) = quote {
                        while vend < len && bytes[vend] != q && !matches!(bytes[vend], b'\r' | b'\n') {
                            if bytes[vend] == b'\\' && vend + 1 < len {
                                vend += 2;
                            } else {
                                vend += 1;
                            }
                        }
                    } else {
                        while vend < len
                            && !matches!(
                                bytes[vend],
                                b' ' | b'\t' | b'\r' | b'\n' | b',' | b';' | b'&' | b'"' | b'\''
                                    | b')' | b']' | b'}' | b'>'
                            )
                        {
                            vend += 1;
                        }
                    }
                    if quote.is_none() && input[vstart..].starts_with(REDACTED_SECRET) {
                        i = vstart + REDACTED_SECRET.len();
                        continue;
                    }
                    let val = input[vstart..vend].trim();
                    let skip = val.is_empty()
                        || val.eq_ignore_ascii_case("null")
                        || val.eq_ignore_ascii_case("none")
                        || val.eq_ignore_ascii_case("true")
                        || val.eq_ignore_ascii_case("false")
                        || val == REDACTED_SECRET;
                    if !skip {
                        out.push_str(&input[last..vstart]);
                        out.push_str(REDACTED_SECRET);
                        i = vend;
                        last = i;
                        continue;
                    }
                }
            }
        }

        let ch_len = input[i..].chars().next().map_or(1, char::len_utf8);
        i += ch_len;
    }

    out.push_str(&input[last..]);
    out
}

const TOKEN_PREFIXES: &[(&str, usize)] = &[
    ("github_pat_", 16),
    ("hf_", 16),
    ("ghp_", 16),
    ("gho_", 16),
    ("ghu_", 16),
    ("ghs_", 16),
    ("ghr_", 16),
    ("AIza", 20),
    ("AKIA", 16),
    ("sk-", 20),
    ("ms-", 20),
];

fn redact_known_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut last = 0usize;

    while i < len {
        let boundary = i == 0 || !is_word_byte(bytes[i - 1]);
        let mut matched = None;
        if boundary {
            for &(prefix, min_rest) in TOKEN_PREFIXES {
                let plen = prefix.len();
                if i + plen + min_rest <= len && &bytes[i..i + plen] == prefix.as_bytes() {
                    let mut end = i + plen;
                    while end < len
                        && (bytes[end].is_ascii_alphanumeric()
                            || matches!(bytes[end], b'_' | b'-'))
                    {
                        end += 1;
                    }
                    if end >= i + plen + min_rest {
                        matched = Some(end);
                        break;
                    }
                }
            }
        }
        if let Some(end) = matched {
            out.push_str(&input[last..i]);
            out.push_str(REDACTED_SECRET);
            i = end;
            last = i;
            continue;
        }
        let ch_len = input[i..].chars().next().map_or(1, char::len_utf8);
        i += ch_len;
    }
    out.push_str(&input[last..]);
    out
}

fn is_email_local(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_email_domain(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

fn redact_emails(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut last = 0usize;

    while i < len {
        if bytes[i] == b'@' && i > 0 && i + 4 < len {
            let mut lstart = i;
            while lstart > last && is_email_local(bytes[lstart - 1]) {
                lstart -= 1;
            }
            let mut dend = i + 1;
            while dend < len && is_email_domain(bytes[dend]) {
                dend += 1;
            }
            // Trim trailing dots from domain (e.g. end of sentence `user@example.com.`)
            while dend > i + 1 && bytes[dend - 1] == b'.' {
                dend -= 1;
            }
            let local = &input[lstart..i];
            let domain = &input[i + 1..dend];
            let preceded_by_scheme = lstart >= 3 && &bytes[lstart - 3..lstart] == b"://";
            let has_tld = domain
                .rsplit_once('.')
                .is_some_and(|(host, tld)| {
                    !host.is_empty()
                        && tld.len() >= 2
                        && tld.len() <= 12
                        && tld.bytes().all(|b| b.is_ascii_alphabetic())
                });
            if !preceded_by_scheme
                && !local.is_empty()
                && !local.starts_with('.')
                && !local.ends_with('.')
                && !domain.starts_with('.')
                && !domain.starts_with('-')
                && has_tld
                && !local.contains('<')
            {
                out.push_str(&input[last..lstart]);
                out.push_str(REDACTED_SECRET);
                i = dend;
                last = i;
                continue;
            }
        }
        let ch_len = input[i..].chars().next().map_or(1, char::len_utf8);
        i += ch_len;
    }

    out.push_str(&input[last..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_configured_and_generic_user_paths() {
        let ctx = ScrubContext::with_dirs(
            [
                r"C:\Users\Ka251".to_string(),
                r"C:\Users\Ka251\AppData\Local\Temp".to_string(),
            ],
            Some("DESKTOP-9988A".to_string()),
        );
        let raw = concat!(
            r"Traceback in C:\Users\Ka251\AppData\Local\Temp\rvc.log",
            "\n",
            r"Other user: D:\Users\Alice\Models\a.pth and /Users/bob/app and /home/carol/work",
            "\n",
            r"Public ok: C:\Users\Public\Documents\test.wav",
            "\n",
            r"JSON path: C:\\Users\\Ka251\\config.json",
        );
        let clean = scrub_text(raw, &ctx);
        assert!(!clean.contains("Ka251"), "clean={clean}");
        assert!(!clean.contains("Alice"), "clean={clean}");
        assert!(!clean.contains("bob"), "clean={clean}");
        assert!(!clean.contains("carol"), "clean={clean}");
        assert!(clean.contains(r"<USER_DIR>\rvc.log"), "clean={clean}");
        assert!(clean.contains(r"<USER_DIR>\Models\a.pth"), "clean={clean}");
        assert!(clean.contains(r"C:\Users\Public\Documents\test.wav"), "clean={clean}");
        assert!(clean.contains(r"<USER_DIR>\\config.json"), "clean={clean}");
    }

    #[test]
    fn scrubs_hostname_and_unc_paths() {
        let ctx = ScrubContext::with_dirs([], Some("DESKTOP-9988A".to_string()));
        let raw = r"Host DESKTOP-9988A failed reading \\NAS-HOME\share\voice.zip and \\?\C:\app";
        let clean = scrub_text(raw, &ctx);
        assert!(!clean.contains("DESKTOP-9988A"), "clean={clean}");
        assert!(!clean.contains("NAS-HOME"), "clean={clean}");
        assert!(clean.contains("Host <HOST> failed"), "clean={clean}");
        assert!(clean.contains(r"\\<HOST>\share\voice.zip"), "clean={clean}");
        assert!(clean.contains(r"\\?\C:\app"), "clean={clean}");
    }

    #[test]
    fn scrubs_secrets_tokens_proxy_and_emails() {
        let ctx = ScrubContext::default();
        let raw = concat!(
            "HTTP_PROXY=http://alice:supersecret@proxy.corp.local:8080\n",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc.def\n",
            "{\"access_token\": \"tok_1234567890\", \"password\": \"hunter2\", \"ok\": true}\n",
            "api_key=abcdef123456&cookie=sid=xyz999\n",
            "HF=hf_AbCdEfGhIjKlMnOpQrStUvWx\n",
            "GH=ghp_1234567890abcdefghij1234567890\n",
            "OAI=sk-1234567890abcdefghijklmnop\n",
            "MS=ms-1234567890abcdefghijklmnop\n",
            "AWS=AKIAIOSFODNN7EXAMPLE\n",
            "Contact: user.name+1@example.com.\n",
            "Safe hyphenated word: disk-space-available-12345678901234567890\n",
        );
        let clean = scrub_text(raw, &ctx);
        for leaked in [
            "alice:supersecret",
            "eyJhbGci",
            "tok_1234567890",
            "hunter2",
            "abcdef123456",
            "sid=xyz999",
            "hf_AbCd",
            "ghp_1234",
            "sk-1234",
            "ms-1234",
            "AKIAIOSFODNN7EXAMPLE",
            "user.name+1@example.com",
        ] {
            assert!(!clean.contains(leaked), "leaked {leaked} in:\n{clean}");
        }
        assert!(clean.contains("http://<REDACTED>@proxy.corp.local:8080"), "clean={clean}");
        assert!(clean.contains("\"ok\": true"), "clean={clean}");
        assert!(
            clean.contains("disk-space-available-12345678901234567890"),
            "false positive on disk-space: {clean}"
        );
    }

    #[test]
    fn preserves_utf8_chinese_text() {
        let ctx = ScrubContext::with_dirs([r"C:\Users\张三".to_string()], None);
        let raw = r"错误：找不到模型 C:\Users\张三\models\测试.pth，请联系 test@mirafuwa.com";
        let clean = scrub_text(raw, &ctx);
        assert!(clean.contains("错误：找不到模型 <USER_DIR>\\models\\测试.pth"), "clean={clean}");
        assert!(!clean.contains("张三"));
        assert!(!clean.contains("test@mirafuwa.com"));
    }

    #[test]
    fn scrubs_multi_cookies_json_auth_pem_and_standalone_jwt() {
        let ctx = ScrubContext::default();
        let raw = concat!(
            "Cookie: session=abc123; cf_clearance=xyz987; mf_embed=rvcf\n",
            "Set-Cookie: sid=topsecret; HttpOnly; Secure\n",
            "{\"Authorization\": \"Basic dXNlcjpwYXNz\", \"Proxy-Authorization\": \"Basic cHJveHk6cHdk\"}\n",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234567890\n-----END RSA PRIVATE KEY-----\n",
            "token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\n",
        );
        let clean = scrub_text(raw, &ctx);
        for leaked in [
            "abc123",
            "cf_clearance",
            "xyz987",
            "topsecret",
            "dXNlcjpwYXNz",
            "cHJveHk6cHdk",
            "MIIEpAIBAAKCAQEA",
            "eyJhbGciOiJIUzI1Ni",
            "SflKxwRJSMeKKF2Q",
        ] {
            assert!(!clean.contains(leaked), "leaked {leaked} in:\n{clean}");
        }
        assert!(clean.contains("Cookie: <REDACTED>\n"), "clean={clean}");
        assert!(clean.contains("\"Authorization\": \"<REDACTED>\""), "clean={clean}");
        assert!(clean.contains("\"Proxy-Authorization\": \"<REDACTED>\""), "clean={clean}");
    }
}
