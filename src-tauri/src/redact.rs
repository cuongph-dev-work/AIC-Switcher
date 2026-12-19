const MAX_CUSTOM_AUTH_SCHEME_LEN: usize = 24;
const AUTHORIZATION_KEY_SUFFIX: &str = "authorization";
const MAX_QUOTE_STACK_DEPTH: usize = 16;
const MAX_CONTAINER_STACK_DEPTH: usize = 16;
const MAX_JSON_STRING_DEPTH: usize = 12;
const MAX_ESCAPED_QUOTE_BS: usize = 7;
const MAX_KEY_NAMESPACE_SCAN_LEN: usize = 64;
const MAX_EMBEDDED_JSON_CONTAINER_BYTES: usize = 512;
const MAX_JSON_ARRAY_TAIL_BYTES: usize = 512;
const MAX_JSON_ARRAY_TAIL_ELEMS: usize = 32;
const MAX_JSON_TAIL_STEPS: usize = 16;
const MAX_JSON_KEY_SCAN_LEN: usize = 128;
const MAX_JSON_NUMBER_LEN: usize = 32;
const MAX_NEXT_REDACTION_WRAPPER_SKIP: usize = 8;
const MAX_NEXT_REDACTION_WS_SKIP: usize = 8;
const AISW_PREFIX: &str = "aisw_";
const REDACTED_MARKER: &str = "[REDACTED]";
const REDACTED_PEM_MARKER: &str = "[REDACTED_PEM]";
const REDACTED_KEY_MARKER: &str = "[REDACTED_KEY]";
const PRESERVED_MARKERS: &[&[u8]] = &[
    REDACTED_PEM_MARKER.as_bytes(),
    REDACTED_KEY_MARKER.as_bytes(),
    REDACTED_MARKER.as_bytes(),
];

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_key_boundary(b: u8) -> bool {
    !is_ident_byte(b) && b != b'-'
}

fn is_key_namespace_byte(b: u8) -> bool {
    !is_key_boundary(b) || matches!(b, b'.' | b'/' | b':')
}

fn is_scheme_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SensitiveKeyKind {
    None,
    QuotedOnly,
    Secret,
}

fn ends_with_ignore_ascii_case(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.as_bytes()[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

fn find_ascii_ignore_case(haystack: &[u8], start: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < start.saturating_add(needle.len()) {
        return None;
    }
    haystack[start..]
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
        .map(|rel| start + rel)
}

const NON_SECRET_COMPACT: &[&str] = &[
    "maxtoken",
    "tokencount",
    "nonsecret",
    "publickey",
    "cachekey",
    "promptcachekey",
    "idempotencykey",
    "keyid",
    "secrettype",
];

fn eq_compact_lowercase(key: &str, expected_lower_compact: &str) -> bool {
    key.bytes()
        .filter(|&b| b != b'-' && b != b'_')
        .map(|b| b.to_ascii_lowercase())
        .eq(expected_lower_compact.bytes())
}

fn is_non_secret_key(key: &str) -> bool {
    NON_SECRET_COMPACT
        .iter()
        .any(|&expected| eq_compact_lowercase(key, expected))
}

fn is_escaped_ws_non_secret_key(input: &str, key_start: usize, key_end: usize) -> bool {
    let bytes = input.as_bytes();
    if key_start == 0 || key_start >= key_end {
        return false;
    }
    if !is_key_boundary(bytes[key_start - 1])
        && has_any_escaped_ws_before(bytes, key_start)
        && input
            .get(key_start - 1..key_end)
            .is_some_and(is_non_secret_key)
    {
        return true;
    }
    bytes[key_start - 1] == b'\\'
        && matches!(bytes[key_start], b'n' | b'r' | b't')
        && input
            .get(key_start + 1..key_end)
            .is_some_and(is_non_secret_key)
}

const SECRET_EXACT_COMPACT: &[&str] = &[
    AUTHORIZATION_KEY_SUFFIX,
    "proxyauthorization",
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "authkey",
    "secretkey",
    "privatekey",
    "accesskey",
    "clientsecret",
    "accesstoken",
    "refreshtoken",
    "idtoken",
    "authtoken",
    "xapikey",
    "xauthtoken",
    "xaccesstoken",
    "xsecretkey",
    "apisecret",
    "cookie",
    "setcookie",
];

fn is_exact_sensitive_key(full_key: &str) -> bool {
    full_key.eq_ignore_ascii_case("key")
        || SECRET_EXACT_COMPACT
            .iter()
            .any(|&expected| eq_compact_lowercase(full_key, expected))
}

fn classify_sensitive_key(full_key: &str) -> SensitiveKeyKind {
    if full_key.len() < 3 || is_non_secret_key(full_key) {
        return SensitiveKeyKind::None;
    }
    if full_key.eq_ignore_ascii_case("key") {
        return SensitiveKeyKind::QuotedOnly;
    }
    if SECRET_EXACT_COMPACT
        .iter()
        .any(|&expected| eq_compact_lowercase(full_key, expected))
    {
        return SensitiveKeyKind::Secret;
    }
    const SECRET_SUFFIXES: &[&str] = &[
        "_secret",
        "-secret",
        "_token",
        "-token",
        "_password",
        "-password",
        "_passwd",
        "-passwd",
        "_api_key",
        "-api-key",
        "_apikey",
        "-apikey",
        "_secret_key",
        "-secret-key",
        "_secretkey",
        "-secretkey",
        "_auth_key",
        "-auth-key",
        "_authkey",
        "-authkey",
        "_private_key",
        "-private-key",
        "_privatekey",
        "-privatekey",
        "_access_key",
        "-access-key",
        "_accesskey",
        "-accesskey",
        "_authorization",
        "-authorization",
        "_cookie",
        "-cookie",
    ];
    if SECRET_SUFFIXES
        .iter()
        .any(|&s| ends_with_ignore_ascii_case(full_key, s))
    {
        return SensitiveKeyKind::Secret;
    }
    const CAMEL_SECRET_SUFFIXES: &[&str] = &[
        "Token",
        "TOKEN",
        "Secret",
        "SECRET",
        "Password",
        "PASSWORD",
        "Passwd",
        "PASSWD",
        "ApiKey",
        "APIKey",
        "APIKEY",
        "AuthKey",
        "AUTHKey",
        "AUTHKEY",
        "SecretKey",
        "SECRETKey",
        "SECRETKEY",
        "PrivateKey",
        "PRIVATEKey",
        "PRIVATEKEY",
        "AccessKey",
        "ACCESSKey",
        "ACCESSKEY",
        "Authorization",
        "AUTHORIZATION",
        "Cookie",
        "COOKIE",
        "SetCookie",
        "SETCookie",
        "SETCOOKIE",
    ];
    if CAMEL_SECRET_SUFFIXES.iter().any(|&suffix| {
        full_key.len() > suffix.len()
            && full_key.ends_with(suffix)
            && full_key.as_bytes()[full_key.len() - suffix.len() - 1].is_ascii_alphanumeric()
    }) {
        return SensitiveKeyKind::Secret;
    }
    SensitiveKeyKind::None
}

fn is_auth_scheme_word(tok: &str, is_auth_header: bool) -> bool {
    const KNOWN_SCHEMES: &[&str] = &[
        "bearer",
        "basic",
        "token",
        "apikey",
        "api-key",
        "dpop",
        "digest",
        "oauth",
        "oauth2",
        "oauth2.0",
        "negotiate",
        "ntlm",
    ];
    if KNOWN_SCHEMES.iter().any(|&s| tok.eq_ignore_ascii_case(s)) {
        return true;
    }
    is_auth_header
        && (1..=MAX_CUSTOM_AUTH_SCHEME_LEN).contains(&tok.len())
        && tok.as_bytes()[0].is_ascii_alphabetic()
        && tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
}

fn preserved_marker_len_at(bytes: &[u8], pos: usize) -> Option<usize> {
    PRESERVED_MARKERS
        .iter()
        .find(|&&m| bytes[pos..].starts_with(m))
        .map(|m| m.len())
}

fn preserved_marker_or_redacted(val: &str) -> &'static str {
    match val.trim() {
        REDACTED_PEM_MARKER => REDACTED_PEM_MARKER,
        REDACTED_KEY_MARKER => REDACTED_KEY_MARKER,
        _ => REDACTED_MARKER,
    }
}

fn count_trailing_backslashes(bytes: &[u8], i: usize) -> usize {
    let mut bs = 0usize;
    let mut k = i;
    while k > 0 && bytes[k - 1] == b'\\' {
        bs += 1;
        k -= 1;
    }
    bs
}

fn count_leading_backslashes(bytes: &[u8], start: usize) -> usize {
    let mut bs = 0usize;
    let len = bytes.len();
    while start + bs < len && bytes[start + bs] == b'\\' {
        bs += 1;
    }
    bs
}

fn escaped_ws_letter_len_at(bytes: &[u8], i: usize, letters: &[u8]) -> Option<usize> {
    if bytes.get(i) != Some(&b'\\') {
        return None;
    }
    let k = count_leading_backslashes(bytes, i);
    (k >= 1 && bytes.get(i + k).is_some_and(|b| letters.contains(b))).then_some(k + 1)
}

fn escaped_ws_seq_len_at(bytes: &[u8], pos: usize) -> Option<usize> {
    escaped_ws_letter_len_at(bytes, pos, b"nrt")
}

fn any_escaped_tab_len(bytes: &[u8], i: usize) -> Option<usize> {
    escaped_ws_letter_len_at(bytes, i, b"t")
}

fn is_ascii_ws_byte(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0B | 0x0C)
}

fn is_inline_ascii_ws_byte(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | 0x0B | 0x0C)
}

fn skip_inline_ascii_ws(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && is_inline_ascii_ws_byte(bytes[pos]) {
        pos += 1;
    }
    pos
}

fn skip_kv_delim_ws_bounded(
    bytes: &[u8],
    mut pos: usize,
    allow_newlines: bool,
    allow_even_tab: bool,
    max_steps: usize,
) -> usize {
    let len = bytes.len();
    let mut steps = 0usize;
    while pos < len && steps < max_steps {
        let is_ws = if allow_newlines {
            is_ascii_ws_byte(bytes[pos])
        } else {
            is_inline_ascii_ws_byte(bytes[pos])
        };
        if is_ws {
            pos += 1;
            steps += 1;
        } else if let Some(tab_len) = any_escaped_tab_len(bytes, pos)
            .filter(|&tab_len| allow_even_tab || (tab_len - 1) % 2 == 1)
        {
            pos += tab_len;
            steps += 1;
        } else {
            break;
        }
    }
    pos
}

fn skip_kv_delim_ws(
    bytes: &[u8],
    pos: usize,
    allow_newlines: bool,
    allow_even_tab: bool,
) -> usize {
    skip_kv_delim_ws_bounded(bytes, pos, allow_newlines, allow_even_tab, bytes.len())
}

fn skip_horiz_ws(bytes: &[u8], pos: usize) -> usize {
    skip_kv_delim_ws_bounded(bytes, pos, false, false, bytes.len())
}

/// Skips horizontal ASCII whitespace plus any escaped `\t` sequence (`\t`, `\\t`, `\\\t`, ...).
/// Used after standalone auth scheme keywords and in `resolve_kv_value_pos` only when
/// escaped-quote or quote/marker/scheme guards apply so Windows paths like `key=\\temp` stay intact.
fn skip_horiz_ws_standalone(bytes: &[u8], pos: usize) -> usize {
    skip_kv_delim_ws_bounded(bytes, pos, false, true, bytes.len())
}

fn skip_json_inline_ws(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() {
        if is_inline_ascii_ws_byte(bytes[pos]) {
            pos += 1;
        } else if let Some(ws_len) = escaped_ws_seq_len_at(bytes, pos) {
            pos += ws_len;
        } else {
            break;
        }
    }
    pos
}

fn skip_json_ws(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() {
        if is_ascii_ws_byte(bytes[pos]) {
            pos += 1;
        } else if let Some(ws_len) = escaped_ws_seq_len_at(bytes, pos) {
            pos += ws_len;
        } else {
            break;
        }
    }
    pos
}

fn escaped_quote_depth(k: usize) -> usize {
    let ones = k.trailing_ones();
    if ones >= usize::BITS {
        usize::MAX
    } else {
        (1usize << ones) - 1
    }
}

fn find_outer_enclosing_escaped_cut(
    enclosing: &[(u8, usize)],
    q: u8,
    bs_depth: usize,
    bs_end: usize,
    quote_d: usize,
    next_b: Option<u8>,
) -> Option<usize> {
    let eq = next_b?;
    if quote_d == 0 || !enclosing.contains(&(eq, quote_d)) {
        return None;
    }
    let valid_outer = eq != q || quote_d < bs_depth;
    valid_outer.then_some(bs_end - quote_d)
}

fn quote_depth_from_backslashes(q: u8, bs: usize) -> Option<usize> {
    if !matches!(q, b'"' | b'\'' | b'`') {
        return None;
    }
    if q == b'`' {
        return bs.is_multiple_of(2).then_some(0);
    }
    let d = escaped_quote_depth(bs);
    (d <= MAX_ESCAPED_QUOTE_BS).then_some(d)
}

fn classify_quote_ending_at(bytes: &[u8], quote_pos: usize) -> Option<(u8, usize)> {
    let q = *bytes.get(quote_pos)?;
    if !matches!(q, b'"' | b'\'' | b'`') {
        return None;
    }
    let depth = quote_depth_from_backslashes(q, count_trailing_backslashes(bytes, quote_pos))?;
    Some((q, depth))
}

fn detect_quote_opener_at(bytes: &[u8], pos: usize) -> Option<(usize, u8, usize)> {
    let k = count_leading_backslashes(bytes, pos);
    let (q, depth) = classify_quote_ending_at(bytes, pos + k)?;
    if k > 0 && q == b'`' {
        return None;
    }
    Some((depth, q, k + 1))
}

enum QuoteScanStep {
    Found((usize, usize, usize)),
    Abort,
    Continue(usize),
}

fn step_escaped_quote_in_span(
    bytes: &[u8],
    val_start: usize,
    val_end: usize,
    q: u8,
    bs_depth: usize,
    enclosing: &[(u8, usize)],
) -> QuoteScanStep {
    let k = count_leading_backslashes(bytes, val_end);
    let bs_end = val_end + k;
    let next_b = bytes.get(bs_end).copied();
    let quote_d = escaped_quote_depth(k);

    if bs_depth > 0 && next_b == Some(q) && quote_d == bs_depth {
        return QuoteScanStep::Found((val_start, bs_end - bs_depth, bs_end + 1));
    }
    let outer_cut =
        find_outer_enclosing_escaped_cut(enclosing, q, bs_depth, bs_end, quote_d, next_b).or_else(
            || {
                (bs_depth > 1 && next_b == Some(q) && quote_d > 0 && quote_d < bs_depth)
                    .then_some(bs_end - quote_d)
            },
        );
    if let Some(cut) = outer_cut {
        return if cut == val_start {
            QuoteScanStep::Abort
        } else {
            QuoteScanStep::Found((val_start, cut, cut))
        };
    }

    // Backticks never escape inside spans, matching quote_depth_from_backslashes.
    let next_pos = if q != b'`'
        && k % 2 == 1
        && matches!(next_b, Some(b) if b.is_ascii() && !matches!(b, b'\r' | b'\n'))
    {
        bs_end + 1
    } else {
        bs_end
    };
    QuoteScanStep::Continue(next_pos)
}

fn is_structural_ws_byte(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b',' | b'}' | b']' | b';')
}

fn strip_one_trailing_escaped_ws(slice: &[u8]) -> Option<&[u8]> {
    if slice.len() >= 2 && matches!(slice[slice.len() - 1], b'n' | b'r' | b't') {
        let bs = count_trailing_backslashes(slice, slice.len() - 1);
        if bs >= 1 {
            return Some(&slice[..slice.len() - 1 - bs]);
        }
    }
    None
}

fn trim_horiz_bridge_ws_end(mut slice: &[u8]) -> &[u8] {
    while !slice.is_empty() {
        let last = slice[slice.len() - 1];
        if is_inline_ascii_ws_byte(last) {
            slice = &slice[..slice.len() - 1];
        } else if last == b't' {
            let Some(rest) = strip_one_trailing_escaped_ws(slice) else {
                break;
            };
            slice = rest;
        } else {
            break;
        }
    }
    slice
}

fn trim_trailing_with_escaped_ws(mut s: &[u8], byte_pred: fn(u8) -> bool) -> &[u8] {
    while !s.is_empty() {
        if byte_pred(s[s.len() - 1]) {
            s = &s[..s.len() - 1];
        } else if let Some(rest) = strip_one_trailing_escaped_ws(s) {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn trim_all_bridge_ws_end(slice: &[u8]) -> &[u8] {
    trim_trailing_with_escaped_ws(slice, is_inline_ascii_ws_byte)
}

fn is_only_ws_or_escaped_ws(s: &[u8]) -> bool {
    trim_trailing_with_escaped_ws(s, is_structural_ws_byte).is_empty()
}

fn skip_escaped_ws_prefix(slice: &[u8], mut seg_start: usize) -> usize {
    if seg_start > 0
        && seg_start < slice.len()
        && has_any_escaped_ws_before(slice, seg_start + 1)
    {
        seg_start += 1;
    }
    seg_start
}

fn prefer_stripped_escaped_key(
    key_part: &[u8],
    start: usize,
    skipped: usize,
    raw: &str,
    stripped: &str,
) -> bool {
    if classify_sensitive_key(stripped) == SensitiveKeyKind::None {
        return false;
    }
    if is_only_ws_or_escaped_ws(&key_part[..skipped]) {
        return true;
    }
    if is_exact_sensitive_key(raw) {
        return false;
    }
    key_part[start] == b'n' || stripped.as_bytes().iter().any(|&b| matches!(b, b'_' | b'-'))
}

fn resolve_escaped_key_segment(key_part: &[u8], raw_start: usize) -> Option<(usize, &str)> {
    let raw_key = std::str::from_utf8(&key_part[raw_start..]).ok()?;
    if raw_key.is_empty() {
        return None;
    }
    let skipped = skip_escaped_ws_prefix(key_part, raw_start);
    let stripped = (skipped > raw_start).then(|| &raw_key[1..]);
    if is_non_secret_key(raw_key) || stripped.is_some_and(is_non_secret_key) {
        return None;
    }
    if let Some(stripped_key) = stripped {
        if prefer_stripped_escaped_key(key_part, raw_start, skipped, raw_key, stripped_key) {
            return Some((skipped, stripped_key));
        }
    }
    if classify_sensitive_key(raw_key) != SensitiveKeyKind::None {
        return Some((raw_start, raw_key));
    }
    let stripped = stripped?;
    (classify_sensitive_key(stripped) != SensitiveKeyKind::None).then_some((skipped, stripped))
}

fn resolve_namespace_start(key_part: &[u8], full_start: usize, raw_start: usize) -> usize {
    let skipped = skip_escaped_ws_prefix(key_part, full_start);
    let first_end = key_part[full_start..raw_start]
        .iter()
        .position(|&b| is_key_boundary(b))
        .map_or(raw_start, |rel| full_start + rel);
    let lead = std::str::from_utf8(&key_part[full_start..first_end]).ok();
    if skipped > full_start {
        if is_only_ws_or_escaped_ws(&key_part[..skipped]) {
            return skipped;
        }
        if let Some(lead_str) = lead {
            if !is_non_secret_key(lead_str)
                && prefer_stripped_escaped_key(
                    key_part,
                    full_start,
                    skipped,
                    lead_str,
                    &lead_str[1..],
                )
            {
                return skipped;
            }
        }
    }
    let keep_full = lead.is_some_and(|s| {
        is_non_secret_key(s) || classify_sensitive_key(s) != SensitiveKeyKind::None
    });
    if keep_full {
        full_start
    } else {
        skipped
    }
}

fn sensitive_key_assignment_span(slice: &[u8]) -> Option<(usize, &str)> {
    let trimmed = trim_horiz_bridge_ws_end(slice);
    let (&last, before_delim) = trimmed.split_last()?;
    if !matches!(last, b'=' | b':') {
        return None;
    }
    let key_part = trim_horiz_bridge_ws_end(before_delim);
    let raw_start = key_part
        .iter()
        .rposition(|&b| is_key_boundary(b))
        .map_or(0, |idx| idx + 1);
    let (seg_start, key) = resolve_escaped_key_segment(key_part, raw_start)?;
    let mut full_start = raw_start;
    while full_start > 0 && is_key_namespace_byte(key_part[full_start - 1]) {
        full_start -= 1;
    }
    let full_start = if full_start == raw_start {
        seg_start
    } else {
        resolve_namespace_start(key_part, full_start, raw_start)
    };
    Some((full_start, key))
}

fn standalone_auth_word_start(trimmed: &[u8]) -> Option<usize> {
    for kw in [b"bearer".as_slice(), b"basic".as_slice()] {
        if trimmed.len() >= kw.len()
            && trimmed[trimmed.len() - kw.len()..].eq_ignore_ascii_case(kw)
        {
            let prefix_len = trimmed.len() - kw.len();
            if prefix_len == 0
                || is_key_boundary(trimmed[prefix_len - 1])
                || has_any_escaped_ws_before(trimmed, prefix_len)
            {
                return Some(prefix_len);
            }
        }
    }
    None
}

fn dangling_secret_bridge_core_start(slice: &[u8]) -> Option<usize> {
    if let Some((key_start, _)) = sensitive_key_assignment_span(slice) {
        return Some(key_start);
    }
    let trimmed = trim_horiz_bridge_ws_end(slice);
    if trimmed.len() == slice.len() {
        return None;
    }
    let raw_word_start = trimmed
        .iter()
        .rposition(|&b| is_inline_ascii_ws_byte(b) || matches!(b, b'=' | b':' | b'\\'))
        .map_or(0, |idx| idx + 1);
    let word_start = skip_escaped_ws_prefix(trimmed, raw_word_start);
    if word_start > 0 && word_start < trimmed.len() {
        if let Some((key_start, key)) = sensitive_key_assignment_span(&trimmed[..word_start]) {
            let is_auth_header = ends_with_ignore_ascii_case(key, AUTHORIZATION_KEY_SUFFIX);
            if std::str::from_utf8(&trimmed[word_start..])
                .is_ok_and(|word| is_auth_scheme_word(word, is_auth_header))
            {
                return Some(key_start);
            }
        }
    }
    standalone_auth_word_start(trimmed)
}

fn strip_trailing_container_openers(slice: &[u8]) -> Option<&[u8]> {
    let mut end = slice.len();
    let mut cut_at: Option<usize> = None;
    loop {
        let trimmed = trim_all_bridge_ws_end(&slice[..end]);
        if matches!(trimmed.last(), Some(b'[' | b'{')) {
            end = trimmed.len() - 1;
            cut_at = Some(end);
        } else {
            break;
        }
    }
    cut_at.map(|pos| &slice[..pos])
}

fn ends_with_bridge_delim(bytes: &[u8], start: usize, end: usize) -> bool {
    end > start
        && (matches!(bytes[end - 1], b' ' | b'\t' | b',' | b'{' | b'[' | b';')
            || has_any_escaped_ws_before(bytes, end))
}

#[derive(Clone, Copy)]
struct QuotedSpan {
    start: usize,
    end: usize,
    next_i: usize,
}

#[derive(Clone, Copy)]
struct QuoteOpener {
    quote: u8,
    depth: usize,
}

fn skip_json_string_at(
    bytes: &[u8],
    pos: usize,
    depth: usize,
    q: u8,
    limit: usize,
) -> Option<usize> {
    let limit = bytes.len().min(limit);
    let bytes = &bytes[..limit];
    let (od, oq, olen) = detect_quote_opener_at(bytes, pos)?;
    if od != depth || oq != q {
        return None;
    }
    let mut k = pos + olen;
    while k < limit && !matches!(bytes[k], b'\r' | b'\n') {
        if depth == 0 && bytes[k] == b'\\' && k + 1 < limit && !matches!(bytes[k + 1], b'\r' | b'\n') {
            k += 2;
            continue;
        }
        if let Some((cd, cq, clen)) = detect_quote_opener_at(bytes, k) {
            if cd == depth && cq == q {
                return (k + clen <= limit).then_some(k + clen);
            }
            if cd < depth && (cq == q || cq == b'"') {
                return None;
            }
            k += clen;
            continue;
        }
        if bytes[k] == b'\\' {
            k += count_leading_backslashes(bytes, k);
            continue;
        }
        k += 1;
    }
    None
}

fn starts_same_depth_json_key_at(bytes: &[u8], pos: usize, bs_depth: usize, q: u8) -> bool {
    let Some((_, _, olen)) =
        detect_quote_opener_at(bytes, pos).filter(|&(od, oq, _)| od == bs_depth && oq == q)
    else {
        return false;
    };
    let limit = bytes
        .len()
        .min(pos.saturating_add(olen).saturating_add(MAX_JSON_KEY_SCAN_LEN));
    let Some(end) = skip_json_string_at(bytes, pos, bs_depth, q, limit) else {
        return false;
    };
    end > pos + olen * 2 && bytes.get(skip_json_inline_ws(bytes, end)) == Some(&b':')
}

fn scan_json_number_end(bytes: &[u8], pos: usize) -> Option<usize> {
    let limit = bytes.len().min(pos.saturating_add(MAX_JSON_NUMBER_LEN));
    let mut p = pos;
    if p < limit && bytes[p] == b'-' {
        p += 1;
    }
    let int_start = p;
    while p < limit && bytes[p].is_ascii_digit() {
        p += 1;
    }
    if p == int_start {
        return None;
    }
    if p < limit && bytes[p] == b'.' {
        p += 1;
        let frac_start = p;
        while p < limit && bytes[p].is_ascii_digit() {
            p += 1;
        }
        if p == frac_start {
            return None;
        }
    }
    if p < limit && matches!(bytes[p], b'e' | b'E') {
        p += 1;
        if p < limit && matches!(bytes[p], b'+' | b'-') {
            p += 1;
        }
        let exp_start = p;
        while p < limit && bytes[p].is_ascii_digit() {
            p += 1;
        }
        if p == exp_start {
            return None;
        }
    }
    Some(p)
}

fn skip_json_container_at(
    bytes: &[u8],
    pos: usize,
    depth: usize,
    q: u8,
    limit: usize,
) -> Option<usize> {
    let limit = bytes.len().min(limit);
    let bytes = &bytes[..limit];
    let mut stack = [0u8; MAX_CONTAINER_STACK_DEPTH];
    let mut top = 0usize;
    let mut k = pos;
    while k < limit {
        if let Some((cd, cq, clen)) = detect_quote_opener_at(bytes, k) {
            if cd == depth && cq == q {
                k = skip_json_string_at(bytes, k, depth, q, limit)?;
                continue;
            }
            if cd < depth && (cq == q || cq == b'"') {
                return None;
            }
            k += clen;
            continue;
        }
        if bytes[k] == b'\\' {
            k += count_leading_backslashes(bytes, k);
            continue;
        }
        match bytes[k] {
            b'{' | b'[' => {
                if top >= stack.len() {
                    return None;
                }
                stack[top] = if bytes[k] == b'{' { b'}' } else { b']' };
                top += 1;
            }
            b'}' | b']' => {
                if top == 0 || stack[top - 1] != bytes[k] {
                    return None;
                }
                top -= 1;
                if top == 0 {
                    return Some(k + 1);
                }
            }
            _ => {}
        }
        k += 1;
    }
    None
}

fn skip_json_value_at(
    bytes: &[u8],
    pos: usize,
    depth: usize,
    q: u8,
    limit: usize,
) -> Option<usize> {
    let limit = bytes.len().min(limit);
    let bytes = &bytes[..limit];
    if pos >= limit {
        return None;
    }
    if matches!(bytes[pos], b'{' | b'[') {
        return skip_json_container_at(bytes, pos, depth, q, limit);
    }
    if detect_quote_opener_at(bytes, pos).is_some_and(|(od, oq, _)| od == depth && oq == q) {
        return skip_json_string_at(bytes, pos, depth, q, limit);
    }
    for kw in [b"true".as_slice(), b"false".as_slice(), b"null".as_slice()] {
        if bytes[pos..limit].starts_with(kw) {
            return Some(pos + kw.len());
        }
    }
    scan_json_number_end(bytes, pos).filter(|&end| end <= limit)
}

fn find_json_array_close_after_comma(
    bytes: &[u8],
    pos: usize,
    depth: usize,
    q: u8,
    allow_newlines: bool,
) -> Option<usize> {
    let limit = bytes.len().min(pos.saturating_add(MAX_JSON_ARRAY_TAIL_BYTES));
    let bounded = &bytes[..limit];
    let skip_ws: fn(&[u8], usize) -> usize = if allow_newlines {
        skip_json_ws
    } else {
        skip_json_inline_ws
    };
    let mut p = pos;
    for _ in 0..MAX_JSON_ARRAY_TAIL_ELEMS {
        let val_end = skip_json_value_at(bounded, p, depth, q, limit)?;
        let next = skip_ws(bounded, val_end);
        match bounded.get(next) {
            Some(&b']') => return Some(next),
            Some(&b',') => p = skip_ws(bounded, next + 1),
            _ => return None,
        }
    }
    None
}

fn is_closed_json_value_tail(
    bytes: &[u8],
    next_i: usize,
    bs_depth: usize,
    q: u8,
    allow_direct_array_comma: bool,
) -> bool {
    let mut depth = bs_depth;
    let mut cur_q = q;
    let mut allow_array_comma = allow_direct_array_comma;
    let mut p = skip_json_inline_ws(bytes, next_i);
    for _ in 0..MAX_JSON_TAIL_STEPS {
        if p >= bytes.len() || matches!(bytes[p], b'\r' | b'\n') {
            return true;
        }
        if matches!(bytes[p], b'}' | b']') {
            allow_array_comma = true;
            p = skip_json_inline_ws(bytes, p + 1);
            continue;
        }
        if let Some((od, oq, olen)) = (depth > 0)
            .then(|| detect_quote_opener_at(bytes, p))
            .flatten()
            .filter(|&(od, oq, _)| od < depth && (oq == cur_q || oq == b'"'))
        {
            depth = od;
            cur_q = oq;
            allow_array_comma = true;
            p = skip_json_inline_ws(bytes, p + olen);
            continue;
        }
        if bytes[p] == b',' {
            let after_comma = skip_json_ws(bytes, p + 1);
            if starts_same_depth_json_key_at(bytes, after_comma, depth, cur_q) {
                return true;
            }
            if let Some(close_bracket) = allow_array_comma
                .then(|| find_json_array_close_after_comma(bytes, after_comma, depth, cur_q, true))
                .flatten()
            {
                p = close_bracket;
                continue;
            }
        }
        return false;
    }
    false
}

fn is_in_open_array(
    enclosing: &[(u8, usize)],
    container_stack: &[(u8, usize)],
    q: u8,
    bs_depth: usize,
) -> bool {
    enclosing
        .iter()
        .rposition(|&x| x == (q, bs_depth))
        .is_some_and(|parent_depth| {
            container_stack
                .iter()
                .rfind(|&&(c, d)| d <= parent_depth && c != b'(')
                == Some(&(b'[', parent_depth))
        })
}

fn prune_container_stack(container_stack: &mut Vec<(u8, usize)>, quote_depth: usize) {
    while container_stack.last().is_some_and(|&(_, d)| d > quote_depth) {
        container_stack.pop();
    }
}

fn update_container_stack(
    ch: char,
    quote_depth: usize,
    container_stack: &mut Vec<(u8, usize)>,
) {
    if matches!(ch, '[' | '{') {
        // Evict the oldest '(' when full so JSON '['/'{' slots stay available under deep paren nesting.
        if container_stack.len() == MAX_CONTAINER_STACK_DEPTH {
            if let Some(pos) = container_stack.iter().position(|&(c, _)| c == b'(') {
                container_stack.remove(pos);
            }
        }
        if container_stack.len() < MAX_CONTAINER_STACK_DEPTH {
            container_stack.push((ch as u8, quote_depth));
        }
    } else if ch == '(' {
        if container_stack.len() < MAX_CONTAINER_STACK_DEPTH {
            container_stack.push((b'(', quote_depth));
        }
    } else if ch == ')' {
        if container_stack.last() == Some(&(b'(', quote_depth)) {
            container_stack.pop();
        }
    } else if matches!(ch, ']' | '}') {
        let open_ch = if ch == ']' { b'[' } else { b'{' };
        if let Some(idx) = container_stack
            .iter()
            .rposition(|&(c, d)| c == open_ch && d == quote_depth)
        {
            container_stack.truncate(idx);
        }
    }
}

fn skip_trailing_json_container_at(
    bytes: &[u8],
    val_start: usize,
    val_end: usize,
    opener: QuoteOpener,
) -> Option<(&[u8], usize)> {
    let slice = &bytes[val_start..val_end];
    let trimmed = trim_all_bridge_ws_end(slice);
    if !matches!(trimmed.last(), Some(b'{' | b'[')) {
        return None;
    }
    let brace_pos = val_start + trimmed.len() - 1;
    let limit = bytes
        .len()
        .min(brace_pos.saturating_add(MAX_EMBEDDED_JSON_CONTAINER_BYTES));
    let container_end =
        skip_json_container_at(bytes, brace_pos, opener.depth, opener.quote, limit)?;
    Some((&slice[..trimmed.len() - 1], container_end))
}

fn is_closed_ws_container_prefix(
    bytes: &[u8],
    before: &[u8],
    container_end: usize,
    opener: QuoteOpener,
    in_open_array: bool,
) -> bool {
    let closes_enclosing = matches!(before.get(skip_json_ws(before, 0)), Some(b'}' | b']'));
    let effective_in_array = in_open_array || closes_enclosing;
    !before.is_empty()
        && is_only_ws_or_escaped_ws(before)
        && (!before.contains(&b',') || effective_in_array)
        && is_closed_json_value_tail(
            bytes,
            container_end,
            opener.depth,
            opener.quote,
            effective_in_array,
        )
}

fn is_ws_before_closed_container(
    bytes: &[u8],
    val_start: usize,
    val_end: usize,
    opener: QuoteOpener,
    in_open_array: bool,
) -> bool {
    skip_trailing_json_container_at(bytes, val_start, val_end, opener).is_some_and(
        |(before, container_end)| {
            is_closed_ws_container_prefix(bytes, before, container_end, opener, in_open_array)
        },
    )
}

fn try_extend_array_comma_quoted_span(
    bytes: &[u8],
    span: QuotedSpan,
    opener: QuoteOpener,
    allow_bridge_split: bool,
    in_open_array: bool,
) -> Option<usize> {
    let QuotedSpan { start, end, next_i } = span;
    if !allow_bridge_split || in_open_array || end <= start {
        return None;
    }
    let hit_line_break = next_i == end && matches!(bytes.get(end), Some(b'\r' | b'\n'));
    if next_i <= end && !hit_line_break {
        return None;
    }
    if matches!(bytes.get(skip_json_ws(bytes, start)), Some(b'}' | b']')) {
        return None;
    }
    if !trim_all_bridge_ws_end(&bytes[start..end]).ends_with(b",") {
        return None;
    }
    if !hit_line_break && is_closed_json_value_tail(bytes, next_i, opener.depth, opener.quote, false)
    {
        return None;
    }
    let tail_start = if hit_line_break {
        skip_json_ws(bytes, end)
    } else {
        end
    };
    let close_bracket =
        find_json_array_close_after_comma(bytes, tail_start, opener.depth, opener.quote, hit_line_break)?;
    Some(close_bracket + 1)
}

fn trim_preserved_marker_tail(span: QuotedSpan, slice: &[u8]) -> Option<(usize, usize, usize)> {
    if span.next_i != span.end {
        return None;
    }
    let trimmed = trim_all_bridge_ws_end(slice);
    PRESERVED_MARKERS
        .contains(&trimmed)
        .then_some((span.start, span.start + trimmed.len(), span.start + trimmed.len()))
}

fn resolve_container_span_bridge(
    bytes: &[u8],
    span: QuotedSpan,
    opener: QuoteOpener,
    same_in_enclosing: bool,
) -> Option<(usize, usize, usize)> {
    let QuotedSpan { start, end, next_i } = span;
    if !same_in_enclosing {
        return Some((start, end, next_i));
    }
    let slice = &bytes[start..end];
    if is_only_ws_or_escaped_ws(slice) {
        return None;
    }
    if let Some(preserved) = trim_preserved_marker_tail(span, slice) {
        return Some(preserved);
    }
    let after_ws = skip_json_inline_ws(bytes, next_i);
    let at_container_delim = bytes
        .get(after_ws)
        .is_none_or(|&b| matches!(b, b',' | b']' | b'}' | b':' | b';' | b'\r' | b'\n'));
    if at_container_delim || next_i <= end || next_i >= bytes.len() {
        return Some((start, end, next_i));
    }
    let next_is_same_quote = detect_quote_opener_at(bytes, after_ws)
        .is_some_and(|(nd, nq, _)| nd == opener.depth && nq == opener.quote);
    if !next_is_same_quote {
        return None;
    }
    let is_outer_dangling_bridge = dangling_secret_bridge_start(slice).is_some_and(|rel| {
        let bp = &slice[..rel];
        is_only_ws_or_escaped_ws(bp) && bp.iter().any(|&b| matches!(b, b'}' | b']' | b',' | b';'))
    });
    if is_outer_dangling_bridge {
        return None;
    }
    Some((start, end, next_i))
}

fn skip_structural_ws(bytes: &[u8], start: usize, allow_newlines: bool) -> usize {
    let mut cursor = start;
    while cursor < bytes.len() {
        if is_structural_ws_byte(bytes[cursor])
            || (allow_newlines && matches!(bytes[cursor], b'\r' | b'\n'))
        {
            cursor += 1;
        } else if let Some(seq_len) = escaped_ws_seq_len_at(bytes, cursor) {
            cursor += seq_len;
        } else {
            break;
        }
    }
    cursor
}

fn has_dangling_bridge_continuation(
    bytes: &[u8],
    next_i: usize,
    opener: QuoteOpener,
) -> bool {
    let p = skip_structural_ws(bytes, next_i, false);
    let hit_line_break = p < bytes.len() && matches!(bytes[p], b'\r' | b'\n');
    if trim_all_bridge_ws_end(&bytes[next_i..p]).ends_with(b",") {
        let tail_start = if hit_line_break {
            skip_json_ws(bytes, p)
        } else {
            p
        };
        if find_json_array_close_after_comma(
            bytes,
            tail_start,
            opener.depth,
            opener.quote,
            hit_line_break,
        )
        .is_some()
        {
            return true;
        }
    }
    if p >= bytes.len() || hit_line_break {
        return false;
    }
    !detect_quote_opener_at(bytes, p)
        .is_some_and(|(d, q, _)| d == opener.depth && q == opener.quote)
}

enum BridgeCut {
    None,
    Abort,
    Cut((usize, usize, usize)),
}

fn try_cut_dangling_bridge(bytes: &[u8], span: QuotedSpan, opener: QuoteOpener) -> BridgeCut {
    if !has_dangling_bridge_continuation(bytes, span.next_i, opener) {
        return BridgeCut::None;
    }
    let slice = &bytes[span.start..span.end];
    let Some(bridge_rel) = dangling_secret_bridge_start(slice) else {
        return BridgeCut::None;
    };
    let bridge_prefix = &slice[..bridge_rel];
    if is_only_ws_or_escaped_ws(bridge_prefix) {
        return BridgeCut::Abort;
    }
    let delim_trimmed = trim_trailing_with_escaped_ws(bridge_prefix, |b| {
        matches!(b, b' ' | b'\t' | b',' | b';')
    });
    let cut = span.start + delim_trimmed.len();
    BridgeCut::Cut((span.start, cut, cut))
}

fn resolve_quoted_span_bridge(
    bytes: &[u8],
    span: QuotedSpan,
    opener: QuoteOpener,
    same_in_enclosing: bool,
    in_container: bool,
    in_open_array: bool,
) -> Option<(usize, usize, usize)> {
    if in_container {
        return resolve_container_span_bridge(bytes, span, opener, same_in_enclosing);
    }
    let QuotedSpan { start, end, next_i } = span;
    let slice = &bytes[start..end];
    if same_in_enclosing && is_only_ws_or_escaped_ws(slice) {
        return None;
    }
    if same_in_enclosing && is_ws_before_closed_container(bytes, start, end, opener, in_open_array) {
        return None;
    }
    if let Some(preserved) = trim_preserved_marker_tail(span, slice) {
        return Some(preserved);
    }
    let trimmed_slice = trim_horiz_bridge_ws_end(slice);
    if PRESERVED_MARKERS
        .iter()
        .filter_map(|&m| trimmed_slice.strip_suffix(m))
        .any(|before| {
            dangling_secret_bridge_core_start(before)
                .is_some_and(|rel| is_only_ws_or_escaped_ws(&before[..rel]))
        })
    {
        return None;
    }
    if next_i > end
        && next_i < bytes.len()
        && !is_closed_json_value_tail(bytes, next_i, opener.depth, opener.quote, false)
    {
        match try_cut_dangling_bridge(bytes, span, opener) {
            BridgeCut::Abort => return None,
            BridgeCut::Cut(cut) => return Some(cut),
            BridgeCut::None => {}
        }
        if ends_with_bridge_delim(bytes, start, end)
            && starts_with_sensitive_quoted_key(bytes, next_i, opener.depth, opener.quote)
        {
            return None;
        }
    }
    Some((start, end, next_i))
}

fn parse_escaped_then_outer_quoted_span(
    bytes: &[u8],
    val_pos: usize,
    enclosing: &[(u8, usize)],
    container_stack: &[(u8, usize)],
) -> Option<(usize, usize, usize)> {
    let (bs_depth, q, open_len) = detect_quote_opener_at(bytes, val_pos)?;
    if bs_depth == 0 {
        return None;
    }
    let next_pos = val_pos + open_len;
    let (outer_depth, outer_q, outer_len) = detect_quote_opener_at(bytes, next_pos)?;
    if outer_depth >= bs_depth || !(outer_q == b'"' || outer_q == q) {
        return None;
    }
    if is_closed_json_value_tail(bytes, next_pos + outer_len, outer_depth, outer_q, true) {
        return None;
    }
    // Preserve quote_stack indices 1:1 so container_stack depth checks match outer positions;
    // keep distinct enclosing quote types (e.g. outer `\"` around `'...'`) regardless of depth.
    let mut inner_enclosing = [(0u8, usize::MAX); MAX_QUOTE_STACK_DEPTH];
    let count = enclosing.len().min(MAX_QUOTE_STACK_DEPTH);
    for (slot, &(eq, ed)) in inner_enclosing[..count].iter_mut().zip(enclosing.iter()) {
        if ed <= outer_depth || eq != outer_q {
            *slot = (eq, ed);
        }
    }
    parse_quoted_value_span(bytes, next_pos, &inner_enclosing[..count], container_stack)
}

fn parse_quoted_or_escaped_outer_span(
    bytes: &[u8],
    pos: usize,
    enclosing: &[(u8, usize)],
    container_stack: &[(u8, usize)],
) -> Option<(usize, usize, usize)> {
    parse_quoted_value_span(bytes, pos, enclosing, container_stack)
        .or_else(|| parse_escaped_then_outer_quoted_span(bytes, pos, enclosing, container_stack))
}

fn dangling_secret_bridge_start(slice: &[u8]) -> Option<usize> {
    dangling_secret_bridge_core_start(slice)
        .or_else(|| strip_trailing_container_openers(slice).and_then(dangling_secret_bridge_core_start))
}

fn starts_with_sensitive_quoted_key(
    bytes: &[u8],
    next_i: usize,
    bs_depth: usize,
    q: u8,
) -> bool {
    let limit = bytes.len().min(next_i.saturating_add(MAX_KEY_NAMESPACE_SCAN_LEN));
    let mut k = next_i;
    while k < limit && is_key_namespace_byte(bytes[k]) {
        k += 1;
    }
    if k == next_i {
        return false;
    }
    let Some((cd, cq, cqlen)) = detect_quote_opener_at(bytes, k) else {
        return false;
    };
    if cd != bs_depth
        || cq != q
        || !matches!(
            bytes.get(skip_horiz_ws(bytes, k + cqlen)),
            Some(b':' | b'=')
        )
    {
        return false;
    }
    bytes[next_i..k].split(|&b| is_key_boundary(b)).any(|seg| {
        !seg.is_empty()
            && std::str::from_utf8(seg)
                .is_ok_and(|s| classify_sensitive_key(s) != SensitiveKeyKind::None)
    })
}

enum SpanCloseAction {
    Accept((usize, usize, usize)),
    ResumeAt(usize),
}

fn try_skip_embedded_json_container(
    bytes: &[u8],
    span: QuotedSpan,
    opener: QuoteOpener,
    same_in_enclosing: bool,
    allow_bridge_split: bool,
    in_open_array: bool,
) -> Option<usize> {
    let QuotedSpan {
        start: val_start,
        end: val_end,
        next_i,
    } = span;
    if !allow_bridge_split || !matches!(opener.quote, b'"' | b'\'') || val_end <= val_start {
        return None;
    }
    let hit_line_break = next_i == val_end && matches!(bytes.get(val_end), Some(b'\r' | b'\n'));
    if next_i <= val_end && !hit_line_break {
        return None;
    }
    if dangling_secret_bridge_start(&bytes[val_start..val_end]).is_some() {
        return None;
    }
    let (before, container_end) =
        skip_trailing_json_container_at(bytes, val_start, val_end, opener)?;
    if !hit_line_break
        && is_closed_json_value_tail(bytes, next_i, opener.depth, opener.quote, false)
    {
        return None;
    }
    if same_in_enclosing
        && is_closed_ws_container_prefix(bytes, before, container_end, opener, in_open_array)
    {
        return None;
    }
    Some(container_end)
}

fn resolve_span_close_candidate(
    bytes: &[u8],
    span: QuotedSpan,
    opener: QuoteOpener,
    same_in_enclosing: bool,
    allow_bridge_split: bool,
    in_open_array: bool,
) -> SpanCloseAction {
    if let Some(container_end) = try_skip_embedded_json_container(
        bytes,
        span,
        opener,
        same_in_enclosing,
        allow_bridge_split,
        in_open_array,
    ) {
        return SpanCloseAction::ResumeAt(container_end);
    }
    if let Some(array_end) = try_extend_array_comma_quoted_span(
        bytes,
        span,
        opener,
        allow_bridge_split,
        in_open_array,
    ) {
        return SpanCloseAction::Accept((span.start, array_end, array_end));
    }
    SpanCloseAction::Accept((span.start, span.end, span.next_i))
}

/// Parses a quoted value starting at `pos`, supporting plain (`"` / `'` / `` ` ``)
/// and 1-level, 2-level, or 3-level JSON-escaped (`\"`, `\\\"`, `\\\\\\\"`) quotes
/// without crossing an enclosing quote tracked in `enclosing`.
/// Returns `(val_start, val_end, next_i)`.
fn parse_quoted_value_span(
    bytes: &[u8],
    pos: usize,
    enclosing: &[(u8, usize)],
    container_stack: &[(u8, usize)],
) -> Option<(usize, usize, usize)> {
    parse_quoted_value_span_inner(bytes, pos, enclosing, container_stack, true, false)
}

fn scan_raw_quoted_span(
    bytes: &[u8],
    val_start: usize,
    scan_from: usize,
    opener: QuoteOpener,
    enclosing: &[(u8, usize)],
    allow_newlines: bool,
) -> Option<QuotedSpan> {
    let len = bytes.len();
    let mut val_end = scan_from;
    let mut fallback_non_dq_enclosing: Option<usize> = None;

    while val_end < len && (allow_newlines || !matches!(bytes[val_end], b'\r' | b'\n')) {
        if bytes[val_end] == b'\\' {
            match step_escaped_quote_in_span(
                bytes,
                val_start,
                val_end,
                opener.quote,
                opener.depth,
                enclosing,
            ) {
                QuoteScanStep::Found((start, end, next_i)) => {
                    return Some(QuotedSpan { start, end, next_i });
                }
                QuoteScanStep::Abort => return None,
                QuoteScanStep::Continue(next_pos) => {
                    val_end = next_pos;
                    continue;
                }
            }
        }
        if bytes[val_end] == opener.quote {
            if opener.depth == 0 {
                return Some(QuotedSpan {
                    start: val_start,
                    end: val_end,
                    next_i: val_end + 1,
                });
            }
            return (val_end > val_start).then_some(QuotedSpan {
                start: val_start,
                end: val_end,
                next_i: val_end,
            });
        }
        if bytes[val_end] == b'"' && enclosing.contains(&(b'"', 0)) {
            return (val_end > val_start).then_some(QuotedSpan {
                start: val_start,
                end: val_end,
                next_i: val_end,
            });
        }
        if enclosing.contains(&(bytes[val_end], 0)) {
            // Dangling `'` or `` ` `` before `password="abc'secret"` must only act as fallback
            // if no matching closing `q` exists on the same line.
            fallback_non_dq_enclosing.get_or_insert(val_end);
        }
        val_end += 1;
    }

    let cut = fallback_non_dq_enclosing.unwrap_or(val_end);
    (cut > val_start).then_some(QuotedSpan {
        start: val_start,
        end: cut,
        next_i: cut,
    })
}

fn parse_quoted_value_span_inner(
    bytes: &[u8],
    pos: usize,
    enclosing: &[(u8, usize)],
    container_stack: &[(u8, usize)],
    allow_bridge_split: bool,
    allow_newlines: bool,
) -> Option<(usize, usize, usize)> {
    let (bs_depth, q, open_len) = detect_quote_opener_at(bytes, pos)?;
    let val_start = pos + open_len;
    let opener = QuoteOpener {
        quote: q,
        depth: bs_depth,
    };
    let same_in_enclosing = enclosing.contains(&(q, bs_depth));
    let in_open_array = is_in_open_array(enclosing, container_stack, q, bs_depth);
    let mut scan_from = val_start;

    while scan_from <= bytes.len() {
        let span = scan_raw_quoted_span(
            bytes,
            val_start,
            scan_from,
            opener,
            enclosing,
            allow_newlines,
        )?;
        match resolve_span_close_candidate(
            bytes,
            span,
            opener,
            same_in_enclosing,
            allow_bridge_split,
            in_open_array,
        ) {
            SpanCloseAction::ResumeAt(next_pos) if next_pos > scan_from => {
                scan_from = next_pos;
            }
            SpanCloseAction::ResumeAt(_) => return None,
            SpanCloseAction::Accept((start, end, next_i)) => {
                return resolve_quoted_span_bridge(
                    bytes,
                    QuotedSpan {
                        start,
                        end,
                        next_i,
                    },
                    opener,
                    same_in_enclosing,
                    !allow_bridge_split,
                    in_open_array,
                );
            }
        }
    }
    None
}

fn has_double_escaped_ws_before(bytes: &[u8], i: usize) -> bool {
    if i < 3 || !matches!(bytes[i - 1], b'n' | b'r' | b't') {
        return false;
    }
    let bs = count_trailing_backslashes(bytes, i - 1);
    bs >= 2 && bs.is_multiple_of(2)
}

/// Returns `true` when `i` sits right after an escaped whitespace token (`\n`, `\r`, `\t`,
/// `\\n`, etc., with one or more leading backslashes).
fn has_any_escaped_ws_before(bytes: &[u8], i: usize) -> bool {
    i >= 2
        && matches!(bytes[i - 1], b'n' | b'r' | b't')
        && count_trailing_backslashes(bytes, i - 1) >= 1
}

fn is_aisw_boundary_at(bytes: &[u8], i: usize) -> bool {
    i == 0 || !is_ident_byte(bytes[i - 1]) || has_any_escaped_ws_before(bytes, i)
}

fn match_standalone_auth_scheme(bytes: &[u8], pos: usize) -> Option<usize> {
    let len = bytes.len();
    let scheme_len = if pos + 6 < len && bytes[pos..pos + 6].eq_ignore_ascii_case(b"bearer") {
        6usize
    } else if pos + 5 < len && bytes[pos..pos + 5].eq_ignore_ascii_case(b"basic") {
        5usize
    } else {
        return None;
    };
    let after_kw = pos + scheme_len;
    let tok_start = if bytes[after_kw] == b':' {
        skip_horiz_ws_standalone(bytes, after_kw + 1)
    } else {
        let skipped = skip_horiz_ws_standalone(bytes, after_kw);
        if skipped == after_kw {
            return None;
        }
        skipped
    };
    if tok_start >= len
        || matches!(bytes[tok_start], b'\r' | b'\n')
        || escaped_ws_letter_len_at(bytes, tok_start, b"nr").is_some()
    {
        return None;
    }
    Some(tok_start)
}

fn starts_scheme_auth_ci(bytes: &[u8], pos: usize) -> bool {
    match_standalone_auth_scheme(bytes, pos).is_some()
}

fn is_unquoted_delimiter(b: u8) -> bool {
    is_ascii_ws_byte(b)
        || matches!(
            b,
            b'&' | b',' | b';' | b'"' | b'\'' | b'`' | b')' | b'}' | b']'
        )
}

fn starts_aisw_token_or_marker(bytes: &[u8], pos: usize) -> bool {
    let Some(rest) = bytes[pos..].strip_prefix(AISW_PREFIX.as_bytes()) else {
        return false;
    };
    rest.starts_with(REDACTED_MARKER.as_bytes())
        || rest.first().is_some_and(|&b| !is_key_boundary(b))
}

enum NextLineBsStep {
    Redacted,
    Stop,
    Continue(usize),
}

fn starts_next_redaction_token_at(bytes: &[u8], pos: usize) -> bool {
    preserved_marker_len_at(bytes, pos).is_some()
        || starts_aisw_token_or_marker(bytes, pos)
        || bare_token_end_at(bytes, pos).is_some()
        || starts_scheme_auth_ci(bytes, pos)
}

fn step_next_line_backslash(bytes: &[u8], p: usize) -> NextLineBsStep {
    let k = count_leading_backslashes(bytes, p);
    let bs_end = p + k;
    let next_b = bytes.get(bs_end).copied();
    if next_b == Some(b't')
        && bs_end + 1 < bytes.len()
        && starts_next_redaction_token_at(bytes, bs_end + 1)
    {
        return NextLineBsStep::Redacted;
    }
    if (k % 2 == 1 && matches!(next_b, Some(b'"' | b'\'')))
        || matches!(next_b, Some(b'n' | b'r' | b't'))
    {
        return NextLineBsStep::Stop;
    }
    NextLineBsStep::Continue(bs_end)
}

fn has_next_line_redaction_body_at(input: &str, bytes: &[u8], start: usize) -> bool {
    let len = bytes.len();
    let mut p = start;
    let mut key_quote = (p < len)
        .then(|| detect_quote_opener_at(bytes, p))
        .flatten()
        .map(|(depth, q, qlen)| {
            p += qlen;
            (q, depth)
        });
    while p < len {
        if starts_next_redaction_token_at(bytes, p) {
            return true;
        }
        if is_unquoted_delimiter(bytes[p]) {
            break;
        }
        if bytes[p] == b'\\' {
            key_quote = None;
            match step_next_line_backslash(bytes, p) {
                NextLineBsStep::Redacted => return true,
                NextLineBsStep::Stop => break,
                NextLineBsStep::Continue(next_p) => {
                    p = next_p;
                    continue;
                }
            }
        }
        if !is_key_boundary(bytes[p]) {
            let seg_start = p;
            while p < len && !is_key_boundary(bytes[p]) {
                p += 1;
            }
            if is_sensitive_kv_at(input, bytes, seg_start, p, key_quote) {
                return true;
            }
            continue;
        }
        if !is_key_namespace_byte(bytes[p]) {
            key_quote = None;
        }
        p += if bytes[p].is_ascii() {
            1
        } else {
            input[p..].chars().next().map_or(1, char::len_utf8)
        };
    }
    false
}

fn starts_next_line_redaction(input: &str, bytes: &[u8], pos: usize) -> bool {
    let len = bytes.len();
    let mut p = skip_kv_delim_ws_bounded(bytes, pos, false, true, MAX_NEXT_REDACTION_WS_SKIP);
    let mut wrappers = 0usize;
    while p < len
        && wrappers < MAX_NEXT_REDACTION_WRAPPER_SKIP
        && preserved_marker_len_at(bytes, p).is_none()
        && matches!(bytes[p], b'{' | b'[' | b'(')
    {
        wrappers += 1;
        p = skip_kv_delim_ws_bounded(bytes, p + 1, false, true, MAX_NEXT_REDACTION_WS_SKIP);
    }
    if p < len && bytes[p] == b'\\' {
        let k = count_leading_backslashes(bytes, p);
        let after_bs = p + k;
        let next_b = bytes.get(after_bs).copied();
        if after_bs >= len || matches!(next_b, Some(b'n' | b'r')) {
            return false;
        }
        if !(k % 2 == 1 && matches!(next_b, Some(b'"' | b'\''))) {
            p = after_bs;
        }
    }
    p < len && has_next_line_redaction_body_at(input, bytes, p)
}

fn split_or_consume_unquoted_quote(
    bytes: &[u8],
    bs_end: usize,
    k: usize,
    q: u8,
    enclosing: &[(u8, usize)],
) -> Result<usize, usize> {
    let quote_bs = escaped_quote_depth(k);
    if quote_bs > MAX_ESCAPED_QUOTE_BS {
        return Ok(bs_end + 1);
    }
    let quote_start = bs_end - quote_bs;
    if enclosing.contains(&(q, quote_bs)) {
        return Err(quote_start);
    }
    if k == quote_bs && !has_double_escaped_ws_before(bytes, quote_start) {
        return Err(quote_start);
    }
    if let Some((s, e, next_i)) = parse_quoted_value_span(bytes, quote_start, enclosing, &[]) {
        if !is_only_ws_or_escaped_ws(&bytes[s..e])
            && !matches!(bytes.get(skip_horiz_ws(bytes, next_i)), Some(b':' | b'='))
        {
            return if next_i > e { Ok(next_i) } else { Err(next_i) };
        }
    }
    Err(quote_start)
}

fn is_unquoted_auth_scheme(
    input: &str,
    start: usize,
    end: usize,
    is_auth_header: bool,
) -> bool {
    let candidate = input[start..end].strip_suffix(':').unwrap_or(&input[start..end]);
    is_auth_scheme_word(candidate, is_auth_header)
}

fn step_unquoted_backslash(
    input: &str,
    bytes: &[u8],
    start: usize,
    end: usize,
    enclosing: &[(u8, usize)],
    is_auth_header: bool,
) -> Result<usize, usize> {
    let k = count_leading_backslashes(bytes, end);
    let bs_end = end + k;
    let next_b = bytes.get(bs_end).copied();
    if k % 2 == 1 {
        if let Some(q @ (b'"' | b'\'')) = next_b {
            return split_or_consume_unquoted_quote(bytes, bs_end, k, q, enclosing);
        }
        if next_b == Some(b't') && is_unquoted_auth_scheme(input, start, end, is_auth_header) {
            return Err(end);
        }
        if matches!(next_b, Some(b'n' | b'r' | b't')) {
            return Err(bs_end - 1);
        }
        return Ok(bs_end);
    }
    if k >= 2
        && matches!(next_b, Some(b'n' | b'r' | b't'))
        && bs_end + 1 < bytes.len()
        && (starts_next_line_redaction(input, bytes, bs_end + 1)
            || (next_b == Some(b't') && is_unquoted_auth_scheme(input, start, end, is_auth_header)))
    {
        return Err(end);
    }
    Ok(bs_end)
}

fn is_sensitive_kv_at(
    input: &str,
    bytes: &[u8],
    seg_start: usize,
    seg_end: usize,
    key_quote: Option<(u8, usize)>,
) -> bool {
    if is_escaped_ws_non_secret_key(input, seg_start, seg_end) {
        return false;
    }
    let seg = &input[seg_start..seg_end];
    classify_sensitive_key(seg) != SensitiveKeyKind::None
        && resolve_kv_value_pos(
            input,
            bytes,
            seg_end,
            key_quote,
            true,
            ends_with_ignore_ascii_case(seg, AUTHORIZATION_KEY_SUFFIX),
        )
        .is_some()
}

fn scan_unquoted_token_end(
    input: &str,
    bytes: &[u8],
    start: usize,
    enclosing: &[(u8, usize)],
    is_auth_header: bool,
) -> usize {
    let len = bytes.len();
    let mut end = start;
    while end < len {
        if let Some(m_len) = preserved_marker_len_at(bytes, end) {
            end += m_len;
            if end > start && starts_next_line_redaction(input, bytes, end) {
                break;
            }
            continue;
        }
        if matches!(bytes[end], b'{' | b'[') {
            let container_end = scan_json_container_end(bytes, end, enclosing);
            if container_end > end {
                end = container_end;
                continue;
            }
        }
        if bytes[end] == b'\\' {
            match step_unquoted_backslash(input, bytes, start, end, enclosing, is_auth_header) {
                Ok(bs_end) => {
                    end = bs_end;
                    continue;
                }
                Err(cut) => return cut,
            }
        }
        if is_unquoted_delimiter(bytes[end]) {
            break;
        }
        end += 1;
    }
    end
}

fn next_quotes_continue_container(
    bytes: &[u8],
    start: usize,
    opener: QuoteOpener,
    allow_newlines: bool,
) -> bool {
    let limit = bytes.len().min(start.saturating_add(MAX_JSON_ARRAY_TAIL_BYTES));
    let bounded = &bytes[..limit];
    let skip_ws: fn(&[u8], usize) -> usize = if allow_newlines {
        skip_json_ws
    } else {
        skip_json_inline_ws
    };
    let mut p = start;
    for _ in 0..MAX_JSON_ARRAY_TAIL_ELEMS {
        let Some(next) = skip_json_string_at(bounded, p, opener.depth, opener.quote, limit) else {
            return false;
        };
        let after_ws = skip_ws(bounded, next);
        if matches!(
            bounded.get(after_ws),
            Some(b',' | b']' | b'}' | b':' | b';')
        ) {
            return true;
        }
        if after_ws <= p || after_ws >= limit {
            return false;
        }
        p = after_ws;
    }
    false
}

fn match_structural_quoted_string_at(
    bytes: &[u8],
    p: usize,
    opener: QuoteOpener,
    qlen: usize,
    same_in_enclosing: bool,
    allow_newlines: bool,
) -> Option<usize> {
    let cursor = skip_structural_ws(bytes, p + qlen, allow_newlines && !same_in_enclosing);
    let (cd, cq, cqlen) = detect_quote_opener_at(bytes, cursor)?;
    if cd != opener.depth || cq != opener.quote {
        return None;
    }
    let after = cursor + cqlen;
    let next_non_ws = if allow_newlines {
        skip_json_ws(bytes, after)
    } else {
        skip_json_inline_ws(bytes, after)
    };
    let semi_continues_container = bytes.get(next_non_ws) == Some(&b';') && {
        let after_semi = skip_json_inline_ws(bytes, next_non_ws + 1);
        matches!(bytes.get(after_semi), Some(b']' | b'}'))
            || detect_quote_opener_at(bytes, after_semi)
                .is_some_and(|(sd, sq, _)| sd == opener.depth && sq == opener.quote)
    };
    let has_valid_delim = if same_in_enclosing {
        semi_continues_container
            || bytes
                .get(next_non_ws)
                .is_some_and(|&b| matches!(b, b',' | b']' | b'}' | b':'))
            || next_quotes_continue_container(bytes, next_non_ws, opener, allow_newlines)
    } else {
        semi_continues_container
            || bytes
                .get(next_non_ws)
                .is_none_or(|&b| matches!(b, b',' | b']' | b'}' | b':' | b'\r' | b'\n'))
    };
    has_valid_delim.then_some(after)
}

enum ContainerStep {
    Next { pos: usize, unclosed_quote: bool },
    Cut(usize),
}

fn step_container_quote_or_bs(
    bytes: &[u8],
    pos: usize,
    enclosing: &[(u8, usize)],
    allow_newlines: bool,
) -> Option<ContainerStep> {
    if let Some((bs_depth, q, qlen)) = detect_quote_opener_at(bytes, pos) {
        if let Some((_, _, next_i)) =
            parse_quoted_value_span_inner(bytes, pos, enclosing, &[], false, allow_newlines)
        {
            return Some(ContainerStep::Next {
                pos: next_i.max(pos + 1),
                unclosed_quote: false,
            });
        }
        let same_in_enclosing = enclosing.contains(&(q, bs_depth));
        if let Some(after_empty) = match_structural_quoted_string_at(
            bytes,
            pos,
            QuoteOpener {
                quote: q,
                depth: bs_depth,
            },
            qlen,
            same_in_enclosing,
            allow_newlines,
        ) {
            return Some(ContainerStep::Next {
                pos: after_empty,
                unclosed_quote: false,
            });
        }
        if same_in_enclosing {
            return Some(ContainerStep::Cut(
                pos + (qlen - 1).saturating_sub(bs_depth),
            ));
        }
        return Some(ContainerStep::Next {
            pos: pos + qlen,
            unclosed_quote: true,
        });
    }
    (bytes[pos] == b'\\').then(|| ContainerStep::Next {
        pos: pos + count_leading_backslashes(bytes, pos),
        unclosed_quote: false,
    })
}

#[derive(Clone, Copy)]
struct ContainerScanState {
    stack: [u8; MAX_CONTAINER_STACK_DEPTH],
    top: usize,
    overflow_depth: usize,
    track_parens: bool,
    saw_unclosed_quote: bool,
}

impl ContainerScanState {
    fn new() -> Self {
        Self {
            stack: [0u8; MAX_CONTAINER_STACK_DEPTH],
            top: 0,
            overflow_depth: 0,
            track_parens: false,
            saw_unclosed_quote: false,
        }
    }

    fn with_parens() -> Self {
        Self {
            track_parens: true,
            ..Self::new()
        }
    }

    fn push_opener(&mut self, opener: u8) {
        if self.top < MAX_CONTAINER_STACK_DEPTH {
            self.stack[self.top] = opener;
            self.top += 1;
        } else {
            self.overflow_depth += 1;
        }
    }

    fn is_empty(&self) -> bool {
        self.top == 0 && self.overflow_depth == 0
    }
}

fn close_container_bracket(
    state: &mut ContainerScanState,
    closing: u8,
) -> Option<bool> {
    if state.overflow_depth > 0 {
        state.overflow_depth -= 1;
        return None;
    }
    if state.top == 0 {
        return Some(false);
    }
    let expected = match closing {
        b']' => b'[',
        b'}' => b'{',
        b')' => b'(',
        _ => return None,
    };
    if state.stack[state.top - 1] == expected {
        state.top -= 1;
        if state.top == 0 {
            return Some(true);
        }
    }
    None
}

fn continue_container_scan(
    bytes: &[u8],
    start: usize,
    enclosing: &[(u8, usize)],
    allow_newlines: bool,
    limit: usize,
    state: &mut ContainerScanState,
) -> (usize, bool) {
    let end_limit = bytes.len().min(limit);
    let bounded = &bytes[..end_limit];
    let mut p = start;

    while p < end_limit && (allow_newlines || !matches!(bounded[p], b'\r' | b'\n')) {
        if let Some(step) = step_container_quote_or_bs(bounded, p, enclosing, allow_newlines) {
            match step {
                ContainerStep::Next {
                    pos: next,
                    unclosed_quote,
                } => {
                    if unclosed_quote {
                        state.saw_unclosed_quote = true;
                    }
                    p = next;
                    continue;
                }
                ContainerStep::Cut(cut) => {
                    state.saw_unclosed_quote = true;
                    return (cut, false);
                }
            }
        }
        if matches!(bounded[p], b'{' | b'[') || (state.track_parens && bounded[p] == b'(') {
            state.push_opener(bounded[p]);
        } else if matches!(bounded[p], b'}' | b']') || (state.track_parens && bounded[p] == b')') {
            if let Some(balanced) = close_container_bracket(state, bounded[p]) {
                return (if balanced { p + 1 } else { p }, balanced);
            }
        }
        p += 1;
    }

    (p, state.is_empty())
}

fn scan_container_end(
    bytes: &[u8],
    start: usize,
    enclosing: &[(u8, usize)],
    allow_newlines: bool,
    limit: usize,
) -> (usize, bool) {
    let mut state = ContainerScanState::new();
    continue_container_scan(bytes, start, enclosing, allow_newlines, limit, &mut state)
}

fn scan_json_container_end(bytes: &[u8], start: usize, enclosing: &[(u8, usize)]) -> usize {
    scan_container_end(bytes, start, enclosing, false, bytes.len()).0
}

fn find_pem_footer_end(bytes: &[u8], start: usize) -> usize {
    const PEM_DASHES: &[u8] = b"-----";
    const PEM_BEGIN_WORD: &[u8] = b"BEGIN ";
    let len = bytes.len();
    let mut q = start;
    while q < len {
        if bytes[q] == b'\n' {
            return q + 1;
        }
        if !bytes[q..].starts_with(PEM_DASHES) {
            q += 1;
            continue;
        }
        let mut k = q + PEM_DASHES.len();
        while k < len && bytes[k] == b'-' {
            k += 1;
        }
        if k + PEM_BEGIN_WORD.len() <= len
            && bytes[k..k + PEM_BEGIN_WORD.len()].eq_ignore_ascii_case(PEM_BEGIN_WORD)
        {
            return k - PEM_DASHES.len();
        }
        return k;
    }
    len
}

#[derive(Clone, Debug)]
struct RedactSpan {
    start: usize,
    end: usize,
    replacement: String,
}

fn apply_spans(input: &str, spans: &[RedactSpan]) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    for span in spans {
        if pos < span.start {
            out.push_str(&input[pos..span.start]);
        }
        out.push_str(&span.replacement);
        pos = span.end;
    }
    if pos < input.len() {
        out.push_str(&input[pos..]);
    }
    out
}

fn collect_pem_spans(input: &str) -> Vec<RedactSpan> {
    const PEM_BEGIN_BYTES: &[u8] = b"-----BEGIN ";
    const PEM_END_BYTES: &[u8] = b"-----END ";
    let bytes = input.as_bytes();
    let Some(first) = find_ascii_ignore_case(bytes, 0, PEM_BEGIN_BYTES) else {
        return Vec::new();
    };
    let len = bytes.len();
    let mut spans = Vec::new();
    let mut i = first;

    while i < len {
        if i + PEM_BEGIN_BYTES.len() <= len
            && bytes[i..i + PEM_BEGIN_BYTES.len()].eq_ignore_ascii_case(PEM_BEGIN_BYTES)
        {
            let pem_end = if let Some(end_pos) =
                find_ascii_ignore_case(bytes, i + PEM_BEGIN_BYTES.len(), PEM_END_BYTES)
            {
                find_pem_footer_end(bytes, end_pos + PEM_END_BYTES.len())
            } else {
                len
            };
            spans.push(RedactSpan {
                start: i,
                end: pem_end,
                replacement: REDACTED_PEM_MARKER.to_string(),
            });
            if pem_end >= len {
                break;
            }
            i = pem_end;
            continue;
        }
        if let Some(next_pos) = find_ascii_ignore_case(bytes, i, PEM_BEGIN_BYTES) {
            i = next_pos;
        } else {
            break;
        }
    }
    spans
}

fn redact_pem_blocks(input: &str) -> std::borrow::Cow<'_, str> {
    let spans = collect_pem_spans(input);
    if spans.is_empty() {
        std::borrow::Cow::Borrowed(input)
    } else {
        std::borrow::Cow::Owned(apply_spans(input, &spans))
    }
}

fn is_base64url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
}

fn is_bare_token_start_boundary(bytes: &[u8], i: usize) -> bool {
    i == 0
        || (!is_base64url_byte(bytes[i - 1]) && bytes[i - 1] != b'.')
        || has_any_escaped_ws_before(bytes, i)
}

fn scan_base64url_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len() && is_base64url_byte(bytes[end]) {
        end += 1;
    }
    end
}

/// Scans a `.base64url*` segment starting at `dot_pos`, returning `(seg_start, seg_end)`.
fn scan_dot_base64url_segment(bytes: &[u8], dot_pos: usize) -> Option<(usize, usize)> {
    if bytes.get(dot_pos) != Some(&b'.') {
        return None;
    }
    let seg_start = dot_pos + 1;
    Some((seg_start, scan_base64url_end(bytes, seg_start)))
}

/// Extends past any remaining non-empty `.base64url+` segments (4/5-part JWE tails).
fn scan_trailing_base64url_segments(bytes: &[u8], mut end: usize) -> usize {
    while let Some((next_start, next_end)) = scan_dot_base64url_segment(bytes, end) {
        if next_end <= next_start {
            break;
        }
        end = next_end;
    }
    end
}

/// Matches the `.<iv>.<ct>.<tag>` tail of an RFC 7516 JWE `alg="dir"` 5-part compact token.
fn scan_jwe_dir_tail(bytes: &[u8], second_dot: usize) -> Option<usize> {
    let (seg3_start, seg3_end) = scan_dot_base64url_segment(bytes, second_dot)?;
    if seg3_end - seg3_start < 4 {
        return None;
    }
    let (seg4_start, seg4_end) = scan_dot_base64url_segment(bytes, seg3_end)?;
    if seg4_end <= seg4_start {
        return None;
    }
    let (seg5_start, seg5_end) = scan_dot_base64url_segment(bytes, seg4_end)?;
    (seg5_end - seg5_start >= 3).then_some(seg5_end)
}

fn jwt_end_at(bytes: &[u8], i: usize) -> Option<usize> {
    if !bytes[i..].starts_with(b"eyJ") {
        return None;
    }
    let seg1_end = scan_base64url_end(bytes, i);
    if seg1_end - i < 6 {
        return None;
    }
    let (seg2_start, seg2_end) = scan_dot_base64url_segment(bytes, seg1_end)?;
    if seg2_end == seg2_start {
        return scan_jwe_dir_tail(bytes, seg2_end);
    }
    if seg2_end - seg2_start < 6 {
        return None;
    }
    let seg3 = scan_dot_base64url_segment(bytes, seg2_end)
        .filter(|(seg3_start, seg3_end)| seg3_end - seg3_start >= 4);
    if let Some((_, seg3_end)) = seg3 {
        return Some(scan_trailing_base64url_segments(bytes, seg3_end));
    }
    bytes[seg2_start..].starts_with(b"eyJ").then_some(seg2_end)
}

const BARE_TOKEN_PREFIX_MIN_SUFFIX: &[(&[u8], usize, bool)] = &[
    (b"github_pat_", 12, false),
    (b"ghp_", 12, false),
    (b"gho_", 12, false),
    (b"ghu_", 12, false),
    (b"ghs_", 12, false),
    (b"sk-", 12, true),
    (b"ya29.", 8, true),
];

fn bare_token_end_at(bytes: &[u8], i: usize) -> Option<usize> {
    if !matches!(bytes[i], b'e' | b'g' | b's' | b'y') || !is_bare_token_start_boundary(bytes, i) {
        return None;
    }
    if bytes[i] == b'e' {
        return jwt_end_at(bytes, i);
    }
    for &(prefix, min_suffix, allow_dot_or_dash) in BARE_TOKEN_PREFIX_MIN_SUFFIX {
        if !bytes[i..].starts_with(prefix) {
            continue;
        }
        let body_start = i + prefix.len();
        let mut end = body_start;
        while end < bytes.len()
            && (is_ident_byte(bytes[end])
                || (allow_dot_or_dash && matches!(bytes[end], b'-' | b'.')))
        {
            end += 1;
        }
        while end > body_start && bytes[end - 1] == b'.' {
            end -= 1;
        }
        if end - body_start >= min_suffix {
            return Some(end);
        }
    }
    None
}

/// Scans and redacts bare `eyJ...` JWT/JWE tokens and known provider token prefixes (`sk-`, `ya29.`, `gh*`).
fn try_redact_bare_token(bytes: &[u8], i: usize, out: &mut String) -> Option<usize> {
    let end = bare_token_end_at(bytes, i)?;
    out.push_str(REDACTED_MARKER);
    Some(end)
}

fn aisw_token_end_at(input: &str, bytes: &[u8], i: usize) -> Option<usize> {
    if !input[i..].starts_with(AISW_PREFIX) || !is_aisw_boundary_at(bytes, i) {
        return None;
    }
    let body_start = i + AISW_PREFIX.len();
    let mut end = body_start;
    while end < bytes.len() {
        if let Some(m_len) = preserved_marker_len_at(bytes, end) {
            end += m_len;
            if starts_next_line_redaction(input, bytes, end) {
                break;
            }
            continue;
        }
        if is_key_boundary(bytes[end]) {
            break;
        }
        end += 1;
    }
    (end > body_start).then_some(end)
}

fn try_redact_aisw_token(input: &str, bytes: &[u8], i: usize, out: &mut String) -> Option<usize> {
    let end = aisw_token_end_at(input, bytes, i)?;
    out.push_str(AISW_PREFIX);
    out.push_str(REDACTED_MARKER);
    Some(end)
}

fn try_redact_standalone_auth(
    input: &str,
    bytes: &[u8],
    i: usize,
    ctx: &mut ScanContext,
    out: &mut String,
) -> Option<usize> {
    if i > 0 && !is_key_boundary(bytes[i - 1]) && !has_any_escaped_ws_before(bytes, i) {
        return None;
    }
    let tok_start = match_standalone_auth_scheme(bytes, i)?;

    if let Some((val_start, val_end, next_i)) = parse_quoted_or_escaped_outer_span(
        bytes,
        tok_start,
        &ctx.quote_stack,
        &ctx.container_stack,
    ) {
        out.push_str(&input[i..val_start]);
        out.push_str(preserved_marker_or_redacted(&input[val_start..val_end]));
        out.push_str(&input[val_end..next_i]);
        return Some(next_i);
    }
    if let Some(struct_end) = scan_structured_container_end(
        input,
        bytes,
        tok_start,
        &ctx.quote_stack,
        false,
        Some(&mut ctx.multiline_fail_budget),
    ) {
        out.push_str(&input[i..tok_start]);
        out.push_str(REDACTED_MARKER);
        return Some(struct_end);
    }

    let tok_end = scan_unquoted_token_end(input, bytes, tok_start, &ctx.quote_stack, false);
    if tok_end == tok_start {
        return None;
    }
    out.push_str(&input[i..tok_start]);
    out.push_str(preserved_marker_or_redacted(&input[tok_start..tok_end]));
    Some(tok_end)
}

fn uri_credentials_span_at(input: &str, bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    if !input[i..].starts_with("://") {
        return None;
    }
    // Scan back over RFC 3986 scheme chars, then advance to the first ASCII letter at a
    // non-alphanumeric boundary so `req_1-https://` or `1.https://` match while `1foo://` rejects.
    let mut run_start = i;
    while run_start > 0 && is_scheme_char(bytes[run_start - 1]) {
        run_start -= 1;
    }
    let mut scheme_start = run_start;
    while scheme_start < i {
        if bytes[scheme_start].is_ascii_alphabetic()
            && (scheme_start == 0 || !bytes[scheme_start - 1].is_ascii_alphanumeric())
        {
            break;
        }
        scheme_start += 1;
    }
    if scheme_start >= i {
        return None;
    }
    let auth_start = i + 3;
    let mut auth_end = auth_start;
    while auth_end < bytes.len()
        && !matches!(
            bytes[auth_end],
            b'/' | b'?' | b'#' | b'"' | b'\'' | b'`' | b'<' | b'>' | b'\\' | b' ' | b'\t' | b'\r' | b'\n'
        )
        && !bytes[auth_end..].starts_with(b"://")
    {
        auth_end += 1;
    }
    let at_rel = bytes[auth_start..auth_end].iter().rposition(|&b| b == b'@')?;
    if at_rel == 0 {
        return None;
    }
    Some((auth_start, auth_start + at_rel + 1))
}

fn try_redact_uri_credentials(
    input: &str,
    bytes: &[u8],
    i: usize,
    out: &mut String,
) -> Option<usize> {
    let (auth_start, next_i) = uri_credentials_span_at(input, bytes, i)?;
    let userinfo = &input[auth_start..next_i - 1];
    out.push_str("://");
    if let Some(colon_rel) = userinfo.find(':') {
        out.push_str(&userinfo[..=colon_rel]);
    }
    out.push_str(REDACTED_MARKER);
    out.push('@');
    Some(next_i)
}

fn try_skip_quoted_key_internal_colon(
    bytes: &[u8],
    pos: usize,
    key_quote: (u8, usize),
) -> Option<usize> {
    if bytes.get(pos) != Some(&b':') {
        return None;
    }
    let (kq, kd) = key_quote;
    let mut k = pos + 1;
    let limit = bytes.len().min(k.saturating_add(MAX_KEY_NAMESPACE_SCAN_LEN));
    while k < limit && is_key_namespace_byte(bytes[k]) {
        k += 1;
    }
    let (cd, cq, cqlen) = detect_quote_opener_at(bytes, k)?;
    if cd != kd || cq != kq {
        return None;
    }
    let delim_pos = skip_kv_delim_ws(bytes, k + cqlen, true, kd > 0);
    matches!(bytes.get(delim_pos), Some(b':' | b'=')).then_some(k + cqlen)
}

fn starts_auth_scheme_with_arg(
    input: &str,
    bytes: &[u8],
    pos: usize,
    is_auth_header: bool,
) -> bool {
    let mut tok_end = pos;
    while tok_end < bytes.len()
        && !is_unquoted_delimiter(bytes[tok_end])
        && bytes[tok_end] != b'\\'
    {
        tok_end += 1;
    }
    if tok_end == pos {
        return false;
    }
    let candidate = input[pos..tok_end].strip_suffix(':').unwrap_or(&input[pos..tok_end]);
    if !is_auth_scheme_word(candidate, is_auth_header) {
        return false;
    }
    let ws = skip_horiz_ws_standalone(bytes, tok_end);
    ws > tok_end && ws < bytes.len()
}

fn resolve_val_pos_after_delim(
    input: &str,
    bytes: &[u8],
    delim_pos: usize,
    allow_double_tab: bool,
    is_auth_header: bool,
) -> usize {
    let after_delim = skip_horiz_ws(bytes, delim_pos + 1);
    if any_escaped_tab_len(bytes, after_delim).is_some() {
        let candidate = skip_horiz_ws_standalone(bytes, after_delim);
        let allow_quote_or_scheme_after_tab = candidate < bytes.len()
            && (matches!(bytes[candidate], b'"' | b'\'' | b'`' | b'\\')
                || preserved_marker_len_at(bytes, candidate).is_some()
                || starts_auth_scheme_with_arg(input, bytes, candidate, is_auth_header));
        if allow_double_tab || allow_quote_or_scheme_after_tab {
            candidate
        } else {
            after_delim
        }
    } else {
        after_delim
    }
}

fn resolve_kv_value_pos(
    input: &str,
    bytes: &[u8],
    key_end: usize,
    key_quote: Option<(u8, usize)>,
    allow_double_tab: bool,
    is_auth_header: bool,
) -> Option<(usize, bool)> {
    let len = bytes.len();
    let mut pos = key_end;
    let mut consumed_quote = false;
    if let Some((found_depth, found_q, qlen)) = detect_quote_opener_at(bytes, pos) {
        if key_quote == Some((found_q, found_depth)) {
            pos += qlen;
            consumed_quote = true;
        }
    }
    if !consumed_quote {
        if let Some(kq) = key_quote {
            if let Some(next_pos) = try_skip_quoted_key_internal_colon(bytes, pos, kq) {
                pos = next_pos;
                consumed_quote = true;
            }
        }
    }
    let allow_double_tab =
        allow_double_tab || (consumed_quote && key_quote.is_some_and(|(_, d)| d > 0));
    pos = skip_kv_delim_ws(bytes, pos, consumed_quote, allow_double_tab);
    if pos >= len || !matches!(bytes[pos], b'=' | b':') {
        return None;
    }
    let val_pos = resolve_val_pos_after_delim(input, bytes, pos, allow_double_tab, is_auth_header);
    Some((val_pos, consumed_quote))
}

fn extend_kv_auth_scheme_span(
    input: &str,
    bytes: &[u8],
    is_auth_header: bool,
    pos: usize,
    val_end: usize,
    enclosing: &[(u8, usize)],
    container_stack: &[(u8, usize)],
) -> usize {
    let first_tok = &input[pos..val_end];
    let auth_candidate = first_tok.strip_suffix(':').unwrap_or(first_tok);
    if !is_auth_scheme_word(auth_candidate, is_auth_header) {
        return val_end;
    }
    let ws = skip_horiz_ws_standalone(bytes, val_end);
    if ws <= val_end || ws >= bytes.len() {
        return val_end;
    }
    if let Some((_, _, next_i)) =
        parse_quoted_or_escaped_outer_span(bytes, ws, enclosing, container_stack)
    {
        return next_i;
    }
    let tok2_end = scan_unquoted_token_end(input, bytes, ws, enclosing, false);
    if tok2_end > ws {
        tok2_end
    } else {
        val_end
    }
}

fn skip_raw_horiz_ws(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
        pos += 1;
    }
    pos
}

fn skip_all_ascii_ws(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && is_ascii_ws_byte(bytes[pos]) {
        pos += 1;
    }
    pos
}

fn line_indent_at(bytes: &[u8], pos: usize) -> usize {
    let mut line_start = pos;
    while line_start > 0 && !matches!(bytes[line_start - 1], b'\r' | b'\n') {
        line_start -= 1;
    }
    skip_raw_horiz_ws(bytes, line_start) - line_start
}

fn advance_single_line_break(bytes: &[u8], pos: usize) -> usize {
    if pos >= bytes.len() {
        return pos;
    }
    if bytes[pos] == b'\r' && bytes.get(pos + 1) == Some(&b'\n') {
        return pos + 2;
    }
    if matches!(bytes[pos], b'\r' | b'\n') {
        pos + 1
    } else {
        pos
    }
}

fn scan_header_name_end(bytes: &[u8], pos: usize) -> Option<usize> {
    if !bytes.get(pos).is_some_and(u8::is_ascii_alphabetic) {
        return None;
    }
    let mut end = pos + 1;
    while end < bytes.len() && (is_ident_byte(bytes[end]) || bytes[end] == b'-') {
        end += 1;
    }
    (bytes.get(end) == Some(&b':')).then_some(end)
}

fn looks_like_unquoted_header_line(bytes: &[u8], pos: usize) -> bool {
    let Some(end) = scan_header_name_end(bytes, pos) else {
        return false;
    };
    bytes
        .get(end + 1)
        .is_none_or(|&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
}

fn has_line_break_in_range(bytes: &[u8], from: usize, to: usize) -> bool {
    bytes[from..to]
        .iter()
        .any(|&b| matches!(b, b'\r' | b'\n'))
}

fn emit_quoted_span(
    input: &str,
    emit_start: usize,
    span: (usize, usize, usize),
    out: &mut String,
) -> usize {
    let (qs, qe, q_next) = span;
    out.push_str(&input[emit_start..qs]);
    out.push_str(preserved_marker_or_redacted(&input[qs..qe]));
    out.push_str(&input[qe..q_next]);
    q_next
}

fn is_dangling_empty_sensitive_header(bytes: &[u8], pos: usize) -> bool {
    let Some(end) = scan_header_name_end(bytes, pos) else {
        return false;
    };
    let key = std::str::from_utf8(&bytes[pos..end]).unwrap_or("");
    let after_ws = skip_inline_ascii_ws(bytes, end + 1);
    classify_sensitive_key(key) != SensitiveKeyKind::None
        && (after_ws >= bytes.len() || matches!(bytes[after_ws], b'\r' | b'\n'))
}

fn is_cookie_continuation_line(bytes: &[u8], line_start: usize, cookie_indent: usize) -> bool {
    if line_start >= bytes.len() {
        return false;
    }
    let content_start = skip_raw_horiz_ws(bytes, line_start);
    if content_start <= line_start
        || content_start >= bytes.len()
        || matches!(bytes[content_start], b'\r' | b'\n')
        || is_dangling_empty_sensitive_header(bytes, content_start)
    {
        return false;
    }
    content_start - line_start > cookie_indent
        || !looks_like_unquoted_header_line(bytes, content_start)
}

/// Steps past a backslash run inside an unquoted cookie header, returning `None` to stop before
/// escaped line breaks (`\n`/`\r`) or matching enclosing quotes.
fn step_cookie_backslash(
    bytes: &[u8],
    pos: usize,
    enclosing: &[(u8, usize)],
) -> Option<usize> {
    let k = count_leading_backslashes(bytes, pos);
    let after_bs = pos + k;
    let Some(next_b) = bytes.get(after_bs).copied() else {
        return Some(after_bs);
    };
    if matches!(next_b, b'n' | b'r') {
        return None;
    }
    if k % 2 == 1 && matches!(next_b, b'"' | b'\'') {
        if quote_depth_from_backslashes(next_b, k)
            .is_some_and(|depth| enclosing.contains(&(next_b, depth)))
        {
            return None;
        }
        return Some(after_bs + 1);
    }
    Some(after_bs)
}

fn scan_cookie_single_line_end(
    bytes: &[u8],
    start: usize,
    enclosing: &[(u8, usize)],
) -> usize {
    let mut end = start;
    while end < bytes.len() {
        let b = bytes[end];
        if matches!(b, b'\r' | b'\n') {
            break;
        }
        if b == b'\\' {
            match step_cookie_backslash(bytes, end, enclosing) {
                Some(next) => {
                    end = next;
                    continue;
                }
                None => break,
            }
        }
        if matches!(b, b'"' | b'\'' | b'`') && enclosing.contains(&(b, 0)) {
            break;
        }
        end += 1;
    }
    end
}

/// Scans an unquoted `Cookie` / `Set-Cookie` header value across single lines and HTTP `obs-fold`
/// continuations while stopping before escaped `\n`/`\r`, stopping the first line at enclosing
/// quotes (continuation lines reset enclosing quotes), and trimming trailing inline ASCII whitespace.
fn scan_cookie_header_end(
    bytes: &[u8],
    start: usize,
    indent_anchor: usize,
    enclosing: &[(u8, usize)],
) -> usize {
    let mut end = scan_cookie_single_line_end(bytes, start, enclosing);
    let mut cookie_indent: Option<usize> = None;
    while end < bytes.len() && matches!(bytes[end], b'\r' | b'\n') {
        let indent = *cookie_indent.get_or_insert_with(|| line_indent_at(bytes, indent_anchor));
        let next_line = advance_single_line_break(bytes, end);
        if !is_cookie_continuation_line(bytes, next_line, indent) {
            break;
        }
        let line_val_start = skip_raw_horiz_ws(bytes, next_line);
        end = scan_cookie_single_line_end(bytes, line_val_start, &[]);
    }
    while end > start && is_inline_ascii_ws_byte(bytes[end - 1]) {
        end -= 1;
    }
    end
}

/// Scans balanced JSON array/object values, optionally across line breaks (`allow_newlines`),
/// or speculatively within `multiline_fail_budget` so balanced multiline JSON is redacted completely
/// while unclosed logs fall back to single-line scanning in strict `O(n)` time.
fn scan_structured_container_end(
    input: &str,
    bytes: &[u8],
    start: usize,
    enclosing: &[(u8, usize)],
    allow_newlines: bool,
    multiline_fail_budget: Option<&mut usize>,
) -> Option<usize> {
    let first = *bytes.get(start)?;
    if !matches!(first, b'[' | b'{') || preserved_marker_len_at(bytes, start).is_some() {
        return None;
    }
    let (mut cursor, balanced) = if allow_newlines {
        scan_container_end(bytes, start, enclosing, true, bytes.len())
    } else if let Some(budget) = multiline_fail_budget.filter(|b| **b > 0) {
        let limit = start.saturating_add(*budget);
        let (ml_cursor, ml_balanced) = scan_container_end(bytes, start, enclosing, true, limit);
        if ml_balanced {
            (ml_cursor, true)
        } else {
            *budget = budget.saturating_sub(ml_cursor.saturating_sub(start));
            scan_container_end(bytes, start, enclosing, false, bytes.len())
        }
    } else {
        scan_container_end(bytes, start, enclosing, false, bytes.len())
    };
    if balanced && cursor < bytes.len() && !is_unquoted_delimiter(bytes[cursor]) {
        cursor = scan_unquoted_token_end(input, bytes, cursor, enclosing, false);
    }
    (cursor > start).then_some(cursor)
}

fn is_cookie_stop_at(bytes: &[u8], pos: usize, enclosing: &[(u8, usize)]) -> bool {
    let Some(&b) = bytes.get(pos) else {
        return true;
    };
    if matches!(b, b'\r' | b'\n') {
        return false;
    }
    if b == b'\\' {
        return step_cookie_backslash(bytes, pos, enclosing).is_none();
    }
    matches!(b, b'"' | b'\'' | b'`') && enclosing.contains(&(b, 0))
}

fn extend_cookie_structured_end(
    bytes: &[u8],
    vs: usize,
    indent_anchor: usize,
    cookie_end: usize,
    struct_end: usize,
    val_enclosing: &[(u8, usize)],
) -> usize {
    let final_end = struct_end.max(cookie_end);
    if final_end <= cookie_end || final_end >= bytes.len() {
        return final_end;
    }
    let tail_start = skip_inline_ascii_ws(bytes, final_end);
    if is_cookie_stop_at(bytes, tail_start, val_enclosing) {
        return final_end;
    }
    if !val_enclosing.is_empty() && !has_line_break_in_range(bytes, vs, final_end) {
        let enclosed_end = scan_cookie_header_end(bytes, final_end, indent_anchor, val_enclosing);
        let raw_enclosed_end = skip_inline_ascii_ws(bytes, enclosed_end);
        if raw_enclosed_end >= bytes.len()
            || matches!(bytes[raw_enclosed_end], b'\r' | b'\n')
            || has_line_break_in_range(bytes, final_end, enclosed_end)
            || dangling_secret_bridge_start(&bytes[final_end..raw_enclosed_end]).is_none()
        {
            return enclosed_end.max(final_end);
        }
        return scan_cookie_header_end(bytes, raw_enclosed_end, indent_anchor, &[]).max(final_end);
    }
    scan_cookie_header_end(bytes, final_end, indent_anchor, &[]).max(final_end)
}

fn try_redact_cookie_after_newline(
    input: &str,
    i: usize,
    val_pos: usize,
    val_enclosing: &[(u8, usize)],
    container_stack: &[(u8, usize)],
    out: &mut String,
) -> Option<usize> {
    let bytes = input.as_bytes();
    let any_ws_pos = skip_all_ascii_ws(bytes, val_pos);
    if any_ws_pos >= bytes.len() {
        return None;
    }
    let calc_line_end = || scan_cookie_header_end(bytes, any_ws_pos, any_ws_pos, val_enclosing);
    if let Some(m_len) = preserved_marker_len_at(bytes, any_ws_pos) {
        let line_end = calc_line_end();
        let marker_end = any_ws_pos + m_len;
        let (emitted, next_i) = if marker_end >= line_end {
            (&input[any_ws_pos..marker_end], marker_end)
        } else {
            (REDACTED_MARKER, line_end)
        };
        out.push_str(&input[i..any_ws_pos]);
        out.push_str(emitted);
        return Some(next_i);
    }
    if let Some(struct_end) =
        scan_structured_container_end(input, bytes, any_ws_pos, val_enclosing, true, None)
    {
        let line_end = calc_line_end();
        let final_end = extend_cookie_structured_end(
            bytes,
            any_ws_pos,
            any_ws_pos,
            line_end,
            struct_end,
            val_enclosing,
        );
        out.push_str(&input[i..any_ws_pos]);
        out.push_str(REDACTED_MARKER);
        return Some(final_end);
    }
    if let Some((qs, qe, q_next)) =
        parse_quoted_or_escaped_outer_span(bytes, any_ws_pos, val_enclosing, container_stack)
    {
        let line_end = calc_line_end();
        if q_next < line_end {
            out.push_str(&input[i..any_ws_pos]);
            out.push_str(REDACTED_MARKER);
            return Some(line_end);
        }
        return Some(emit_quoted_span(input, i, (qs, qe, q_next), out));
    }
    None
}

fn try_redact_cookie_header(
    input: &str,
    i: usize,
    val_pos: usize,
    val_enclosing: &[(u8, usize)],
    container_stack: &[(u8, usize)],
    out: &mut String,
) -> Option<usize> {
    let bytes = input.as_bytes();
    let obs_val_start = if val_pos < bytes.len() && !matches!(bytes[val_pos], b'\r' | b'\n') {
        Some(val_pos)
    } else if val_pos < bytes.len() {
        let next_line = advance_single_line_break(bytes, val_pos);
        is_cookie_continuation_line(bytes, next_line, line_indent_at(bytes, i))
            .then(|| skip_raw_horiz_ws(bytes, next_line))
    } else {
        None
    };
    let Some(vs) = obs_val_start else {
        return try_redact_cookie_after_newline(
            input,
            i,
            val_pos,
            val_enclosing,
            container_stack,
            out,
        );
    };
    let cookie_end = scan_cookie_header_end(bytes, vs, i, val_enclosing);
    if cookie_end <= vs {
        let (qs, qe, q_next) =
            parse_quoted_or_escaped_outer_span(bytes, vs, val_enclosing, container_stack)?;
        let after_q = skip_inline_ascii_ws(bytes, q_next);
        let at_line_break = after_q < bytes.len() && matches!(bytes[after_q], b'\r' | b'\n');
        let at_line_end = after_q >= bytes.len() || at_line_break;
        let has_continuation = at_line_break
            && is_cookie_continuation_line(
                bytes,
                advance_single_line_break(bytes, after_q),
                line_indent_at(bytes, i),
            );
        if (q_next == qe || at_line_end) && !has_continuation {
            out.push_str(&input[i..vs]);
            out.push_str(preserved_marker_or_redacted(&input[qs..qe]));
            return Some(q_next);
        }
        return Some(emit_quoted_span(input, i, (qs, qe, q_next), out));
    }
    if vs > val_pos {
        if let Some((qs, qe, q_next)) =
            parse_quoted_or_escaped_outer_span(bytes, vs, val_enclosing, container_stack)
        {
            if q_next >= cookie_end {
                return Some(emit_quoted_span(input, i, (qs, qe, q_next), out));
            }
        }
    }
    let final_end = scan_structured_container_end(input, bytes, vs, val_enclosing, true, None)
        .map_or(cookie_end, |s| {
            extend_cookie_structured_end(bytes, vs, i, cookie_end, s, val_enclosing)
        });
    out.push_str(&input[i..vs]);
    out.push_str(preserved_marker_or_redacted(&input[vs..final_end]));
    Some(final_end)
}

struct KvBodyMeta<'a> {
    emit_start: usize,
    val_pos: usize,
    full_key: &'a str,
    key_kind: SensitiveKeyKind,
    key_was_quoted: bool,
    pop_count: usize,
}

fn is_cookie_secret_key(full_key: &str, key_kind: SensitiveKeyKind) -> bool {
    key_kind == SensitiveKeyKind::Secret && ends_with_ignore_ascii_case(full_key, "cookie")
}

fn try_redact_key_value_body(
    input: &str,
    bytes: &[u8],
    meta: KvBodyMeta<'_>,
    ctx: &mut ScanContext,
    out: &mut String,
) -> Option<(usize, usize)> {
    let i = meta.emit_start;
    let val_pos = meta.val_pos;
    let full_key = meta.full_key;
    let key_kind = meta.key_kind;
    let consumed_key_quote = meta.key_was_quoted;
    let pop_count = meta.pop_count;
    let val_enclosing = &ctx.quote_stack[..ctx.quote_stack.len().saturating_sub(pop_count)];
    let is_auth_header = ends_with_ignore_ascii_case(full_key, AUTHORIZATION_KEY_SUFFIX);

    let any_ws_pos = skip_all_ascii_ws(bytes, val_pos);
    let has_newline_ws = has_line_break_in_range(bytes, val_pos, any_ws_pos);
    let val_enclosing_any: &[(u8, usize)] = if has_newline_ws { &[] } else { val_enclosing };
    let container_any: &[(u8, usize)] = if has_newline_ws {
        &[]
    } else {
        &ctx.container_stack
    };

    let is_cookie_key = is_cookie_secret_key(full_key, key_kind);
    if is_cookie_key && !consumed_key_quote {
        return try_redact_cookie_header(
            input,
            i,
            val_pos,
            val_enclosing_any,
            container_any,
            out,
        )
        .map(|end| (end, pop_count));
    }

    if key_kind == SensitiveKeyKind::Secret {
        if let Some(m_len) = preserved_marker_len_at(bytes, any_ws_pos) {
            let marker_end = any_ws_pos + m_len;
            if marker_end >= bytes.len() || is_unquoted_delimiter(bytes[marker_end]) {
                out.push_str(&input[i..any_ws_pos]);
                out.push_str(&input[any_ws_pos..marker_end]);
                return Some((marker_end, pop_count));
            }
        }
        let budget = (!is_cookie_key).then_some(&mut ctx.multiline_fail_budget);
        if let Some(struct_end) = scan_structured_container_end(
            input,
            bytes,
            any_ws_pos,
            val_enclosing_any,
            is_cookie_key && consumed_key_quote,
            budget,
        ) {
            out.push_str(&input[i..any_ws_pos]);
            out.push_str(REDACTED_MARKER);
            return Some((struct_end, pop_count));
        }
    }

    if let Some((val_start, val_end, next_i)) =
        parse_quoted_or_escaped_outer_span(bytes, any_ws_pos, val_enclosing_any, container_any)
    {
        return Some((
            emit_quoted_span(input, i, (val_start, val_end, next_i), out),
            pop_count,
        ));
    }
    if key_kind != SensitiveKeyKind::Secret || val_pos >= bytes.len() || any_ws_pos != val_pos {
        return None;
    }
    let raw_end = scan_unquoted_token_end(input, bytes, val_pos, val_enclosing, is_auth_header);
    if raw_end == val_pos {
        return None;
    }
    let raw_tok = &input[val_pos..raw_end];
    let final_end = if raw_tok == REDACTED_PEM_MARKER || raw_tok == REDACTED_KEY_MARKER {
        raw_end
    } else {
        extend_kv_auth_scheme_span(
            input,
            bytes,
            is_auth_header,
            val_pos,
            raw_end,
            val_enclosing,
            &ctx.container_stack,
        )
    };
    out.push_str(&input[i..val_pos]);
    out.push_str(preserved_marker_or_redacted(&input[val_pos..final_end]));
    Some((final_end, pop_count))
}

fn try_redact_key_value(
    input: &str,
    bytes: &[u8],
    i: usize,
    ctx: &mut ScanContext,
    out: &mut String,
) -> Option<(usize, usize)> {
    if i > 0 && !is_key_boundary(bytes[i - 1]) && !has_any_escaped_ws_before(bytes, i) {
        return None;
    }
    let mut key_end = i;
    while key_end < bytes.len() && !is_key_boundary(bytes[key_end]) {
        key_end += 1;
    }
    if key_end == i || is_escaped_ws_non_secret_key(input, i, key_end) {
        return None;
    }
    let full_key = &input[i..key_end];
    let key_kind = classify_sensitive_key(full_key);
    if key_kind == SensitiveKeyKind::None {
        return None;
    }
    let is_auth_header = ends_with_ignore_ascii_case(full_key, AUTHORIZATION_KEY_SUFFIX);
    let stack_has_escaped = ctx.quote_stack.iter().any(|&(_, d)| d > 0);
    let open_quote = ctx.open_quote;
    let (val_pos, consumed_key_quote) = resolve_kv_value_pos(
        input,
        bytes,
        key_end,
        open_quote,
        stack_has_escaped,
        is_auth_header,
    )?;

    let should_pop_key_quote = consumed_key_quote
        && !ctx.quote_stack.is_empty()
        && ctx.quote_stack.last() == open_quote.as_ref();
    let pop_count = usize::from(should_pop_key_quote);

    try_redact_key_value_body(
        input,
        bytes,
        KvBodyMeta {
            emit_start: i,
            val_pos,
            full_key,
            key_kind,
            key_was_quoted: consumed_key_quote,
            pop_count,
        },
        ctx,
        out,
    )
}

const SLOT_DQ_D0: usize = 0;
const SLOT_SQ_D0: usize = 1;
const SLOT_BT_D0: usize = 2;
const SLOT_DQ_D1: usize = 3;
const SLOT_SQ_D1: usize = 4;
const SLOT_DQ_D3: usize = 5;
const SLOT_SQ_D3: usize = 6;
const SLOT_DQ_D7: usize = 7;
// Last slot; keep LINE_PARITY_SLOT_COUNT aligned with the highest slot index.
const SLOT_SQ_D7: usize = 8;
const LINE_PARITY_SLOT_COUNT: usize = SLOT_SQ_D7 + 1;
const _: () = assert!(LINE_PARITY_SLOT_COUNT <= u16::BITS as usize);

fn quote_parity_slot(q: u8, depth: usize) -> Option<usize> {
    match (q, depth) {
        (b'"', 0) => Some(SLOT_DQ_D0),
        (b'\'', 0) => Some(SLOT_SQ_D0),
        (b'`', 0) => Some(SLOT_BT_D0),
        (b'"', 1) => Some(SLOT_DQ_D1),
        (b'\'', 1) => Some(SLOT_SQ_D1),
        (b'"', 3) => Some(SLOT_DQ_D3),
        (b'\'', 3) => Some(SLOT_SQ_D3),
        (b'"', 7) => Some(SLOT_DQ_D7),
        (b'\'', 7) => Some(SLOT_SQ_D7),
        _ => None,
    }
}

fn is_stray_closing_quote_at(
    bytes: &[u8],
    quote_start: usize,
    quote_end: usize,
    allow_quote_or_nl_prev: bool,
) -> bool {
    if quote_start == 0 {
        return false;
    }
    let prev = bytes[quote_start - 1];
    let valid_prev = prev.is_ascii_alphanumeric()
        || matches!(prev, b'}' | b']' | b')')
        || (allow_quote_or_nl_prev && matches!(prev, b'"' | b'\'' | b'`' | b'\r' | b'\n'));
    valid_prev && is_closing_quote_after_ws(bytes, quote_end)
}

#[cfg(test)]
fn for_each_quote_on_line(
    bytes: &[u8],
    start: usize,
    end: usize,
    q: u8,
    depth: usize,
    mut on_quote: impl FnMut(usize, usize),
) -> usize {
    let mut bs = 0usize;
    let mut p = start;
    while p < end {
        let b = bytes[p];
        if matches!(b, b'\r' | b'\n') {
            break;
        }
        if b == b'\\' {
            bs += 1;
            p += 1;
            continue;
        }
        let cur_bs = bs;
        bs = 0;
        if b == q && quote_depth_from_backslashes(b, cur_bs) == Some(depth) {
            on_quote(p, cur_bs);
        }
        p += 1;
    }
    p
}

#[cfg(test)]
fn scan_quote_parity_in_range(
    bytes: &[u8],
    start: usize,
    end: usize,
    q: u8,
    depth: usize,
) -> (bool, usize) {
    let mut odd = false;
    let end_pos = for_each_quote_on_line(bytes, start, end, q, depth, |_, _| {
        odd = !odd;
    });
    (odd, end_pos)
}

#[derive(Clone, Copy)]
struct SqQuoteInfo {
    pos: usize,
    alnum_prev: bool,
    closing_after_ws: bool,
    sensitive_kv_opener: bool,
    is_cookie_span: bool,
}

#[derive(Clone, Copy)]
enum LineValueSkip {
    Skip(usize),
    PendingTarget { pos: usize, quote_pos: usize },
}

#[derive(Clone, Copy)]
struct LineValueScanOpts {
    is_auth_header: bool,
    allow_structured: bool,
    allow_unquoted: bool,
    allow_auth_extend: bool,
}

struct SqLineScan {
    line_end: usize,
    quotes: Vec<SqQuoteInfo>,
}

struct SqLineState {
    p: usize,
    open_quote: Option<(u8, usize)>,
    non_sq_quotes: Vec<(u8, usize)>,
    pending_sensitive_val_pos: Option<usize>,
    target: (u8, usize),
}

fn find_line_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len() && !matches!(bytes[end], b'\r' | b'\n') {
        end += 1;
    }
    end
}

fn has_target_quote_at_depth(bytes: &[u8], target: (u8, usize)) -> bool {
    let (target_q, target_depth) = target;
    let mut bs = 0usize;
    for &b in bytes {
        if b == b'\\' {
            bs += 1;
            continue;
        }
        if b == target_q && quote_depth_from_backslashes(b, bs) == Some(target_depth) {
            return true;
        }
        bs = 0;
    }
    false
}

fn open_quote_after_skip(line_bytes: &[u8], pos: usize) -> Option<(u8, usize)> {
    if pos < line_bytes.len() && !is_key_boundary(line_bytes[pos]) {
        pos.checked_sub(1)
            .and_then(|qp| classify_quote_ending_at(line_bytes, qp))
    } else {
        None
    }
}

fn is_target_span_cut_by_enclosing(
    line_bytes: &[u8],
    val_pos: usize,
    next_i: usize,
    enclosing: &[(u8, usize)],
    target: (u8, usize),
) -> bool {
    let count = enclosing.len().min(MAX_QUOTE_STACK_DEPTH);
    let mut enc_with_target = [(0u8, 0usize); MAX_QUOTE_STACK_DEPTH + 1];
    enc_with_target[..count].copy_from_slice(&enclosing[..count]);
    enc_with_target[count] = target;
    parse_quoted_or_escaped_outer_span(line_bytes, val_pos, &enc_with_target[..count + 1], &[])
        .is_none_or(|(_, _, enc_next)| enc_next != next_i)
}

/// Scans one redacted value span within `line_input` starting at `val_pos` using the same
/// marker/container/quote/token/auth parsers as `try_redact_key_value_body` and `try_redact_standalone_auth`.
fn scan_single_line_value_skip(
    line_input: &str,
    line_bytes: &[u8],
    val_pos: usize,
    enclosing: &[(u8, usize)],
    target: (u8, usize),
    opts: LineValueScanOpts,
) -> Option<LineValueSkip> {
    if val_pos >= line_bytes.len() {
        return None;
    }
    if opts.allow_structured {
        if let Some(m_len) = preserved_marker_len_at(line_bytes, val_pos) {
            let marker_end = val_pos + m_len;
            if marker_end >= line_bytes.len() || is_unquoted_delimiter(line_bytes[marker_end]) {
                return Some(LineValueSkip::Skip(marker_end));
            }
        }
        if let Some(struct_end) =
            scan_structured_container_end(line_input, line_bytes, val_pos, enclosing, false, None)
        {
            return Some(LineValueSkip::Skip(struct_end));
        }
    }
    if let Some((q_depth, q_byte, open_len)) = detect_quote_opener_at(line_bytes, val_pos) {
        let parsed = parse_quoted_or_escaped_outer_span(line_bytes, val_pos, enclosing, &[]);
        if let Some((_, _, next_i)) = parsed {
            if (q_byte, q_depth) == target
                && is_target_span_cut_by_enclosing(line_bytes, val_pos, next_i, enclosing, target)
            {
                return Some(LineValueSkip::PendingTarget {
                    pos: val_pos,
                    quote_pos: val_pos + open_len - 1,
                });
            }
            return Some(LineValueSkip::Skip(next_i));
        }
    }
    if !opts.allow_unquoted {
        return None;
    }
    let raw_end =
        scan_unquoted_token_end(line_input, line_bytes, val_pos, enclosing, opts.is_auth_header);
    if raw_end == val_pos {
        return None;
    }
    if !opts.allow_auth_extend
        || preserved_marker_len_at(line_bytes, val_pos) == Some(raw_end - val_pos)
    {
        return Some(LineValueSkip::Skip(raw_end));
    }
    let raw_tok = &line_input[val_pos..raw_end];
    let auth_candidate = raw_tok.strip_suffix(':').unwrap_or(raw_tok);
    if !is_auth_scheme_word(auth_candidate, opts.is_auth_header) {
        return Some(LineValueSkip::Skip(raw_end));
    }
    let ws = skip_horiz_ws_standalone(line_bytes, raw_end);
    if ws > raw_end && ws < line_bytes.len() {
        let arg_opts = LineValueScanOpts {
            is_auth_header: false,
            allow_structured: true,
            allow_unquoted: true,
            allow_auth_extend: false,
        };
        if let Some(arg_skip) =
            scan_single_line_value_skip(line_input, line_bytes, ws, enclosing, target, arg_opts)
        {
            return Some(arg_skip);
        }
    }
    Some(LineValueSkip::Skip(raw_end))
}

fn apply_sq_line_skip(
    line_bytes: &[u8],
    state: &mut SqLineState,
    skip: Option<LineValueSkip>,
    pop_key_quote: bool,
) -> bool {
    let Some(skip) = skip else {
        return false;
    };
    match skip {
        LineValueSkip::PendingTarget { pos, quote_pos } => {
            if pop_key_quote {
                state.non_sq_quotes.pop();
            }
            state.pending_sensitive_val_pos = Some(quote_pos);
            state.p = pos;
            state.open_quote = None;
            true
        }
        LineValueSkip::Skip(val_end) if val_end > state.p => {
            if pop_key_quote {
                state.non_sq_quotes.pop();
            }
            state.p = val_end;
            state.open_quote = open_quote_after_skip(line_bytes, state.p);
            true
        }
        LineValueSkip::Skip(_) => false,
    }
}

fn try_skip_sq_line_kv(
    line_input: &str,
    line_bytes: &[u8],
    state: &mut SqLineState,
    quotes_out: &mut Vec<SqQuoteInfo>,
) -> bool {
    let mut key_end = state.p;
    while key_end < line_bytes.len() && !is_key_boundary(line_bytes[key_end]) {
        key_end += 1;
    }
    if key_end == state.p || is_escaped_ws_non_secret_key(line_input, state.p, key_end) {
        return false;
    }
    let full_key = &line_input[state.p..key_end];
    let key_kind = classify_sensitive_key(full_key);
    if key_kind == SensitiveKeyKind::None {
        return false;
    }
    let is_auth_header = ends_with_ignore_ascii_case(full_key, AUTHORIZATION_KEY_SUFFIX);
    let stack_has_escaped = state.non_sq_quotes.iter().any(|&(_, d)| d > 0);
    let Some((val_pos, consumed_key_quote)) = resolve_kv_value_pos(
        line_input,
        line_bytes,
        key_end,
        state.open_quote,
        stack_has_escaped,
        is_auth_header,
    ) else {
        return false;
    };
    let should_pop_key_quote = consumed_key_quote
        && !state.non_sq_quotes.is_empty()
        && state.non_sq_quotes.last() == state.open_quote.as_ref();
    let val_enclosing =
        &state.non_sq_quotes[..state.non_sq_quotes.len() - usize::from(should_pop_key_quote)];
    let any_ws_pos = skip_all_ascii_ws(line_bytes, val_pos);
    if is_cookie_secret_key(full_key, key_kind) && !consumed_key_quote {
        let cookie_end = scan_cookie_header_end(line_bytes, val_pos, state.p, val_enclosing);
        if cookie_end <= val_pos {
            let skip = scan_single_line_value_skip(
                line_input,
                line_bytes,
                val_pos,
                val_enclosing,
                state.target,
                LineValueScanOpts {
                    is_auth_header: false,
                    allow_structured: false,
                    allow_unquoted: false,
                    allow_auth_extend: false,
                },
            );
            return apply_sq_line_skip(line_bytes, state, skip, false);
        }
        let final_end = scan_structured_container_end(
            line_input,
            line_bytes,
            val_pos,
            val_enclosing,
            true,
            None,
        )
        .map_or(cookie_end, |s| {
            extend_cookie_structured_end(line_bytes, val_pos, state.p, cookie_end, s, val_enclosing)
        });
        if has_target_quote_at_depth(&line_bytes[val_pos..final_end], state.target) {
            quotes_out.push(SqQuoteInfo {
                pos: val_pos,
                alnum_prev: false,
                closing_after_ws: false,
                sensitive_kv_opener: false,
                is_cookie_span: true,
            });
        }
        return apply_sq_line_skip(
            line_bytes,
            state,
            Some(LineValueSkip::Skip(final_end)),
            false,
        );
    }
    let is_secret = key_kind == SensitiveKeyKind::Secret;
    let allow_unquoted = is_secret && any_ws_pos == val_pos;
    let skip = scan_single_line_value_skip(
        line_input,
        line_bytes,
        any_ws_pos,
        val_enclosing,
        state.target,
        LineValueScanOpts {
            is_auth_header,
            allow_structured: is_secret,
            allow_unquoted,
            allow_auth_extend: allow_unquoted,
        },
    );
    apply_sq_line_skip(line_bytes, state, skip, should_pop_key_quote)
}

fn try_skip_sq_line_redaction(
    line_input: &str,
    line_bytes: &[u8],
    state: &mut SqLineState,
    can_start_tok: bool,
    quotes_out: &mut Vec<SqQuoteInfo>,
) -> bool {
    let b = line_bytes[state.p];
    if b == b'a' {
        if let Some(end) = aisw_token_end_at(line_input, line_bytes, state.p) {
            if apply_sq_line_skip(line_bytes, state, Some(LineValueSkip::Skip(end)), false) {
                return true;
            }
        }
    }
    if can_start_tok {
        if let Some(tok_start) = match_standalone_auth_scheme(line_bytes, state.p) {
            let skip = scan_single_line_value_skip(
                line_input,
                line_bytes,
                tok_start,
                &state.non_sq_quotes,
                state.target,
                LineValueScanOpts {
                    is_auth_header: false,
                    allow_structured: true,
                    allow_unquoted: true,
                    allow_auth_extend: false,
                },
            );
            if apply_sq_line_skip(line_bytes, state, skip, false) {
                return true;
            }
        }
    }
    if b == b':' {
        if let Some((_, next_i)) = uri_credentials_span_at(line_input, line_bytes, state.p) {
            if apply_sq_line_skip(
                line_bytes,
                state,
                Some(LineValueSkip::Skip(next_i)),
                false,
            ) {
                return true;
            }
        }
    }
    if can_start_tok
        && !is_key_boundary(b)
        && try_skip_sq_line_kv(line_input, line_bytes, state, quotes_out)
    {
        return true;
    }
    if matches!(b, b'e' | b'g' | b's' | b'y') {
        if let Some(end) = bare_token_end_at(line_bytes, state.p) {
            return apply_sq_line_skip(line_bytes, state, Some(LineValueSkip::Skip(end)), false);
        }
    }
    false
}

/// Single-pass forward scan of `[i + 1, line_end)` collecting quotes matching `target`
/// while reusing the real redaction parsers to skip redacted spans and avoiding raw parity checks.
fn collect_line_quotes(
    input: &str,
    bytes: &[u8],
    i: usize,
    target: (u8, usize),
    target_slot: usize,
    ctx: &ScanContext,
) -> SqLineScan {
    let (target_q, target_depth) = target;
    let line_end = find_line_end(bytes, i + 1);
    let line_input = &input[..line_end];
    let line_bytes = &bytes[..line_end];
    let mut quotes = vec![SqQuoteInfo {
        pos: i,
        alnum_prev: false,
        closing_after_ws: true,
        sensitive_kv_opener: false,
        is_cookie_span: false,
    }];
    let non_sq_quotes = ctx
        .quote_stack
        .iter()
        .copied()
        .filter(|&item| item != target)
        .collect();
    let mut unclosed_mask = ctx.unclosed_before_nl_mask & !(1u16 << target_slot);
    let mut bs = 0usize;
    let mut state = SqLineState {
        p: i + 1,
        open_quote: None,
        non_sq_quotes,
        pending_sensitive_val_pos: None,
        target,
    };
    let popped_key_quote = |nb_pos: usize, q: u8, d: usize| {
        line_bytes
            .get(nb_pos)
            .is_some_and(|&nb| !is_key_boundary(nb))
            .then_some((q, d))
    };
    while state.p < line_end {
        let b = line_bytes[state.p];
        if b == b'\\' {
            bs += 1;
            state.open_quote = None;
            state.p += 1;
            continue;
        }
        let cur_bs = bs;
        bs = 0;
        if matches!(b, b'"' | b'\'' | b'`') {
            let q_depth = quote_depth_from_backslashes(b, cur_bs);
            if let Some(d) = q_depth {
                if (b, d) == target {
                    let alnum_prev = target == (b'\'', 0)
                        && cur_bs == 0
                        && state.p > 0
                        && line_bytes[state.p - 1].is_ascii_alphanumeric();
                    let closing_after_ws = is_closing_quote_after_ws(bytes, state.p + 1);
                    let is_pending = state.pending_sensitive_val_pos == Some(state.p);
                    if is_pending {
                        state.pending_sensitive_val_pos = None;
                    }
                    quotes.push(SqQuoteInfo {
                        pos: state.p,
                        alnum_prev,
                        closing_after_ws,
                        sensitive_kv_opener: is_pending,
                        is_cookie_span: false,
                    });
                    if target == (b'\'', 0) {
                        state.open_quote = Some((b, 0));
                    } else if let Some(idx) = state
                        .non_sq_quotes
                        .iter()
                        .rposition(|&x| x == (target_q, target_depth))
                    {
                        state.non_sq_quotes.truncate(idx);
                        state.open_quote = popped_key_quote(state.p + 1, b, target_depth);
                    } else if is_stray_closing_quote_at(
                        bytes,
                        state.p.saturating_sub(cur_bs),
                        state.p + 1,
                        false,
                    ) {
                        state.open_quote = popped_key_quote(state.p + 1, b, target_depth);
                    } else {
                        if state.non_sq_quotes.len() < MAX_QUOTE_STACK_DEPTH {
                            state.non_sq_quotes.push(target);
                        }
                        state.open_quote = Some(target);
                    }
                } else if b == b'\'' && d == 0 {
                    if state.non_sq_quotes.last() == Some(&(b'\'', 0)) {
                        state.non_sq_quotes.pop();
                        state.open_quote = popped_key_quote(state.p + 1, b, 0);
                    } else if cur_bs == 0
                        && state.p > 0
                        && line_bytes[state.p - 1].is_ascii_alphanumeric()
                    {
                        state.open_quote = popped_key_quote(state.p + 1, b, 0);
                    } else {
                        let mask_bit = 1u16 << SLOT_SQ_D0;
                        let allow_prev = (unclosed_mask & mask_bit) != 0;
                        if is_stray_closing_quote_at(
                            bytes,
                            state.p.saturating_sub(cur_bs),
                            state.p + 1,
                            allow_prev,
                        ) {
                            unclosed_mask &= !mask_bit;
                            state.open_quote = popped_key_quote(state.p + 1, b, 0);
                        } else {
                            if state.non_sq_quotes.len() < MAX_QUOTE_STACK_DEPTH {
                                state.non_sq_quotes.push((b'\'', 0));
                            }
                            state.open_quote = Some((b'\'', 0));
                        }
                    }
                } else if let Some(idx) = state.non_sq_quotes.iter().rposition(|&x| x == (b, d)) {
                    state.non_sq_quotes.truncate(idx);
                    state.open_quote = popped_key_quote(state.p + 1, b, d);
                } else {
                    let suppressed = quote_parity_slot(b, d).is_some_and(|slot_idx| {
                        let mask_bit = 1u16 << slot_idx;
                        let allow_prev = (unclosed_mask & mask_bit) != 0;
                        let is_stray = is_stray_closing_quote_at(
                            bytes,
                            state.p.saturating_sub(cur_bs),
                            state.p + 1,
                            allow_prev,
                        );
                        if is_stray {
                            unclosed_mask &= !mask_bit;
                        }
                        is_stray
                    });
                    if suppressed {
                        state.open_quote = popped_key_quote(state.p + 1, b, d);
                    } else {
                        if state.non_sq_quotes.len() < MAX_QUOTE_STACK_DEPTH {
                            state.non_sq_quotes.push((b, d));
                        }
                        state.open_quote = Some((b, d));
                    }
                }
            } else {
                state.open_quote = None;
            }
            state.p += 1;
            continue;
        }
        let can_start_tok = state.p == i + 1
            || is_key_boundary(line_bytes[state.p - 1])
            || has_any_escaped_ws_before(line_bytes, state.p);
        if try_skip_sq_line_redaction(
            line_input,
            line_bytes,
            &mut state,
            can_start_tok,
            &mut quotes,
        ) {
            continue;
        }
        if !is_key_namespace_byte(b) {
            state.open_quote = None;
        }
        state.p += 1;
    }
    SqLineScan { line_end, quotes }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct SqDpScore {
    cookie_cuts: usize,
    sensitive_bad_closes: usize,
    bad_closes: usize,
    end_open: bool,
    // Larger underlying position means the prefix stayed clean longer.
    first_bad_rev: std::cmp::Reverse<usize>,
}

fn should_suppress_stray_quote(
    input: &str,
    bytes: &[u8],
    i: usize,
    target: (u8, usize),
    slot_idx: usize,
    ctx: &mut ScanContext,
) -> bool {
    if let Some(cached) = ctx.line_quote_decisions[slot_idx].as_ref() {
        if cached.start <= i && i < cached.line_end {
            return cached
                .decisions
                .binary_search_by_key(&i, |&(pos, _)| pos)
                .map_or(true, |idx| cached.decisions[idx].1);
        }
    }
    let SqLineScan { line_end, quotes } =
        collect_line_quotes(input, bytes, i, target, slot_idx, ctx);
    // Minimize `(cookie_cuts, sensitive_bad_closes, bad_closes, end_open, Reverse(first_bad_pos))`; exact ties fail-closed (suppress).
    let mut decisions = Vec::with_capacity(quotes.len());
    let mut closed_score = SqDpScore {
        cookie_cuts: 0,
        sensitive_bad_closes: 0,
        bad_closes: 0,
        end_open: false,
        first_bad_rev: std::cmp::Reverse(line_end),
    };
    let mut open_plain_score = SqDpScore {
        cookie_cuts: 0,
        sensitive_bad_closes: 0,
        bad_closes: 0,
        end_open: true,
        first_bad_rev: std::cmp::Reverse(line_end),
    };
    let mut open_value_score = SqDpScore {
        cookie_cuts: 0,
        sensitive_bad_closes: 0,
        bad_closes: 0,
        end_open: true,
        first_bad_rev: std::cmp::Reverse(line_end),
    };
    for &info in quotes.iter().rev() {
        if info.is_cookie_span {
            let cut_score = SqDpScore {
                cookie_cuts: closed_score.cookie_cuts + 1,
                sensitive_bad_closes: closed_score.sensitive_bad_closes,
                bad_closes: closed_score.bad_closes + 1,
                end_open: closed_score.end_open,
                first_bad_rev: std::cmp::Reverse(info.pos),
            };
            open_plain_score = cut_score;
            open_value_score = cut_score;
            continue;
        }
        decisions.push((info.pos, closed_score <= open_plain_score));
        let plain_bad = info.sensitive_kv_opener || !info.closing_after_ws;
        let next_open_plain = SqDpScore {
            cookie_cuts: closed_score.cookie_cuts,
            sensitive_bad_closes: closed_score.sensitive_bad_closes
                + usize::from(info.sensitive_kv_opener),
            bad_closes: closed_score.bad_closes + usize::from(plain_bad),
            end_open: closed_score.end_open,
            first_bad_rev: if plain_bad {
                std::cmp::Reverse(info.pos)
            } else {
                closed_score.first_bad_rev
            },
        };
        let val_bad = !info.closing_after_ws;
        let next_open_value = SqDpScore {
            cookie_cuts: closed_score.cookie_cuts,
            sensitive_bad_closes: closed_score.sensitive_bad_closes,
            bad_closes: closed_score.bad_closes + usize::from(val_bad),
            end_open: closed_score.end_open,
            first_bad_rev: if val_bad {
                std::cmp::Reverse(info.pos)
            } else {
                closed_score.first_bad_rev
            },
        };
        let next_closed = if info.alnum_prev {
            closed_score
        } else if info.closing_after_ws {
            open_plain_score
        } else {
            open_value_score
        };
        closed_score = next_closed;
        open_plain_score = next_open_plain;
        open_value_score = next_open_value;
    }
    decisions.reverse();
    let suppress = decisions[0].1;
    ctx.line_quote_decisions[slot_idx] = Some(std::rc::Rc::new(SqLineParityCache {
        start: i,
        line_end,
        decisions,
    }));
    suppress
}

/// Precondition: `i` (and any cached `pos`) points at a matching `(q, depth)` quote; returns whether `[i, line_end)` has odd count of such quotes.
#[cfg(test)]
fn has_odd_remaining_quotes_in_cache(
    bytes: &[u8],
    i: usize,
    q: u8,
    depth: usize,
    cache: &mut [Option<LineQuoteParity>; LINE_PARITY_SLOT_COUNT],
) -> bool {
    let Some(slot_idx) = quote_parity_slot(q, depth) else {
        return false;
    };
    if let Some(cached) = cache[slot_idx] {
        if cached.pos == i {
            return cached.odd;
        }
        if cached.pos < i && i < cached.line_end {
            let (delta_odd, _) = scan_quote_parity_in_range(bytes, cached.pos + 1, i, q, depth);
            let odd_from_i = cached.odd == delta_odd;
            cache[slot_idx] = Some(LineQuoteParity {
                pos: i,
                line_end: cached.line_end,
                odd: odd_from_i,
            });
            return odd_from_i;
        }
        if i < cached.pos {
            let (delta_odd, end_pos) =
                scan_quote_parity_in_range(bytes, i + 1, cached.pos, q, depth);
            let (line_end, odd_from_i) = if end_pos == cached.pos {
                (cached.line_end, delta_odd == cached.odd)
            } else {
                (end_pos, !delta_odd)
            };
            cache[slot_idx] = Some(LineQuoteParity {
                pos: i,
                line_end,
                odd: odd_from_i,
            });
            return odd_from_i;
        }
    }
    let (after_odd, line_end) = scan_quote_parity_in_range(bytes, i + 1, bytes.len(), q, depth);
    let odd_from_i = !after_odd;
    cache[slot_idx] = Some(LineQuoteParity {
        pos: i,
        line_end,
        odd: odd_from_i,
    });
    odd_from_i
}

#[cfg(test)]
fn has_odd_remaining_quotes_on_line(
    bytes: &[u8],
    i: usize,
    q: u8,
    depth: usize,
    ctx: &mut ScanContext,
) -> bool {
    has_odd_remaining_quotes_in_cache(bytes, i, q, depth, &mut ctx.line_quote_parity)
}

fn consume_stray_closing_quote(
    input: &str,
    bytes: &[u8],
    i: usize,
    q: u8,
    depth: usize,
    bs: usize,
    ctx: &mut ScanContext,
) -> bool {
    let Some(slot_idx) = quote_parity_slot(q, depth) else {
        return false;
    };
    let mask_bit = 1u16 << slot_idx;
    let allow_quote_or_nl_prev = (ctx.unclosed_before_nl_mask & mask_bit) != 0;
    if !is_stray_closing_quote_at(bytes, i.saturating_sub(bs), i + 1, allow_quote_or_nl_prev) {
        return false;
    }
    let should_suppress = should_suppress_stray_quote(input, bytes, i, (q, depth), slot_idx, ctx);
    if should_suppress {
        ctx.unclosed_before_nl_mask &= !mask_bit;
    }
    should_suppress
}

fn update_quote_stack(
    input: &str,
    bytes: &[u8],
    i: usize,
    q: u8,
    depth: usize,
    bs: usize,
    ctx: &mut ScanContext,
) {
    let popped_key_quote = || {
        bytes
            .get(i + 1)
            .is_some_and(|&b| !is_key_boundary(b))
            .then_some((q, depth))
    };
    if q == b'\'' && depth == 0 {
        if ctx.quote_stack.last() == Some(&(b'\'', 0)) {
            ctx.quote_stack.pop();
            ctx.open_quote = popped_key_quote();
            return;
        }
        if (i > 0 && bytes[i - 1].is_ascii_alphanumeric())
            || consume_stray_closing_quote(input, bytes, i, b'\'', 0, bs, ctx)
        {
            ctx.open_quote = popped_key_quote();
            return;
        }
        if ctx.quote_stack.len() < MAX_QUOTE_STACK_DEPTH {
            ctx.quote_stack.push((b'\'', 0));
        }
        ctx.open_quote = Some((b'\'', 0));
        return;
    }

    if let Some(idx) = ctx.quote_stack.iter().rposition(|&x| x == (q, depth)) {
        ctx.quote_stack.truncate(idx);
        ctx.open_quote = popped_key_quote();
    } else {
        if consume_stray_closing_quote(input, bytes, i, q, depth, bs, ctx) {
            ctx.open_quote = popped_key_quote();
            return;
        }
        if ctx.quote_stack.len() < MAX_QUOTE_STACK_DEPTH {
            ctx.quote_stack.push((q, depth));
        }
        ctx.open_quote = Some((q, depth));
    }
}

fn clear_quote_close_cache_from(
    cache: &mut [Option<usize>; MAX_QUOTE_STACK_DEPTH],
    from: usize,
) {
    cache[from.min(MAX_QUOTE_STACK_DEPTH)..].fill(None);
}

/// Cached parity entry covering `[pos, line_end)` (inclusive of the quote at `pos`).
#[cfg(test)]
#[derive(Clone, Copy)]
struct LineQuoteParity {
    pos: usize,
    line_end: usize,
    odd: bool,
}

struct SqLineParityCache {
    start: usize,
    line_end: usize,
    decisions: Vec<(usize, bool)>,
}

#[derive(Clone)]
struct ScanContext {
    open_quote: Option<(u8, usize)>,
    #[cfg(test)]
    line_quote_parity: [Option<LineQuoteParity>; LINE_PARITY_SLOT_COUNT],
    line_quote_decisions: [Option<std::rc::Rc<SqLineParityCache>>; LINE_PARITY_SLOT_COUNT],
    unclosed_before_nl_mask: u16,
    quote_stack: Vec<(u8, usize)>,
    container_stack: Vec<(u8, usize)>,
    trailing_backslashes: usize,
    no_unescaped_quote_start: Option<usize>,
    multiline_fail_budget: usize,
    multiline_quote_scan_budget: usize,
    multiline_quote_close_pos: [Option<usize>; MAX_QUOTE_STACK_DEPTH],
    single_line_fail_budget: usize,
}

impl ScanContext {
    fn new(len: usize) -> Self {
        Self {
            open_quote: None,
            #[cfg(test)]
            line_quote_parity: [None; LINE_PARITY_SLOT_COUNT],
            line_quote_decisions: [const { None }; LINE_PARITY_SLOT_COUNT],
            unclosed_before_nl_mask: 0,
            quote_stack: Vec::with_capacity(MAX_QUOTE_STACK_DEPTH),
            container_stack: Vec::with_capacity(MAX_CONTAINER_STACK_DEPTH),
            trailing_backslashes: 0,
            no_unescaped_quote_start: None,
            multiline_fail_budget: len.saturating_mul(2),
            multiline_quote_scan_budget: len.saturating_mul(4),
            multiline_quote_close_pos: [None; MAX_QUOTE_STACK_DEPTH],
            single_line_fail_budget: len.saturating_mul(2),
        }
    }

    fn absorb_lookahead_state(&mut self, sim: &ScanContext) {
        self.multiline_fail_budget = sim.multiline_fail_budget;
        self.multiline_quote_scan_budget = sim.multiline_quote_scan_budget;
        self.single_line_fail_budget = sim.single_line_fail_budget;
        #[cfg(test)]
        {
            self.line_quote_parity = sim.line_quote_parity;
        }
        self.line_quote_decisions = sim.line_quote_decisions.clone();
    }
}

fn is_opening_double_quote_at(bytes: &[u8], i: usize) -> bool {
    i == 0
        || is_ascii_ws_byte(bytes[i - 1])
        || matches!(
            bytes[i - 1],
            b':' | b',' | b'[' | b'=' | b'(' | b';' | b'{' | b'}' | b']' | b')'
        )
        || has_any_escaped_ws_before(bytes, i)
}

fn prev_horiz_non_ws_byte(bytes: &[u8], i: usize) -> Option<u8> {
    let mut j = i;
    while j > 0 && matches!(bytes[j - 1], b' ' | b'\t') {
        j -= 1;
    }
    j.checked_sub(1).map(|idx| bytes[idx])
}

fn prev_all_ws_non_ws_byte(bytes: &[u8], i: usize) -> Option<u8> {
    let mut j = i;
    while j > 0 && is_ascii_ws_byte(bytes[j - 1]) {
        j -= 1;
    }
    j.checked_sub(1).map(|idx| bytes[idx])
}

fn is_strict_json_string_start(bytes: &[u8], i: usize) -> bool {
    match prev_horiz_non_ws_byte(bytes, i) {
        None => true,
        Some(b) => matches!(b, b':' | b',' | b'[' | b'=' | b'(' | b'\n' | b'\r'),
    }
}

fn apply_redaction_step(
    bytes: &[u8],
    next_i: usize,
    pop_count: usize,
    ctx: &mut ScanContext,
) {
    for _ in 0..pop_count {
        ctx.quote_stack.pop();
    }
    prune_container_stack(&mut ctx.container_stack, ctx.quote_stack.len());
    clear_quote_close_cache_from(&mut ctx.multiline_quote_close_pos, ctx.quote_stack.len());
    ctx.open_quote = if bytes.get(next_i).is_some_and(|&b| !is_key_boundary(b)) {
        next_i
            .checked_sub(1)
            .and_then(|qp| classify_quote_ending_at(bytes, qp))
    } else {
        None
    };
    ctx.trailing_backslashes = 0;
}

fn mark_unclosed_quote_slots(quotes: &[(u8, usize)], mask: &mut u16) {
    for &(q, depth) in quotes {
        if let Some(slot) = quote_parity_slot(q, depth) {
            *mask |= 1u16 << slot;
        }
    }
}

fn advance_scan_char(
    input: &str,
    bytes: &[u8],
    i: usize,
    ctx: &mut ScanContext,
) -> Option<(char, usize)> {
    let ch = input[i..].chars().next()?;
    if ch == '\r' || ch == '\n' {
        mark_unclosed_quote_slots(&ctx.quote_stack, &mut ctx.unclosed_before_nl_mask);
        ctx.quote_stack.clear();
        ctx.container_stack.clear();
        clear_quote_close_cache_from(&mut ctx.multiline_quote_close_pos, 0);
        ctx.open_quote = None;
        ctx.trailing_backslashes = 0;
    } else if ch == '\\' {
        ctx.trailing_backslashes += 1;
        ctx.open_quote = None;
    } else if matches!(ch, '"' | '\'' | '`') {
        let bs = ctx.trailing_backslashes;
        ctx.trailing_backslashes = 0;
        if let Some(q_depth) = quote_depth_from_backslashes(ch as u8, bs) {
            let prev_len = ctx.quote_stack.len();
            update_quote_stack(input, bytes, i, ch as u8, q_depth, bs, ctx);
            prune_container_stack(&mut ctx.container_stack, ctx.quote_stack.len());
            if ctx.quote_stack.len() < prev_len {
                clear_quote_close_cache_from(
                    &mut ctx.multiline_quote_close_pos,
                    ctx.quote_stack.len(),
                );
            }
        } else {
            ctx.open_quote = None;
        }
    } else {
        ctx.trailing_backslashes = 0;
        update_container_stack(ch, ctx.quote_stack.len(), &mut ctx.container_stack);
        if !(ch.is_ascii() && is_key_namespace_byte(ch as u8)) {
            ctx.open_quote = None;
        }
    }
    Some((ch, i + ch.len_utf8()))
}

fn trim_step_span(orig: &str, emitted: &str, base_start: usize) -> RedactSpan {
    let orig_bytes = orig.as_bytes();
    let mut diff = 0usize;
    for ((bi, oc), ec) in orig.char_indices().zip(emitted.chars()) {
        if oc != ec || (oc == '[' && emitted[bi..].starts_with("[REDACTED")) {
            break;
        }
        diff = bi + oc.len_utf8();
    }
    let mut p = diff;
    if p > 0 && orig_bytes[p - 1] == b'[' {
        p -= 1;
    } else if p > 0 && matches!(orig_bytes[p - 1], b'"' | b'\'' | b'`') {
        p -= 1;
        while p > 0 && orig_bytes[p - 1] == b'\\' {
            p -= 1;
        }
    }
    let mut s = 0usize;
    for (oc, ec) in orig[p..].chars().rev().zip(emitted[p..].chars().rev()) {
        if oc != ec || matches!(oc, '"' | '\'' | '`' | '[' | ']' | '}' | '\\') {
            break;
        }
        s += oc.len_utf8();
    }
    RedactSpan {
        start: base_start + p,
        end: base_start + orig.len() - s,
        replacement: emitted[p..emitted.len() - s].to_string(),
    }
}

struct ScanSlice {
    start: usize,
    end: usize,
    depth: usize,
    strip_paths: bool,
}

struct RedactionStep {
    next_idx: usize,
    pop_count: usize,
    preserve_ctx: bool,
}

enum ScanEvent<'a> {
    Step {
        start: usize,
        end: usize,
        emitted: &'a str,
        pop_count: usize,
    },
    Char(char),
}

fn run_secret_scan<F>(
    input: &str,
    slice: ScanSlice,
    ctx: &mut ScanContext,
    mut on_event: F,
) -> bool
where
    F: FnMut(ScanEvent<'_>) -> bool,
{
    let bytes = input.as_bytes();
    let mut i = slice.start;
    let mut scratch = String::new();
    while i < slice.end {
        scratch.clear();
        if let Some(step) = step_redaction_at(
            input,
            bytes,
            i,
            slice.depth,
            slice.strip_paths,
            ctx,
            &mut scratch,
        ) {
            if !on_event(ScanEvent::Step {
                start: i,
                end: step.next_idx,
                emitted: &scratch,
                pop_count: step.pop_count,
            }) {
                return false;
            }
            if !step.preserve_ctx {
                sync_ctx_after_range(bytes, i, step.next_idx, None, step.pop_count, ctx);
            }
            i = step.next_idx;
            continue;
        }
        let Some((ch, next_i)) = advance_scan_char(input, bytes, i, ctx) else {
            break;
        };
        let _ = on_event(ScanEvent::Char(ch));
        i = next_i;
    }
    true
}

fn collect_secret_spans(input: &str, depth: usize, strip_paths: bool) -> Vec<RedactSpan> {
    let len = input.len();
    let mut spans = Vec::new();
    let mut ctx = ScanContext::new(len);
    run_secret_scan(
        input,
        ScanSlice {
            start: 0,
            end: len,
            depth,
            strip_paths,
        },
        &mut ctx,
        |event| {
            if let ScanEvent::Step {
                start,
                end,
                emitted,
                ..
            } = event
            {
                let orig = &input[start..end];
                if emitted != orig {
                    spans.push(trim_step_span(orig, emitted, start));
                }
            }
            true
        },
    );
    spans
}

fn apply_pass_and_map_spans(
    text: &str,
    orig_starts: &[usize],
    orig_ends: &[usize],
    spans: Vec<RedactSpan>,
    pass_spans: Vec<RedactSpan>,
    rebuild_text: bool,
) -> (String, Vec<usize>, Vec<usize>, Vec<RedactSpan>) {
    if pass_spans.is_empty() {
        return if rebuild_text {
            (text.to_string(), orig_starts.to_vec(), orig_ends.to_vec(), spans)
        } else {
            (String::new(), Vec::new(), Vec::new(), spans)
        };
    }
    let (mut next_text, mut next_starts, mut next_ends) = if rebuild_text {
        (
            String::with_capacity(text.len()),
            Vec::with_capacity(orig_starts.len()),
            Vec::with_capacity(orig_ends.len()),
        )
    } else {
        (String::new(), Vec::new(), Vec::new())
    };
    let mut next_spans = Vec::with_capacity(spans.len() + pass_spans.len());
    let mut span_idx = 0usize;
    let mut cursor = 0usize;

    for ps in pass_spans {
        if ps.start >= ps.end {
            continue;
        }
        let mut orig_start = orig_starts[ps.start];
        let mut orig_end = orig_ends[ps.end - 1];
        while span_idx < spans.len() && spans[span_idx].end <= orig_start {
            next_spans.push(spans[span_idx].clone());
            span_idx += 1;
        }
        while span_idx < spans.len() && spans[span_idx].start < orig_end {
            orig_start = orig_start.min(spans[span_idx].start);
            orig_end = orig_end.max(spans[span_idx].end);
            span_idx += 1;
        }
        if rebuild_text {
            if cursor < ps.start {
                next_text.push_str(&text[cursor..ps.start]);
                next_starts.extend_from_slice(&orig_starts[cursor..ps.start]);
                next_ends.extend_from_slice(&orig_ends[cursor..ps.start]);
            }
            let repl_len = ps.replacement.len();
            next_text.push_str(&ps.replacement);
            next_starts.extend(std::iter::repeat_n(orig_start, repl_len));
            next_ends.extend(std::iter::repeat_n(orig_end, repl_len));
            cursor = ps.end;
        }
        next_spans.push(RedactSpan {
            start: orig_start,
            end: orig_end,
            replacement: ps.replacement,
        });
    }
    while span_idx < spans.len() {
        next_spans.push(spans[span_idx].clone());
        span_idx += 1;
    }
    if rebuild_text && cursor < text.len() {
        next_text.push_str(&text[cursor..]);
        next_starts.extend_from_slice(&orig_starts[cursor..]);
        next_ends.extend_from_slice(&orig_ends[cursor..]);
    }
    (next_text, next_starts, next_ends, next_spans)
}

fn collect_redact_at_depth_spans(parsed: &str, depth: usize, strip_paths: bool) -> Vec<RedactSpan> {
    if parsed.is_empty() {
        return Vec::new();
    }
    let pem_spans = collect_pem_spans(parsed);
    if pem_spans.is_empty() {
        let secret_spans = collect_secret_spans(parsed, depth, strip_paths);
        return if strip_paths {
            merge_spans(secret_spans, collect_windows_path_spans(parsed))
        } else {
            secret_spans
        };
    }
    let n = parsed.len();
    let mut orig_starts = Vec::with_capacity(n);
    let mut orig_ends = Vec::with_capacity(n);
    for (idx, ch) in parsed.char_indices() {
        let ch_len = ch.len_utf8();
        orig_starts.extend(std::iter::repeat_n(idx, ch_len));
        orig_ends.extend(std::iter::repeat_n(idx + ch_len, ch_len));
    }
    let (text, orig_starts, orig_ends, spans) = apply_pass_and_map_spans(
        parsed,
        &orig_starts,
        &orig_ends,
        Vec::new(),
        pem_spans,
        true,
    );
    let secret_spans = collect_secret_spans(&text, depth, strip_paths);
    let combined_spans = if strip_paths {
        merge_spans(secret_spans, collect_windows_path_spans(&text))
    } else {
        secret_spans
    };
    let (_, _, _, final_spans) = apply_pass_and_map_spans(
        "",
        &orig_starts,
        &orig_ends,
        spans,
        combined_spans,
        false,
    );
    final_spans
}

struct JsonOffsetMap {
    start_map: Vec<usize>,
    end_map: Vec<usize>,
}

fn build_json_raw_to_parsed_map(raw_inner: &str, parsed: &str) -> JsonOffsetMap {
    let rb = raw_inner.as_bytes();
    let mut start_map = vec![0usize; rb.len() + 1];
    let mut end_map = vec![0usize; rb.len()];
    let mut parsed_chars = parsed.char_indices();
    let mut r = 0usize;
    while r < rb.len() {
        let Some((p, ch)) = parsed_chars.next() else {
            break;
        };
        let out_len = ch.len_utf8();
        let tok_len = if rb[r] == b'\\' {
            if r + 1 < rb.len() && rb[r + 1] == b'u' {
                if (ch as u32) > 0xFFFF
                    && r + 12 <= rb.len()
                    && rb[r + 6] == b'\\'
                    && rb[r + 7] == b'u'
                {
                    12
                } else {
                    6.min(rb.len() - r)
                }
            } else {
                2.min(rb.len() - r)
            }
        } else {
            raw_inner[r..].chars().next().map_or(1, char::len_utf8)
        };
        let lim = (r + tok_len).min(rb.len());
        for k in r..lim {
            start_map[k] = p;
            end_map[k] = p + out_len;
        }
        r = lim;
    }
    start_map[rb.len()] = parsed.len();
    JsonOffsetMap { start_map, end_map }
}

fn map_raw_end_to_parsed(
    raw_end: usize,
    raw_len: usize,
    parsed_len: usize,
    maps: &JsonOffsetMap,
) -> usize {
    if raw_end == 0 {
        return 0;
    }
    if raw_end >= raw_len {
        return parsed_len;
    }
    if maps.start_map[raw_end] != maps.start_map[raw_end - 1] {
        maps.start_map[raw_end]
    } else {
        maps.end_map[raw_end - 1]
    }
}

struct CrossingStep {
    start: usize,
    end: usize,
    trim_start: usize,
    trim_end: usize,
    replacement: String,
    pop_count: usize,
}

struct NonStrictOuterSpans {
    raw_steps: Vec<RedactSpan>,
    crossing: Option<CrossingStep>,
    sim_ctx: ScanContext,
}

fn simulate_non_strict_outer_spans(
    input: &str,
    bytes: &[u8],
    i: usize,
    cursor: usize,
    ctx: &ScanContext,
) -> Option<NonStrictOuterSpans> {
    let mut sim_ctx = ctx.clone();
    let (_, sim_start) = advance_scan_char(input, bytes, i, &mut sim_ctx)?;
    let mut raw_steps = Vec::new();
    let mut crossing = None;
    run_secret_scan(
        input,
        ScanSlice {
            start: sim_start,
            end: cursor,
            depth: MAX_JSON_STRING_DEPTH,
            strip_paths: false,
        },
        &mut sim_ctx,
        |event| {
            if let ScanEvent::Step {
                start,
                end,
                emitted,
                pop_count,
            } = event
            {
                let orig = &input[start..end];
                if end > cursor {
                    let trimmed = trim_step_span(orig, emitted, start);
                    crossing = Some(CrossingStep {
                        start,
                        end,
                        trim_start: trimmed.start,
                        trim_end: trimmed.end,
                        replacement: trimmed.replacement,
                        pop_count,
                    });
                    return false;
                }
                if emitted != orig {
                    raw_steps.push(trim_step_span(orig, emitted, start - (i + 1)));
                }
            }
            true
        },
    );
    Some(NonStrictOuterSpans {
        raw_steps,
        crossing,
        sim_ctx,
    })
}

fn all_spans_covered_by(inner: &[RedactSpan], cover: &[RedactSpan]) -> bool {
    let mut c = 0usize;
    for s in inner {
        while c < cover.len() && cover[c].end <= s.start {
            c += 1;
        }
        if c >= cover.len() || cover[c].start > s.start || cover[c].end < s.end {
            return false;
        }
    }
    true
}

fn merge_spans(primary: Vec<RedactSpan>, secondary: Vec<RedactSpan>) -> Vec<RedactSpan> {
    let mut combined: Vec<(usize, std::cmp::Reverse<usize>, u8, String)> =
        Vec::with_capacity(primary.len() + secondary.len());
    for s in primary {
        combined.push((s.start, std::cmp::Reverse(s.end), 0, s.replacement));
    }
    for s in secondary {
        combined.push((s.start, std::cmp::Reverse(s.end), 1, s.replacement));
    }
    combined.sort_unstable_by_key(|a| (a.0, a.1, a.2));
    let mut merged: Vec<RedactSpan> = Vec::with_capacity(combined.len());
    for (start, std::cmp::Reverse(end), _, replacement) in combined {
        if let Some(last) = merged.last_mut().filter(|last| start < last.end) {
            if end > last.end {
                last.end = end;
                last.replacement = REDACTED_MARKER.to_string();
            }
        } else {
            merged.push(RedactSpan {
                start,
                end,
                replacement,
            });
        }
    }
    merged
}

fn merge_and_apply_spans(
    parsed: &str,
    json_spans: Vec<RedactSpan>,
    outer_spans: Vec<RedactSpan>,
) -> String {
    let merged = merge_spans(json_spans, outer_spans);
    apply_spans(parsed, &merged)
}

fn is_closing_double_quote_boundary(bytes: &[u8], index: usize) -> bool {
    index >= bytes.len()
        || matches!(
            bytes[index],
            b' ' | b'\t'
                | b'\r'
                | b'\n'
                | b','
                | b'}'
                | b']'
                | b')'
                | b';'
                | b'.'
                | b'!'
                | b'?'
                | b'&'
                | b'|'
                | b'+'
                | b'/'
                | b'\''
                | b'>'
        )
}

fn find_double_quoted_json_span(bytes: &[u8], i: usize) -> Option<(usize, bool)> {
    let mut cursor = i + 1;
    let mut escaped = false;
    let mut needs_json_isolation = false;
    while cursor < bytes.len() {
        let b = bytes[cursor];
        if escaped {
            if matches!(b, b'"' | b'u' | b'n' | b'r' | b'/' | b'f') {
                needs_json_isolation = true;
            }
            escaped = false;
            cursor += 1;
            continue;
        }
        if b == b'\\' {
            escaped = true;
            cursor += 1;
            continue;
        }
        if b.is_ascii_control() {
            needs_json_isolation = true;
        }
        if b == b'"' {
            return Some((cursor, needs_json_isolation));
        }
        cursor += 1;
    }
    None
}

#[derive(Clone, Copy)]
struct JsonSpanCandidate {
    start: usize,
    cursor: usize,
    after_end: usize,
}

fn map_outer_steps_to_parsed_spans(
    raw_inner: &str,
    parsed: &str,
    raw_steps: &[RedactSpan],
    maps: &JsonOffsetMap,
) -> Vec<RedactSpan> {
    if raw_steps.is_empty() {
        return Vec::new();
    }
    let mut outer_spans = Vec::with_capacity(raw_steps.len());
    for rs in raw_steps {
        let p_start = maps.start_map[rs.start];
        let p_end = map_raw_end_to_parsed(rs.end, raw_inner.len(), parsed.len(), maps);
        if p_start >= p_end {
            continue;
        }
        let repl = serde_json::from_str::<String>(&format!("\"{}\"", rs.replacement))
            .unwrap_or_else(|_| REDACTED_MARKER.to_string());
        outer_spans.push(RedactSpan {
            start: p_start,
            end: p_end,
            replacement: repl,
        });
    }
    outer_spans
}

struct NonStrictRedactionResult {
    emitted: String,
    next_idx: usize,
    preserve_ctx: bool,
}

fn outer_enclosing_len_for_dangling_double_quote(quote_stack: &[(u8, usize)]) -> usize {
    quote_stack
        .iter()
        .rposition(|&x| x == (b'"', 0))
        .unwrap_or(quote_stack.len())
}

fn advance_closing_wrappers(bytes: &[u8], start: usize) -> (usize, bool) {
    let mut pos = start;
    let mut saw_closer = false;
    loop {
        let ws_end = skip_inline_ascii_ws(bytes, pos);
        if ws_end < bytes.len() && matches!(bytes[ws_end], b'}' | b']' | b')') {
            saw_closer = true;
            pos = ws_end + 1;
        } else {
            break;
        }
    }
    (pos, saw_closer)
}

fn is_closing_quote_after_ws(bytes: &[u8], quote_end: usize) -> bool {
    bytes
        .get(quote_end)
        .is_none_or(|&b| is_ascii_ws_byte(b) || matches!(b, b',' | b';' | b')' | b']' | b'}'))
}

fn find_multiline_closing_quote_len(
    bytes: &[u8],
    next_idx: usize,
    base_len: usize,
    ctx: &mut ScanContext,
) -> Option<usize> {
    if base_len == 0 {
        return None;
    }
    let enclosing = &ctx.quote_stack[..base_len];
    let match_enclosing_quote = |pos: usize, require_closing_boundary: bool| {
        detect_quote_opener_at(bytes, pos).and_then(|(d, q, qlen)| {
            if require_closing_boundary && !is_closing_quote_after_ws(bytes, pos + qlen) {
                return None;
            }
            enclosing
                .iter()
                .rposition(|&x| x == (q, d))
                .map(|idx| idx + 1)
        })
    };
    let (after_wrappers, saw_closer) = advance_closing_wrappers(bytes, next_idx);
    if saw_closer {
        if let Some(len) = match_enclosing_quote(skip_inline_ascii_ws(bytes, after_wrappers), false)
        {
            return Some(len);
        }
    } else if let Some(len) = match_enclosing_quote(next_idx, false) {
        return Some(len);
    } else {
        let ws_pos = skip_inline_ascii_ws(bytes, next_idx);
        if ws_pos > next_idx {
            if let Some(len) = match_enclosing_quote(ws_pos, true) {
                return Some(len);
            }
        }
    }
    if let Some(cached_close) = ctx
        .multiline_quote_close_pos
        .get(base_len - 1)
        .copied()
        .flatten()
    {
        if next_idx <= cached_close {
            return Some(base_len);
        }
    }
    let mut bracket_seed = ContainerScanState::new();
    let mut has_paren = false;
    for &(ch, qd) in &ctx.container_stack {
        if qd == base_len {
            if ch == b'(' {
                has_paren = true;
            } else {
                bracket_seed.push_opener(ch);
            }
        }
    }
    let close_quote_pos =
        |end: usize| skip_inline_ascii_ws(bytes, advance_closing_wrappers(bytes, end).0);
    let scan_seed = |seed: ContainerScanState, budget: &mut usize| -> Option<(usize, usize)> {
        if seed.is_empty() {
            return None;
        }
        let mut single_state = seed;
        let (end, balanced) = continue_container_scan(
            bytes,
            next_idx,
            enclosing,
            false,
            bytes.len(),
            &mut single_state,
        );
        if balanced {
            let close_pos = close_quote_pos(end);
            if let Some(len) = match_enclosing_quote(close_pos, false) {
                return Some((len, close_pos));
            }
            if !single_state.saw_unclosed_quote {
                return None;
            }
        } else {
            if end >= bytes.len() {
                return None;
            }
            if !matches!(bytes[end], b'\r' | b'\n') && !single_state.saw_unclosed_quote {
                return None;
            }
        }
        if *budget == 0 {
            return None;
        }
        let mut ml_state = seed;
        let limit = next_idx.saturating_add(*budget);
        let (ml_end, ml_balanced) =
            continue_container_scan(bytes, next_idx, enclosing, true, limit, &mut ml_state);
        *budget = budget.saturating_sub(ml_end.saturating_sub(next_idx));
        if ml_balanced {
            let close_pos = close_quote_pos(ml_end);
            match_enclosing_quote(close_pos, false).map(|len| (len, close_pos))
        } else {
            None
        }
    };
    let found = scan_seed(bracket_seed, &mut ctx.multiline_quote_scan_budget).or_else(|| {
        if !has_paren {
            return None;
        }
        let mut all_seed = ContainerScanState::with_parens();
        for &(ch, qd) in &ctx.container_stack {
            if qd == base_len {
                all_seed.push_opener(ch);
            }
        }
        scan_seed(all_seed, &mut ctx.multiline_quote_scan_budget)
    });
    if let Some((keep_len, close_pos)) = found {
        if keep_len > 0 && keep_len <= MAX_QUOTE_STACK_DEPTH {
            ctx.multiline_quote_close_pos[keep_len - 1] = Some(close_pos);
        }
        return Some(keep_len);
    }
    None
}

fn sync_ctx_after_range(
    bytes: &[u8],
    span_from: usize,
    next_idx: usize,
    truncate_len: Option<usize>,
    pop_count: usize,
    ctx: &mut ScanContext,
) {
    if has_line_break_in_range(bytes, span_from, next_idx) {
        let base_len = truncate_len
            .map_or(ctx.quote_stack.len(), |n| n.min(ctx.quote_stack.len()))
            .saturating_sub(pop_count);
        if let Some(len) = find_multiline_closing_quote_len(bytes, next_idx, base_len, ctx) {
            if len < base_len {
                mark_unclosed_quote_slots(
                    &ctx.quote_stack[len..base_len],
                    &mut ctx.unclosed_before_nl_mask,
                );
            }
            ctx.quote_stack.truncate(len);
            prune_container_stack(&mut ctx.container_stack, len);
        } else {
            mark_unclosed_quote_slots(
                &ctx.quote_stack[..base_len],
                &mut ctx.unclosed_before_nl_mask,
            );
            ctx.quote_stack.clear();
            ctx.container_stack.clear();
        }
        clear_quote_close_cache_from(&mut ctx.multiline_quote_close_pos, ctx.quote_stack.len());
        apply_redaction_step(bytes, next_idx, 0, ctx);
    } else {
        if let Some(len) = truncate_len {
            ctx.quote_stack.truncate(len);
            clear_quote_close_cache_from(&mut ctx.multiline_quote_close_pos, ctx.quote_stack.len());
        }
        apply_redaction_step(bytes, next_idx, pop_count, ctx);
    }
}

struct DecodedContainerTail {
    container_start: usize,
    scan_start: usize,
    tail_end: usize,
    balanced: bool,
}

fn find_open_container_in_decoded_spans(
    parsed: &str,
    json_spans: &[RedactSpan],
) -> Option<(usize, ContainerScanState)> {
    let parsed_bytes = parsed.as_bytes();
    let mut checked_until = 0usize;
    for s in json_spans {
        if s.start < checked_until
            || (s.end != parsed.len() && !matches!(parsed_bytes.get(s.end), Some(b'\r' | b'\n')))
            || (s.start > 0 && matches!(parsed_bytes[s.start - 1], b'"' | b'\'' | b'`'))
        {
            continue;
        }
        let mut p = s.start;
        while p < s.end {
            if let Some(step) = step_container_quote_or_bs(parsed_bytes, p, &[], false) {
                match step {
                    ContainerStep::Next { pos: next, .. } => {
                        p = next.max(p + 1);
                        continue;
                    }
                    ContainerStep::Cut(_) => break,
                }
            }
            if matches!(parsed_bytes[p], b'[' | b'{') {
                let mut state = ContainerScanState::new();
                let (init_end, init_balanced) = continue_container_scan(
                    parsed_bytes,
                    p,
                    &[],
                    true,
                    parsed.len(),
                    &mut state,
                );
                checked_until = checked_until.max(init_end);
                if init_end == parsed.len() && !init_balanced {
                    return Some((s.start, state));
                }
                p = init_end.max(p + 1);
                continue;
            }
            p += 1;
        }
    }
    None
}

fn can_close_top_container(state: &ContainerScanState, b: u8) -> bool {
    matches!(b, b']' | b'}')
        && (state.overflow_depth > 0
            || (state.top > 0
                && matches!(
                    (state.stack[state.top - 1], b),
                    (b'[', b']') | (b'{', b'}')
                )))
}

#[derive(Clone, Copy)]
struct DecodedTailOpts {
    require_comma_or_close: bool,
    require_balanced: bool,
}

fn continue_decoded_container_tail(
    input: &str,
    parsed: &str,
    json_spans: &[RedactSpan],
    scan_start: usize,
    opts: DecodedTailOpts,
    ctx: &mut ScanContext,
) -> Option<DecodedContainerTail> {
    let (container_start, mut state) = find_open_container_in_decoded_spans(parsed, json_spans)?;
    let bytes = input.as_bytes();
    if opts.require_comma_or_close {
        let next_pos = skip_json_ws(bytes, scan_start);
        if !bytes
            .get(next_pos)
            .is_some_and(|&b| b == b',' || can_close_top_container(&state, b))
        {
            return None;
        }
    }
    let enclosing_len = outer_enclosing_len_for_dangling_double_quote(&ctx.quote_stack);
    let enclosing = &ctx.quote_stack[..enclosing_len];
    if ctx.multiline_fail_budget > 0 {
        let mut ml_state = state;
        let limit = scan_start.saturating_add(ctx.multiline_fail_budget);
        let (mut ml_end, ml_balanced) =
            continue_container_scan(bytes, scan_start, enclosing, true, limit, &mut ml_state);
        if ml_balanced {
            if ml_end < bytes.len() && !is_unquoted_delimiter(bytes[ml_end]) {
                ml_end = scan_unquoted_token_end(input, bytes, ml_end, enclosing, false);
            }
            return (ml_end > scan_start).then_some(DecodedContainerTail {
                container_start,
                scan_start,
                tail_end: ml_end,
                balanced: true,
            });
        }
        ctx.multiline_fail_budget = ctx
            .multiline_fail_budget
            .saturating_sub(ml_end.saturating_sub(scan_start));
    }
    if opts.require_comma_or_close
        && !bytes
            .get(skip_json_inline_ws(bytes, scan_start))
            .is_some_and(|&b| b == b',' || can_close_top_container(&state, b))
    {
        return None;
    }
    if opts.require_balanced && ctx.single_line_fail_budget == 0 {
        return None;
    }
    let sl_limit = if opts.require_balanced {
        scan_start.saturating_add(ctx.single_line_fail_budget)
    } else {
        bytes.len()
    };
    let (mut end, balanced) =
        continue_container_scan(bytes, scan_start, enclosing, false, sl_limit, &mut state);
    if opts.require_balanced && !balanced {
        ctx.single_line_fail_budget = ctx
            .single_line_fail_budget
            .saturating_sub(end.saturating_sub(scan_start));
        return None;
    }
    if balanced && end < bytes.len() && !is_unquoted_delimiter(bytes[end]) {
        end = scan_unquoted_token_end(input, bytes, end, enclosing, false);
    }
    (end > scan_start).then_some(DecodedContainerTail {
        container_start,
        scan_start,
        tail_end: end,
        balanced,
    })
}

fn build_decoded_container_tail_result(
    input: &str,
    span: JsonSpanCandidate,
    parsed: &str,
    json_spans: &[RedactSpan],
    outer_spans: Vec<RedactSpan>,
    tail: DecodedContainerTail,
    ctx: &mut ScanContext,
) -> Option<NonStrictRedactionResult> {
    let mut expanded_spans = Vec::with_capacity(json_spans.len() + 1);
    expanded_spans.extend_from_slice(json_spans);
    expanded_spans.push(RedactSpan {
        start: tail.container_start,
        end: parsed.len(),
        replacement: REDACTED_MARKER.to_string(),
    });
    let redacted = merge_and_apply_spans(parsed, expanded_spans, outer_spans);
    let encoded = serde_json::to_string(&redacted).ok()?;
    let bytes = input.as_bytes();
    let enclosing_len = outer_enclosing_len_for_dangling_double_quote(&ctx.quote_stack);
    let mut next_idx = tail.tail_end;
    let mut emitted = if tail.scan_start == span.cursor {
        encoded.strip_suffix('"')?.to_string()
    } else {
        let mut s = encoded;
        s.push_str(REDACTED_MARKER);
        s
    };
    if tail.balanced
        && bytes.get(next_idx) == Some(&b'"')
        && is_closing_double_quote_boundary(bytes, next_idx + 1)
    {
        emitted.push('"');
        next_idx += 1;
    }
    sync_ctx_after_range(bytes, tail.scan_start, next_idx, Some(enclosing_len), 0, ctx);
    Some(NonStrictRedactionResult {
        emitted,
        next_idx,
        preserve_ctx: true,
    })
}

fn build_decoded_dangling_bridge_tail(
    input: &str,
    span: JsonSpanCandidate,
    parsed: &str,
    ctx: &mut ScanContext,
    build_redacted: impl FnOnce() -> String,
) -> Option<NonStrictRedactionResult> {
    dangling_secret_bridge_start(parsed.as_bytes())?;
    let bytes = input.as_bytes();
    let enclosing_len = outer_enclosing_len_for_dangling_double_quote(&ctx.quote_stack);
    let enclosing = &ctx.quote_stack[..enclosing_len];
    let container_len = ctx
        .container_stack
        .iter()
        .take_while(|&&(_, d)| d <= enclosing_len)
        .count();
    let container_enclosing = &ctx.container_stack[..container_len];
    let (val_start, val_end, q_next) = parse_quoted_or_escaped_outer_span(
        bytes,
        span.cursor,
        enclosing,
        container_enclosing,
    )?;
    if is_only_ws_or_escaped_ws(&bytes[val_start..val_end]) {
        return None;
    }
    let redacted_parsed = build_redacted();
    let encoded = serde_json::to_string(&redacted_parsed).ok()?;
    let prefix = encoded.strip_suffix('"')?;
    let mut emitted = String::with_capacity(
        prefix.len() + (val_start - span.cursor) + REDACTED_MARKER.len() + (q_next - val_end),
    );
    emitted.push_str(prefix);
    emitted.push_str(&input[span.cursor..val_start]);
    emitted.push_str(preserved_marker_or_redacted(&input[val_start..val_end]));
    emitted.push_str(&input[val_end..q_next]);
    sync_ctx_after_range(bytes, span.cursor, q_next, Some(enclosing_len), 0, ctx);
    Some(NonStrictRedactionResult {
        emitted,
        next_idx: q_next,
        preserve_ctx: true,
    })
}

fn locate_quoted_span_inner(parsed: &str, s: &RedactSpan) -> Option<(usize, usize, Option<usize>)> {
    let bytes = parsed.as_bytes();
    if let Some((_, _, q_len)) = detect_quote_opener_at(bytes, s.start) {
        if s.end >= s.start + 2 * q_len && s.replacement.len() >= 2 * q_len {
            let quote_tok = &parsed[s.start..s.start + q_len];
            if &parsed[s.end - q_len..s.end] == quote_tok
                && s.replacement.starts_with(quote_tok)
                && s.replacement.ends_with(quote_tok)
            {
                return Some((s.start + q_len, s.end - q_len, Some(q_len)));
            }
        }
        return None;
    }
    if s.replacement != REDACTED_MARKER {
        return None;
    }
    let mut scheme_end = s.start;
    while scheme_end < s.end && !matches!(bytes[scheme_end], b' ' | b'\t') {
        scheme_end += 1;
    }
    let raw_scheme = &parsed[s.start..scheme_end];
    let scheme = raw_scheme.strip_suffix(':').unwrap_or(raw_scheme);
    if scheme_end <= s.start
        || scheme_end >= s.end
        || !is_auth_scheme_word(scheme, true)
    {
        return None;
    }
    let quote_pos = skip_horiz_ws(bytes, scheme_end);
    if quote_pos <= scheme_end || quote_pos >= s.end {
        return None;
    }
    let (_, _, q_len) = detect_quote_opener_at(bytes, quote_pos)?;
    if s.end < quote_pos + 2 * q_len
        || parsed[s.end - q_len..s.end] != parsed[quote_pos..quote_pos + q_len]
    {
        return None;
    }
    Some((quote_pos + q_len, s.end - q_len, None))
}

fn trim_crossing_dangling_bridge_span(
    parsed: &str,
    mut s: RedactSpan,
    p_start: usize,
) -> Option<RedactSpan> {
    if !(s.start <= p_start && s.end > p_start) {
        return Some(s);
    }
    let Some((inner_start, inner_end, strip_repl_tail)) = locate_quoted_span_inner(parsed, &s)
    else {
        return Some(s);
    };
    if p_start < inner_start || p_start >= inner_end {
        return Some(s);
    }
    let bytes = parsed.as_bytes();
    let Some(bridge_rel) = dangling_secret_bridge_start(&bytes[inner_start..inner_end]) else {
        return Some(s);
    };
    if inner_start + bridge_rel != p_start {
        return Some(s);
    }
    let bridge_prefix = &bytes[inner_start..p_start];
    if is_only_ws_or_escaped_ws(bridge_prefix) {
        return None;
    }
    let delim_trimmed = trim_trailing_with_escaped_ws(bridge_prefix, |b| {
        matches!(b, b' ' | b'\t' | b',' | b';')
    });
    if delim_trimmed.is_empty() || is_only_ws_or_escaped_ws(delim_trimmed) {
        return None;
    }
    s.end = inner_start + delim_trimmed.len();
    if let Some(q_len) = strip_repl_tail {
        s.replacement.truncate(s.replacement.len() - q_len);
    }
    Some(s)
}

#[derive(Clone, Copy)]
struct NonStrictSpanOpts {
    depth: usize,
    strip_paths: bool,
    try_tail_bridges: bool,
}

fn redact_non_strict_with_spans(
    input: &str,
    span: JsonSpanCandidate,
    parsed: &str,
    json_spans: Vec<RedactSpan>,
    opts: NonStrictSpanOpts,
    ctx: &mut ScanContext,
) -> Option<NonStrictRedactionResult> {
    let NonStrictSpanOpts {
        depth,
        strip_paths,
        try_tail_bridges,
    } = opts;
    if json_spans.is_empty() {
        return try_tail_bridges
            .then(|| {
                build_decoded_dangling_bridge_tail(input, span, parsed, ctx, || {
                    parsed.to_string()
                })
            })
            .flatten();
    }
    let sim =
        simulate_non_strict_outer_spans(input, input.as_bytes(), span.start, span.cursor, ctx)?;
    // Always preserve consumed lookahead budgets and parity caches across retries so scans stay O(n).
    ctx.absorb_lookahead_state(&sim.sim_ctx);
    let raw_inner = &input[span.start + 1..span.cursor];
    let maps = build_json_raw_to_parsed_map(raw_inner, parsed);
    let outer_spans = map_outer_steps_to_parsed_spans(raw_inner, parsed, &sim.raw_steps, &maps);

    let Some(cr) = sim.crossing else {
        if try_tail_bridges {
            if let Some(tail) = continue_decoded_container_tail(
                input,
                parsed,
                &json_spans,
                span.after_end,
                DecodedTailOpts {
                    require_comma_or_close: true,
                    require_balanced: false,
                },
                ctx,
            ) {
                return build_decoded_container_tail_result(
                    input,
                    span,
                    parsed,
                    &json_spans,
                    outer_spans,
                    tail,
                    ctx,
                );
            }
            if let Some(bridge_res) =
                build_decoded_dangling_bridge_tail(input, span, parsed, ctx, || {
                    merge_and_apply_spans(parsed, json_spans.clone(), outer_spans.clone())
                })
            {
                return Some(bridge_res);
            }
        }
        if all_spans_covered_by(&json_spans, &outer_spans) {
            return None;
        }
        let redacted = merge_and_apply_spans(parsed, json_spans, outer_spans);
        let emitted = serde_json::to_string(&redacted)
            .unwrap_or_else(|_| input[span.start..span.after_end].to_string());
        return Some(NonStrictRedactionResult {
            emitted,
            next_idx: span.after_end,
            preserve_ctx: false,
        });
    };

    let cr_rel = cr.start.saturating_sub(span.start + 1).min(raw_inner.len());
    let p_start = maps.start_map[cr_rel];
    let trim_rel = cr
        .trim_start
        .saturating_sub(span.start + 1)
        .min(raw_inner.len());
    let p_trim = maps.start_map[trim_rel];

    let cr_splits_escape = cr_rel > 0
        && cr_rel < raw_inner.len()
        && maps.start_map[cr_rel] == maps.start_map[cr_rel - 1];
    let json_spans: Vec<RedactSpan> = if cr_splits_escape {
        json_spans
    } else {
        json_spans
            .into_iter()
            .filter_map(|s| trim_crossing_dangling_bridge_span(parsed, s, p_start))
            .collect()
    };
    let mut must_merge_crossing = cr_splits_escape
        || json_spans
            .iter()
            .any(|s| s.start <= p_start && s.end > p_start);
    if !must_merge_crossing
        && json_spans
            .iter()
            .any(|s| s.start > p_start && s.start < p_trim)
    {
        let tail_spans = collect_redact_at_depth_spans(&parsed[p_start..], depth + 1, strip_paths);
        must_merge_crossing = json_spans.iter().any(|s| {
            s.start > p_start
                && s.start < p_trim
                && !tail_spans
                    .iter()
                    .any(|ts| p_start + ts.start == s.start && p_start + ts.end == s.end)
        });
    }

    if !must_merge_crossing {
        let prefix_spans: Vec<RedactSpan> = json_spans
            .into_iter()
            .filter(|s| s.end <= p_start)
            .collect();
        let prefix_outer_spans: Vec<RedactSpan> = outer_spans
            .into_iter()
            .filter(|s| s.end <= p_start)
            .collect();
        if all_spans_covered_by(&prefix_spans, &prefix_outer_spans) {
            return None;
        }
        let prefix_redacted =
            merge_and_apply_spans(&parsed[..p_start], prefix_spans, prefix_outer_spans);
        let encoded_prefix = serde_json::to_string(&prefix_redacted).ok()?;
        let emitted = encoded_prefix.strip_suffix('"')?.to_string();
        *ctx = sim.sim_ctx;
        return Some(NonStrictRedactionResult {
            emitted,
            next_idx: cr.start,
            preserve_ctx: true,
        });
    }

    let mut cover_spans = outer_spans;
    if p_trim < parsed.len() {
        cover_spans.push(RedactSpan {
            start: p_trim,
            end: parsed.len(),
            replacement: REDACTED_MARKER.to_string(),
        });
    }
    if all_spans_covered_by(&json_spans, &cover_spans) {
        return None;
    }
    let redacted = merge_and_apply_spans(parsed, json_spans, cover_spans);
    let mut emitted = serde_json::to_string(&redacted)
        .unwrap_or_else(|_| input[span.start..span.after_end].to_string());
    let after_end = span.after_end;
    if cr.trim_start >= after_end {
        emitted.push_str(&input[after_end..cr.trim_start]);
        emitted.push_str(&cr.replacement);
        emitted.push_str(&input[cr.trim_end..cr.end]);
    } else if cr.trim_start == span.cursor {
        if cr.trim_end > after_end {
            let tail_repl = cr.replacement.strip_prefix('"').unwrap_or(&cr.replacement);
            emitted.push_str(tail_repl);
            emitted.push_str(&input[cr.trim_end..cr.end]);
        } else {
            emitted.push_str(&input[after_end..cr.end]);
        }
    } else if cr.trim_end > after_end {
        emitted.push_str(REDACTED_MARKER);
        emitted.push_str(&input[cr.trim_end..cr.end]);
    } else {
        emitted.push_str(&input[after_end..cr.end]);
    }
    *ctx = sim.sim_ctx;
    sync_ctx_after_range(
        input.as_bytes(),
        cr.start,
        cr.end,
        None,
        cr.pop_count,
        ctx,
    );
    Some(NonStrictRedactionResult {
        emitted,
        next_idx: cr.end,
        preserve_ctx: true,
    })
}

fn redact_non_strict_json_string_value(
    input: &str,
    span: JsonSpanCandidate,
    parsed: &str,
    depth: usize,
    strip_paths: bool,
    ctx: &mut ScanContext,
) -> Option<NonStrictRedactionResult> {
    let json_spans = collect_redact_at_depth_spans(parsed, depth + 1, strip_paths);
    redact_non_strict_with_spans(
        input,
        span,
        parsed,
        json_spans,
        NonStrictSpanOpts {
            depth,
            strip_paths,
            try_tail_bridges: true,
        },
        ctx,
    )
}

#[derive(Clone, Copy)]
struct JsonStringStepOpts {
    depth: usize,
    strip_paths: bool,
    emit_unchanged_strict: bool,
}

fn match_decoded_json_sensitive_key(parsed: &str) -> Option<(&str, SensitiveKeyKind)> {
    let bytes = parsed.as_bytes();
    if bytes.is_empty()
        || !parsed.is_ascii()
        || bytes.iter().any(|&b| !is_key_namespace_byte(b))
    {
        return None;
    }
    let mut pos = 0usize;
    while pos < bytes.len() {
        while pos < bytes.len() && is_key_boundary(bytes[pos]) {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let seg_start = pos;
        while pos < bytes.len() && !is_key_boundary(bytes[pos]) {
            pos += 1;
        }
        let seg_end = pos;
        let is_final_or_colon_ns = seg_end == bytes.len()
            || (bytes[seg_end] == b':'
                && bytes.len() - (seg_end + 1) <= MAX_KEY_NAMESPACE_SCAN_LEN);
        if !is_final_or_colon_ns {
            continue;
        }
        let seg = &parsed[seg_start..seg_end];
        let kind = classify_sensitive_key(seg);
        if kind != SensitiveKeyKind::None {
            return Some((seg, kind));
        }
    }
    None
}

fn redact_parsed_json_string_step(
    input: &str,
    span: JsonSpanCandidate,
    parsed: &str,
    opts: JsonStringStepOpts,
    ctx: &mut ScanContext,
    out: &mut String,
) -> Option<RedactionStep> {
    let bytes = input.as_bytes();
    let strict_start =
        !ctx.quote_stack.contains(&(b'"', 0)) && is_strict_json_string_start(bytes, span.start);
    if !strict_start {
        let res = redact_non_strict_json_string_value(
            input,
            span,
            parsed,
            opts.depth,
            opts.strip_paths,
            ctx,
        )?;
        out.push_str(&res.emitted);
        return Some(RedactionStep {
            next_idx: res.next_idx,
            pop_count: 0,
            preserve_ctx: res.preserve_ctx,
        });
    }
    let prev = prev_horiz_non_ws_byte(bytes, span.start);
    let allow_strict_container_tail = prev == Some(b'=')
        || (matches!(prev, None | Some(b'\n' | b'\r'))
            && !matches!(
                prev_all_ws_non_ws_byte(bytes, span.start),
                Some(b'[' | b'{' | b',' | b':')
            ));
    let has_container_opener =
        allow_strict_container_tail && parsed.as_bytes().iter().any(|&b| matches!(b, b'[' | b'{'));
    if has_container_opener {
        let json_spans = collect_redact_at_depth_spans(parsed, opts.depth + 1, opts.strip_paths);
        if json_spans.is_empty() {
            if !opts.emit_unchanged_strict {
                return None;
            }
            out.push_str(&input[span.start..span.after_end]);
        } else {
            if let Some(tail) = continue_decoded_container_tail(
                input,
                parsed,
                &json_spans,
                span.after_end,
                DecodedTailOpts {
                    require_comma_or_close: true,
                    require_balanced: true,
                },
                ctx,
            ) {
                if let Some(res) = build_decoded_container_tail_result(
                    input,
                    span,
                    parsed,
                    &json_spans,
                    Vec::new(),
                    tail,
                    ctx,
                ) {
                    out.push_str(&res.emitted);
                    return Some(RedactionStep {
                        next_idx: res.next_idx,
                        pop_count: 0,
                        preserve_ctx: res.preserve_ctx,
                    });
                }
            }
            let redacted = apply_spans(parsed, &json_spans);
            let encoded = serde_json::to_string(&redacted).ok()?;
            out.push_str(&encoded);
        }
    } else {
        let redacted = redact_at_depth(parsed, opts.depth + 1, opts.strip_paths);
        if redacted == parsed {
            if !opts.emit_unchanged_strict {
                return None;
            }
            out.push_str(&input[span.start..span.after_end]);
        } else {
            let encoded = serde_json::to_string(&redacted).ok()?;
            out.push_str(&encoded);
        }
    }
    Some(RedactionStep {
        next_idx: span.after_end,
        pop_count: 0,
        preserve_ctx: false,
    })
}

fn try_redact_escaped_json_key_before_colon(
    input: &str,
    span: JsonSpanCandidate,
    after_ws: usize,
    opts: JsonStringStepOpts,
    ctx: &mut ScanContext,
    out: &mut String,
) -> Option<RedactionStep> {
    let raw_slice = &input[span.start..span.after_end];
    let parsed = serde_json::from_str::<String>(raw_slice).ok()?;
    if let Some((seg, key_kind)) = match_decoded_json_sensitive_key(&parsed) {
        let bytes = input.as_bytes();
        let is_auth_header = ends_with_ignore_ascii_case(seg, AUTHORIZATION_KEY_SUFFIX);
        let allow_double_tab = ctx.quote_stack.iter().any(|&(_, d)| d > 0);
        let val_pos = resolve_val_pos_after_delim(
            input,
            bytes,
            after_ws,
            allow_double_tab,
            is_auth_header,
        );
        if let Some((next_idx, pop_count)) = try_redact_key_value_body(
            input,
            bytes,
            KvBodyMeta {
                emit_start: span.start,
                val_pos,
                full_key: seg,
                key_kind,
                key_was_quoted: true,
                pop_count: 0,
            },
            ctx,
            out,
        ) {
            return Some(RedactionStep {
                next_idx,
                pop_count,
                preserve_ctx: false,
            });
        }
    }
    redact_parsed_json_string_step(
        input,
        span,
        &parsed,
        JsonStringStepOpts {
            emit_unchanged_strict: false,
            ..opts
        },
        ctx,
        out,
    )
}

fn try_redact_double_quoted_json_string(
    input: &str,
    bytes: &[u8],
    i: usize,
    depth: usize,
    strip_paths: bool,
    ctx: &mut ScanContext,
    out: &mut String,
) -> Option<RedactionStep> {
    if bytes[i] != b'"'
        || depth >= MAX_JSON_STRING_DEPTH
        || ctx.trailing_backslashes % 2 == 1
        || !is_opening_double_quote_at(bytes, i)
        || ctx.no_unescaped_quote_start.is_some_and(|s| i >= s)
    {
        return None;
    }
    let Some((cursor, needs_json_isolation)) = find_double_quoted_json_span(bytes, i) else {
        ctx.no_unescaped_quote_start = Some(i);
        return None;
    };
    let after_end = cursor + 1;
    let span = JsonSpanCandidate {
        start: i,
        cursor,
        after_end,
    };
    let allow_double_tab = ctx.quote_stack.iter().any(|&(_, d)| d > 0);
    let after_ws = skip_kv_delim_ws(bytes, after_end, true, allow_double_tab);
    if bytes.get(after_ws) == Some(&b':') {
        if !needs_json_isolation {
            return None;
        }
        return try_redact_escaped_json_key_before_colon(
            input,
            span,
            after_ws,
            JsonStringStepOpts {
                depth,
                strip_paths,
                emit_unchanged_strict: false,
            },
            ctx,
            out,
        );
    }
    let raw_slice = &input[i..after_end];
    if !is_closing_double_quote_boundary(bytes, after_end) {
        if !needs_json_isolation {
            return None;
        }
        let parsed = serde_json::from_str::<String>(raw_slice).ok()?;
        let json_spans = collect_redact_at_depth_spans(&parsed, depth + 1, strip_paths);
        let res = if let Some(tail) = continue_decoded_container_tail(
            input,
            &parsed,
            &json_spans,
            span.cursor,
            DecodedTailOpts {
                require_comma_or_close: false,
                require_balanced: false,
            },
            ctx,
        ) {
            build_decoded_container_tail_result(
                input,
                span,
                &parsed,
                &json_spans,
                Vec::new(),
                tail,
                ctx,
            )?
        } else if let Some(bridge_res) =
            build_decoded_dangling_bridge_tail(input, span, &parsed, ctx, || {
                apply_spans(&parsed, &json_spans)
            })
        {
            bridge_res
        } else if !json_spans.is_empty() {
            redact_non_strict_with_spans(
                input,
                span,
                &parsed,
                json_spans,
                NonStrictSpanOpts {
                    depth,
                    strip_paths,
                    try_tail_bridges: false,
                },
                ctx,
            )?
        } else {
            return None;
        };
        out.push_str(&res.emitted);
        return Some(RedactionStep {
            next_idx: res.next_idx,
            pop_count: 0,
            preserve_ctx: res.preserve_ctx,
        });
    }
    if raw_slice == "\"\"" {
        out.push_str(raw_slice);
        return Some(RedactionStep {
            next_idx: after_end,
            pop_count: 0,
            preserve_ctx: false,
        });
    }
    if !needs_json_isolation {
        return None;
    }
    let opts = JsonStringStepOpts {
        depth,
        strip_paths,
        emit_unchanged_strict: true,
    };
    if let Ok(parsed) = serde_json::from_str::<String>(raw_slice) {
        return redact_parsed_json_string_step(input, span, &parsed, opts, ctx, out);
    }
    if ctx.quote_stack.contains(&(b'"', 0)) || !is_strict_json_string_start(bytes, i) {
        return None;
    }
    let raw_inner = &input[i + 1..cursor];
    let inner_redacted = redact_at_depth(raw_inner, depth + 1, strip_paths);
    if inner_redacted == raw_inner {
        out.push_str(raw_slice);
    } else {
        out.push('"');
        out.push_str(&inner_redacted);
        out.push('"');
    }
    Some(RedactionStep {
        next_idx: after_end,
        pop_count: 0,
        preserve_ctx: false,
    })
}

fn step_redaction_at(
    input: &str,
    bytes: &[u8],
    i: usize,
    depth: usize,
    strip_paths: bool,
    ctx: &mut ScanContext,
    out: &mut String,
) -> Option<RedactionStep> {
    if let Some(next_idx) = try_redact_aisw_token(input, bytes, i, out) {
        return Some(RedactionStep {
            next_idx,
            pop_count: 0,
            preserve_ctx: false,
        });
    }
    if let Some(next_idx) = try_redact_standalone_auth(input, bytes, i, ctx, out) {
        return Some(RedactionStep {
            next_idx,
            pop_count: 0,
            preserve_ctx: false,
        });
    }
    if let Some(next_idx) = try_redact_uri_credentials(input, bytes, i, out) {
        return Some(RedactionStep {
            next_idx,
            pop_count: 0,
            preserve_ctx: false,
        });
    }
    if let Some((next_idx, pop_count)) = try_redact_key_value(input, bytes, i, ctx, out) {
        return Some(RedactionStep {
            next_idx,
            pop_count,
            preserve_ctx: false,
        });
    }
    if let Some(next_idx) = try_redact_bare_token(bytes, i, out) {
        return Some(RedactionStep {
            next_idx,
            pop_count: 0,
            preserve_ctx: false,
        });
    }
    try_redact_double_quoted_json_string(input, bytes, i, depth, strip_paths, ctx, out)
}

fn scan_and_redact_with_depth(input: &str, depth: usize, strip_paths: bool) -> String {
    let len = input.len();
    let mut out = String::with_capacity(len);
    let mut ctx = ScanContext::new(len);
    run_secret_scan(
        input,
        ScanSlice {
            start: 0,
            end: len,
            depth,
            strip_paths,
        },
        &mut ctx,
        |event| {
            match event {
                ScanEvent::Step { emitted, .. } => out.push_str(emitted),
                ScanEvent::Char(ch) => out.push(ch),
            }
            true
        },
    );
    out
}

fn redact_at_depth(input: &str, depth: usize, strip_paths: bool) -> String {
    let pem_cleaned = redact_pem_blocks(input);
    if !strip_paths {
        return scan_and_redact_with_depth(pem_cleaned.as_ref(), depth, false);
    }
    let path_spans = collect_windows_path_spans(pem_cleaned.as_ref());
    if path_spans.is_empty() {
        return scan_and_redact_with_depth(pem_cleaned.as_ref(), depth, true);
    }
    let secret_spans = collect_secret_spans(pem_cleaned.as_ref(), depth, true);
    merge_and_apply_spans(pem_cleaned.as_ref(), secret_spans, path_spans)
}

/// Linear-time `O(n)` secret redaction covering `aisw_...`, `Bearer ...` / `Basic ...`,
/// `key="..."` / `key=...` (plain, multiline JSON, and nested JSON-escaped), `scheme://:secret@host`, and PEM blocks.
pub fn redact_sensitive_text(input: &str) -> String {
    redact_at_depth(input, 0, false)
}

pub fn redact_and_truncate(text: &str, max_chars: usize) -> String {
    let trimmed = text.trim();
    let normalized: std::borrow::Cow<'_, str> = if trimmed
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
    {
        std::borrow::Cow::Owned(
            trimmed
                .chars()
                .map(|c| {
                    if c.is_control() && !matches!(c, '\n' | '\t') {
                        ' '
                    } else {
                        c
                    }
                })
                .collect(),
        )
    } else {
        std::borrow::Cow::Borrowed(trimmed)
    };
    let clean = redact_sensitive_text(normalized.as_ref());
    let mut out: String = clean.chars().take(max_chars).collect();
    if clean.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

/// Walks back over consecutive escaped whitespace tokens (`\n`, `\r`, `\t`, `\\n`, ...) before `i`.
fn escaped_ws_prefix_start(bytes: &[u8], i: usize) -> Option<usize> {
    let mut cur = i;
    while has_any_escaped_ws_before(bytes, cur) {
        let bs = count_trailing_backslashes(bytes, cur - 1);
        cur = cur - 1 - bs;
    }
    (cur < i).then_some(cur)
}

/// Returns `true` if `j` starts a second Windows path (`\\?\`, `\\.\`, `<Drive>:\`, or UNC `\\host`).
fn starts_adjacent_windows_path(bytes: &[u8], j: usize) -> bool {
    if bytes[j..].starts_with(b"\\\\?\\") || bytes[j..].starts_with(b"\\\\.\\") {
        return true;
    }
    if bytes.len() >= j + 3
        && bytes[j].is_ascii_alphabetic()
        && bytes[j + 1] == b':'
        && matches!(bytes[j + 2], b'\\' | b'/')
    {
        return j == 0 || !bytes[j - 1].is_ascii_alphanumeric() || has_any_escaped_ws_before(bytes, j);
    }
    j > 0
        && bytes[j..].starts_with(b"\\\\")
        && bytes
            .get(j + 2)
            .is_some_and(|&c| !c.is_ascii_whitespace() && c != b'\\')
        && (bytes[j - 1] == b' ' || has_any_escaped_ws_before(bytes, j))
}

/// Keeps apostrophes inside Windows profile/directory names (`O'Connor`, `John's PC`) intact
/// while letting closing single quotes (`'C:\Users\Alice'\nPermission denied`) break cleanly.
fn is_internal_path_apostrophe(
    bytes: &[u8],
    j: usize,
    body_start: usize,
    opened_by_single_quote: bool,
) -> bool {
    if j <= body_start || bytes[j - 1].is_ascii_whitespace() {
        return false;
    }
    let Some(&next) = bytes.get(j + 1) else {
        return false;
    };
    if next.is_ascii_alphanumeric() || next >= 0x80 {
        return true;
    }
    if opened_by_single_quote {
        return false;
    }
    next == b'/' || (next == b'\\' && !matches!(bytes.get(j + 2), Some(b'n' | b'r' | b't')))
}

fn step_windows_path_backslash(
    bytes: &[u8],
    j: usize,
    doubled_bs: bool,
    segment_has_dot: bool,
) -> Result<usize, usize> {
    let k = count_leading_backslashes(bytes, j);
    let next_b = bytes.get(j + k).copied();
    if k % 2 == 1 && next_b == Some(b'"') {
        return Err(j + k - 1);
    }
    // Preserve dot-prefixed folders like `C:\Users\Alice\.codex\new_folder` while breaking on
    // `...\file.json\nPermission denied` when the letter after `\n`/`\r`/`\t` starts an error phrase.
    let next_ident_like = bytes.get(j + 2).is_some_and(|&c| {
        c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-' | b'.')
    });
    let stops_on_escaped_ws = matches!(next_b, Some(b'n' | b'r' | b't'))
        && ((doubled_bs && k % 2 == 1)
            || (!doubled_bs && k == 1 && segment_has_dot && !next_ident_like));
    if stops_on_escaped_ws {
        Err(j + k - 1)
    } else {
        Ok(j + k)
    }
}

fn find_windows_path_end(
    bytes: &[u8],
    body_start: usize,
    opened_by_single_quote: bool,
) -> usize {
    // `match_windows_path_prefix` stops after the first `\` of `C:\`, so JSON-escaped paths
    // (`C:\\Users\\...`) have `bytes[body_start - 1] == '\'` AND `bytes[body_start] == '\'`,
    // distinguishing them from UNC prefixes (`\\server\share`) and single-escaped `C:\Users\...`.
    let doubled_bs = body_start >= 1
        && bytes[body_start - 1] == b'\\'
        && bytes.get(body_start) == Some(&b'\\');
    let mut j = body_start;
    let mut segment_has_dot = false;
    let mut paren_depth = 0usize;
    let mut pending_space_break: Option<usize> = None;

    while j < bytes.len() {
        if let Some(m_len) = preserved_marker_len_at(bytes, j) {
            j += m_len;
            continue;
        }
        if j > body_start && starts_adjacent_windows_path(bytes, j) {
            let stop = escaped_ws_prefix_start(bytes, j)
                .filter(|&esc_start| esc_start >= body_start)
                .unwrap_or_else(|| if bytes[j - 1] == b' ' { j - 1 } else { j });
            return pending_space_break.unwrap_or(stop);
        }
        let b = bytes[j];
        if b.is_ascii_control()
            || matches!(
                b,
                b'"' | b'`'
                    | b';'
                    | b'<'
                    | b'>'
                    | b'|'
                    | b'?'
                    | b'*'
                    | b':'
                    | b'['
                    | b']'
                    | b'{'
                    | b'}'
            )
        {
            break;
        }
        if b == b'\'' {
            if is_internal_path_apostrophe(bytes, j, body_start, opened_by_single_quote) {
                j += 1;
                continue;
            }
            break;
        }
        if b == b'(' {
            if pending_space_break.is_none() && j > body_start && bytes[j - 1] == b' ' {
                pending_space_break = Some(j - 1);
            }
            paren_depth += 1;
            j += 1;
            continue;
        }
        if b == b')' {
            if paren_depth == 0 {
                break;
            }
            paren_depth -= 1;
            j += 1;
            continue;
        }
        if b == b',' && (j + 1 >= bytes.len() || bytes[j + 1].is_ascii_whitespace()) {
            break;
        }
        if bytes[j..].starts_with(b" -> ")
            || bytes[j..].starts_with(b" => ")
            || bytes[j..].starts_with(b" - ")
        {
            break;
        }
        if b == b'/' {
            pending_space_break = None;
            segment_has_dot = false;
            j += 1;
            continue;
        }
        if b == b'\\' {
            match step_windows_path_backslash(bytes, j, doubled_bs, segment_has_dot) {
                Ok(next_j) => {
                    pending_space_break = None;
                    segment_has_dot = false;
                    j = next_j;
                    continue;
                }
                Err(stop_j) => {
                    j = stop_j;
                    break;
                }
            }
        }
        if b == b'.' {
            segment_has_dot = true;
        }
        if b == b' ' && pending_space_break.is_none() {
            let starts_paren = bytes.get(j + 1) == Some(&b'(');
            if starts_paren || segment_has_dot {
                pending_space_break = Some(j);
            }
        }
        j += 1;
    }

    pending_space_break.unwrap_or(j)
}

fn match_windows_path_prefix(bytes: &[u8], i: usize) -> Option<usize> {
    let prev_is_alnum = i > 0
        && bytes[i - 1].is_ascii_alphanumeric()
        && !has_any_escaped_ws_before(bytes, i);
    if bytes[i..].starts_with(b"\\\\?\\") || bytes[i..].starts_with(b"\\\\.\\") {
        let mut cur = i + 4;
        if bytes.len() >= cur + 4
            && bytes[cur..cur + 3].eq_ignore_ascii_case(b"UNC")
            && matches!(bytes[cur + 3], b'\\' | b'/')
        {
            cur += 4;
        } else if bytes.len() >= cur + 3
            && bytes[cur].is_ascii_alphabetic()
            && bytes[cur + 1] == b':'
            && matches!(bytes[cur + 2], b'\\' | b'/')
        {
            cur += 3;
        }
        return Some(cur);
    }
    if bytes[i..].starts_with(b"\\\\")
        && !prev_is_alnum
        && bytes
            .get(i + 2)
            .is_some_and(|&c| !c.is_ascii_whitespace() && c != b'\\')
    {
        return Some(i + 2);
    }
    if !prev_is_alnum
        && bytes.len() >= i + 3
        && bytes[i].is_ascii_alphabetic()
        && bytes[i + 1] == b':'
        && matches!(bytes[i + 2], b'\\' | b'/')
    {
        return Some(i + 3);
    }
    if !prev_is_alnum
        && bytes.len() >= i + 6
        && bytes[i..i + 5].eq_ignore_ascii_case(b"users")
        && matches!(bytes[i + 5], b'\\' | b'/')
    {
        return Some(i + 6);
    }
    None
}

fn collect_windows_path_spans(s: &str) -> Vec<RedactSpan> {
    let bytes = s.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        if let Some(body_start) = match_windows_path_prefix(bytes, i) {
            let opened_by_single_quote = i > 0 && bytes[i - 1] == b'\'';
            let end = find_windows_path_end(bytes, body_start, opened_by_single_quote);
            spans.push(RedactSpan {
                start: i,
                end,
                replacement: REDACTED_MARKER.to_string(),
            });
            i = end;
            continue;
        }
        // Step by UTF-8 character so slicing offsets stay on valid char boundaries.
        let ch_len = s[i..].chars().next().map_or(1, char::len_utf8);
        i += ch_len;
    }
    spans
}

#[cfg(test)]
fn strip_windows_paths(s: &str) -> String {
    let spans = collect_windows_path_spans(s);
    if spans.is_empty() {
        s.to_string()
    } else {
        apply_spans(s, &spans)
    }
}

/// Sanitizes local config/registry error details before placing them in `MSG40`/`MSG41`:
/// removes control chars, strips Windows user/absolute/UNC paths, runs token/header redaction,
/// collapses excess whitespace, and caps output at 160 Unicode scalar chars.
pub fn sanitize_config_error_detail(raw: &str) -> String {
    let replaced_ctrl: String = raw
        .chars()
        .map(|c| {
            if c.is_control() && !matches!(c, '\r' | '\n' | '\t') {
                ' '
            } else {
                c
            }
        })
        .collect();
    let redacted = redact_at_depth(&replaced_ctrl, 0, true);
    let collapsed = redacted
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let trimmed = collapsed
        .trim_matches(|c: char| c.is_whitespace() || matches!(c, ':' | ';' | ',' | '-'))
        .trim();

    if trimmed.is_empty() {
        return "disk I/O error".to_string();
    }

    let char_count = trimmed.chars().count();
    if char_count <= 160 {
        trimmed.to_string()
    } else {
        let mut out: String = trimmed.chars().take(157).collect();
        out.push_str("...");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 10s budget absorbs unoptimized debug builds + parallel test CPU contention while catching O(n^2) regressions.
    const DEBUG_STRESS_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);

    #[test]
    fn redact_sensitive_text_covers_core_patterns_and_auth_headers() {
        let text = concat!(
            "Failed with aisw_AbCdEf123456 and bearer eyJhbGciOi.payload.sig; ",
            "key=\"quotedSecret1\" key='quotedSecret2' ",
            "{\"access_token\":\"tok_123\",\"refresh_token\":\"ref_456\"} ",
            "https://:dsnpass@proxy.local:8080/v1 redis://user:pass99@db.local:6379 ",
            "https://secret_token_only@token.local/v1 redis://bare_pass@cache.local:6379 ",
            "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQE\n-----END PRIVATE KEY-----\n",
            "benign key=model Vietnamese: Lỗi kết nối"
        );
        let redacted = redact_sensitive_text(text);
        for leaked in [
            "AbCdEf123456",
            "eyJhbGciOi",
            "quotedSecret1",
            "quotedSecret2",
            "tok_123",
            "ref_456",
            "dsnpass",
            "pass99",
            "secret_token_only",
            "bare_pass",
            "MIIEvQIBADANBgkqhkiG9w0BAQE",
        ] {
            assert!(!redacted.contains(leaked), "leaked `{leaked}` in `{redacted}`");
        }
        assert!(redacted.contains("aisw_[REDACTED]"));
        assert!(redacted.contains("bearer [REDACTED]"));
        assert!(redacted.contains("key=\"[REDACTED]\""));
        assert!(redacted.contains("key='[REDACTED]'"));
        assert!(redacted.contains("https://:[REDACTED]@proxy.local:8080/v1"));
        assert!(redacted.contains("redis://user:[REDACTED]@db.local:6379"));
        assert!(redacted.contains("https://[REDACTED]@token.local/v1"));
        assert!(redacted.contains("redis://[REDACTED]@cache.local:6379"));
        assert!(redacted.contains("[REDACTED_PEM]"));
        assert!(redacted.contains("benign key=model Vietnamese: Lỗi kết nối"));

        let auth_cases = concat!(
            "Authorization: Bearer eyJsecret.abc.def; ",
            "Authorization: Basic dXNlcjpwYXNz; ",
            "Authorization=Token tok_999; ",
            "{\"x-api-key\": \"sk-secret\", \"api-key\": \"ak-dash\", ",
            "\"accessToken\": \"tok-123\", \"refreshToken\": \"rt-456\", ",
            "\"idToken\": \"id-789\", \"apiKey\": \"ak-camel\"}"
        );
        let auth_redacted = redact_sensitive_text(auth_cases);
        for leaked in [
            "eyJsecret",
            "abc.def",
            "dXNlcjpwYXNz",
            "tok_999",
            "sk-secret",
            "ak-dash",
            "tok-123",
            "rt-456",
            "id-789",
            "ak-camel",
        ] {
            assert!(
                !auth_redacted.contains(leaked),
                "leaked `{leaked}` in `{auth_redacted}`"
            );
        }
        assert!(auth_redacted.contains("Authorization: [REDACTED];"));
        assert!(auth_redacted.contains("Authorization=[REDACTED];"));
        assert!(auth_redacted.contains("\"x-api-key\": \"[REDACTED]\""));
        assert!(auth_redacted.contains("\"api-key\": \"[REDACTED]\""));
        assert!(auth_redacted.contains("\"accessToken\": \"[REDACTED]\""));
        assert!(auth_redacted.contains("\"refreshToken\": \"[REDACTED]\""));
        assert!(auth_redacted.contains("\"idToken\": \"[REDACTED]\""));
        assert!(auth_redacted.contains("\"apiKey\": \"[REDACTED]\""));
    }

    #[test]
    fn redact_sensitive_text_covers_dashed_headers_escaped_json_and_arbitrary_auth_schemes() {
        let cases = concat!(
            "Proxy-Authorization: Basic dXNlcjpwYXNz; ",
            "X-Auth-Token: secret-99; ",
            "X-Access-Token: access-val-1; ",
            "X-Refresh-Token: refresh-val-2; ",
            "X-Client-Secret: client-sec-3; ",
            "access-token=tok-123 ",
            r#"{\"x-api-key\": \"sk-escaped\", \"Authorization\": \"Basic dXNlcjpwYXNz\", \"X-Auth-Token\": \"json-esc-99\"} "#,
            "{\"X-Auth-Token\": \"json-plain-88\"} ",
            "Authorization: DPoP jwt-secret; ",
            "Authorization: ApiKey ak-custom-77; ",
            "token-count=5 key-id=\"keep-me\" secret-type=\"keep-type\""
        );
        let redacted = redact_sensitive_text(cases);
        for leaked in [
            "dXNlcjpwYXNz",
            "secret-99",
            "access-val-1",
            "refresh-val-2",
            "client-sec-3",
            "tok-123",
            "sk-escaped",
            "json-esc-99",
            "json-plain-88",
            "jwt-secret",
            "ak-custom-77",
        ] {
            assert!(
                !redacted.contains(leaked),
                "leaked `{leaked}` in `{redacted}`"
            );
        }
        assert!(redacted.contains("Proxy-Authorization: [REDACTED];"));
        assert!(redacted.contains("X-Auth-Token: [REDACTED];"));
        assert!(redacted.contains("X-Access-Token: [REDACTED];"));
        assert!(redacted.contains("X-Refresh-Token: [REDACTED];"));
        assert!(redacted.contains("X-Client-Secret: [REDACTED];"));
        assert!(redacted.contains("access-token=[REDACTED]"));
        assert!(redacted.contains(r#"{\"x-api-key\": \"[REDACTED]\", \"Authorization\": \"[REDACTED]\", \"X-Auth-Token\": \"[REDACTED]\"}"#));
        assert!(redacted.contains("{\"X-Auth-Token\": \"[REDACTED]\"}"));
        assert!(redacted.contains("Authorization: [REDACTED];"));
        assert!(redacted.contains("token-count=5 key-id=\"keep-me\" secret-type=\"keep-type\""));
    }

    #[test]
    fn redact_sensitive_text_full_key_scanner_schemes_escaped_quotes_and_no_false_positives() {
        let secret_cases = [
            ("X-Auth-Token: Bearer eyJ.tok.123", "X-Auth-Token: [REDACTED]", &["eyJ.tok.123", "Bearer"][..]),
            ("X-Access-Token: Bearer tok-2", "X-Access-Token: [REDACTED]", &["tok-2", "Bearer"][..]),
            ("access-token=Bearer tok-3", "access-token=[REDACTED]", &["tok-3", "Bearer"][..]),
            ("token: Bearer tok-4", "token: [REDACTED]", &["tok-4", "Bearer"][..]),
            ("Proxy-Authorization: Basic dXNlcjpwYXNz", "Proxy-Authorization: [REDACTED]", &["dXNlcjpwYXNz", "Basic"][..]),
            ("X-Auth-Key: sec-1", "X-Auth-Key: [REDACTED]", &["sec-1"][..]),
            ("X-Secret-Key: sec-2", "X-Secret-Key: [REDACTED]", &["sec-2"][..]),
            ("secret-key=sec-3", "secret-key=[REDACTED]", &["sec-3"][..]),
            ("auth_token=tok-5", "auth_token=[REDACTED]", &["tok-5"][..]),
            ("api_secret=sec-4", "api_secret=[REDACTED]", &["sec-4"][..]),
            (r#"{\"x-api-key\": \"sk-esc\"}"#, r#"{\"x-api-key\": \"[REDACTED]\"}"#, &["sk-esc"][..]),
            (r#"{\"Authorization\": \"Basic dXNlcjpwYXNz\"}"#, r#"{\"Authorization\": \"[REDACTED]\"}"#, &["dXNlcjpwYXNz", "Basic"][..]),
            (r#"\"{\"err\": \"Bearer tok-esc\"}\""#, r#"\"{\"err\": \"Bearer [REDACTED]\"}\""#, &["tok-esc"][..]),
            (r#"\"api_key\": \"abc\\\\\""#, r#"\"api_key\": \"[REDACTED]\""#, &["abc"][..]),
            (r#"{"err": "{\"api_key\": \"abc\\"}"}"#, r#"{"err": "{\"api_key\": \"[REDACTED]"}"}"#, &["abc"][..]),
            ("private_key=\"-----BEGIN PRIVATE KEY-----\nMIIEsecret\n-----END PRIVATE KEY-----\", ok=1", "private_key=\"[REDACTED_PEM]\", ok=1", &["MIIEsecret"][..]),
            ("private_key=-----BEGIN PRIVATE KEY-----\nMIIEsecret\n-----END PRIVATE KEY-----", "private_key=[REDACTED_PEM]", &["MIIEsecret"][..]),
            ("key=\"-----BEGIN RSA PRIVATE KEY-----\nMIIEsecret\n-----END RSA PRIVATE KEY-----\"", "key=\"[REDACTED_PEM]\"", &["MIIEsecret"][..]),
            ("{\"private_key\": \"-----BEGIN PRIVATE KEY-----\nMIIEsecret\n-----END PRIVATE KEY-----\", \"ok\": true}", "{\"private_key\": \"[REDACTED_PEM]\", \"ok\": true}", &["MIIEsecret"][..]),
            ("private_key=\"-----BEGIN PRIVATE KEY-----\nMIIEsecret", "private_key=\"[REDACTED_PEM]", &["MIIEsecret"][..]),
            ("private_key=\" -----BEGIN PRIVATE KEY-----\nMIIEsecret\n-----END PRIVATE KEY-----\"", "private_key=\"[REDACTED_PEM]\"", &["MIIEsecret"][..]),
            ("private_key=`-----BEGIN PRIVATE KEY-----\nMIIEsecret\n-----END PRIVATE KEY-----`", "private_key=`[REDACTED_PEM]`", &["MIIEsecret"][..]),
            ("key=`tok-bt`", "key=`[REDACTED]`", &["tok-bt"][..]),
            ("Authorization: `Bearer eyJ.bt.123`", "Authorization: `[REDACTED]`", &["eyJ.bt.123", "Bearer"][..]),
            ("Proxy_Authorization=`Basic YmFzaWM=`", "Proxy_Authorization=`[REDACTED]`", &["YmFzaWM", "Basic"][..]),
            ("`api_key`: \"sk-md-secret\"", "`api_key`: \"[REDACTED]\"", &["sk-md-secret"][..]),
            ("`Authorization`: \"Basic dXNlcjpwYXNz\"", "`Authorization`: \"[REDACTED]\"", &["dXNlcjpwYXNz", "Basic"][..]),
            ("Authorization: Api-Key key-dash-1", "Authorization: [REDACTED]", &["key-dash-1", "Api-Key"][..]),
            ("Authorization: OAuth2 oa2-tok", "Authorization: [REDACTED]", &["oa2-tok", "OAuth2"][..]),
            ("Authorization: AWS4-HMAC-SHA256 sig-v4", "Authorization: [REDACTED]", &["sig-v4", "AWS4-HMAC-SHA256"][..]),
            (r#"{\"private_key\": \"-----BEGIN PRIVATE KEY-----\nMIIEsecret\n-----END PRIVATE KEY-----\", \"ok\": true}"#, r#"{\"private_key\": \"[REDACTED_PEM]\", \"ok\": true}"#, &["MIIEsecret"][..]),
            ("Authorization: Bearer -----BEGIN PRIVATE KEY-----\nMIIEsecret\n-----END PRIVATE KEY-----", "Authorization: [REDACTED]", &["MIIEsecret", "Bearer"][..]),
            ("Bearer \"eyJ.quoted.tok\"", "Bearer \"[REDACTED]\"", &["eyJ.quoted.tok"][..]),
            ("Bearer 'eyJ.single.tok'", "Bearer '[REDACTED]'", &["eyJ.single.tok"][..]),
            ("Bearer `eyJ.bt.tok`", "Bearer `[REDACTED]`", &["eyJ.bt.tok"][..]),
            (r#"\"Bearer \"eyJ.esc.tok\"\""#, r#"\"Bearer \"[REDACTED]\"\""#, &["eyJ.esc.tok"][..]),
            ("Bearer -----BEGIN PRIVATE KEY-----\nMIIEsecret\n-----END PRIVATE KEY-----", "Bearer [REDACTED_PEM]", &["MIIEsecret"][..]),
            ("-----BEGIN X-----body-----END -----BEGIN PRIVATE KEY-----\nMIIEsecret\n-----END PRIVATE KEY-----", "[REDACTED_PEM][REDACTED_PEM]", &["MIIEsecret"][..]),
            ("-----BEGIN X-----body-----END X-----BEGIN PRIVATE KEY-----\nMIIEsecret\n-----END PRIVATE KEY-----", "[REDACTED_PEM][REDACTED_PEM]", &["MIIEsecret"][..]),
            ("-----BEGIN X-----body-----END X------BEGIN PRIVATE KEY-----\nMIIEsecret\n-----END PRIVATE KEY-----", "[REDACTED_PEM][REDACTED_PEM]", &["MIIEsecret"][..]),
            ("-----BEGIN X-----body-----END X----------BEGIN PRIVATE KEY-----\nMIIEsecret\n-----END PRIVATE KEY-----", "[REDACTED_PEM][REDACTED_PEM]", &["MIIEsecret"][..]),
            ("Proxy_Authorization: CustomScheme secret-xyz", "Proxy_Authorization: [REDACTED]", &["secret-xyz", "CustomScheme"][..]),
        ];
        for (input, expected, forbidden) in secret_cases {
            let out = redact_sensitive_text(input);
            assert_eq!(out, expected, "mismatch for input `{input}`");
            for secret in forbidden {
                assert!(!out.contains(secret), "leaked `{secret}` in `{out}`");
            }
        }

        let safe_cases = [
            "max-token=100",
            "max_token=100",
            "token-count=5",
            "token_count=5",
            "public-key=\"ssh-ed25519 AAAA\"",
            "public_key=\"ssh-ed25519 AAAA\"",
            "cache-key=\"id\"",
            "cache_key=\"id\"",
            "prompt_cache_key=\"pck-1\"",
            "idempotency-key=\"idem-1\"",
            "idempotency_key=\"idem-2\"",
            "key-id=\"keep-me\"",
            "key_id=\"keep-me\"",
            "secret-type=\"keep-type\"",
            "secret_type=\"keep-type\"",
            "non-secret=false",
            "non_secret=false",
            "token=[REDACTED_KEY]",
        ];
        for safe in safe_cases {
            assert_eq!(
                redact_sensitive_text(safe),
                safe,
                "false positive redaction on `{safe}`"
            );
        }

        let multi_scheme = format!("{}https://:dsnpass@host/v1", "a://".repeat(25_000));
        let start = std::time::Instant::now();
        let multi_redacted = redact_sensitive_text(&multi_scheme);
        assert!(start.elapsed() < DEBUG_STRESS_BUDGET);
        assert!(!multi_redacted.contains("dsnpass"));
        assert!(multi_redacted.ends_with("https://:[REDACTED]@host/v1"));

        let multi_pem = "-----BEGIN A----------END A-----".repeat(15_000);
        let start = std::time::Instant::now();
        let pem_redacted = redact_sensitive_text(&multi_pem);
        assert!(start.elapsed() < DEBUG_STRESS_BUDGET);
        assert_eq!(pem_redacted, "[REDACTED_PEM]".repeat(15_000));

        for sep in ["a.", "a/", "key:"] {
            let repeated = format!("{}token=sk-tail", sep.repeat(30_000));
            let start = std::time::Instant::now();
            let red = redact_sensitive_text(&repeated);
            assert!(
                start.elapsed() < DEBUG_STRESS_BUDGET,
                "non-linear runtime on repeated `{sep}`"
            );
            assert!(!red.contains("sk-tail"));
            assert!(red.ends_with("token=[REDACTED]"));
        }

        let repeated_next_line = format!(
            r#"{{"error":"{{\"msg\":\"token=abc\\n{}Bearer sk-tail\"}}"}}"#,
            "a.".repeat(30_000)
        );
        let start = std::time::Instant::now();
        let next_line_redacted = redact_sensitive_text(&repeated_next_line);
        assert!(start.elapsed() < DEBUG_STRESS_BUDGET);
        assert!(!next_line_redacted.contains("sk-tail"));
        assert!(next_line_redacted.contains("Bearer [REDACTED]"));

        let repeated_backslashes = format!(
            r#"{{"error":"api_key={{{}}}","access_token":"eyJ.tail"}}"#,
            "\\".repeat(40_000)
        );
        let start = std::time::Instant::now();
        let bs_redacted = redact_sensitive_text(&repeated_backslashes);
        assert!(start.elapsed() < DEBUG_STRESS_BUDGET);
        assert!(!bs_redacted.contains("eyJ.tail"));
        assert!(bs_redacted.ends_with(r#""access_token":"[REDACTED]"}"#));

        let repeated_escaped_tabs = format!("Bearer {}", "\\\\t".repeat(30_000));
        let start = std::time::Instant::now();
        let tab_redacted = redact_sensitive_text(&repeated_escaped_tabs);
        assert!(start.elapsed() < DEBUG_STRESS_BUDGET);
        assert_eq!(tab_redacted, repeated_escaped_tabs);

        let repeated_escaped_tabs_with_tok = format!("Bearer {}sk-secret", "\\\\t".repeat(30_000));
        let start = std::time::Instant::now();
        let tab_tok_redacted = redact_sensitive_text(&repeated_escaped_tabs_with_tok);
        assert!(start.elapsed() < DEBUG_STRESS_BUDGET);
        assert_eq!(
            tab_tok_redacted,
            format!("Bearer {}[REDACTED]", "\\\\t".repeat(30_000))
        );

        let repeated_prefixed_tabs = format!("Bearer a{}", "\\\\t".repeat(30_000));
        let start = std::time::Instant::now();
        let pref_tab_redacted = redact_sensitive_text(&repeated_prefixed_tabs);
        assert!(start.elapsed() < DEBUG_STRESS_BUDGET);
        assert_eq!(pref_tab_redacted, "Bearer [REDACTED]");

        let repeated_kv_tabs = format!("token={}", "1\\\\t".repeat(30_000));
        let start = std::time::Instant::now();
        let kv_tab_redacted = redact_sensitive_text(&repeated_kv_tabs);
        assert!(start.elapsed() < DEBUG_STRESS_BUDGET);
        assert_eq!(kv_tab_redacted, "token=[REDACTED]");
    }

    #[test]
    fn redact_sensitive_text_covers_camelcase_quotestack_nested_json_and_escape_boundaries() {
        let secret_cases = [
            ("customApiKey=sk-1", "customApiKey=[REDACTED]", &["sk-1"][..]),
            ("JWTToken: tok-2", "JWTToken: [REDACTED]", &["tok-2"][..]),
            (r#"DBPassword="pw-3""#, r#"DBPassword="[REDACTED]""#, &["pw-3"][..]),
            ("oauthRefreshToken=rt-4", "oauthRefreshToken=[REDACTED]", &["rt-4"][..]),
            ("passwd=pw-5", "passwd=[REDACTED]", &["pw-5"][..]),
            ("db_passwd=pw-6", "db_passwd=[REDACTED]", &["pw-6"][..]),
            ("dbPasswd=pw-7", "dbPasswd=[REDACTED]", &["pw-7"][..]),
            (
                "customAuthorization: Custom tok-8",
                "customAuthorization: [REDACTED]",
                &["tok-8", "Custom"][..],
            ),
            ("Basic dXNlcjpwYXNz", "Basic [REDACTED]", &["dXNlcjpwYXNz"][..]),
            (r#"basic "dXNlcjpwYXNz""#, r#"basic "[REDACTED]""#, &["dXNlcjpwYXNz"][..]),
            ("Basic 'c2VjcmV0'", "Basic '[REDACTED]'", &["c2VjcmV0"][..]),
            (
                "-----begin private key-----\nMIIEsecret\n-----end private key-----",
                "[REDACTED_PEM]",
                &["MIIEsecret"][..],
            ),
            (
                "-----Begin RSA Private Key-----\nMIIEsecret\n-----End RSA Private Key-----",
                "[REDACTED_PEM]",
                &["MIIEsecret"][..],
            ),
            (
                "x-api-key: Api-Key sk-1 access_token=OAuth2 ya29-2 Authorization: OAuth2.0 ya29-3 Authorization: Custom+Scheme sec-4 customAuthorization: Custom+Scheme sec-5",
                "x-api-key: [REDACTED] access_token=[REDACTED] Authorization: [REDACTED] Authorization: [REDACTED] customAuthorization: [REDACTED]",
                &["sk-1", "ya29-2", "ya29-3", "sec-4", "sec-5"][..],
            ),
            (
                "customAPIKey=sk-1 openaiAPIKey=sk-2 my_SecretKey=sk-3 my-AuthKey=sk-4 secretAccessKey=sk-5 aws_secret_access_key=sk-6",
                "customAPIKey=[REDACTED] openaiAPIKey=[REDACTED] my_SecretKey=[REDACTED] my-AuthKey=[REDACTED] secretAccessKey=[REDACTED] aws_secret_access_key=[REDACTED]",
                &["sk-1", "sk-2", "sk-3", "sk-4", "sk-5", "sk-6"][..],
            ),
            (
                r#"{"error":"line1\nBearer sk-secret\naisw_Secret123\ntoken=tok-123\nauthorization: Custom+Scheme tok-2"}"#,
                r#"{"error":"line1\nBearer [REDACTED]\naisw_[REDACTED]\ntoken=[REDACTED]\nauthorization: [REDACTED]"}"#,
                &["sk-secret", "aisw_Secret123", "tok-123", "tok-2"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"rejected Basic dXNlcjpwYXNz\"}"}"#,
                r#"{"error":"{\"msg\":\"rejected Basic [REDACTED]\"}"}"#,
                &["dXNlcjpwYXNz"][..],
            ),
            (
                r#"{"error":"Bearer abc\\"}"#,
                r#"{"error":"Bearer [REDACTED]"}"#,
                &["abc"][..],
            ),
            (
                r#"{"error":"token=abc\\"}"#,
                r#"{"error":"token=[REDACTED]"}"#,
                &["abc"][..],
            ),
            (
                r#"{"error":"token=abc\\ndef"}"#,
                r#"{"error":"token=[REDACTED]"}"#,
                &["abc", "ndef"][..],
            ),
            (
                r#"{"error":"token=abc\\nBearer sk-secret"}"#,
                r#"{"error":"token=[REDACTED]\\nBearer [REDACTED]"}"#,
                &["abc", "sk-secret"][..],
            ),
            (
                r#"{"error":"Bearer tok1\\ntoken=sk-2"}"#,
                r#"{"error":"Bearer [REDACTED]\\ntoken=[REDACTED]"}"#,
                &["tok1", "sk-2"][..],
            ),
            (
                r#"{"error":"Bearer\tsk-secret-123"}"#,
                r#"{"error":"Bearer\t[REDACTED]"}"#,
                &["sk-secret-123"][..],
            ),
            (
                r#"{"error":"token=\tsk-secret-123"}"#,
                r#"{"error":"token=\t[REDACTED]"}"#,
                &["sk-secret-123"][..],
            ),
            (
                r#"{"error":"Authorization:\tsk-secret-123"}"#,
                r#"{"error":"Authorization:\t[REDACTED]"}"#,
                &["sk-secret-123"][..],
            ),
            (
                r#"{"error":"Authorization: Bearer\tsk-secret-123"}"#,
                r#"{"error":"Authorization: [REDACTED]"}"#,
                &["sk-secret-123", "Bearer"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"Bearer \\\"sk-secret\\\"\"}"}"#,
                r#"{"error":"{\"msg\":\"Bearer \\\"[REDACTED]\\\"\"}"}"#,
                &["sk-secret"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"token=\\\"sk-secret\\\"\"}"}"#,
                r#"{"error":"{\"msg\":\"token=\\\"[REDACTED]\\\"\"}"}"#,
                &["sk-secret"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"Authorization: Bearer \\\"sk-secret\\\"\"}"}"#,
                r#"{"error":"{\"msg\":\"Authorization: [REDACTED]\"}"}"#,
                &["sk-secret", "Bearer"][..],
            ),
            (
                r#"{"error": "Authorization: Bearer ", "access_token": "eyJ.abc.123"}"#,
                r#"{"error": "Authorization: [REDACTED] ", "access_token": "[REDACTED]"}"#,
                &["eyJ.abc.123"][..],
            ),
            (
                r#"{"error": "Authorization: invalid ", "api_key": "sk-abc"}"#,
                r#"{"error": "Authorization: [REDACTED] ", "api_key": "[REDACTED]"}"#,
                &["sk-abc"][..],
            ),
            (
                r#"{"error": "Bearer ", "access_token": "eyJ.abc.123"}"#,
                r#"{"error": "Bearer ", "access_token": "[REDACTED]"}"#,
                &["eyJ.abc.123"][..],
            ),
            (
                r#"{"error": "{\"msg\":\"Authorization: Bearer \"}", "access_token": "eyJ.abc.123"}"#,
                r#"{"error": "{\"msg\":\"Authorization: [REDACTED] \"}", "access_token": "[REDACTED]"}"#,
                &["eyJ.abc.123"][..],
            ),
            (
                r#"{"error":"token=abc\\nAuthorization: Bearer sk-secret"}"#,
                r#"{"error":"token=[REDACTED]\\nAuthorization: [REDACTED]"}"#,
                &["abc", "sk-secret"][..],
            ),
            (
                r#"{"headers.x-api-key": "sk-dot", "oauth.access_token": "tok-dot", "headers/authorization": "Bearer dot-1"}"#,
                r#"{"headers.x-api-key": "[REDACTED]", "oauth.access_token": "[REDACTED]", "headers/authorization": "[REDACTED]"}"#,
                &["sk-dot", "tok-dot", "dot-1"][..],
            ),
            (
                r#"{\"auth.refresh_token\":\"rt-dot\"}"#,
                r#"{\"auth.refresh_token\":\"[REDACTED]\"}"#,
                &["rt-dot"][..],
            ),
            (
                "access_key=ak-1 access-key=ak-2 accessKey=ak-3 ACCESS_KEY=ak-4 accesskey=ak-5",
                "access_key=[REDACTED] access-key=[REDACTED] accessKey=[REDACTED] ACCESS_KEY=[REDACTED] accesskey=[REDACTED]",
                &["ak-1", "ak-2", "ak-3", "ak-4", "ak-5"][..],
            ),
            (
                r#"{"error": "missing token=", "access_token": "eyJ.abc.123"}"#,
                r#"{"error": "missing token=", "access_token": "[REDACTED]"}"#,
                &["eyJ.abc.123"][..],
            ),
            (
                r#"{"error": "missing Authorization: ", "api_key": "sk-abc"}"#,
                r#"{"error": "missing Authorization: ", "api_key": "[REDACTED]"}"#,
                &["sk-abc"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"{\\\"api_key\\\":\\\"sk-secret\\\"}\"}"}"#,
                r#"{"error":"{\"msg\":\"{\\\"api_key\\\":\\\"[REDACTED]\\\"}\"}"}"#,
                &["sk-secret"][..],
            ),
            (
                r#"{"api_key": "", "secret": "xyz"}"#,
                r#"{"api_key": "[REDACTED]", "secret": "[REDACTED]"}"#,
                &["xyz"][..],
            ),
            // Delimiter-prefixed quoted secrets
            (r#"{"api_key": ";sk-secret"}"#, r#"{"api_key": "[REDACTED]"}"#, &["sk-secret"][..]),
            (r#"{"api_key": ",sk-secret"}"#, r#"{"api_key": "[REDACTED]"}"#, &["sk-secret"][..]),
            (r#"{"password": "}s3cret"}"#, r#"{"password": "[REDACTED]"}"#, &["s3cret"][..]),
            (r#"{"api_key": "\nsk-secret"}"#, r#"{"api_key": "[REDACTED]"}"#, &["sk-secret"][..]),
            (r#"Bearer ";sk-secret""#, r#"Bearer "[REDACTED]""#, &["sk-secret"][..]),
            (r#"Authorization: Bearer ";sk-secret""#, "Authorization: [REDACTED]", &["sk-secret", "Bearer"][..]),
            // Space-separated logfmt and dangling-quote boundary cases
            (
                r#"msg="missing token=" access_token="eyJ.secret""#,
                r#"msg="missing token=" access_token="[REDACTED]""#,
                &["eyJ.secret"][..],
            ),
            (
                r#"msg="Bearer " access_token="eyJ.secret""#,
                r#"msg="Bearer " access_token="[REDACTED]""#,
                &["eyJ.secret"][..],
            ),
            (
                r#"{"error": "missing token='", "access_token": "eyJ.secret"}"#,
                r#"{"error": "missing token='", "access_token": "[REDACTED]"}"#,
                &["eyJ.secret"][..],
            ),
            (
                r#"{"error": "missing token='sk-123", "access_token": "eyJ.secret"}"#,
                r#"{"error": "missing token='[REDACTED]", "access_token": "[REDACTED]"}"#,
                &["sk-123", "eyJ.secret"][..],
            ),
            (
                r#"{"error": "{\"msg\":\"Authorization: Bearer \", \"access_token\": \"eyJ.secret\"}"}"#,
                r#"{"error": "{\"msg\":\"Authorization: [REDACTED] \", \"access_token\": \"[REDACTED]\"}"}"#,
                &["eyJ.secret"][..],
            ),
            // 1-level JSON containing inner 2-level escaped quotes (k % 4 == 3)
            (
                r#"{"error":"{\"api_key\": \"\\\"sk-123\\\"\"}"}"#,
                r#"{"error":"{\"api_key\": \"[REDACTED]\"}"}"#,
                &["sk-123"][..],
            ),
            (
                r#"{"error":"{\"Authorization\": \"Bearer \\\"sk-123\\\"\"}"}"#,
                r#"{"error":"{\"Authorization\": \"[REDACTED]\"}"}"#,
                &["sk-123", "Bearer"][..],
            ),
            // 2-level nested JSON escaped newlines and standalone tabs
            (
                r#"{"error":"{\"msg\":\"line1\\napi_key=sk-secret\\ntoken=sk-2\\naisw_secret123\\nBearer\\tsk-3\\nBasic\\tdXNlcjpwYXNz\"}"}"#,
                r#"{"error":"{\"msg\":\"line1\\napi_key=[REDACTED]\\ntoken=[REDACTED]\\naisw_[REDACTED]\\nBearer\\t[REDACTED]\\nBasic\\t[REDACTED]\"}"}"#,
                &["sk-secret", "sk-2", "aisw_secret123", "sk-3", "dXNlcjpwYXNz"][..],
            ),
            (
                r#"{"error": "don't expose access_token='sk-apos'"}"#,
                r#"{"error": "don't expose access_token='[REDACTED]'"}"#,
                &["sk-apos"][..],
            ),
            // Escaped-quote parity, tab delimiters, JSON containers, and quote-stack edge cases
            (
                r#"{"error":"{\"msg\":\"missing token=\\\"\",\"access_token\":\"eyJ.sec\"}"}"#,
                r#"{"error":"{\"msg\":\"missing token=\\\"\",\"access_token\":\"[REDACTED]\"}"}"#,
                &["eyJ.sec"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"token=abc\\\"\",\"access_token\":\"eyJ.sec\"}"}"#,
                r#"{"error":"{\"msg\":\"token=[REDACTED]\\\"\",\"access_token\":\"[REDACTED]\"}"}"#,
                &["abc", "eyJ.sec"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"missing Bearer \\\"\",\"access_token\":\"eyJ.sec\"}"}"#,
                r#"{"error":"{\"msg\":\"missing Bearer \\\"\",\"access_token\":\"[REDACTED]\"}"}"#,
                &["eyJ.sec"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"token=abc\\n\\\"api_key\\\":\\\"sk-secret\\\"\"}"}"#,
                r#"{"error":"{\"msg\":\"token=[REDACTED]\\n\\\"api_key\\\":\\\"[REDACTED]\\\"\"}"}"#,
                &["abc", "sk-secret"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"Bearer sk-1\\n{\\\"api_key\\\":\\\"sk-2\\\"}\"}"}"#,
                r#"{"error":"{\"msg\":\"Bearer [REDACTED]\\n{\\\"api_key\\\":\\\"[REDACTED]\\\"}\"}"}"#,
                &["sk-1", "sk-2"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"api_key:\\t\\\"sk-secret\\\"\"}"}"#,
                r#"{"error":"{\"msg\":\"api_key:\\t\\\"[REDACTED]\\\"\"}"}"#,
                &["sk-secret"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"Authorization:\\tApiKey sk-secret\"}"}"#,
                r#"{"error":"{\"msg\":\"Authorization:\\t[REDACTED]\"}"}"#,
                &["sk-secret", "ApiKey"][..],
            ),
            (
                r#"{"error": "bad 'quote; password=\"abc'secret\""}"#,
                r#"{"error": "bad 'quote; password=\"[REDACTED]\""}"#,
                &["abc", "secret"][..],
            ),
            (
                r#"err: 'unclosed; password="abc'secret""#,
                r#"err: 'unclosed; password="[REDACTED]""#,
                &["abc", "secret"][..],
            ),
            (
                r#"{"headers":{"x-api-key":["sk-live-secret"]}}"#,
                r#"{"headers":{"x-api-key":[REDACTED]}}"#,
                &["sk-live-secret"][..],
            ),
            (
                r#"{"api_key":{"value":"sk-live-secret"}}"#,
                r#"{"api_key":[REDACTED]}"#,
                &["sk-live-secret"][..],
            ),
            (
                r#"{"error": "Unexpected '\"' in {\"api_key\":\"sk-live-123\"}"}"#,
                r#"{"error": "Unexpected '\"' in {\"api_key\":\"[REDACTED]\"}"}"#,
                &["sk-live-123"][..],
            ),
            (
                r#"unexpected " near "api_key": "sk-live-123""#,
                r#"unexpected " near "api_key": "[REDACTED]""#,
                &["sk-live-123"][..],
            ),
            (
                r#"Unexpected \" token=\"sk secret\""#,
                r#"Unexpected \" token=\"[REDACTED]\""#,
                &["sk secret"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"api_key:[\\\"sk-trunc\"}","access_token":"eyJ.sec"}"#,
                r#"{"error":"{\"msg\":\"api_key:[REDACTED]\"}","access_token":"[REDACTED]"}"#,
                &["sk-trunc", "eyJ.sec"][..],
            ),
            (
                r#"{"error":"api_key: [\""} Bearer "eyJ.secret""#,
                r#"{"error":"api_key: [REDACTED]"} Bearer "[REDACTED]""#,
                &["eyJ.secret"][..],
            ),
            (
                r#"{"error":"api_key: {\`x}","access_token":"eyJ.sec"}"#,
                r#"{"error":"api_key: [REDACTED]","access_token":"[REDACTED]"}"#,
                &["eyJ.sec"][..],
            ),
            (
                r#"'api_key: [\''; password='my secret'"#,
                r#"'api_key: [REDACTED]'; password='[REDACTED]'"#,
                &["my secret"][..],
            ),
            (
                r#"unexpected " near "headers.x-api-key": "sk-live-123""#,
                r#"unexpected " near "headers.x-api-key": "[REDACTED]""#,
                &["sk-live-123"][..],
            ),
            (
                r#"{"error": "bad \" in {\"headers.x-api-key\":\"sk-live-123\"}"}"#,
                r#"{"error": "bad \" in {\"headers.x-api-key\":\"[REDACTED]\"}"}"#,
                &["sk-live-123"][..],
            ),
            (
                r#"unexpected \" near \"headers/authorization\":\"Bearer sk-live-456\""#,
                r#"unexpected \" near \"headers/authorization\":\"[REDACTED]\""#,
                &["sk-live-456"][..],
            ),
            (
                r#"prefix="nonSecret":api_key="sk-123""#,
                r#"prefix="nonSecret":api_key="[REDACTED]""#,
                &["sk-123"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"missing token=\" see \"headers.x-api-key\":\"sk-123\"}"}"#,
                r#"{"error":"{\"msg\":\"missing token=\" see \"headers.x-api-key\":\"[REDACTED]\"}"}"#,
                &["sk-123"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"Bearer \"sk-1\"api_key\":\"sk-2\"} {\"headers.x-api-key\":\"sk-3\"}"}"#,
                r#"{"error":"{\"msg\":\"Bearer \"[REDACTED]\"api_key\":\"[REDACTED]\"} {\"headers.x-api-key\":\"[REDACTED]\"}"}"#,
                &["sk-1", "sk-2", "sk-3"][..],
            ),
            (
                r#"token=\\t "sk-secret""#,
                r#"token=\\t "[REDACTED]""#,
                &["sk-secret"][..],
            ),
            (
                r#"{"error":"api_key:[\"","access_token":"eyJ.sec"}"#,
                r#"{"error":"api_key:[REDACTED]","access_token":"[REDACTED]"}"#,
                &["eyJ.sec"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"api_key:[\\'\",\"access_token\":\"eyJ.sec\"}"}"#,
                r#"{"error":"{\"msg\":\"api_key:[REDACTED]\",\"access_token\":\"[REDACTED]\"}"}"#,
                &["eyJ.sec"][..],
            ),
            (
                r#"{"secret":{"nested":["sk-1",{"k":"sk-2"}]},"access_token":"eyJ.sec"}"#,
                r#"{"secret":[REDACTED],"access_token":"[REDACTED]"}"#,
                &["sk-1", "sk-2", "eyJ.sec"][..],
            ),
            (
                "api_key=[REDACTED]secret",
                "api_key=[REDACTED]",
                &["secret"][..],
            ),
            (
                "api_key=[REDACTED_PEM]secret",
                "api_key=[REDACTED]",
                &["secret"][..],
            ),
            (
                "api_key=[REDACTED_KEY]secret",
                "api_key=[REDACTED]",
                &["secret"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"token=abc\\nheaders.x-api-key=\\\"sk-secret\\\"\"}"}"#,
                r#"{"error":"{\"msg\":\"token=[REDACTED]\\nheaders.x-api-key=\\\"[REDACTED]\\\"\"}"}"#,
                &["abc", "sk-secret"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"token=abc\\nheaders.authorization: DPoP jwt-secret\"}"}"#,
                r#"{"error":"{\"msg\":\"token=[REDACTED]\\nheaders.authorization: [REDACTED]\"}"}"#,
                &["abc", "DPoP", "jwt-secret"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"token=abc\\n\\\"headers.x-api-key\\\":\\\"sk-secret\\\"\"}"}"#,
                r#"{"error":"{\"msg\":\"token=[REDACTED]\\n\\\"headers.x-api-key\\\":\\\"[REDACTED]\\\"\"}"}"#,
                &["abc", "sk-secret"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"token=abc\\n{headers.x-api-key=\\\"sk-secret\\\"}\"}"}"#,
                r#"{"error":"{\"msg\":\"token=[REDACTED]\\n{headers.x-api-key=\\\"[REDACTED]\\\"}\"}"}"#,
                &["abc", "sk-secret"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"token=abc\\n{\\\"oauth.access_token\\\":\\\"sk-secret\\\"}\"}"}"#,
                r#"{"error":"{\"msg\":\"token=[REDACTED]\\n{\\\"oauth.access_token\\\":\\\"[REDACTED]\\\"}\"}"}"#,
                &["abc", "sk-secret"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"token=abc\\nurn:oauth:token=\\\"sk-secret\\\"\"}"}"#,
                r#"{"error":"{\"msg\":\"token=[REDACTED]\\nurn:oauth:token=\\\"[REDACTED]\\\"\"}"}"#,
                &["abc", "sk-secret"][..],
            ),
            (
                r#"bad \` near `api_key`="sk-1""#,
                r#"bad \` near `api_key`="[REDACTED]""#,
                &["sk-1"][..],
            ),
            (
                r#"`bad \` token="sk-1"`"#,
                r#"`bad \` token="[REDACTED]"`"#,
                &["sk-1"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"Bearer \"sk-1\"headers.x-api-key\":\"sk-2\"} {\"headers.x-api-key\":\"sk-3\"}"}"#,
                r#"{"error":"{\"msg\":\"Bearer \"[REDACTED]\"headers.x-api-key\":\"[REDACTED]\"} {\"headers.x-api-key\":\"[REDACTED]\"}"}"#,
                &["sk-1", "sk-2", "sk-3"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"token=abc\\n{Bearer sk-secret}\"}"}"#,
                r#"{"error":"{\"msg\":\"token=[REDACTED]\\n{Bearer [REDACTED]}\"}"}"#,
                &["abc", "sk-secret"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"token=abc\\nerr:Bearer sk-secret\"}"}"#,
                r#"{"error":"{\"msg\":\"token=[REDACTED]\\nerr:Bearer [REDACTED]\"}"}"#,
                &["abc", "sk-secret"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"token=abc\\nerr:aisw_secret123\"}"}"#,
                r#"{"error":"{\"msg\":\"token=[REDACTED]\\nerr:aisw_[REDACTED]\"}"}"#,
                &["abc", "secret123"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"token=abc\\n[{headers.authorization: DPoP jwt-secret}]\"}"}"#,
                r#"{"error":"{\"msg\":\"token=[REDACTED]\\n[{headers.authorization: [REDACTED]}]\"}"}"#,
                &["abc", "DPoP", "jwt-secret"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"token=abc\\n(api_key: sk-secret)\"}"}"#,
                r#"{"error":"{\"msg\":\"token=[REDACTED]\\n(api_key: [REDACTED])\"}"}"#,
                &["abc", "sk-secret"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"token=abc\\nmsg=Bearer sk-secret\"}"}"#,
                r#"{"error":"{\"msg\":\"token=[REDACTED]\\nmsg=Bearer [REDACTED]\"}"}"#,
                &["abc", "sk-secret"][..],
            ),
            (
                r#"{"error":"token=abc\\ndef\"access_token\":\"sk-1\""}"#,
                r#"{"error":"token=[REDACTED]\\ndef\"access_token\":\"[REDACTED]\""}"#,
                &["abc", "sk-1"][..],
            ),
            (
                r#"'foo'api_key':'sk-1'"#,
                r#"'foo'api_key':'[REDACTED]'"#,
                &["sk-1"][..],
            ),
            (
                r#"{"error":"token=abc\\nLỗi kết nối"}"#,
                r#"{"error":"token=[REDACTED] kết nối"}"#,
                &["abc", "Lỗi"][..],
            ),
            (
                r#"{"error":"token=abc\\n—Bearer sk-1"}"#,
                r#"{"error":"token=[REDACTED]\\n—Bearer [REDACTED]"}"#,
                &["abc", "sk-1"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"token=abc\\nLỗi kết nối\"}"}"#,
                r#"{"error":"{\"msg\":\"token=[REDACTED]\\nLỗi kết nối\"}"}"#,
                &["abc"][..],
            ),
            (
                r#"Error near ": access_token="eyJ.real.secret""#,
                r#"Error near ": access_token="[REDACTED]""#,
                &["eyJ.real.secret"][..],
            ),
            (
                r#"SyntaxError: unexpected ' near api_key='sk-live-secret'"#,
                r#"SyntaxError: unexpected ' near api_key='[REDACTED]'"#,
                &["sk-live-secret"][..],
            ),
            (
                r#"Error near ": Bearer "eyJ.real.secret""#,
                r#"Error near ": Bearer "[REDACTED]""#,
                &["eyJ.real.secret"][..],
            ),
            (
                r#"{"error": "Unexpected ' at pos 1; api_key='sk-live-secret'"}"#,
                r#"{"error": "Unexpected ' at pos 1; api_key='[REDACTED]'"}"#,
                &["sk-live-secret"][..],
            ),
            (
                r#"{"error": "Unexpected ` at pos 1; Bearer `eyJ.secret.jwt`"}"#,
                r#"{"error": "Unexpected ` at pos 1; Bearer `[REDACTED]`"}"#,
                &["eyJ.secret.jwt"][..],
            ),
            (
                r#"Unexpected " near Authorization: Bearer "eyJ.secret.jwt""#,
                r#"Unexpected " near Authorization: [REDACTED]"#,
                &["eyJ.secret.jwt", "Bearer"][..],
            ),
            (
                r#"Error near ": api_key=["sk-1", "sk-2"]"#,
                r#"Error near ": api_key=[REDACTED]"#,
                &["sk-1", "sk-2"][..],
            ),
            (
                r#"{"error": "bad \" near Authorization=\"DPoP eyJ.real.secret\"."}"#,
                r#"{"error": "bad \" near Authorization=\"[REDACTED]\"."}"#,
                &["DPoP", "eyJ.real.secret"][..],
            ),
            (
                r#"{"error": "bad \" near password=\"my secret\"."}"#,
                r#"{"error": "bad \" near password=\"[REDACTED]\"."}"#,
                &["my secret"][..],
            ),
            (
                r#"{"error": "bad \" near password=\"abc':def\""}"#,
                r#"{"error": "bad \" near password=\"[REDACTED]\""}"#,
                &["abc':def"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"{\\\"err\\\":\\\"token=abc\\\\nBearer sk-real-secret\\\"}\"}"}"#,
                r#"{"error":"{\"msg\":\"{\\\"err\\\":\\\"token=[REDACTED]\\\\nBearer [REDACTED]\\\"}\"}"}"#,
                &["abc", "sk-real-secret"][..],
            ),
            (
                r#"token=abc\\\\nAuthorization: DPoP sk-real-secret"#,
                r#"token=[REDACTED]\\\\nAuthorization: [REDACTED]"#,
                &["abc", "DPoP", "sk-real-secret"][..],
            ),
            (
                r#"msg="missing token="access_token="eyJ.secret""#,
                r#"msg="missing token="access_token="[REDACTED]""#,
                &["eyJ.secret"][..],
            ),
            (
                r#"Error near ": api_key="sk-live-secret"#,
                r#"Error near ": api_key="[REDACTED]"#,
                &["sk-live-secret"][..],
            ),
            (
                r#"{"error": "Unexpected ' at pos 1; api_key='sk-live-secret"}"#,
                r#"{"error": "Unexpected ' at pos 1; api_key='[REDACTED]"}"#,
                &["sk-live-secret"][..],
            ),
            (
                r#"{"error": "Unexpected ' at pos 1; Bearer 'eyJ.secret.jwt"}"#,
                r#"{"error": "Unexpected ' at pos 1; Bearer '[REDACTED]"}"#,
                &["eyJ.secret.jwt"][..],
            ),
            (
                r#"{"error": "bad \" near api_key=\"sk-secret"}"#,
                r#"{"error": "bad \" near api_key=\"[REDACTED]"}"#,
                &["sk-secret"][..],
            ),
            (
                r#"{"error": "bad \" near Bearer \"eyJ.secret.jwt"}"#,
                r#"{"error": "bad \" near Bearer \"[REDACTED]"}"#,
                &["eyJ.secret.jwt"][..],
            ),
            (
                r#"Error near ": api_key=";sk-live-secret""#,
                r#"Error near ": api_key="[REDACTED]""#,
                &["sk-live-secret"][..],
            ),
            (
                r#"{"error": "bad \" near api_key=\",sk-live-secret\""}"#,
                r#"{"error": "bad \" near api_key=\"[REDACTED]\""}"#,
                &["sk-live-secret"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"Bearer \"dXNlcjpwYXNz=\"api_key\":\"sk-2\"}"}"#,
                r#"{"error":"{\"msg\":\"Bearer \"[REDACTED]\"api_key\":\"[REDACTED]\"}"}"#,
                &["dXNlcjpwYXNz=", "sk-2"][..],
            ),
            (
                r#"Error near ": token="c2VjcmV0="(err)"#,
                r#"Error near ": token="[REDACTED]"(err)"#,
                &["c2VjcmV0="][..],
            ),
            (
                r#"Error near ": Basic "dXNlcjpwYXNz="(auth)"#,
                r#"Error near ": Basic "[REDACTED]"(auth)"#,
                &["dXNlcjpwYXNz="][..],
            ),
            (
                r#"Error near ": password="my secret"(failed)"#,
                r#"Error near ": password="[REDACTED]"(failed)"#,
                &["my secret"][..],
            ),
            (
                r#"Error near ": token="{\"value\":\"sk-live-secret\"}""#,
                r#"Error near ": token="[REDACTED]""#,
                &["sk-live-secret"][..],
            ),
            (
                r#"Error near ": api_key=["", "sk-live-secret"]"#,
                r#"Error near ": api_key=[REDACTED]"#,
                &["sk-live-secret"][..],
            ),
            (
                r#"{"error": "bad \" near api_key=[\"\", \"sk-live-secret\"]"}"#,
                r#"{"error": "bad \" near api_key=[REDACTED]"}"#,
                &["sk-live-secret"][..],
            ),
            (
                r#"Error near ": api_key=[";sk-1", "sk-2"]"#,
                r#"Error near ": api_key=[REDACTED]"#,
                &["sk-1", "sk-2"][..],
            ),
            (
                r#"Error near ": api_key={"k":"{\"x\":\"sk-1\"}"}"#,
                r#"Error near ": api_key=[REDACTED]"#,
                &["sk-1"][..],
            ),
            (
                r#"{"error": "bad \" near api_key=[\"sk-1"}"#,
                r#"{"error": "bad \" near api_key=[REDACTED]"}"#,
                &["sk-1"][..],
            ),
            (
                r#"api_key=[REDACTED]["sk-live-secret"]"#,
                r#"api_key=[REDACTED]"#,
                &["sk-live-secret"][..],
            ),
            (
                r#"api_key=[REDACTED]{"value":"sk-live-secret"}"#,
                r#"api_key=[REDACTED]"#,
                &["sk-live-secret"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"token=abc\\n\\\\Bearer sk-secret\"}"}"#,
                r#"{"error":"{\"msg\":\"token=[REDACTED]\\n\\\\Bearer [REDACTED]\"}"}"#,
                &["abc", "sk-secret"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"token=abc\\n\\\\api_key: sk-secret\"}"}"#,
                r#"{"error":"{\"msg\":\"token=[REDACTED]\\n\\\\api_key: [REDACTED]\"}"}"#,
                &["abc", "sk-secret"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"{\\\"err\\\":\\\"Bearer\\\\tsk-real-secret\\\"}\"}"}"#,
                r#"{"error":"{\"msg\":\"{\\\"err\\\":\\\"Bearer\\\\t[REDACTED]\\\"}\"}"}"#,
                &["sk-real-secret"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"{\\\"err\\\":\\\"Authorization: Bearer\\\\t\\\\\\\"sk-real-secret\\\\\\\"\\\"}\"}"}"#,
                r#"{"error":"{\"msg\":\"{\\\"err\\\":\\\"Authorization: [REDACTED]\\\"}\"}"}"#,
                &["Bearer", "sk-real-secret"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"{\\\"err\\\":\\\"api_key:\\\\t\\\\\\\"sk-real-secret\\\\\\\"\\\"}\"}"}"#,
                r#"{"error":"{\"msg\":\"{\\\"err\\\":\\\"api_key:\\\\t\\\\\\\"[REDACTED]\\\\\\\"\\\"}\"}"}"#,
                &["sk-real-secret"][..],
            ),
            // Dangling-quote bridges, auth-scheme tabs, container suffixes, and deep escape parity
            (
                r#"{"error": "bad ' quote; api_key=' sk-live-secret"}"#,
                r#"{"error": "bad ' quote; api_key='[REDACTED]"}"#,
                &["sk-live-secret"][..],
            ),
            (
                r#"{"error": "bad ' quote; Authorization: Bearer ' sk-live-secret"}"#,
                r#"{"error": "bad ' quote; Authorization: [REDACTED]"}"#,
                &["sk-live-secret", "Bearer"][..],
            ),
            (
                r#"{"error": "bad \" near password=\"my secret\"[401]"}"#,
                r#"{"error": "bad \" near password=\"[REDACTED]\"[401]"}"#,
                &["my secret"][..],
            ),
            (
                r#"SyntaxError: unexpected ' near api_key='{"a":"sk-secret"}'"#,
                r#"SyntaxError: unexpected ' near api_key='[REDACTED]'"#,
                &["sk-secret"][..],
            ),
            (
                r#"'unclosed; api_key={'msg': 'hello "a":1', 'val': 'sk-secret'}"#,
                r#"'unclosed; api_key=[REDACTED]"#,
                &["sk-secret"][..],
            ),
            (
                r#"{"error": "Authorization:\\tDPoP sk-live-secret"}"#,
                r#"{"error": "Authorization:\\t[REDACTED]"}"#,
                &["DPoP", "sk-live-secret"][..],
            ),
            (
                r#"{"error": "x-api-key:\\tApi-Key sk-live-secret"}"#,
                r#"{"error": "x-api-key:\\t[REDACTED]"}"#,
                &["Api-Key", "sk-live-secret"][..],
            ),
            (
                r#"missing token=" access_token="eyJ.secret""#,
                r#"missing token=" access_token="[REDACTED]""#,
                &["eyJ.secret"][..],
            ),
            (
                r#"{"error": "missing token=\" access_token=\"eyJ.secret\""}"#,
                r#"{"error": "missing token=\" access_token=\"[REDACTED]\""}"#,
                &["eyJ.secret"][..],
            ),
            (
                r#"{"a":"{\"b\":\"{\\\"c\\\":\\\"{\\\\\\\"d\\\\\\\":\\\\\\\"'missing token=' access_token='eyJ.sec'\\\\\\\"}\\\"}\"}"}"#,
                r#"{"a":"{\"b\":\"{\\\"c\\\":\\\"{\\\\\\\"d\\\\\\\":\\\\\\\"'missing token=' access_token='[REDACTED]'\\\\\\\"}\\\"}\"}"}"#,
                &["eyJ.sec"][..],
            ),
            (
                r#"msg="missing token=" access_token=" eyJ.secret""#,
                r#"msg="missing token=" access_token="[REDACTED]""#,
                &["eyJ.secret"][..],
            ),
            (
                r#"msg="missing token=" access_token="(eyJ.secret)""#,
                r#"msg="missing token=" access_token="[REDACTED]""#,
                &["eyJ.secret"][..],
            ),
            (
                r#"missing token=" Bearer "eyJ.secret""#,
                r#"missing token=" Bearer "[REDACTED]""#,
                &["eyJ.secret"][..],
            ),
            (
                r#"{"error": "missing token=\" Authorization: DPoP \"eyJ.secret\""}"#,
                r#"{"error": "missing token=\" Authorization: [REDACTED]"}"#,
                &["DPoP", "eyJ.secret"][..],
            ),
            (
                r#"Error near ": api_key=", sk-live-secret""#,
                r#"Error near ": api_key="[REDACTED]""#,
                &["sk-live-secret"][..],
            ),
            (
                r#"{"error": "bad \" near api_key=\", sk-live-secret\""}"#,
                r#"{"error": "bad \" near api_key=\"[REDACTED]\""}"#,
                &["sk-live-secret"][..],
            ),
            (
                r#"{"error": "bad \" near Bearer \"; sk-live-secret\""}"#,
                r#"{"error": "bad \" near Bearer \"[REDACTED]\""}"#,
                &["sk-live-secret"][..],
            ),
            (
                r#"{"error": "bad \" near api_key=[\", sk-1\", \"sk-2\"]"}"#,
                r#"{"error": "bad \" near api_key=[REDACTED]"}"#,
                &["sk-1", "sk-2"][..],
            ),
            (
                r#"{"error": "bad \" near api_key=[\" \", \"sk-live-secret\"]"}"#,
                r#"{"error": "bad \" near api_key=[REDACTED]"}"#,
                &["sk-live-secret"][..],
            ),
            (
                r#"{"error": "bad \" near api_key=[\",\", \"sk-live-secret\"]"}"#,
                r#"{"error": "bad \" near api_key=[REDACTED]"}"#,
                &["sk-live-secret"][..],
            ),
            (
                r#"{"error": "api_key: [", "access_token": "eyJ.sec"}"#,
                r#"{"error": "api_key: [REDACTED]", "access_token": "[REDACTED]"}"#,
                &["eyJ.sec"][..],
            ),
            (
                r#"api_key=[REDACTED]["sk-1"]secret_tail"#,
                r#"api_key=[REDACTED]"#,
                &["sk-1", "secret_tail"][..],
            ),
            (
                r#"api_key={"k":"v"}secret_tail"#,
                r#"api_key=[REDACTED]"#,
                &["secret_tail"][..],
            ),
            (
                r#"api_key=foo["sk-secret"]"#,
                r#"api_key=[REDACTED]"#,
                &["sk-secret"][..],
            ),
            (
                r#"Bearer {"raw":"sk-secret"}"#,
                r#"Bearer [REDACTED]"#,
                &["sk-secret"][..],
            ),
            (
                r#"Authorization: Bearer ["sk-secret"]"#,
                r#"Authorization: [REDACTED]"#,
                &["Bearer", "sk-secret"][..],
            ),
            (
                r#"Authorization: Bearer [REDACTED]["sk-secret"]"#,
                r#"Authorization: [REDACTED]"#,
                &["Bearer", "sk-secret"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"{\\\"err\\\":\\\"{\\\\\\\"api_key\\\\\\\":\\\\\\\"abc\\\\\\\\\\\\\\\"sk-secret\\\\\\\"}\\\"}\"}"}"#,
                r#"{"error":"{\"msg\":\"{\\\"err\\\":\\\"{\\\\\\\"api_key\\\\\\\":\\\\\\\"[REDACTED]\\\\\\\"}\\\"}\"}"}"#,
                &["abc", "sk-secret"][..],
            ),
            (
                r#"SyntaxError: unexpected \" near api_key="\"secret\"""#,
                r#"SyntaxError: unexpected \" near api_key="[REDACTED]""#,
                &["secret"][..],
            ),
            (
                r#"bad \" near api_key="abc\"secret""#,
                r#"bad \" near api_key="[REDACTED]""#,
                &["abc", "secret"][..],
            ),
            (
                r#"{"error": "unexpected \\\" near api_key=\"\\\"secret\\\"\""}"#,
                r#"{"error": "unexpected \\\" near api_key=\"[REDACTED]\""}"#,
                &["secret"][..],
            ),
            (
                r#"api_key=\\\\\"sk-secret\""#,
                r#"api_key=\\\\\"[REDACTED]\""#,
                &["sk-secret"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"api_key=prefix\\tsecret_suffix\"}"}"#,
                r#"{"error":"{\"msg\":\"api_key=[REDACTED]\\tsecret_suffix\"}"}"#,
                &["prefix"][..],
            ),
            (
                r#"{"error":"{\"msg\":\"api_key=prefix\\t\\\"sk-secret\\\"\"}"}"#,
                r#"{"error":"{\"msg\":\"api_key=[REDACTED]\\t\\\"sk-secret\\\"\"}"}"#,
                &["prefix"][..],
            ),
            (
                r#"api_key=prefix\\tsecret_suffix"#,
                r#"api_key=[REDACTED]"#,
                &["prefix", "secret_suffix"][..],
            ),
            (
                r#"api_key=prefix\\t\"sk-secret\""#,
                r#"api_key=[REDACTED]"#,
                &["prefix", "sk-secret"][..],
            ),
            (
                r#"{"token:v1": "sk-secret"}"#,
                r#"{"token:v1": "[REDACTED]"}"#,
                &["sk-secret"][..],
            ),
            (
                r#"aisw_[REDACTED]secret"#,
                r#"aisw_[REDACTED]"#,
                &["secret"][..],
            ),
            (
                r#"{"api_key": "token=abc ", "ok": 1}"#,
                r#"{"api_key": "[REDACTED]", "ok": 1}"#,
                &["token=abc"][..],
            ),
            // Escaped-whitespace bridges, containers after dangling quotes, and `;` container delimiters
            (
                r#"{"error": "missing token=\"\ntoken=\"eyJ.secret\""}"#,
                r#"{"error": "missing token=\"\ntoken=\"[REDACTED]\""}"#,
                &["eyJ.secret"][..],
            ),
            (
                r#"{"error": "missing token=\"\nBearer \"eyJ.secret\""}"#,
                r#"{"error": "missing token=\"\nBearer \"[REDACTED]\""}"#,
                &["eyJ.secret"][..],
            ),
            (
                r#"{"error": "missing token=\" Bearer\t\"eyJ.secret\""}"#,
                r#"{"error": "missing token=\" Bearer\t\"[REDACTED]\""}"#,
                &["eyJ.secret"][..],
            ),
            (
                r#"{"error": "missing token=\" token=\t\"eyJ.secret\""}"#,
                r#"{"error": "missing token=\" token=\t\"[REDACTED]\""}"#,
                &["eyJ.secret"][..],
            ),
            (
                r#"{"error": "missing token=\" Authorization:\tDPoP \"eyJ.secret\""}"#,
                r#"{"error": "missing token=\" Authorization:\t[REDACTED]"}"#,
                &["DPoP", "eyJ.secret"][..],
            ),
            (
                r#"msg="missing token=" api_key=["sk-1"]"#,
                r#"msg="missing token=" api_key=[REDACTED]"#,
                &["sk-1"][..],
            ),
            (
                r#"{"error": "missing token=\" api_key=[\"sk-1\"]\""}"#,
                r#"{"error": "missing token=\" api_key=[REDACTED]\""}"#,
                &["sk-1"][..],
            ),
            (
                r#"msg="missing token=" api_key={"k":"sk-1"}"#,
                r#"msg="missing token=" api_key=[REDACTED]"#,
                &["sk-1"][..],
            ),
            (
                r#"msg="missing token=" Bearer ["sk-1"]"#,
                r#"msg="missing token=" Bearer [REDACTED]"#,
                &["sk-1"][..],
            ),
            (
                r#"msg="missing token=" Authorization: Bearer ["sk-1"]"#,
                r#"msg="missing token=" Authorization: [REDACTED]"#,
                &["Bearer", "sk-1"][..],
            ),
            (
                r#"{"error": "bad \" near api_key=[\"\";\"sk-secret\"]"}"#,
                r#"{"error": "bad \" near api_key=[REDACTED]"}"#,
                &["sk-secret"][..],
            ),
            (
                r#"{"error": "bad \" near api_key=[\"}\";\"sk-secret\"]"}"#,
                r#"{"error": "bad \" near api_key=[REDACTED]"}"#,
                &["sk-secret"][..],
            ),
            (
                r#"{"error": "missing token=\"\n\"token:v1\":\"sk-secret\""}"#,
                r#"{"error": "missing token=\"\n\"token:v1\":\"[REDACTED]\""}"#,
                &["sk-secret"][..],
            ),
            (
                r#"{"api_key": "my_real_secret; token=[REDACTED]"}"#,
                r#"{"api_key": "[REDACTED]"}"#,
                &["my_real_secret"][..],
            ),
            (
                r#"{"api_key": "Bearer\n", "ok": 1}"#,
                r#"{"api_key": "[REDACTED]", "ok": 1}"#,
                &["Bearer"][..],
            ),
            (
                r#"missing token=" .= " access_token="sk-secret""#,
                r#"missing token="[REDACTED]" access_token="[REDACTED]""#,
                &["sk-secret"][..],
            ),
            (
                r#"api_key="my_real_secret; token="sk-2"""#,
                r#"api_key="[REDACTED]; token="[REDACTED]"""#,
                &["my_real_secret", "sk-2"][..],
            ),
            (
                r#"{"error": "{\"msg\":\"api_key=foo\\t\\\"bar; token=\\\"sk-2\\\"\"}"}"#,
                r#"{"error": "{\"msg\":\"api_key=[REDACTED]\\t\\\"bar; token=\\\"[REDACTED]\\\"\"}"}"#,
                &["foo", "sk-2"][..],
            ),
            (
                r#"{"error": "{\"msg\":\"api_key=foo\\t\\\"bar; Bearer \\\"sk-2\\\"\"}"}"#,
                r#"{"error": "{\"msg\":\"api_key=[REDACTED]\\t\\\"bar; Bearer \\\"[REDACTED]\\\"\"}"}"#,
                &["foo", "sk-2"][..],
            ),
            (
                r#"api_key=foo\\\\\"bar; token=\"sk-2\""#,
                r#"api_key=[REDACTED]; token=\"[REDACTED]\""#,
                &["foo", "bar", "sk-2"][..],
            ),
            (
                r#"api_key=foo\\\\\"bar; Bearer \"sk-2\""#,
                r#"api_key=[REDACTED]; Bearer \"[REDACTED]\""#,
                &["foo", "bar", "sk-2"][..],
            ),
            (
                r#"{"api_key": "x token=", "ok": 1}"#,
                r#"{"api_key": "[REDACTED]", "ok": 1}"#,
                &["token="][..],
            ),
            (
                r#"{"api_key": "x Bearer ", "ok": 1}"#,
                r#"{"api_key": "[REDACTED]", "ok": 1}"#,
                &["Bearer"][..],
            ),
            (
                r#"{"api_key": "x token="}"#,
                r#"{"api_key": "[REDACTED]"}"#,
                &["token="][..],
            ),
            (
                r#"{"api_key": "x Bearer "}"#,
                r#"{"api_key": "[REDACTED]"}"#,
                &["Bearer"][..],
            ),
            (
                r#"api_key="my_real_secret; token=",sk-2""#,
                r#"api_key="[REDACTED]; token="[REDACTED]""#,
                &["my_real_secret", "sk-2"][..],
            ),
            (
                r#"api_key="my_real_secret; token="}s3cret""#,
                r#"api_key="[REDACTED]; token="[REDACTED]""#,
                &["my_real_secret", "s3cret"][..],
            ),
            (
                r#"api_key="x Bearer ",sk-live-secret""#,
                r#"api_key="[REDACTED] Bearer "[REDACTED]""#,
                &["sk-live-secret"][..],
            ),
            (
                r#"{"error": "bad \" near api_key=\"my_real_secret; token=\", sk-live-secret\""}"#,
                r#"{"error": "bad \" near api_key=\"[REDACTED]; token=\"[REDACTED]\""}"#,
                &["my_real_secret", "sk-live-secret"][..],
            ),
            (
                r#"api_key="my_real_secret; token="]secret""#,
                r#"api_key="[REDACTED]; token="[REDACTED]""#,
                &["my_real_secret", "secret"][..],
            ),
            (
                r#"api_key="my_real_secret, token="sk-2"""#,
                r#"api_key="[REDACTED], token="[REDACTED]"""#,
                &["my_real_secret", "sk-2"][..],
            ),
            (
                r#"api_key="my_real_secret\t token="sk-2"""#,
                r#"api_key="[REDACTED]\t token="[REDACTED]"""#,
                &["my_real_secret", "sk-2"][..],
            ),
            (
                "api_key=\"my_real_secret\t token=\"sk-2\"\"",
                "api_key=\"[REDACTED]\t token=\"[REDACTED]\"\"",
                &["my_real_secret", "sk-2"][..],
            ),
            (
                r#"api_key="my_real_secret\ntoken="sk-2"""#,
                r#"api_key="[REDACTED]\ntoken="[REDACTED]"""#,
                &["my_real_secret", "sk-2"][..],
            ),
            (
                r#"api_key=foo\\\\\"bar}token=\"sk-2\""#,
                r#"api_key=[REDACTED]token=\"[REDACTED]\""#,
                &["foo", "bar", "sk-2"][..],
            ),
            (
                r#"{"error": "api_key=\"x token=\""}"#,
                r#"{"error": "api_key=\"[REDACTED]\""}"#,
                &["token="][..],
            ),
            (
                r#"{"error": "{\"msg\":\"api_key=\\\"x token=\\\"\"}"}"#,
                r#"{"error": "{\"msg\":\"api_key=\\\"[REDACTED]\\\"\"}"}"#,
                &["token="][..],
            ),
            (
                "{\"api_key\": \"x token=\"}\r\n",
                "{\"api_key\": \"[REDACTED]\"}\r\n",
                &["token="][..],
            ),
            (
                r#"{"error": "api_key=\"x token=\"]"}"#,
                r#"{"error": "api_key=\"[REDACTED]\"]"}"#,
                &["token="][..],
            ),
            (
                r#"{"api_key": "x token=", "access_token": "sk-2"}"#,
                r#"{"api_key": "[REDACTED]", "access_token": "[REDACTED]"}"#,
                &["token=", "sk-2"][..],
            ),
            (
                r#"api_key=["x Bearer ", "val]secret", "sk-2"]"#,
                r#"api_key=[REDACTED]"#,
                &["val]secret", "sk-2"][..],
            ),
            (
                r#"api_key=["Bearer ", "val]secret", "sk-2"]"#,
                r#"api_key=[REDACTED]"#,
                &["val]secret", "sk-2"][..],
            ),
            (
                r#"api_key=["token=", "val]secret", "sk-2"]"#,
                r#"api_key=[REDACTED]"#,
                &["val]secret", "sk-2"][..],
            ),
            (
                r#"api_key=["Bearer [REDACTED]", "val]secret", "sk-2"]"#,
                r#"api_key=[REDACTED]"#,
                &["val]secret", "sk-2"][..],
            ),
            (
                r#"{"error": "bad \" near api_key=[\"token=\", \"sk-2\"]"}"#,
                r#"{"error": "bad \" near api_key=[REDACTED]"}"#,
                &["sk-2"][..],
            ),
            (
                r#"{"api_key": ["token=", "sk-2"], "safe": "ok"}"#,
                r#"{"api_key": [REDACTED], "safe": "ok"}"#,
                &["sk-2"][..],
            ),
            (
                r#"api_key=[REDACTED]headers.x-api-key="sk-2""#,
                r#"api_key=[REDACTED]headers.x-api-key="[REDACTED]""#,
                &["sk-2"][..],
            ),
            (
                r#"api_key=[REDACTED]oauth.access_token="sk-2""#,
                r#"api_key=[REDACTED]oauth.access_token="[REDACTED]""#,
                &["sk-2"][..],
            ),
            (
                r#"api_key=[REDACTED]headers/authorization: Bearer sk-2"#,
                r#"api_key=[REDACTED]headers/authorization: [REDACTED]"#,
                &["sk-2"][..],
            ),
            (
                r#"api_key=[REDACTED]urn:oauth:token="sk-2""#,
                r#"api_key=[REDACTED]urn:oauth:token="[REDACTED]""#,
                &["sk-2"][..],
            ),
            (
                r#"api_key=foo\\\\\"bar!headers.x-api-key=\"sk-2\""#,
                r#"api_key=[REDACTED]headers.x-api-key=\"[REDACTED]\""#,
                &["foo", "bar", "sk-2"][..],
            ),
            (
                r#"aisw_[REDACTED]token="sk-2""#,
                r#"aisw_[REDACTED]token="[REDACTED]""#,
                &["sk-2"][..],
            ),
            (
                r#"aisw_[REDACTED]headers.x-api-key="sk-2""#,
                r#"aisw_[REDACTED]headers.x-api-key="[REDACTED]""#,
                &["sk-2"][..],
            ),
            (
                r#"{"error": "api_key=\"my_real_secret; token=\""sk-live-secret"}"#,
                r#"{"error": "api_key=\"[REDACTED]; token=\""[REDACTED]"}"#,
                &["my_real_secret", "sk-live-secret"][..],
            ),
            (
                r#"{"error": "bad \" near api_key=\"my_real_secret; token=\""sk-live-secret\""}"#,
                r#"{"error": "bad \" near api_key=\"[REDACTED]; token=\""[REDACTED]"}"#,
                &["my_real_secret", "sk-live-secret"][..],
            ),
            (
                r#"{"error": "{\"msg\":\"api_key=\\\"my_real_secret; token=\\\"\"sk-live-secret\"}"}"#,
                r#"{"error": "{\"msg\":\"api_key=\\\"[REDACTED]; token=\\\"\"[REDACTED]\"}"}"#,
                &["my_real_secret", "sk-live-secret"][..],
            ),
            (
                r#"{"items": [{"api_key": "x token="}, {"ok": 1}]}"#,
                r#"{"items": [{"api_key": "[REDACTED]"}, {"ok": 1}]}"#,
                &["x token="][..],
            ),
            (
                r#"{"arr": [{"api_key": "x token="}, 123]}"#,
                r#"{"arr": [{"api_key": "[REDACTED]"}, 123]}"#,
                &["x token="][..],
            ),
            (
                "{\n  \"api_key\": \"x token=\",\n  \"access_token\": \"sk-2\"\n}",
                "{\n  \"api_key\": \"[REDACTED]\",\n  \"access_token\": \"[REDACTED]\"\n}",
                &["x token=", "sk-2"][..],
            ),
            (
                r#"{"api_key": "x token=", "user name": "alice"}"#,
                r#"{"api_key": "[REDACTED]", "user name": "alice"}"#,
                &["x token="][..],
            ),
            (
                r#"api_key="my_real_secret; token="},123secret""#,
                r#"api_key="[REDACTED]; token="[REDACTED]""#,
                &["my_real_secret", "123secret"][..],
            ),
            (
                r#"api_key="my_real_secret; token="},[401]sk-secret""#,
                r#"api_key="[REDACTED]; token="[REDACTED]""#,
                &["my_real_secret", "sk-secret"][..],
            ),
            (
                r#"api_key="my_real_secret; token="}, 401 sk-secret""#,
                r#"api_key="[REDACTED]; token="[REDACTED]""#,
                &["my_real_secret", "sk-secret"][..],
            ),
            (
                r#"api_key="my_real_secret; token="}, true sk-secret""#,
                r#"api_key="[REDACTED]; token="[REDACTED]""#,
                &["my_real_secret", "sk-secret"][..],
            ),
            (
                r#"api_key="my_real_secret; token="}, {"a": 1}sk-secret""#,
                r#"api_key="[REDACTED]; token="[REDACTED]""#,
                &["my_real_secret", "sk-secret"][..],
            ),
            (
                r#"{"arr": [{"api_key": "x token="}, "hello"]}"#,
                r#"{"arr": [{"api_key": "[REDACTED]"}, "hello"]}"#,
                &["x token="][..],
            ),
            (
                r#"{"arr": ["missing api_key=\"", "hello"]}"#,
                r#"{"arr": ["missing api_key=\"", "hello"]}"#,
                &[][..],
            ),
            (
                r#"{"items": [{"api_key": "x token="}, {"ok": 1}], "next": "ok"}"#,
                r#"{"items": [{"api_key": "[REDACTED]"}, {"ok": 1}], "next": "ok"}"#,
                &["x token="][..],
            ),
            (
                r#"{"error": "{\n  \"arr\": [\n    {\n      \"api_key\": \"x token=\"\n    },\n    \"hello\"\n  ]\n}"}"#,
                r#"{"error": "{\n  \"arr\": [\n    {\n      \"api_key\": \"[REDACTED]\"\n    },\n    \"hello\"\n  ]\n}"}"#,
                &["x token="][..],
            ),
            (
                r#"{"error": "{\\n  \\\"arr\\\": [\\n    {\\n      \\\"api_key\\\": \\\"x token=\\\"\\n    },\\n    \\\"hello\\\"\\n  ]\\n}"}"#,
                r#"{"error": "{\\n  \\\"arr\\\": [\\n    {\\n      \\\"api_key\\\": \\\"[REDACTED]\\\"\\n    },\\n    \\\"hello\\\"\\n  ]\\n}"}"#,
                &["x token="][..],
            ),
            (
                r#"{"error": "bad \" near api_key=[\"token=\"\n, \"sk-secret\"]"}"#,
                r#"{"error": "bad \" near api_key=[REDACTED]"}"#,
                &["sk-secret"][..],
            ),
            (
                r#"{"error": "bad \" near api_key=[\"token=\"\\n, \"sk-secret\"]"}"#,
                r#"{"error": "bad \" near api_key=[REDACTED]"}"#,
                &["sk-secret"][..],
            ),
            (
                r#"{"error": "bad \" near api_key=[\"\"\n, \"sk-secret\"]"}"#,
                r#"{"error": "bad \" near api_key=[REDACTED]"}"#,
                &["sk-secret"][..],
            ),
            (
                r#"{"error": "bad \" near api_key=[\"\"\\n, \"sk-secret\"]"}"#,
                r#"{"error": "bad \" near api_key=[REDACTED]"}"#,
                &["sk-secret"][..],
            ),
            (
                r#"{"error": "Bearer \""sk-live-secret"}"#,
                r#"{"error": "Bearer \""[REDACTED]"}"#,
                &["sk-live-secret"][..],
            ),
            (
                r#"{"error": "{\"msg\":\"Bearer \\\"\"sk-live-secret\"}"}"#,
                r#"{"error": "{\"msg\":\"Bearer \\\"\"[REDACTED]\"}"}"#,
                &["sk-live-secret"][..],
            ),
            (
                r#"{"error": "Authorization: Bearer \""sk-live-secret"}"#,
                r#"{"error": "Authorization: [REDACTED]}"#,
                &["sk-live-secret"][..],
            ),
            (
                r#"{"error": "missing Bearer \"", "safe": "ok"}"#,
                r#"{"error": "missing Bearer \"", "safe": "ok"}"#,
                &[][..],
            ),
            (
                r#"{"error": "Authorization: Bearer \"", "safe": "ok"}"#,
                r#"{"error": "Authorization: [REDACTED] \"", "safe": "ok"}"#,
                &[][..],
            ),
            (
                r#"api_key="my_real_secret; token=", "sk-secret"]"#,
                r#"api_key="[REDACTED]; token="[REDACTED]"#,
                &["my_real_secret", "sk-secret"][..],
            ),
            (
                r#"{"error": "bad \" near api_key=\"my_real_secret; token=\", \"sk-secret\"]"}"#,
                r#"{"error": "bad \" near api_key=\"[REDACTED]; token=\"[REDACTED]"}"#,
                &["my_real_secret", "sk-secret"][..],
            ),
            (
                r#"{"error": "bad \" near api_key=\"my_real_secret; token=\", \"a\", \"sk-secret\"]"}"#,
                r#"{"error": "bad \" near api_key=\"[REDACTED]; token=\"[REDACTED]"}"#,
                &["my_real_secret", "sk-secret"][..],
            ),
            (
                r#"{"error": "bad \" near api_key=\"my_real_secret; token=\", {\"k\":\"sk-secret\"}]"}"#,
                r#"{"error": "bad \" near api_key=\"[REDACTED]; token=\"[REDACTED]"}"#,
                &["my_real_secret", "sk-secret"][..],
            ),
            (
                r#"{"error": "bad \" near api_key=\"my_real_secret; token=\", {\"k\":\"sk-secret\"}, \"sk-2\"]", "safe": "ok"}"#,
                r#"{"error": "bad \" near api_key=\"[REDACTED]; token=\"[REDACTED]", "safe": "ok"}"#,
                &["my_real_secret", "sk-secret", "sk-2"][..],
            ),
            (
                r#"{"arr": ["missing api_key=", "hello"]}"#,
                r#"{"arr": ["missing api_key=", "hello"]}"#,
                &[][..],
            ),
            (
                r#"{"arr": ["missing api_key=", "a", "hello"]}"#,
                r#"{"arr": ["missing api_key=", "a", "hello"]}"#,
                &[][..],
            ),
            (
                r#"{"arr": ["missing api_key=", {"k": "v"}]}"#,
                r#"{"arr": ["missing api_key=", {"k": "v"}]}"#,
                &[][..],
            ),
            (
                r#"{"error": "{\"arr\": [\"missing api_key=\", \"hello\"]}"}"#,
                r#"{"error": "{\"arr\": [\"missing api_key=\", \"hello\"]}"}"#,
                &[][..],
            ),
            (
                r#"{"arr": ["bad \" near api_key=\"my_real_secret; token=\", \"sk-secret\"]", "safe"]}"#,
                r#"{"arr": ["bad \" near api_key=\"[REDACTED]; token=\"[REDACTED]", "safe"]}"#,
                &["my_real_secret", "sk-secret"][..],
            ),
            (
                r#"{"arr": ["api_key=\"x token=\"", "hello"]}"#,
                r#"{"arr": ["api_key=\"[REDACTED]\"", "hello"]}"#,
                &["x token="][..],
            ),
            (
                r#"Error near ": api_key="["sk-1", "sk-2"]""#,
                r#"Error near ": api_key="[REDACTED]""#,
                &["sk-1", "sk-2"][..],
            ),
            (
                r#"Error near ": token="{"value":"sk-live-secret"}"""#,
                r#"Error near ": token="[REDACTED]"""#,
                &["sk-live-secret"][..],
            ),
            (
                r#"msg="missing token=" {"k":"v"}"#,
                r#"msg="missing token=" {"k":"v"}"#,
                &[][..],
            ),
            (
                r#"msg="missing token=" {"api_key":"sk-1"}"#,
                r#"msg="missing token=" {"api_key":"[REDACTED]"}"#,
                &["sk-1"][..],
            ),
            (
                r#"api_key="prefix {"k":"sk-secret"}"#,
                r#"api_key="[REDACTED]"#,
                &["sk-secret"][..],
            ),
            (
                "api_key=\"prefix {\"k\":\"sk-secret\"}\ninfo: ok",
                "api_key=\"[REDACTED]\ninfo: ok",
                &["sk-secret"][..],
            ),
            (
                r#"{"error": "bad \" near api_key=[\"token=\" \"sk-secret\"]"}"#,
                r#"{"error": "bad \" near api_key=[REDACTED]"}"#,
                &["sk-secret"][..],
            ),
            (
                r#"{"error": "bad \" near api_key=[\"Bearer \" \"sk-secret\"]"}"#,
                r#"{"error": "bad \" near api_key=[REDACTED]"}"#,
                &["sk-secret"][..],
            ),
            (
                r#"{"outer": "api_key=\''truncated", "safe": "ok"}"#,
                r#"{"outer": "api_key=\''[REDACTED]", "safe": "ok"}"#,
                &["truncated"][..],
            ),
            (
                r#"{"outer": "api_key=\\\'\'truncated", "safe": "ok"}"#,
                r#"{"outer": "api_key=\\\'\'[REDACTED]", "safe": "ok"}"#,
                &["truncated"][..],
            ),
            (
                r#"{"error": "api_key=\"prefix {\"k\":\"sk-secret\"}\"", "safe": "ok"}"#,
                r#"{"error": "api_key=\"[REDACTED]\"", "safe": "ok"}"#,
                &["sk-secret"][..],
            ),
            (
                r#"{"error": "api_key=\"prefix {\"k\":\"sk-secret\"}"}"#,
                r#"{"error": "api_key=\"[REDACTED]"}"#,
                &["sk-secret"][..],
            ),
            (
                r#"api_key='prefix {'k':'sk-secret'}'"#,
                r#"api_key='[REDACTED]'"#,
                &["sk-secret"][..],
            ),
            (
                r#"{"outer": "bad \" near api_key=\\\"\" {\"k\":\"v\"}", "safe": "ok"}"#,
                r#"{"outer": "bad \" near api_key=\\\"\" {\"k\":\"v\"}", "safe": "ok"}"#,
                &[][..],
            ),
            (
                r#"'unclosed; api_key=\'' 'safe': 'ok'"#,
                r#"'unclosed; api_key=\'' 'safe': 'ok'"#,
                &[][..],
            ),
            (
                r#"{"error": "bad \" near api_key=\"my_real_secret; token=\",\n \"sk-secret\"]"}"#,
                r#"{"error": "bad \" near api_key=\"[REDACTED]; token=\"[REDACTED]"}"#,
                &["my_real_secret", "sk-secret"][..],
            ),
            (
                r#"{"error": "bad \" near api_key=\"my_real_secret; token=\",\r \"sk-secret\"]"}"#,
                r#"{"error": "bad \" near api_key=\"[REDACTED]; token=\"[REDACTED]"}"#,
                &["my_real_secret", "sk-secret"][..],
            ),
            (
                r#"{"arr": ["error { near api_key=", "hello"]}"#,
                r#"{"arr": ["error { near api_key=", "hello"]}"#,
                &[][..],
            ),
            (
                r#"{"arr": ["Unexpected [ near api_key=", "hello"]}"#,
                r#"{"arr": ["Unexpected [ near api_key=", "hello"]}"#,
                &[][..],
            ),
            (
                "{\n  \"arr\": [\n    \"missing api_key=\", \"hello\"\n  ],\n  \"next\": \"ok\"\n}",
                "{\n  \"arr\": [\n    \"missing api_key=\", \"hello\"\n  ],\n  \"next\": \"ok\"\n}",
                &[][..],
            ),
            (
                r#"{"arr": ["missing api_key=",\n "hello"]}"#,
                r#"{"arr": ["missing api_key=",\n "hello"]}"#,
                &[][..],
            ),
            (
                r#"{"arr": ["missing api_key=", {\n"k": "v"}]}"#,
                r#"{"arr": ["missing api_key=", {\n"k": "v"}]}"#,
                &[][..],
            ),
            (
                r#"{"error": "\"missing api_key=\" {\n\"k\": \"v\"}"}"#,
                r#"{"error": "\"missing api_key=\" {\n\"k\": \"v\"}"}"#,
                &[][..],
            ),
            (
                r#"{"error": "api_key=\" {\n\"k\": \"sk-secret\"}"}"#,
                r#"{"error": "api_key=\"[REDACTED]"}"#,
                &["sk-secret"][..],
            ),
            (
                r#"\" [ 'missing api_key=\\\'', 'hello' ] \""#,
                r#"\" [ 'missing api_key=\\\'', 'hello' ] \""#,
                &[][..],
            ),
            (
                r#"[ \" 'missing api_key=\\\'', 'sk-secret' ] \""#,
                r#"[ \" 'missing api_key=\\\''[REDACTED] \""#,
                &["sk-secret"][..],
            ),
            (
                "api_key=[\"\n\", user=bob",
                "api_key=[REDACTED]\n\", user=bob",
                &[][..],
            ),
            (
                "token=abc\x0Bsafe=1",
                "token=[REDACTED]\x0Bsafe=1",
                &["abc"][..],
            ),
            (
                "token=abc\x0Csafe=1",
                "token=[REDACTED]\x0Csafe=1",
                &["abc"][..],
            ),
            (
                "-----BEGIN A----------END A-------tail",
                "[REDACTED_PEM]tail",
                &[][..],
            ),
            (
                "api_key=[\n\napi_key=[\n\napi_key=[\"\\\\\\\"abc\", user=bob",
                "api_key=[REDACTED]\n\napi_key=[REDACTED]\n\napi_key=[REDACTED]",
                &["abc"][..],
            ),
            (
                "api_key=[\n\napi_key=[\n\napi_key=[\"\\\\\\\"\n\", user=bob",
                "api_key=[REDACTED]\n\napi_key=[REDACTED]\n\napi_key=[REDACTED]\n\", user=bob",
                &[][..],
            ),
            (
                r#"api_key="\nonSecret=" "secret""#,
                r#"api_key="[REDACTED]" "secret""#,
                &["nonSecret"][..],
            ),
            (
                r#"Bearer "\nonSecret=" "secret""#,
                r#"Bearer "[REDACTED]" "secret""#,
                &["nonSecret"][..],
            ),
            (
                r#"api_key="C:\nonSecret=" "sk-secret""#,
                r#"api_key="[REDACTED]" "sk-secret""#,
                &["nonSecret"][..],
            ),
            (
                r#"api_key="\non_secret=" "secret""#,
                r#"api_key="[REDACTED]" "secret""#,
                &["non_secret"][..],
            ),
            (
                r#"api_key="\\nonSecret=" "secret""#,
                r#"api_key="[REDACTED]" "secret""#,
                &["nonSecret"][..],
            ),
            (
                r#"api_key="prefix " "\nmaxToken": 100"#,
                r#"api_key="[REDACTED]" "\nmaxToken": 100"#,
                &["prefix"][..],
            ),
            (
                r"token=abc\\nonSecret=false",
                "token=[REDACTED]",
                &["abc"][..],
            ),
            (
                r#"api_key="D:\app\token="my_secret"""#,
                r#"api_key="[REDACTED]token="[REDACTED]"""#,
                &["my_secret"][..],
            ),
            (
                r#"api_key="err\\token="my_secret"""#,
                r#"api_key="[REDACTED]token="[REDACTED]"""#,
                &["my_secret"][..],
            ),
            (
                r#"api_key="D:\app\token=" "my_secret""#,
                r#"api_key="[REDACTED]" "my_secret""#,
                &["token="][..],
            ),
            (
                r#"api_key="\ntoken=" "my_secret""#,
                r#"api_key="[REDACTED]" "my_secret""#,
                &["token="][..],
            ),
            (
                r#"Bearer "\ntoken=" "my_secret""#,
                r#"Bearer "[REDACTED]" "my_secret""#,
                &["token="][..],
            ),
            (
                r#"api_key="token=" "my_secret""#,
                r#"api_key="[REDACTED]" "my_secret""#,
                &["token="][..],
            ),
            (
                r#"Bearer "token=" "my_secret""#,
                r#"Bearer "[REDACTED]" "my_secret""#,
                &["token="][..],
            ),
            (
                r#"api_key="token=", "sk-secret"]"#,
                r#"api_key="token="[REDACTED]"#,
                &["sk-secret"][..],
            ),
            (
                r#"api_key="token=", "my_secret""#,
                r#"api_key="[REDACTED]", "my_secret""#,
                &["token="][..],
            ),
            (
                "api_key=\"token=\", \"sk-secret\"\n]",
                "api_key=\"[REDACTED]\", \"sk-secret\"\n]",
                &["token="][..],
            ),
            (
                "api_key=\"token=\", \"my_secret\",\n \"other\"]",
                "api_key=\"[REDACTED]\", \"my_secret\",\n \"other\"]",
                &["token="][..],
            ),
            (
                "api_key=\"token=\",\n \"sk-secret\"]",
                "api_key=\"token=\"[REDACTED]",
                &["sk-secret"][..],
            ),
            (
                r#"api_key="D:\app\refresh_token="my_secret"""#,
                r#"api_key="[REDACTED]refresh_token="[REDACTED]"""#,
                &["my_secret"][..],
            ),
            (
                r#"api_key="SECRET \tempToken="my_secret"""#,
                r#"api_key="[REDACTED]tempToken="[REDACTED]"""#,
                &["my_secret"][..],
            ),
            (
                r#"api_key="D:\app\token.secret="my_secret"""#,
                r#"api_key="[REDACTED]token.secret="[REDACTED]"""#,
                &["my_secret"][..],
            ),
            (
                r#"api_key="foo\nauth.token="my_secret"""#,
                r#"api_key="[REDACTED]\nauth.token="[REDACTED]"""#,
                &["my_secret"][..],
            ),
            (
                r#"api_key="Bearer " "my_secret""#,
                r#"api_key="[REDACTED]" "my_secret""#,
                &["Bearer"][..],
            ),
            (
                r#"api_key="token="my_secret"""#,
                r#"api_key="token="[REDACTED]"""#,
                &["my_secret"][..],
            ),
            (
                r#"Bearer "token="my_secret"""#,
                r#"Bearer "token="[REDACTED]"""#,
                &["my_secret"][..],
            ),
            (
                "api_key=\"token=\";\nuser=bob",
                "api_key=\"[REDACTED]\";\nuser=bob",
                &["token="][..],
            ),
            (
                r#"api_key="C:\nmaxToken="my_secret"""#,
                r#"api_key="[REDACTED]"my_secret"""#,
                &["maxToken"][..],
            ),
            (
                r#"api_key="\tnonSecret=" "secret""#,
                r#"api_key="[REDACTED]" "secret""#,
                &["nonSecret"][..],
            ),
            (
                r#"api_key="\rmaxToken=" "secret""#,
                r#"api_key="[REDACTED]" "secret""#,
                &["maxToken"][..],
            ),
            (
                r"token=abc\\tnonSecret=false",
                "token=[REDACTED]",
                &["abc"][..],
            ),
            (
                r"token=abc\\rnonSecret=false",
                "token=[REDACTED]",
                &["abc"][..],
            ),
            (
                r#"{"error":"token=\\\\nBearer my_secret"}"#,
                r#"{"error":"token=\\\\nBearer [REDACTED]"}"#,
                &["my_secret"][..],
            ),
            (
                r"api_key=[1]\tBearer my_secret",
                r"api_key=[REDACTED]\tBearer [REDACTED]",
                &["my_secret"][..],
            ),
            (
                r"api_key=[1]\\napi_key: my_secret",
                r"api_key=[REDACTED]\\napi_key: [REDACTED]",
                &["my_secret"][..],
            ),
            (
                r#"Upstream error "token\u003dmy_secret_123""#,
                r#"Upstream error "token=[REDACTED]""#,
                &["my_secret_123"][..],
            ),
            (
                r#"{"error": "rejected \"api_key\\u003dmy_secret_123\""}"#,
                r#"{"error": "rejected \"api_key=[REDACTED]\""}"#,
                &["my_secret_123"][..],
            ),
            (
                r#"{"error": "bad auth; \"Authorization\\u003a DPoP my_secret\""}"#,
                r#"{"error": "bad auth; \"Authorization: [REDACTED]\""}"#,
                &["my_secret"][..],
            ),
            (
                r#"{"error": "bad \" near api_key=[\"\" \"my_secret\"]"}"#,
                r#"{"error": "bad \" near api_key=[REDACTED]"}"#,
                &["my_secret"][..],
            ),
            (
                r#"{"error": "bad \" near api_key=[\" \" \"my_secret\"]"}"#,
                r#"{"error": "bad \" near api_key=[REDACTED]"}"#,
                &["my_secret"][..],
            ),
            (
                "clients'token': 'my_secret'",
                "clients'token': '[REDACTED]'",
                &["my_secret"][..],
            ),
            (
                "user's'api_key':'my_secret'",
                "user's'api_key':'[REDACTED]'",
                &["my_secret"][..],
            ),
            (
                r#"{"error": "Set-Cookie:\r\n  session=super_secret; HttpOnly"}"#,
                r#"{"error": "Set-Cookie:\r\n  [REDACTED]"}"#,
                &["super_secret"][..],
            ),
            (
                r#"{"error": "Cookie:\n  sid=super_secret"}"#,
                r#"{"error": "Cookie:\n  [REDACTED]"}"#,
                &["super_secret"][..],
            ),
            (
                r#"{"error": "Cookie: a=1;\r\n  sid=super_secret"}"#,
                r#"{"error": "Cookie: [REDACTED]"}"#,
                &["super_secret"][..],
            ),
            (
                r#"{"error": "token=\n  'my_secret'"}"#,
                r#"{"error": "token=\n  '[REDACTED]'"}"#,
                &["my_secret"][..],
            ),
            (
                r#"{"error": "key:\n  'my_secret'"}"#,
                r#"{"error": "key:\n  '[REDACTED]'"}"#,
                &["my_secret"][..],
            ),
            (
                r#"{"error": "bad \" near line1\n api_key=[\", live_secret_val\", \"other_secret\"]"}"#,
                r#"{"error": "bad \" near line1\n api_key=[REDACTED]"}"#,
                &["live_secret_val", "other_secret"][..],
            ),
            (
                r#"bad " near \n api_key=[", live_secret_val", "other_secret"]"#,
                r#"bad " near \n api_key=[REDACTED]"#,
                &["live_secret_val", "other_secret"][..],
            ),
            (
                r#"bad " near \n Bearer " my_secret""#,
                r#"bad " near \n Bearer "[REDACTED]""#,
                &["my_secret"][..],
            ),
            (
                r#"bad " near x_token=1 \n api_key=[", live_secret_val", "other_secret"]"#,
                r#"bad " near x_token=[REDACTED] \n api_key=[REDACTED]"#,
                &["live_secret_val", "other_secret"][..],
            ),
            (
                r#"bad " near x_token=1 \n Bearer " my_secret""#,
                r#"bad " near x_token=[REDACTED] \n Bearer "[REDACTED]""#,
                &["my_secret"][..],
            ),
            (
                r#"bad " near \n Authorization: DPoP " my_secret""#,
                r#"bad " near \n Authorization: [REDACTED]"#,
                &["my_secret"][..],
            ),
            (
                r#"bad " near x_token=1 \n token="/secret_val""#,
                r#"bad " near x_token=[REDACTED] \n token="[REDACTED]""#,
                &["secret_val"][..],
            ),
            (
                r#"bad " near \" x_token=1 \n api_key=[", live_secret_val", "other_secret"]"#,
                r#"bad " near \" x_token=[REDACTED] \n api_key=[REDACTED]"#,
                &["live_secret_val", "other_secret"][..],
            ),
            (
                r#"bad " near x_token=1 \\n Bearer\\t" my_secret""#,
                r#"bad " near x_token=[REDACTED] \\n Bearer\\t"[REDACTED]""#,
                &["my_secret"][..],
            ),
            (
                r#"Upstream error "token\u003dmy_secret_123 " ok"#,
                r#"Upstream error "token=[REDACTED] " ok"#,
                &["my_secret_123"][..],
            ),
            (
                r#"Upstream error "missing [ token\u003dmy_secret_123 " ok"#,
                r#"Upstream error "missing [ token=[REDACTED] " ok"#,
                &["my_secret_123"][..],
            ),
            (
                r#"bad " near x_token=1 \n Bearer \\" my_secret""#,
                r#"bad " near x_token=[REDACTED] \n Bearer \\"[REDACTED]""#,
                &["my_secret"][..],
            ),
            (
                r#"bad " near x_token=1 \n token=\\" my_secret""#,
                r#"bad " near x_token=[REDACTED] \n token=\\"[REDACTED]""#,
                &["my_secret"][..],
            ),
            (
                r#"Upstream error "token\u003dmy_secret_123 token=\\\\n\\\\t" ok"#,
                r#"Upstream error "token=[REDACTED] token=[REDACTED]" ok"#,
                &["my_secret_123"][..],
            ),
            (
                r#"Upstream error "token\u003dmy_secret_123 Bearer \\n\\t" ok"#,
                r#"Upstream error "token=[REDACTED] Bearer \\n\\t" ok"#,
                &["my_secret_123"][..],
            ),
            (
                r#"Upstream error "token\u003dmy_secret_123 path=C:\\\\dir\\\\" ok"#,
                r#"Upstream error "token=[REDACTED] path=C:\\\\dir\\\\" ok"#,
                &["my_secret_123"][..],
            ),
            (
                r#"bad " near x_token=1 \n Bearer\\t" my_secret""#,
                r#"bad " near x_token=[REDACTED] \n Bearer\\t"[REDACTED]""#,
                &["my_secret"][..],
            ),
            (
                r#"bad " near x_token=1 \n api_key=[\n  ", live_secret_val"\n]"#,
                r#"bad " near x_token=[REDACTED] \n api_key=[REDACTED]"#,
                &["live_secret_val"][..],
            ),
            (
                r#"bad " near \" x_token=1 \n api_key=[\n  ", live_secret_val"\n]"#,
                r#"bad " near \" x_token=[REDACTED] \n api_key=[REDACTED]"#,
                &["live_secret_val"][..],
            ),
            (
                r#"bad " near x_token=1 \n api_key=[\"a]b\"\n  ", live_secret_val"\n]"#,
                r#"bad " near x_token=[REDACTED] \n api_key=[REDACTED]"#,
                &["live_secret_val"][..],
            ),
            (
                r#"bad " near x_token=1 \n api_key=[\n  \"hello\n  ", live_secret_val"\n]"#,
                r#"bad " near x_token=[REDACTED] \n api_key=[REDACTED]"#,
                &["live_secret_val"][..],
            ),
            (
                r#"bad " near x_token=1 \n api_key=[\n  "hello\n  ", "live_secret_val"\n]"#,
                r#"bad " near x_token=[REDACTED] \n api_key=[REDACTED]"#,
                &["live_secret_val"][..],
            ),
            (
                r#"{"error": "bad \" near x_token=1 \n a\\\"b \n api_key=[\n  \\\"a]b\\\"\n  \", live_secret_val\"\n]"}"#,
                r#"{"error": "bad \" near x_token=[REDACTED] \n a\\\"b \n api_key=[REDACTED]"}"#,
                &["live_secret_val"][..],
            ),
            (
                r#"bad " near x_token=1 \n "hello \n api_key=[\n  \"hello\n  ", live_secret_val"\n]"#,
                r#"bad " near x_token=[REDACTED] \n "hello \n api_key=[REDACTED]"#,
                &["live_secret_val"][..],
            ),
            (
                r#"bad " near x_token=1 \n api_key=['a]b'\n  ", live_secret_val"\n]"#,
                r#"bad " near x_token=[REDACTED] \n api_key=[REDACTED]"#,
                &["live_secret_val"][..],
            ),
            (
                r#"bad " near x_token=1 \n foo=\"a\" api_key=[\"b]c\"\n  ", live_secret_val"\n]"#,
                r#"bad " near x_token=[REDACTED] \n foo=\"a\" api_key=[REDACTED]"#,
                &["live_secret_val"][..],
            ),
            (
                r#"bad " near x_token=1 \n Bearer\\\t" my_secret""#,
                r#"bad " near x_token=[REDACTED] \n Bearer\\\t"[REDACTED]""#,
                &["my_secret"][..],
            ),
            (
                r#"bad " near x_token=1 \n token=\\\t" my_secret""#,
                r#"bad " near x_token=[REDACTED] \n token=\\\t"[REDACTED]""#,
                &["my_secret"][..],
            ),
            (
                r#"bad " near x_token=1 \n Authorization: Bearer\\\t" my_secret""#,
                r#"bad " near x_token=[REDACTED] \n Authorization: [REDACTED]"#,
                &["my_secret"][..],
            ),
            (
                r#"Upstream error "Set-Cookie:\r\n  session=super_secret; HttpOnly " ok"#,
                r#"Upstream error "Set-Cookie:\r\n  [REDACTED] " ok"#,
                &["super_secret"][..],
            ),
            (
                r#"bad " near x_token=1 \n api_key=[\n  live_secret_val\n  " msg="ok""#,
                r#"bad " near x_token=[REDACTED] \n api_key=[REDACTED]" msg="ok""#,
                &["live_secret_val"][..],
            ),
            (
                r#"bad " near x_token=1 \n api_key=[\n  live_secret_val\n  ""#,
                r#"bad " near x_token=[REDACTED] \n api_key=[REDACTED]""#,
                &["live_secret_val"][..],
            ),
            (
                r#"bad " near x_token=1 \n api_key='secret1\nsecret2' " msg="ok""#,
                r#"bad " near x_token=[REDACTED] \n api_key='[REDACTED]' " msg="ok""#,
                &["secret1", "secret2"][..],
            ),
            (
                r#"bad " near token\u003dhidden_secret \n api_key=[\n  live_secret_val\n  " msg="ok""#,
                r#"bad " near token=[REDACTED] \n api_key=[REDACTED]" msg="ok""#,
                &["hidden_secret", "live_secret_val"][..],
            ),
            (
                r#"bad " near token\u003dhidden_secret \n api_key=[\n  live_secret_val\n  ""#,
                r#"bad " near token=[REDACTED] \n api_key=[REDACTED]""#,
                &["hidden_secret", "live_secret_val"][..],
            ),
            (
                r#"bad " near token\u003dhidden_secret \n api_key='secret1\nsecret2' " msg="ok""#,
                r#"bad " near token=[REDACTED] \n api_key='[REDACTED]' " msg="ok""#,
                &["hidden_secret", "secret1", "secret2"][..],
            ),
            (
                r#"bad " near api_key=sec1\u0020sec2 " ok"#,
                r#"bad " near api_key=[REDACTED] " ok"#,
                &["sec1", "sec2"][..],
            ),
            (
                r#"bad " near api_key=\u0022my secret\u0022 " ok"#,
                r#"bad " near api_key=\"[REDACTED]\" " ok"#,
                &["my secret", "secret"][..],
            ),
            (
                r#"bad " near Authorization: Bearer \u0022my secret\u0022 " ok"#,
                r#"bad " near Authorization: [REDACTED] " ok"#,
                &["my secret", "secret"][..],
            ),
            (
                r#"bad " near api_key=\u0027my secret\u0027 " ok"#,
                r#"bad " near api_key='[REDACTED]' " ok"#,
                &["my secret", "secret"][..],
            ),
            (
                r#"bad " near \n Authorization: Bearer\f\"my secret\" " ok"#,
                r#"bad " near \n Authorization: [REDACTED] " ok"#,
                &["my secret", "secret"][..],
            ),
            (
                r#"bad " near \n Authorization:\f\"my secret\" " ok"#,
                r#"bad " near \n Authorization:[REDACTED]\"[REDACTED]\" " ok"#,
                &["my secret", "secret"][..],
            ),
            (
                r#"bad " near \n Bearer\f\"my secret\" " ok"#,
                r#"bad " near \n Bearer\f\"[REDACTED]\" " ok"#,
                &["my secret", "secret"][..],
            ),
            (
                r#"bad " near token=\u005b\n  live_secret_val\n\u005d " ok"#,
                r#"bad " near token=[REDACTED] " ok"#,
                &["live_secret_val"][..],
            ),
            (
                r#"bad " near token=\u002d----BEGIN PRIVATE KEY-----\nMIIEsecret\n-----END PRIVATE KEY----- " ok"#,
                r#"bad " near token=[REDACTED_PEM] " ok"#,
                &["MIIEsecret"][..],
            ),
            (
                r#"bad " near x_token=1 https:\/\/user:secret@proxy.local\/v1 " ok"#,
                r#"bad " near x_token=[REDACTED] https://user:[REDACTED]@proxy.local/v1 " ok"#,
                &["secret"][..],
            ),
            (
                r#"bad " near api_key=\u0022my secret\u0022 \n token=[\n  very_long_live_secret_val\n  " msg="ok""#,
                r#"bad " near api_key=\"[REDACTED]\" \n token=[REDACTED]" msg="ok""#,
                &["my secret", "very_long_live_secret_val"][..],
            ),
            (
                r#"bad " near token=\u002d----BEGIN PRIVATE KEY-----\nMIIEsecret\n-----END PRIVATE KEY----- \n api_key='secret1\nsecret2' " ok"#,
                r#"bad " near token=[REDACTED_PEM] \n api_key='[REDACTED]' " ok"#,
                &["MIIEsecret", "secret1", "secret2"][..],
            ),
            (
                r#"bad " near token=\u005b\n  secretA\n\u005d api_key=[\n  secretB\n  " msg="ok""#,
                r#"bad " near token=[REDACTED] api_key=[REDACTED]" msg="ok""#,
                &["secretA", "secretB"][..],
            ),
            (
                r#"bad " near {\"a\":\"token\\u003dmy_secret\"} api_key=[\n  live_secret_val\n  " msg="ok""#,
                r#"bad " near {\"a\":\"token=[REDACTED]\"} api_key=[REDACTED]" msg="ok""#,
                &["my_secret", "live_secret_val"][..],
            ),
            (
                r#"bad " near token=\u002d----BEGIN A-----\nsecret\n-----END A-----more " ok"#,
                r#"bad " near token=[REDACTED] " ok"#,
                &["secret", "more"][..],
            ),
            (
                r#"bad " near https://user:\u002d----BEGIN A-----\nsecret\n-----END A-----@host/v1 " ok"#,
                r#"bad " near https://user:[REDACTED]@host/v1 " ok"#,
                &["secret"][..],
            ),
            (
                r#"bad " near Bearer \u002d----BEGIN A-----\nsecret\n-----END A-----more " ok"#,
                r#"bad " near Bearer [REDACTED] " ok"#,
                &["secret", "more"][..],
            ),
            (
                r#"bad " near token=\u005bREDACTED " ok"#,
                r#"bad " near token=[REDACTED]" ok"#,
                &["REDACTED \""][..],
            ),
            (
                r#"bad " near \uD83D\uDE00 é token\u003dhidden \n api_key=[\n  live_secret_val\n  " msg="ok""#,
                r#"bad " near 😀 é token=[REDACTED] \n api_key=[REDACTED]" msg="ok""#,
                &["hidden", "live_secret_val"][..],
            ),
            (
                r#"bad " near \n Authorization: Bearer\u000b\"my secret\" " ok"#,
                r#"bad " near \n Authorization: [REDACTED] " ok"#,
                &["my secret", "secret"][..],
            ),
            (
                r#"bad " near \n Bearer\u000b\"my secret\" " ok"#,
                r#"bad " near \n Bearer\u000b\"[REDACTED]\" " ok"#,
                &["my secret", "secret"][..],
            ),
            (
                r#"bad " near token=x\u0020api_key=\u0022my secret\u0022 " ok"#,
                r#"bad " near token=[REDACTED] " ok"#,
                &["my secret", "secret"][..],
            ),
            (
                r#"bad " near "token\u003dSECRET_123 Bearer ".foo"#,
                r#"bad " near "token=[REDACTED] Bearer "[REDACTED]"#,
                &["SECRET_123"][..],
            ),
            (
                r#"bad " near "token\u003dSECRET_123 api_key=", "sk-2""#,
                r#"bad " near "token=[REDACTED] api_key="[REDACTED]"sk-2""#,
                &["SECRET_123"][..],
            ),
            (
                r#"bad " near "\u002d----BEGIN PRIVATE KEY-----\nMIIE_SECRET\n-----END PRIVATE KEY----- api_key=[1".", "2"]"#,
                r#"bad " near "[REDACTED_PEM] api_key=[REDACTED]"#,
                &["MIIE_SECRET"][..],
            ),
            (
                r#"bad " near "\u002d----BEGIN PRIVATE KEY-----\nMIIE_SECRET\n-----END PRIVATE KEY----- api_key=", "sk-2""#,
                r#"bad " near "[REDACTED_PEM] api_key="[REDACTED]"sk-2""#,
                &["MIIE_SECRET"][..],
            ),
            (
                r#"bad " near "https:\/\/user:my_secret@host\/v1 api_key=", "sk-2""#,
                r#"bad " near "https://user:[REDACTED]@host/v1 api_key="[REDACTED]"sk-2""#,
                &["my_secret"][..],
            ),
            (
                r#"bad " near "token\u003dSECRET_api_key=[1".", "2"]"#,
                r#"bad " near "token=[REDACTED]"[REDACTED]"#,
                &["SECRET_api_key"][..],
            ),
            (
                r#"SyntaxError: unexpected " before {"error": "token\u003dSECRET_123"}"#,
                r#"SyntaxError: unexpected " before {"error": "token=[REDACTED]"}"#,
                &["SECRET_123"][..],
            ),
            (
                r#"SyntaxError: unexpected " near "token\u003dSECRET_123""#,
                r#"SyntaxError: unexpected " near "token=[REDACTED]""#,
                &["SECRET_123"][..],
            ),
            (
                r#"unexpected " before {"error": "\u002d----BEGIN PRIVATE KEY-----\nMIIE_SECRET\n-----END PRIVATE KEY-----"}"#,
                r#"unexpected " before {"error": "[REDACTED_PEM]"}"#,
                &["MIIE_SECRET"][..],
            ),
            (
                r#"{"x\u002dapi\u002dkey": "SECRET"}"#,
                r#"{"x\u002dapi\u002dkey": "[REDACTED]"}"#,
                &["SECRET"][..],
            ),
            (
                r#"{"x\u002dapi\u002dkey": secret_unquoted}"#,
                r#"{"x\u002dapi\u002dkey": [REDACTED]}"#,
                &["secret_unquoted"][..],
            ),
            (
                r#"{"x\u002dapi\u002dkey": 123456}"#,
                r#"{"x\u002dapi\u002dkey": [REDACTED]}"#,
                &["123456"][..],
            ),
            (
                r#"{"x\u002dauthorization": CustomScheme tok_secret}"#,
                r#"{"x\u002dauthorization": [REDACTED]}"#,
                &["tok_secret"][..],
            ),
            (
                r#"{"set\u002dcookie": "sid=SECRET"}"#,
                r#"{"set\u002dcookie": "[REDACTED]"}"#,
                &["SECRET"][..],
            ),
            (
                r#"{"to\u006ben": "SECRET"}"#,
                r#"{"to\u006ben": "[REDACTED]"}"#,
                &["SECRET"][..],
            ),
            (
                r#"bad " near api_key="sk-1"access_token":"sk-2" "token\u003dSECRET""#,
                r#"bad " near api_key="[REDACTED]"access_token":"[REDACTED]" "token=[REDACTED]""#,
                &["sk-1", "sk-2", "SECRET"][..],
            ),
            (
                r#"bad " near api_key="sk-1"access_token":"sk-2" api_key=[1" "2]"#,
                r#"bad " near api_key="[REDACTED]"access_token":"[REDACTED]" api_key=[REDACTED]"#,
                &["sk-1", "sk-2"][..],
            ),
            (
                r#"api_key={"k":1}\"tail\""#,
                r#"api_key=[REDACTED]\"tail\""#,
                &["\"k\":1"][..],
            ),
            (
                r#"api_key=[REDACTED]\"tail\""#,
                r#"api_key=[REDACTED]\"tail\""#,
                &[][..],
            ),
            (
                r#"api_key={"k":1}\\\\\"my_secret\\\""#,
                "api_key=[REDACTED]",
                &["my_secret"][..],
            ),
            (
                r#"api_key=[REDACTED]\\\\\"my_secret\\\""#,
                "api_key=[REDACTED]",
                &["my_secret"][..],
            ),
            (
                r#"{"token\u003dSECRET_123": "ok"}"#,
                r#"{"token=[REDACTED]": "ok"}"#,
                &["SECRET_123"][..],
            ),
            (
                r#"{"\u002d----BEGIN PRIVATE KEY-----\nMIIE_SECRET\n-----END PRIVATE KEY-----": "ok"}"#,
                r#"{"[REDACTED_PEM]": "ok"}"#,
                &["MIIE_SECRET"][..],
            ),
            (
                r#""https:\/\/user:my_secret@host\/v1": 500"#,
                r#""https://user:[REDACTED]@host/v1": 500"#,
                &["my_secret"][..],
            ),
            (
                r#"Failed "https:\/\/user:my_secret@host\/v1": 500"#,
                r#"Failed "https://user:[REDACTED]@host/v1": 500"#,
                &["my_secret"][..],
            ),
            (
                r#"{"a":1,"foo\u002dbar": "api_key=SECRET"}"#,
                r#"{"a":1,"foo\u002dbar": "api_key=[REDACTED]"}"#,
                &["SECRET"][..],
            ),
            (
                r#"{"\"foo": "api_key=SECRET"}"#,
                r#"{"\"foo": "api_key=[REDACTED]"}"#,
                &["SECRET"][..],
            ),
            (
                r#"{"headers.x\u002dapi\u002dkey": "SECRET"}"#,
                r#"{"headers.x\u002dapi\u002dkey": "[REDACTED]"}"#,
                &["SECRET"][..],
            ),
            (
                r#"{"oauth.access\u005ftoken": "SECRET"}"#,
                r#"{"oauth.access\u005ftoken": "[REDACTED]"}"#,
                &["SECRET"][..],
            ),
            (
                r#"{"headers\u002fauthorization": "CustomScheme SECRET"}"#,
                r#"{"headers\u002fauthorization": "[REDACTED]"}"#,
                &["SECRET"][..],
            ),
            (
                r#"{"token\u003av1": "SECRET"}"#,
                r#"{"token\u003av1": "[REDACTED]"}"#,
                &["SECRET"][..],
            ),
            (
                r#"{"auth.token\u003av1": "SECRET"}"#,
                r#"{"auth.token\u003av1": "[REDACTED]"}"#,
                &["SECRET"][..],
            ),
            (
                r#"{"err":"x\u002dapi\u002dkey"\t: "secret""#,
                r#"{"err":"x\u002dapi\u002dkey"\t: "[REDACTED]""#,
                &["secret"][..],
            ),
            (
                r#"bad " near "token\u003dSECRET\token=[1".", "2"]"#,
                r#"bad " near "token=[REDACTED]\token=[REDACTED]"[REDACTED]"#,
                &["SECRET"][..],
            ),
            (
                r#"bad " near "token\u003dSECRET\refresh_token=[1".", "2"]"#,
                r#"bad " near "token=[REDACTED]\refresh_token=[REDACTED]"[REDACTED]"#,
                &["SECRET"][..],
            ),
            (
                r#"bad " near "token\u003dSECRET_1 \u0041_api_key=[1".", "2"]"#,
                r#"bad " near "token=[REDACTED] A_api_key=[REDACTED]"[REDACTED]"#,
                &["SECRET_1"][..],
            ),
            (
                r#"bad " near "x\u002dapi\u002dkey=[1", "my_secret_value"]"#,
                r#"bad " near "x-api-key=[REDACTED]"[REDACTED]"#,
                &["my_secret_value"][..],
            ),
            (
                r#"{"x\u002dapi\u002dkey=[1", "my_secret_value"]}"#,
                r#"{"x-api-key=[REDACTED]"[REDACTED]}"#,
                &["my_secret_value"][..],
            ),
            (
                r#"bad " near "api_key\u003d[1", "my_secret_value"]"#,
                r#"bad " near "api_key=[REDACTED]"[REDACTED]"#,
                &["my_secret_value"][..],
            ),
            (
                r#"bad " near "\u0074oken=[1", "my_secret_value"]"#,
                r#"bad " near "token=[REDACTED]"[REDACTED]"#,
                &["my_secret_value"][..],
            ),
            (
                r#"bad " near "x\u002dapi\u002dkey=[1", "my_secret_value""#,
                r#"bad " near "x-api-key=[REDACTED]"[REDACTED]"#,
                &["my_secret_value"][..],
            ),
            (
                r#"bad " near "Authorization\u003a DPoP "my_secret_value""#,
                r#"bad " near "Authorization: [REDACTED] "[REDACTED]""#,
                &["my_secret_value"][..],
            ),
            (
                r#"bad " near "Authorization\u003a DPoP " my_secret_value""#,
                r#"bad " near "Authorization: [REDACTED] "[REDACTED]""#,
                &["my_secret_value"][..],
            ),
            (
                r#"bad " near "x\u002dapi\u002dkey="my_secret_value""#,
                r#"bad " near "x-api-key="[REDACTED]""#,
                &["my_secret_value"][..],
            ),
            (
                r#"bad " near "api_key\u003d", live_secret_value""#,
                r#"bad " near "api_key="[REDACTED]""#,
                &["live_secret_value"][..],
            ),
            (
                r#"bad " near "Bearer\u0020"my_secret_value""#,
                r#"bad " near "Bearer "[REDACTED]""#,
                &["my_secret_value"][..],
            ),
            (
                r#"{"x\u002dapi\u002dkey=[1": "ok"}"#,
                r#"{"x-api-key=[REDACTED]": "ok"}"#,
                &[][..],
            ),
            (
                r#"bad " near "token\u003d123" normal_text"#,
                r#"bad " near "token=[REDACTED]" normal_text"#,
                &["123"][..],
            ),
            (
                r#"bad " near "x\u002dapi\u002dkey="my_secret_value" api_key=[1", "LIVE_SECRET"]"#,
                r#"bad " near "x-api-key="[REDACTED]" api_key=[REDACTED]"#,
                &["my_secret_value", "LIVE_SECRET"][..],
            ),
            (
                r#"bad " near "x\u002dapi\u002dkey=" my_secret" api_key=[1", "LIVE_SECRET"]"#,
                r#"bad " near "x-api-key="[REDACTED]" api_key=[REDACTED]"#,
                &["my_secret", "LIVE_SECRET"][..],
            ),
            (
                r#"bad " near "token\u003dSECRET_api_key=[1".", "2"] api_key=[1", "LIVE_SECRET"]"#,
                r#"bad " near "token=[REDACTED]"[REDACTED] api_key=[REDACTED]"#,
                &["SECRET", "LIVE_SECRET"][..],
            ),
            (
                r#"bad " near "x\u002dapi\u002dkey=[1", "2"] api_key=[1", "LIVE_SECRET"]"#,
                r#"bad " near "x-api-key=[REDACTED]"[REDACTED] api_key=[REDACTED]"#,
                &["LIVE_SECRET"][..],
            ),
            (
                "bad \" near \"x\\u002dapi\\u002dkey=[1\",\n\"2\"] api_key=[1\", \"LIVE_SECRET\"]",
                "bad \" near \"x-api-key=[REDACTED]\"[REDACTED] api_key=[REDACTED]",
                &["LIVE_SECRET"][..],
            ),
            (
                r#"bad " near "x\u002dapi\u002dkey=[\n  live_secret_val\n  ", "other_secret"]"#,
                r#"bad " near "x-api-key=[REDACTED]"[REDACTED]"#,
                &["live_secret_val", "other_secret"][..],
            ),
            (
                r#"bad " near "x\u002dapi\u002dkey=[\n  token=INNER_SECRET\n  live_secret_val\n  ", "other_secret"]"#,
                r#"bad " near "x-api-key=[REDACTED]"[REDACTED]"#,
                &["INNER_SECRET", "live_secret_val", "other_secret"][..],
            ),
            (
                r#"bad " near "x\u002dapi\u002dkey=[\n} safe=1""#,
                r#"bad " near "x-api-key=[REDACTED]\n} safe=1""#,
                &[][..],
            ),
            (
                r#"bad \" near "x\u002dapi\u002dkey"\\t: "SECRET""#,
                r#"bad \" near "x\u002dapi\u002dkey"\\t: "[REDACTED]""#,
                &["SECRET"][..],
            ),
            (
                r#"bad " near "x\u002dapi\u002dkey=[1", "2"]secret_tail"#,
                r#"bad " near "x-api-key=[REDACTED]"[REDACTED]"#,
                &["secret_tail"][..],
            ),
            (
                r#"bad " near "x\u002dapi\u002dkey=[1", "2"]["sk-secret"]"#,
                r#"bad " near "x-api-key=[REDACTED]"[REDACTED]"#,
                &["sk-secret"][..],
            ),
            (
                r#"msg='bad " near "x\u002dapi\u002dkey="my_secret', safe='ok'"#,
                r#"msg='bad " near "x-api-key="[REDACTED]', safe='ok'"#,
                &["my_secret"][..],
            ),
            (
                r#"msg='bad " near "x\u002dapi\u002dkey=[1", "my_secret', safe='ok'"#,
                r#"msg='bad " near "x-api-key=[REDACTED]"[REDACTED]', safe='ok'"#,
                &["my_secret"][..],
            ),
            (
                r#"bad " near "token\u003d"\n" safe=1"#,
                r#"bad " near "token\u003d"\n" safe=1"#,
                &[][..],
            ),
            (
                "token=abc\\\\n\\\"\n\\\"next=1",
                "token=[REDACTED]\\\"\n\\\"next=1",
                &["abc"][..],
            ),
            (
                r#"token=abc\\n\"\n\"next=1"#,
                r#"token=[REDACTED]\"\n\"next=1"#,
                &["abc"][..],
            ),
            (
                r#"err="x\u002dapi\u002dkey=["1", "LIVE_SECRET"]""#,
                r#"err="x-api-key=[REDACTED]""#,
                &["LIVE_SECRET"][..],
            ),
            (
                r#"err="x\u002dapi\u002dkey=["1", "LIVE_SECRET"]" api_key=[1", "OTHER_SECRET"]"#,
                r#"err="x-api-key=[REDACTED]" api_key=[REDACTED]"#,
                &["LIVE_SECRET", "OTHER_SECRET"][..],
            ),
            (
                r#"err="x\u002dapi\u002dkey={"a": "LIVE_SECRET"}""#,
                r#"err="x-api-key=[REDACTED]""#,
                &["LIVE_SECRET"][..],
            ),
            (
                r#"err="x\u002dapi\u002dkey=[1, "LIVE_SECRET"]""#,
                r#"err="x-api-key=[REDACTED]""#,
                &["LIVE_SECRET"][..],
            ),
            (
                r#"err="x\u002dapi\u002dkey=["1", "LIVE_SECRET"]secret_tail"#,
                r#"err="x-api-key=[REDACTED]"#,
                &["LIVE_SECRET", "secret_tail"][..],
            ),
            (
                r#"err="x\u002dapi\u002dkey=["1", "LIVE_SECRET""#,
                r#"err="x-api-key=[REDACTED]"#,
                &["LIVE_SECRET"][..],
            ),
            (
                r#"bad " near "x\u002dapi\u002dkey=["1", "LIVE_SECRET"] api_key=[1", "OTHER_SECRET"]"#,
                r#"bad " near "x-api-key=[REDACTED] api_key=[REDACTED]"#,
                &["LIVE_SECRET", "OTHER_SECRET"][..],
            ),
            (
                r#"err="Authorization\u003a Bearer [1", "LIVE_SECRET"]""#,
                r#"err="Authorization: [REDACTED]"[REDACTED]""#,
                &["LIVE_SECRET"][..],
            ),
            (
                r#"err="Authorization\u003a Bearer ["1", "LIVE_SECRET"]""#,
                r#"err="Authorization: [REDACTED]""#,
                &["LIVE_SECRET"][..],
            ),
            (
                r#"err="Authorization\u003a Bearer [\n  live_inner\n  ", "LIVE_SECRET"]""#,
                r#"err="Authorization: [REDACTED]"[REDACTED]""#,
                &["live_inner", "LIVE_SECRET"][..],
            ),
            (
                r#"bad " near "token\u003d\"[\"", "ok""#,
                r#"bad " near "token=\"[REDACTED]\"", "ok""#,
                &[][..],
            ),
            (
                r#"Bearer "\nmy_token="LIVE"""#,
                r#"Bearer "\nmy_token="[REDACTED]"""#,
                &["LIVE"][..],
            ),
            (
                r#"Bearer "\tmy_token="LIVE"""#,
                r#"Bearer "\tmy_token="[REDACTED]"""#,
                &["LIVE"][..],
            ),
            (
                r#"Bearer "\rmy_token="LIVE"""#,
                r#"Bearer "\rmy_token="[REDACTED]"""#,
                &["LIVE"][..],
            ),
            (
                r#"Bearer "\nmy_token.api_key="LIVE"""#,
                r#"Bearer "\nmy_token.api_key="[REDACTED]"""#,
                &["LIVE"][..],
            ),
            (
                r#"["x\u002dapi\u002dkey=[inner_secret", "safe_second_element"]"#,
                r#"["x-api-key=[REDACTED]", "safe_second_element"]"#,
                &["inner_secret"][..],
            ),
            (
                r#"{"a": "x\u002dapi\u002dkey={inner_secret", "public": "ok"}"#,
                r#"{"a": "x-api-key=[REDACTED]", "public": "ok"}"#,
                &["inner_secret"][..],
            ),
            (
                r#"err="x\u002dapi\u002dkey=[1", safe="ok""#,
                r#"err="x-api-key=[REDACTED]", safe="ok""#,
                &[][..],
            ),
            (
                r#"err="x\u002dapi\u002dkey=[1" status=200 msg=done]"#,
                r#"err="x-api-key=[REDACTED]" status=200 msg=done]"#,
                &[][..],
            ),
            (
                r#"bad " near "x\u002dapi\u002dkey=[1" status=ok]"#,
                r#"bad " near "x-api-key=[REDACTED]" status=ok]"#,
                &[][..],
            ),
            (
                "err=\"x\\u002dapi\\u002dkey=[1\"\n  , \"LIVE_SECRET\"\n]",
                "err=\"x-api-key=[REDACTED]\"[REDACTED]",
                &["LIVE_SECRET"][..],
            ),
            (
                r#"err="x\u002dapi\u002dkey=[1", "LIVE_SECRET"]" api_key=[1", "OTHER_SECRET"]"#,
                r#"err="x-api-key=[REDACTED]"[REDACTED]" api_key=[REDACTED]"#,
                &["LIVE_SECRET", "OTHER_SECRET"][..],
            ),
            (
                r#"bad " near "x\u002dapi\u002dkey=["1", "LIVE_SECRET"]" api_key=[1", "OTHER_SECRET"]"#,
                r#"bad " near "x-api-key=[REDACTED]" api_key=[REDACTED]"#,
                &["LIVE_SECRET", "OTHER_SECRET"][..],
            ),
            (
                r#"err="x\u002dapi\u002dkey=["1", "LIVE_SECRET"]"token="OTHER_SECRET""#,
                r#"err="x-api-key=[REDACTED]"token="[REDACTED]""#,
                &["LIVE_SECRET", "OTHER_SECRET"][..],
            ),
            (
                "[\n  \"x\\u002dapi\\u002dkey=[1\",\n  \"public_metadata\"\n]",
                "[\n  \"x-api-key=[REDACTED]\",\n  \"public_metadata\"\n]",
                &[][..],
            ),
            (
                "[\n  \"first\",\n  \"x\\u002dapi\\u002dkey=[1\",\n  \"public_metadata\"\n]",
                "[\n  \"first\",\n  \"x-api-key=[REDACTED]\",\n  \"public_metadata\"\n]",
                &[][..],
            ),
            (
                "{\n  \"err\":\n  \"x\\u002dapi\\u002dkey={1\",\n  \"public\": \"ok\"\n}",
                "{\n  \"err\":\n  \"x-api-key=[REDACTED]\",\n  \"public\": \"ok\"\n}",
                &[][..],
            ),
            (
                r#"Bearer "foo \nmy_token="LIVE"""#,
                r#"Bearer "[REDACTED] \nmy_token="[REDACTED]"""#,
                &["LIVE"][..],
            ),
            (
                r#"Bearer "foo \tmy_token="LIVE"""#,
                r#"Bearer "[REDACTED] \tmy_token="[REDACTED]"""#,
                &["LIVE"][..],
            ),
            (
                r#"Bearer "foo \rmy_token="LIVE"""#,
                r#"Bearer "[REDACTED] \rmy_token="[REDACTED]"""#,
                &["LIVE"][..],
            ),
            (
                r#"api_key="foo\nmy_token.api_key="LIVE"""#,
                r#"api_key="[REDACTED]\nmy_token.api_key="[REDACTED]"""#,
                &["LIVE"][..],
            ),
            (
                r#"api_key="foo\tmy_token.api_key="LIVE"""#,
                r#"api_key="[REDACTED]\tmy_token.api_key="[REDACTED]"""#,
                &["LIVE"][..],
            ),
            (
                r#"err="token\u003dSECRET_1"hello""#,
                r#"err="token=[REDACTED]"hello""#,
                &["SECRET_1"][..],
            ),
            (
                r#"err="Authorization\u003a Bearer\u0020SECRET_1"foo""#,
                r#"err="Authorization: [REDACTED]"foo""#,
                &["SECRET_1"][..],
            ),
            (
                r#"bad " near "token\u003dSECRET_1"hello""#,
                r#"bad " near "token=[REDACTED]"hello""#,
                &["SECRET_1"][..],
            ),
            (
                r#"err="safe\u002dkey=ok"hello""#,
                r#"err="safe\u002dkey=ok"hello""#,
                &[][..],
            ),
            (
                r#"{"error": "x\u002dapi\u002dkey=\"my_real_secret; token=\""my_secret_value"}"#,
                r#"{"error": "x-api-key=\"[REDACTED]; token=\""[REDACTED]"}"#,
                &["my_real_secret", "my_secret_value"][..],
            ),
            (
                r#"{"error": "x\u002dapi\u002dkey=\"token=\""my_secret_value"}"#,
                r#"{"error": "x\u002dapi\u002dkey=\"token=\""[REDACTED]"}"#,
                &["my_secret_value"][..],
            ),
            (
                r#"{"error": "Authorization\u003a Bearer \"my_real_secret; token=\""my_secret_value"}"#,
                r#"{"error": "Authorization: [REDACTED]; token=\""[REDACTED]"}"#,
                &["my_real_secret", "my_secret_value"][..],
            ),
            (
                r#"{"error": "Authorization: Bearer \"my_real_secret; token=\""my_secret_value"}"#,
                r#"{"error": "Authorization: [REDACTED]; token=\""[REDACTED]"}"#,
                &["my_real_secret", "my_secret_value"][..],
            ),
            (
                r#"{"cookie": Bearer my_secret_value}"#,
                r#"{"cookie": [REDACTED]}"#,
                &["my_secret_value"][..],
            ),
            (
                r#"{"set-cookie": Basic dXNlcjpwYXNz}"#,
                r#"{"set-cookie": [REDACTED]}"#,
                &["dXNlcjpwYXNz"][..],
            ),
            (
                r#"{"cookie": CustomAuth public_tail}"#,
                r#"{"cookie": [REDACTED] public_tail}"#,
                &["CustomAuth"][..],
            ),
            (
                r#"err="-----BEGIN PRIVATE KEY-----\nMIIE_secret_body\n-----END PRIVATE KEY-----\ntoken\u003dSECRET_1"hello""#,
                r#"err="[REDACTED_PEM]\ntoken=[REDACTED]"hello""#,
                &["MIIE_secret_body", "SECRET_1"][..],
            ),
            (
                r#"\`token`=secret"#,
                r#"\`token`=secret"#,
                &[][..],
            ),
            (
                r#"\`token`="secret""#,
                r#"\`token`="secret""#,
                &[][..],
            ),
            (
                r#"`token`=secret"#,
                r#"`token`=[REDACTED]"#,
                &["secret"][..],
            ),
            (
                r#"\\\\\\\\\\\\\\\"token\\\\\\\\\\\\\\\"=secret"#,
                r#"\\\\\\\\\\\\\\\"token\\\\\\\\\\\\\\\"=secret"#,
                &[][..],
            ),
            (
                r#"\\\\\\\"token\\\\\\\"=secret"#,
                r#"\\\\\\\"token\\\\\\\"=[REDACTED]"#,
                &["secret"][..],
            ),
            (
                r#""foo":token"=secret"#,
                r#""foo":token"=secret"#,
                &[][..],
            ),
            (
                r#""foo".token"=secret"#,
                r#""foo".token"=secret"#,
                &[][..],
            ),
            (
                r#""foo"/token"=secret"#,
                r#""foo"/token"=secret"#,
                &[][..],
            ),
            (
                r#"foo':token'=secret"#,
                r#"foo':token'=secret"#,
                &[][..],
            ),
            (
                r#"\"foo\":token\"=secret"#,
                r#"\"foo\":token\"=secret"#,
                &[][..],
            ),
            (
                r#""a"token"=secret"#,
                r#""a"token"=[REDACTED]"#,
                &["secret"][..],
            ),
            (
                "prefix \" cookie:\n  \"my_secret\"",
                "prefix \" cookie:\n  \"[REDACTED]\"",
                &["my_secret"][..],
            ),
            (
                "prefix \" cookie:\n  sid=\"my_secret\"",
                "prefix \" cookie:\n  [REDACTED]",
                &["my_secret"][..],
            ),
            (
                "prefix \" cookie: sid=abc\n  \"my_secret\"",
                "prefix \" cookie: [REDACTED]",
                &["sid=abc", "my_secret"][..],
            ),
            (
                "prefix \" cookie:\n\n\"my_secret\"",
                "prefix \" cookie:\n\n\"[REDACTED]\"",
                &["my_secret"][..],
            ),
            (
                "prefix \" set-cookie:\n  \"my_secret\"\n  \"extra_secret\"",
                "prefix \" set-cookie:\n  [REDACTED]",
                &["my_secret", "extra_secret"][..],
            ),
            (
                "prefix \" cookie: sid=abc\n  session=def\n  \"my_secret\"",
                "prefix \" cookie: [REDACTED]",
                &["sid=abc", "session=def", "my_secret"][..],
            ),
            (
                "prefix \" token:\n  \"secret1\" cookie: \"secret2\"",
                "prefix \" token:\n  \"[REDACTED]\" cookie: [REDACTED]",
                &["secret1", "secret2"][..],
            ),
            (
                "{\"err\":\"Cookie:\n  \"my_secret\", \"safe\":\"ok\"",
                "{\"err\":\"Cookie:\n  [REDACTED]",
                &["my_secret"][..],
            ),
            (
                "msg=\"api_key: [\n  \\\"s1\\\"\n]\" cookie: \"s2\"",
                "msg=\"api_key: [REDACTED]\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "msg=\"api_key: [\n  \"s1\"\n]\" cookie: \"s2\"",
                "msg=\"api_key: [REDACTED]\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "msg=\"token:\n  \"s1\"\" cookie: \"s2\"",
                "msg=\"token:\n  \"[REDACTED]\"\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "msg=\"api_key: [\n  \"s1\"\n]\" set-cookie: \"s2\"",
                "msg=\"api_key: [REDACTED]\" set-cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "msg=\"api_key: [\n  \"s1\"\n]\" safe=\"ok\" cookie: \"s2\"",
                "msg=\"api_key: [REDACTED]\" safe=\"ok\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "prefix \" token: {\"a\": \"s1\"\n  \"b\": \"s2\"}\" cookie: \"s3\"",
                "prefix \" token: [REDACTED]\" cookie: [REDACTED]",
                &["s1", "s2", "s3"][..],
            ),
            (
                "prefix \" cookie: {\"a\": \"s1\"\n  \"b\": \"s2\"}\" cookie: \"s3\"",
                "prefix \" cookie: [REDACTED]\" cookie: [REDACTED]",
                &["s1", "s2", "s3"][..],
            ),
            (
                "msg='api_key: [\n  's1'\n]' cookie: 's2'",
                "msg='api_key: [REDACTED]' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "msg=`api_key: [\n  `s1`\n]` cookie: `s2`",
                "msg=`api_key: [REDACTED]` cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "prefix \\\" token: {\\\"a\\\": \\\"s1\\\"\n  \\\"b\\\": \\\"s2\\\"}\\\" cookie: \\\"s3\\\"",
                "prefix \\\" token: [REDACTED]\\\" cookie: [REDACTED]",
                &["s1", "s2", "s3"][..],
            ),
            (
                "prefix \" api_key: \"s1\ns2\" cookie: \"s3\"",
                "prefix \" api_key: \"[REDACTED]\ns2\" cookie: [REDACTED]",
                &["s1", "s3"][..],
            ),
            (
                "prefix \" cookie: \"s2\"",
                "prefix \" cookie: [REDACTED]",
                &["s2"][..],
            ),
            (
                "prefix \\\" cookie: \\\"s2\\\"",
                "prefix \\\" cookie: [REDACTED]",
                &["s2"][..],
            ),
            (
                "prefix \" cookie: {\n  \"a\": \"s1\"\n} cookie: \"s2\"",
                "prefix \" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "prefix \" cookie: [\n  \"s1\"\n] cookie: \"s2\"",
                "prefix \" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "set-cookie: [\n  \"session=s1\"\n]\n  extra=s2",
                "set-cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "prefix \" cookie:\r\n  \"my_secret\"",
                "prefix \" cookie:\r\n  \"[REDACTED]\"",
                &["my_secret"][..],
            ),
            (
                "prefix \" cookie: sid=abc\r\n  \"my_secret\"",
                "prefix \" cookie: [REDACTED]",
                &["sid=abc", "my_secret"][..],
            ),
            (
                "prefix \" cookie:\r  \"my_secret\"",
                "prefix \" cookie:\r  \"[REDACTED]\"",
                &["my_secret"][..],
            ),
            (
                "prefix \" cookie: sid=abc\r  \"my_secret\"",
                "prefix \" cookie: [REDACTED]",
                &["sid=abc", "my_secret"][..],
            ),
            (
                "prefix \" token:\n  \"secret1\" cookie: sid=abc \"secret2\"",
                "prefix \" token:\n  \"[REDACTED]\" cookie: [REDACTED]",
                &["secret1", "secret2"][..],
            ),
            (
                "prefix \" token: {\"a\": \"s1\"\n  \"b\": \"s2\"} cookie: sid=abc \"s3\"",
                "prefix \" token: [REDACTED] cookie: [REDACTED]",
                &["s1", "s2", "s3"][..],
            ),
            (
                "prefix \" token:\n  \"secret1\" cookie: \" secret2\"",
                "prefix \" token:\n  \"[REDACTED]\" cookie: [REDACTED]",
                &["secret1", "secret2"][..],
            ),
            (
                "prefix \" token:\n  \"secret1\" cookie: \"\tsecret2\"",
                "prefix \" token:\n  \"[REDACTED]\" cookie: [REDACTED]",
                &["secret1", "secret2"][..],
            ),
            (
                "prefix \" token:\n  \"secret1\" cookie: \"secret2",
                "prefix \" token:\n  \"[REDACTED]\" cookie: [REDACTED]",
                &["secret1", "secret2"][..],
            ),
            (
                "prefix \" api_key: [\n  \"s1\"\n] cookie: \" s2\"",
                "prefix \" api_key: [REDACTED] cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "prefix \" api_key: [\n  \"s1\"\n] \"x\": \"s2\" cookie: \" s3\"",
                "prefix \" api_key: [REDACTED] \"x\": \"s2\" cookie: [REDACTED]",
                &["s1", "s3"][..],
            ),
            (
                "prefix \" cookie: [\"s1\"] token: \"s2\"",
                "prefix \" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "prefix \" cookie: {\"a\": \"s1\"} cookie: \"s2\"",
                "prefix \" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "prefix ' cookie: ['s1'] token: 's2'",
                "prefix ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "prefix \\\" cookie: [\\\"s1\\\"] token: \\\"s2\\\"",
                "prefix \\\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "prefix \" set-cookie: [\"s1\"] token: \"s2\"",
                "prefix \" set-cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "msg=\"cookie: [\"s1\"]\" token: \"s2\"",
                "msg=\"cookie: [REDACTED]\" token: \"[REDACTED]\"",
                &["s1", "s2"][..],
            ),
            (
                "prefix \" cookie: \" secret\"",
                "prefix \" cookie: [REDACTED]",
                &["secret"][..],
            ),
            (
                "prefix \" cookie: \"\tsecret\"",
                "prefix \" cookie: [REDACTED]",
                &["secret"][..],
            ),
            (
                "prefix \" cookie: \"\x0bsecret\"",
                "prefix \" cookie: [REDACTED]",
                &["secret"][..],
            ),
            (
                "prefix \" cookie: \"secret",
                "prefix \" cookie: [REDACTED]",
                &["secret"][..],
            ),
            (
                "prefix \" set-cookie: \" s1\"",
                "prefix \" set-cookie: [REDACTED]",
                &["s1"][..],
            ),
            (
                r#"{"error": "missing cookie: ", "safe": "ok"}"#,
                r#"{"error": "missing cookie: ", "safe": "ok"}"#,
                &[][..],
            ),
            (
                r#"{"err": "missing cookie: ","safe":"ok"}"#,
                r#"{"err": "missing cookie: ","safe":"ok"}"#,
                &[][..],
            ),
            (
                r#"{"arr": ["missing cookie: ", "hello"]}"#,
                r#"{"arr": ["missing cookie: ", "hello"]}"#,
                &[][..],
            ),
            (
                "prefix \" cookie: \" secret",
                "prefix \" cookie: [REDACTED]",
                &["secret"][..],
            ),
            (
                "prefix \" cookie: \"\tsecret",
                "prefix \" cookie: [REDACTED]",
                &["secret"][..],
            ),
            (
                "prefix \" cookie: \"\x0bsecret",
                "prefix \" cookie: [REDACTED]",
                &["secret"][..],
            ),
            (
                "prefix \" set-cookie: \" sid=abc",
                "prefix \" set-cookie: [REDACTED]",
                &["sid=abc"][..],
            ),
            (
                "prefix \" cookie: [\"s1\"] \"x\": \"s2\" cookie: \" s3",
                "prefix \" cookie: [REDACTED] \"x\": \"s2\" cookie: [REDACTED]",
                &["s1", "s3"][..],
            ),
            (
                r#"prefix " cookie: ["s1"]\n  cookie: " s2"#,
                r#"prefix " cookie: [REDACTED]\n  cookie: [REDACTED]"#,
                &["s1", "s2"][..],
            ),
            (
                "prefix \" cookie: \"!secret\"",
                "prefix \" cookie: [REDACTED]",
                &["secret"][..],
            ),
            (
                "prefix \" cookie: \"?secret\"",
                "prefix \" cookie: [REDACTED]",
                &["secret"][..],
            ),
            (
                "prefix \" cookie: \"<secret>\"",
                "prefix \" cookie: [REDACTED]",
                &["secret"][..],
            ),
            (
                "outer='msg=\"api_key: [\n  \"s1\"\n]\"' cookie: ' s2",
                "outer='msg=\"api_key: [REDACTED]\"' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "outer='msg=\"token:\n  \"s1\"\"' cookie: ' s2",
                "outer='msg=\"token:\n  \"[REDACTED]\"\"' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "outer='msg=\"api_key: [\n  \"s1\"\n]\"' cookie: 's2'",
                "outer='msg=\"api_key: [REDACTED]\"' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "prefix \" api_key: [\n  \"s1\"\n]\"note: cookie: \" s2",
                "prefix \" api_key: [REDACTED]\"note: cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "cookie: sid=1\n  token:\n\"secret2\"",
                "cookie: [REDACTED]\n  token:\n\"[REDACTED]\"",
                &["sid=1", "secret2"][..],
            ),
            (
                "cookie: sid=1\n  api_key:\n\"secret2\"",
                "cookie: [REDACTED]\n  api_key:\n\"[REDACTED]\"",
                &["sid=1", "secret2"][..],
            ),
            (
                "cookie: sid=1\n  token:  \n\"secret2\"",
                "cookie: [REDACTED]\n  token:  \n\"[REDACTED]\"",
                &["sid=1", "secret2"][..],
            ),
            (
                "cookie: sid=1\n  token:\n",
                "cookie: [REDACTED]\n  token:\n",
                &["sid=1"][..],
            ),
            (
                "cookie: sid=1\n  token:",
                "cookie: [REDACTED]\n  token:",
                &["sid=1"][..],
            ),
            (
                "msg=\"cookie: [\"s1\"] ok\" safe=\"ok\"",
                "msg=\"cookie: [REDACTED]\" safe=\"ok\"",
                &["s1"][..],
            ),
            (
                "msg=\"cookie: {\"a\": \"s1\"} ok\" safe=\"ok\"",
                "msg=\"cookie: [REDACTED]\" safe=\"ok\"",
                &["s1"][..],
            ),
            (
                "msg=\"cookie: [\"s1\"] ok\" token=\"s2\"",
                "msg=\"cookie: [REDACTED]\" token=\"[REDACTED]\"",
                &["s1", "s2"][..],
            ),
            (
                "prefix \" cookie: [\"s1\"] Bearer \"s2\"",
                "prefix \" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                r#"prefix " cookie: ["s1"]\n  token: "s2""#,
                r#"prefix " cookie: [REDACTED]\n  token: "[REDACTED]""#,
                &["s1", "s2"][..],
            ),
            (
                r#"prefix " cookie: ["s1"]\r  token: "s2""#,
                r#"prefix " cookie: [REDACTED]\r  token: "[REDACTED]""#,
                &["s1", "s2"][..],
            ),
            (
                r#"prefix " cookie: {"a": "s1"}\n  token: "s2""#,
                r#"prefix " cookie: [REDACTED]\n  token: "[REDACTED]""#,
                &["s1", "s2"][..],
            ),
            (
                r#"prefix " cookie: [\n  "s1"\n]\n  token: "s2""#,
                r#"prefix " cookie: [REDACTED]\n  token: "[REDACTED]""#,
                &["s1", "s2"][..],
            ),
            (
                "prefix \" cookie: \"s2\" safe=ok",
                "prefix \" cookie: \"[REDACTED]\" safe=ok",
                &["s2"][..],
            ),
            (
                "prefix \" cookie: [\"s1\"] cookie:\x0b\" s2",
                "prefix \" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "prefix \" cookie: [\"s1\"] cookie:\x0c\" s2",
                "prefix \" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "prefix \" cookie: [\"s1\"] cookie: \x0b\" s2",
                "prefix \" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "prefix \" cookie: [\"s1\"] token:\x0b\" s2",
                "prefix \" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "prefix \" cookie: [\"s1\"] api_key=\x0b\" s2",
                "prefix \" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "prefix \" cookie: [\"s1\"] authorization: Bearer\x0b\" s2",
                "prefix \" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "prefix \" cookie: [\"s1\"] authorization: Bearer\x0c\" s2",
                "prefix \" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "prefix \" cookie: [\"s1\"] authorization:\x0bBearer\x0b\" s2",
                "prefix \" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "cookie: sid=1\n  token:\x0b\n\"s2\"",
                "cookie: [REDACTED]\n  token:\x0b\n\"[REDACTED]\"",
                &["sid=1", "s2"][..],
            ),
            (
                "cookie: sid=1\n  token:\x0c\n\"s2\"",
                "cookie: [REDACTED]\n  token:\x0c\n\"[REDACTED]\"",
                &["sid=1", "s2"][..],
            ),
            (
                "a='{\"k\": \"api_key: [\n  \\\"s1\\\"\n]\"}' cookie: ' s2",
                "a='{\"k\": \"api_key: [REDACTED]\"}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='{\"k\": \"api_key: [\n  \\\"s1\\\"\n]\"}' cookie: 's2' safe=ok",
                "a='{\"k\": \"api_key: [REDACTED]\"}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "outer='[api_key: [\n  \"s1\"\n] \"foo\"' cookie: ' s2",
                "outer='[api_key: [REDACTED] \"foo\"' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "msg=\"missing cookie: \", token=\"s2\"",
                "msg=\"missing cookie: \", token=\"[REDACTED]\"",
                &["s2"][..],
            ),
            (
                "prefix \" cookie: \"s2\"\x0b",
                "prefix \" cookie: [REDACTED]\x0b",
                &["s2"][..],
            ),
            (
                "prefix \" cookie: \"s2\"\x0c",
                "prefix \" cookie: [REDACTED]\x0c",
                &["s2"][..],
            ),
            (
                "prefix \" cookie: \"s2\"\x0b\nnext",
                "prefix \" cookie: [REDACTED]\x0b\nnext",
                &["s2"][..],
            ),
            (
                "prefix \" cookie: \"s2\"  \x0c  \nnext",
                "prefix \" cookie: [REDACTED]  \x0c  \nnext",
                &["s2"][..],
            ),
            (
                "prefix \" cookie: [\"s1\"]\x0b\" s2",
                "prefix \" cookie: [REDACTED]\x0b\" s2",
                &["s1"][..],
            ),
            (
                "prefix \" cookie: \"s2\"\n  safe=ok",
                "prefix \" cookie: \"[REDACTED]\"\n  safe=ok",
                &["s2"][..],
            ),
            (
                "prefix \" cookie: \"s2\"\n  token: \"s3\"",
                "prefix \" cookie: \"[REDACTED]\"\n  token: \"[REDACTED]\"",
                &["s2", "s3"][..],
            ),
            (
                "prefix \" cookie: \"s2\"\r\n  cookie: \"s3\"",
                "prefix \" cookie: \"[REDACTED]\"\r\n  cookie: [REDACTED]",
                &["s2", "s3"][..],
            ),
            (
                "prefix \" cookie: \"s2\n  indented",
                "prefix \" cookie: \"[REDACTED]\n  indented",
                &["s2"][..],
            ),
            (
                "prefix \" cookie: \"[REDACTED_KEY]\"",
                "prefix \" cookie: [REDACTED_KEY]",
                &[][..],
            ),
            (
                "prefix \" cookie: \"[REDACTED_PEM]\"",
                "prefix \" cookie: [REDACTED_PEM]",
                &[][..],
            ),
            (
                "a='{\"k\": \"api_key: [\n  \\\"s1\\\"\n]\", \"m\": \"v\"}' cookie: 's2' safe=ok",
                "a='{\"k\": \"api_key: [REDACTED]\", \"m\": \"v\"}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='{\"k\": \"api_key: [\n  \\\"s1\\\"\n]\" }' cookie: 's2' safe=ok",
                "a='{\"k\": \"api_key: [REDACTED]\" }' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='{\"k\": \"api_key: [\n  \\\"s1\\\"\n]\"} ' cookie: ' s2",
                "a='{\"k\": \"api_key: [REDACTED]\"} ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='[\"api_key: [\n  \\\"s1\\\"\n]\"]' cookie: 's2' safe=ok",
                "a='[\"api_key: [REDACTED]\"]' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='(\"api_key: [\n  \\\"s1\\\"\n]\")' cookie: 's2' safe=ok",
                "a='(\"api_key: [REDACTED]\")' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "prefix \" cookie: [\"s1\"] ok\n  token: \"s2\"",
                "prefix \" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "prefix \" cookie: [\"s1\"] token: [\x0b{\x0c\" s2",
                "prefix \" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "prefix \" cookie: [\"s1\"] token: [\\t{\x0b\" s2",
                "prefix \" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "cookie: sid=1\n  token:\x0b",
                "cookie: [REDACTED]\n  token:\x0b",
                &["sid=1"][..],
            ),
            (
                "cookie: sid=1\x0b",
                "cookie: [REDACTED]\x0b",
                &["sid=1"][..],
            ),
            (
                "cookie: sid=1\x0c\nnext",
                "cookie: [REDACTED]\x0c\nnext",
                &["sid=1"][..],
            ),
            (
                "prefix \" cookie: \"[REDACTED_KEY]",
                "prefix \" cookie: [REDACTED_KEY]",
                &[][..],
            ),
            (
                "a='[\"api_key: [\n  \\\"s1\\\"\n]\", \"m\"]' cookie: 's2' safe=ok",
                "a='[\"api_key: [REDACTED]\", \"m\"]' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='(\"api_key: [\n  \\\"s1\\\"\n]\" )' cookie: 's2' s3",
                "a='(\"api_key: [REDACTED]\" )' cookie: [REDACTED]",
                &["s1", "s2", "s3"][..],
            ),
            (
                "a='([\"api_key: [\n  \\\"s1\\\"\n]\", \"v\"])' cookie: 's2' s3",
                "a='([\"api_key: [REDACTED]\", \"v\"])' cookie: [REDACTED]",
                &["s1", "s2", "s3"][..],
            ),
            (
                "a='({\"k\": \"api_key: [\n  \\\"s1\\\"\n]\", \"m\": \"v\"})' cookie: 's2' s3",
                "a='({\"k\": \"api_key: [REDACTED]\", \"m\": \"v\"})' cookie: [REDACTED]",
                &["s1", "s2", "s3"][..],
            ),
            (
                "a='({\"k\": \"api_key: [\n  \\\"s1\\\"\n]\", \"m\": \"v\"} ) ' cookie: 's2' s3",
                "a='({\"k\": \"api_key: [REDACTED]\", \"m\": \"v\"} ) ' cookie: [REDACTED]",
                &["s1", "s2", "s3"][..],
            ),
            (
                "a='(\"api_key: [\n  \\\"s1\\\"\n]\", \"v\")' cookie: 's2' s3",
                "a='(\"api_key: [REDACTED]\", \"v\")' cookie: [REDACTED]",
                &["s1", "s2", "s3"][..],
            ),
            (
                "a='([\"api_key: [\n  \\\"s1\\\"\n]\", \"v\"], \"w\")' cookie: 's2' s3",
                "a='([\"api_key: [REDACTED]\", \"v\"], \"w\")' cookie: [REDACTED]",
                &["s1", "s2", "s3"][..],
            ),
            (
                "a='{\"k\": \"api_key: [\n  \\\"s1\\\"\n]\", \"m\": \"api_key: [\n  \\\"s2\\\"\n]\"}' cookie: 's3' s4",
                "a='{\"k\": \"api_key: [REDACTED]\", \"m\": \"api_key: [REDACTED]\"}' cookie: [REDACTED]",
                &["s1", "s2", "s3", "s4"][..],
            ),
            (
                "a='{\"k\": \"api_key: [\n  \\\"s1\\\"\n]\", \"m\": \"x} api_key: [\n  \\\"s2\\\"\n]\"}' cookie: 's3' s4",
                "a='{\"k\": \"api_key: [REDACTED]\", \"m\": \"x} api_key: [REDACTED]\"}' cookie: [REDACTED]",
                &["s1", "s2", "s3", "s4"][..],
            ),
            (
                "a='err :( {\"k\": \"api_key: [\n  \\\"s1\\\"\n]\", \"m\": \"v\"}' cookie: 's2' s3",
                "a='err :( {\"k\": \"api_key: [REDACTED]\", \"m\": \"v\"}' cookie: [REDACTED]",
                &["s1", "s2", "s3"][..],
            ),
            (
                "(((((((((((((((([\"missing cookie: \", \"hello\"]",
                "(((((((((((((((([\"missing cookie: \", \"hello\"]",
                &[][..],
            ),
            (
                "[(unclosed, \"missing cookie: \", \"hello\"]",
                "[(unclosed, \"missing cookie: \", \"hello\"]",
                &[][..],
            ),
            (
                "a='({\"k1\": \"api_key: [\n  \\\"s1\\\"\n]\"}, {\"k2\": \"api_key: [\n  \\\"s2\\\"\n]\"})' cookie: 's3' s4",
                "a='({\"k1\": \"api_key: [REDACTED]\"}, {\"k2\": \"api_key: [REDACTED]\"})' cookie: [REDACTED]",
                &["s1", "s2", "s3", "s4"][..],
            ),
            (
                "a='([\"api_key: [\n  \\\"s1\\\"\n]\", \"api_key: [\n  \\\"s2\\\"\n]\", \"api_key: [\n  \\\"s3\\\"\n]\", \"api_key: [\n  \\\"s4\\\"\n]\"], \"t\")' cookie: 's5' s6",
                "a='([\"api_key: [REDACTED]\", \"api_key: [REDACTED]\", \"api_key: [REDACTED]\", \"api_key: [REDACTED]\"], \"t\")' cookie: [REDACTED]",
                &["s1", "s2", "s3", "s4", "s5", "s6"][..],
            ),
            (
                "a='({\"k0\": \"api_key: [\n  \\\"s0\\\"\n]\", \"p0\": \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}, {\"k1\": \"api_key: [\n  \\\"s1\\\"\n]\", \"p1\": \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}, {\"k2\": \"api_key: [\n  \\\"s2\\\"\n]\", \"p2\": \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"})' api_key=[\n  \"SECRET_TAIL\"\n]",
                "a='({\"k0\": \"api_key: [REDACTED]\", \"p0\": \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}, {\"k1\": \"api_key: [REDACTED]\", \"p1\": \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}, {\"k2\": \"api_key: [REDACTED]\", \"p2\": \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"})' api_key=[REDACTED]",
                &["s0", "s1", "s2", "SECRET_TAIL"][..],
            ),
            (
                "a='\"api_key: [\n  \\\"s1\\\"\n]\"   ' cookie: 's2' s3",
                "a='\"api_key: [REDACTED]\"   ' cookie: [REDACTED]",
                &["s1", "s2", "s3"][..],
            ),
            (
                "prefix ' cookie: 's1'\x0b\n  safe=ok",
                "prefix ' cookie: '[REDACTED]'\x0b\n  safe=ok",
                &["s1"][..],
            ),
            (
                "prefix ' cookie: 's1'\x0c\n  token: 's2'",
                "prefix ' cookie: '[REDACTED]'\x0c\n  token: '[REDACTED]'",
                &["s1", "s2"][..],
            ),
            (
                "prefix ' api_key: [\n  's1'\n] 'x': 's2' cookie: ' s3'",
                "prefix ' api_key: [REDACTED] 'x': 's2' cookie: [REDACTED]",
                &["s1", "s3"][..],
            ),
            (
                "a='\"api_key: [\n  \\\"s1\\\"\n]\"   '\x0bcookie: 's2' s3",
                "a='\"api_key: [REDACTED]\"   '\x0bcookie: [REDACTED]",
                &["s1", "s2", "s3"][..],
            ),
            (
                "a='\"api_key: [\n  \\\"s1\\\"\n]\"   '\x0ccookie: 's2' s3",
                "a='\"api_key: [REDACTED]\"   '\x0ccookie: [REDACTED]",
                &["s1", "s2", "s3"][..],
            ),
            (
                "a='\"api_key: [\n  \\\"s1\\\"\n]\"\x0b\x0c' cookie: 's2' s3",
                "a='\"api_key: [REDACTED]\"\x0b\x0c' cookie: [REDACTED]",
                &["s1", "s2", "s3"][..],
            ),
            (
                "a='{\"k1\": \"api_key: [\n  \\\"s1\\\"\n]\", \"m\": \"x\n  b='api_key: [\n  \\\"s2\\\"\n] cookie: 's3' s4\", \"n\": \"v\"}'",
                "a='{\"k1\": \"api_key: [REDACTED]\", \"m\": \"x\n  b='api_key: [REDACTED] cookie: [REDACTED]\", \"n\": \"v\"}'",
                &["s1", "s2", "s3", "s4"][..],
            ),
            (
                "a='([\"api_key: [\n  \\\"s1\\\"\n]\", \"\"], \"w\")' cookie: 's2' s3",
                "a='([\"api_key: [REDACTED]\", \"\"], \"w\")' cookie: [REDACTED]",
                &["s1", "s2", "s3"][..],
            ),
            (
                "a=\"([api_key: [\n  1\n], \"\", 2])\" cookie: \"s2\" s3",
                "a=\"([api_key: [REDACTED], \"\", 2])\" cookie: [REDACTED]",
                &["s2", "s3"][..],
            ),
            (
                "a=\"({k: api_key: [\n  1\n], cookie: \"s2\", m: \"\"\n, n: 2})\"",
                "a=\"({k: api_key: [REDACTED], cookie: \"[REDACTED]\", m: \"\"\n, n: 2})\"",
                &["s2"][..],
            ),
            (
                "a=`{\"k\": \"api_key: [\n  \\\"s1\\\"\n]\", \"m\": z\" ` b=`api_key: [\n  \\\"s2\\\"\n] cookie: `s3` s4\", \"n\": \"v\"}`",
                "a=`{\"k\": \"api_key: [REDACTED]\", \"m\": z\" ` b=`api_key: [REDACTED] cookie: [REDACTED]",
                &["s1", "s2", "s3", "s4"][..],
            ),
            (
                "a=\"([api_key: [\n  1\n], \"\"\x0b\x0c, 2])\" cookie: \"s2\" s3",
                "a=\"([api_key: [REDACTED], \"\"\x0b\x0c, 2])\" cookie: [REDACTED]",
                &["s2", "s3"][..],
            ),
            (
                "a=\"([api_key: [\n  1\n], \"x\"\x0b\x0c, 2])\" cookie: \"s2\" s3",
                "a=\"([api_key: [REDACTED], \"x\"\x0b\x0c, 2])\" cookie: [REDACTED]",
                &["s2", "s3"][..],
            ),
            (
                "a=\"({k: api_key: [\n  1\n], cookie: \"s2\", m: \"\"\n, n: 2})\" cookie: \"s3\" s4",
                "a=\"({k: api_key: [REDACTED], cookie: \"[REDACTED]\", m: \"\"\n, n: 2})\" cookie: [REDACTED]",
                &["s2", "s3", "s4"][..],
            ),
            (
                "a=\"([api_key: [\n  1\n], \"\"\n, 2])\" cookie: \"s2\" s3",
                "a=\"([api_key: [REDACTED], \"\"\n, 2])\" cookie: [REDACTED]",
                &["s2", "s3"][..],
            ),
            (
                "a=\"({k: 1, m: \"\"\n, n: 2})\" cookie: \"s3\" s4",
                "a=\"({k: 1, m: \"\"\n, n: 2})\" cookie: [REDACTED]",
                &["s3", "s4"][..],
            ),
            (
                "a='({k: 1, m: ''\n, n: 2})' cookie: 's3' s4",
                "a='({k: 1, m: ''\n, n: 2})' cookie: [REDACTED]",
                &["s3", "s4"][..],
            ),
            (
                "msg=\"line1 \"\"\nline2\" cookie: \"s3\" s4",
                "msg=\"line1 \"\"\nline2\" cookie: [REDACTED]",
                &["s3", "s4"][..],
            ),
            (
                "a='([\"api_key: [\n  \\\"s1\\\"\n]\", \"",
                "a='([\"api_key: [REDACTED]\", \"",
                &["s1"][..],
            ),
            (
                "a='{\"k\": \"v\"}\" safe text \" cookie: \"s1\" s2'",
                "a='{\"k\": \"v\"}\" safe text \" cookie: [REDACTED]'",
                &["s1", "s2"][..],
            ),
            (
                "a=\"{\\\"k\\\":\\\"v\\\"}\\\" bar \\\" cookie: \\\"s1\\\" s2\"",
                "a=\"{\\\"k\\\":\\\"v\\\"}\\\" bar \\\" cookie: [REDACTED]\"",
                &["s1", "s2"][..],
            ),
            (
                "{\"k\": \"v\"}' safe text ' cookie: 's1' s2",
                "{\"k\": \"v\"}' safe text ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=\"line1\n{\"k\": \"v\"}\" safe text \" cookie: \"s1\" s2",
                "a=\"line1\n{\"k\": \"v\"}\" safe text \" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{'k': 'v'}' safe text ' cookie: 's1' s2",
                "a='line1\n{'k': 'v'}' safe text ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\nline2\n{}' safe text ' cookie: 's1' s2",
                "a='line1\nline2\n{}' safe text ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=\"({k: 1, m: \"\"\r\n, n: 2})\" cookie: \"s3\" s4",
                "a=\"({k: 1, m: \"\"\r\n, n: 2})\" cookie: [REDACTED]",
                &["s3", "s4"][..],
            ),
            (
                "a=\"line1\nbar\\\\\" cookie: \"s1\" s2",
                "a=\"line1\nbar\\\\\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\nbar\\\\' cookie: 's1' s2",
                "a='line1\nbar\\\\' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=`line1\nbar\\\\` cookie: `s1` s2",
                "a=`line1\nbar\\\\` cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=\"line1\n{\"k\": \"v\"}\" cookie: \"s1\" s2",
                "a=\"line1\n{\"k\": \"v\"}\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{'k': 'v'}' cookie: 's1' s2",
                "a='line1\n{'k': 'v'}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=\"line1\nfoo=\"bar\" baz\" cookie: \"s1\" s2",
                "a=\"line1\nfoo=\"bar\" baz\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=\"line1\r\n{\"k\":\"v\"}\" cookie: \"s1\" s2",
                "a=\"line1\r\n{\"k\":\"v\"}\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=\"line1\napi_key=[\n  1\n]\n{\"k\":\"v\"}\" cookie: \"s1\" s2",
                "a=\"line1\napi_key=[REDACTED]\n{\"k\":\"v\"}\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=\"line1\n\"a\"}\" cookie: \"s1\" s2",
                "a=\"line1\n\"a\"}\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=\"line1\nfoo\" bar\" cookie: \"s1\" s2",
                "a=\"line1\nfoo\" bar\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\nline2\n{}' cookie: 's1' s2",
                "a='line1\nline2\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=\"line1\nfoo\n{\"k\":\"v\"}\" cookie: \"s1\" s2",
                "a=\"line1\nfoo\n{\"k\":\"v\"}\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=`line1\nfoo=x\nbar` cookie: `s1` s2",
                "a=`line1\nfoo=x\nbar` cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=\"line1\nfoo\" cookie: \"s1\" s2; a=\"x\nbar\" cookie: \"s3\" s4",
                "a=\"line1\nfoo\" cookie: [REDACTED]\nbar\" cookie: [REDACTED]",
                &["s1", "s2", "s3", "s4"][..],
            ),
            (
                "a=\"({k: api_key: [\n  1\n], cookie: \"s2\", m: \"\"\x0b\x0c, n: 2})\"",
                "a=\"({k: api_key: [REDACTED], cookie: \"[REDACTED]\", m: \"\"\x0b\x0c, n: 2})\"",
                &["s2"][..],
            ),
            (
                "a=\"({k: api_key: [\n  1\n], cookie: \"s2\", m: \"x\"\x0b\x0c, n: 2})\"",
                "a=\"({k: api_key: [REDACTED], cookie: \"[REDACTED]\", m: \"x\"\x0b\x0c, n: 2})\"",
                &["s2"][..],
            ),
            (
                "{\\\"k\\\":\\\"v\\\"}\\\" bar \\\" cookie: \\\"s1\\\" s2",
                "{\\\"k\\\":\\\"v\\\"}\\\" bar \\\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=\\\"line1\nbar\\\" cookie: \\\"s1\\\" s2",
                "a=\\\"line1\nbar\\\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=\\\"line1\nbar\\\\\\\\\\\" cookie: \\\"s1\\\" s2",
                "a=\\\"line1\nbar\\\\\\\\\\\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\ndon't say \"hi\"' cookie: 's1' s2",
                "a='line1\ndon't say \"hi\"' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: 's1' s2 don't",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n' cookie: 's1' s2",
                "a='line1\n' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=`line1\n` cookie: `s1` s2",
                "a=`line1\n` cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=\"line1\n\"a\": \"b\"\" cookie: \"s1\" s2",
                "a=\"line1\n\"a\": \"b\"\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' {'k': 'v'}' safe text ' cookie: 's1' s2",
                "a='line1\n{}' {'k': 'v'}' safe text ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=`line1\nfoo` {`k`: `v`}` safe text ` cookie: `s1` s2",
                "a=`line1\nfoo` {`k`: `v`}` safe text ` cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "line0\nprefix \" cookie: \"s2\" safe=ok",
                "line0\nprefix \" cookie: \"[REDACTED]\" safe=ok",
                &["s2"][..],
            ),
            (
                "a='line1\n{}' cookie: 's1' s2 users'",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: 's1' s2 workers' rights",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "{\"k\": \"v\"}' safe text ' cookie: 's1' s2 users'",
                "{\"k\": \"v\"}' safe text ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=\"line1\"\n\" cookie: \"s1\" safe=ok",
                "a=\"line1\"\n\" cookie: \"[REDACTED]\" safe=ok",
                &["s1"][..],
            ),
            (
                "line0\n\"\"\" cookie: \"s1\" safe=ok",
                "line0\n\"\"\" cookie: \"[REDACTED]\" safe=ok",
                &["s1"][..],
            ),
            (
                "a=\"line1\n\"a\": \"b\"\" \n\" cookie: \"s1\" safe=ok",
                "a=\"line1\n\"a\": \"b\"\" \n\" cookie: \"[REDACTED]\" safe=ok",
                &["s1"][..],
            ),
            (
                "a='line1\nline2\n' cookie: 's1' s2",
                "a='line1\nline2\n' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=\\\\\\\"line1\nbar\\\\\\\" cookie: \\\\\\\"s1\\\\\\\" s2",
                "a=\\\\\\\"line1\nbar\\\\\\\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=\\\\\\\\\\\\\\\"line1\nbar\\\\\\\\\\\\\\\" cookie: \\\\\\\\\\\\\\\"s1\\\\\\\\\\\\\\\" s2",
                "a=\\\\\\\\\\\\\\\"line1\nbar\\\\\\\\\\\\\\\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=\\'line1\nbar\\' cookie: \\'s1\\' s2",
                "a=\\'line1\nbar\\' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=\\\\\\'line1\nbar\\\\\\' cookie: \\\\\\'s1\\\\\\' s2",
                "a=\\\\\\'line1\nbar\\\\\\' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=\\\\\\\\\\\\\\'line1\nbar\\\\\\\\\\\\\\' cookie: \\\\\\\\\\\\\\'s1\\\\\\\\\\\\\\' s2",
                "a=\\\\\\\\\\\\\\'line1\nbar\\\\\\\\\\\\\\' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=\"line1\nfoo\" bar\\\" baz\\\\\" {\"k\": \"v\"}\" safe text \" cookie: \"s1\" s2",
                "a=\"line1\nfoo\" bar\\\" baz\\\\\" {\"k\": \"v\"}\" safe text \" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "x;\"a\\\" token=s1\"; cookie: \\\"s2\\\" s3",
                "x;\"a\\\" token=[REDACTED]\"; cookie: [REDACTED]",
                &["s1", "s2", "s3"][..],
            ),
            (
                "x;\"a\\\" b\\\" c\\\" token=s1\"; cookie: \\\"s2\\\" s3",
                "x;\"a\\\" b\\\" c\\\" token=[REDACTED]\"; cookie: [REDACTED]",
                &["s1", "s2", "s3"][..],
            ),
            (
                "x;\"{}' token=s1\"; cookie: 's2' s3",
                "x;\"{}' token=[REDACTED]\"; cookie: [REDACTED]",
                &["s1", "s2", "s3"][..],
            ),
            (
                "x;\"{}' foo' token=s1\"; cookie: 's2' s3",
                "x;\"{}' foo' token=[REDACTED]\"; cookie: [REDACTED]",
                &["s1", "s2", "s3"][..],
            ),
            (
                "a='api_key=[\n  1\n]\n' cookie: 's1' s2",
                "a='api_key=[REDACTED]\n' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "x;\"api_key=[\n  1\n]\n\" cookie: \"s1\" s2",
                "x;\"api_key=[REDACTED]\n\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='cookie: s1\n s2\n' cookie: 's3' s4",
                "a='cookie: [REDACTED]\n' cookie: [REDACTED]",
                &["s1", "s2", "s3", "s4"][..],
            ),
            (
                "a='line1\n{}' cookie: 'tok=' s2 don't",
                "a='line1\n{}' cookie: [REDACTED]",
                &["tok=", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: 'tok=' s2 users'",
                "a='line1\n{}' cookie: [REDACTED]",
                &["tok=", "s2"][..],
            ),
            (
                "{\"k\": \"v\"}' safe text ' cookie: 'tok=' s2 users'",
                "{\"k\": \"v\"}' safe text ' cookie: [REDACTED]",
                &["tok=", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: '=tok=' s2 users'",
                "a='line1\n{}' cookie: [REDACTED]",
                &["=tok=", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: ':tok:' s2 users'",
                "a='line1\n{}' cookie: [REDACTED]",
                &[":tok:", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: ' s1 ' s2 don't",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=\\\"line1\n\\\" cookie: \\\"s1\\\" s2",
                "a=\\\"line1\n\\\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=\\\"line1\n\" cookie: \"s1\" safe=ok",
                "a=\\\"line1\n\" cookie: \"[REDACTED]\" safe=ok",
                &["s1"][..],
            ),
            (
                "a='line1\n\" cookie: \"s1\" safe=ok",
                "a='line1\n\" cookie: \"[REDACTED]\" safe=ok",
                &["s1"][..],
            ),
            (
                "a=\\\\\\\"line1\n\\\\\\\" cookie: \\\\\\\"s1\\\\\\\" s2",
                "a=\\\\\\\"line1\n\\\\\\\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a=\\\\\\\\\\\\\\\"line1\n\\\\\\\\\\\\\\\" cookie: \\\\\\\\\\\\\\\"s1\\\\\\\\\\\\\\\" s2",
                "a=\\\\\\\\\\\\\\\"line1\n\\\\\\\\\\\\\\\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: s1 don't s2 users'",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: 'tok='s2 users'",
                "a='line1\n{}' cookie: [REDACTED]",
                &["tok=", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: 'tok='=s2 users'",
                "a='line1\n{}' cookie: [REDACTED]",
                &["tok=", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: 'tok='&s2 users'",
                "a='line1\n{}' cookie: [REDACTED]",
                &["tok=", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: ' s1 ' s2 users'",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: tok='secretA'secretB' tail",
                "a='line1\n{}' cookie: [REDACTED]",
                &["secretA", "secretB", "tail"][..],
            ),
            (
                "a='line1\n{}' cookie: x='don't' s2",
                "a='line1\n{}' cookie: [REDACTED]",
                &["don't", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: x='=s1's2",
                "a='line1\n{}' cookie: [REDACTED]",
                &["=s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: x='&s1's2",
                "a='line1\n{}' cookie: [REDACTED]",
                &["&s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: x=':s1's2'",
                "a='line1\n{}' cookie: [REDACTED]",
                &[":s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: tok='a 's2' s3",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s2", "s3"][..],
            ),
            (
                "a='line1\n{}' {'k': 'v'} cookie: 's1' s2 users'",
                "a='line1\n{}' {'k': 'v'} cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "{\"k\": \"v\"}' safe text ' {'a': 'b'} cookie: 's1' s2 users'",
                "{\"k\": \"v\"}' safe text ' {'a': 'b'} cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "{\"k\": \"v\"}' safe text ' cookie: ' s1 ' s2",
                "{\"k\": \"v\"}' safe text ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: ' sid'='secret_val'",
                "a='line1\n{}' cookie: [REDACTED]",
                &["sid", "secret_val"][..],
            ),
            (
                "a='line1\n{}' cookie: ' s1'=s2",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: ' s1'&s2",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: ' s1': 's2'",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: ' 's1 's2'",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: ' ''s1' s2",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "{\"k\": \"v\"}' safe text ' cookie: 'tok='s2 users'",
                "{\"k\": \"v\"}' safe text ' cookie: [REDACTED]",
                &["tok=", "s2"][..],
            ),
            (
                "{\"k\": \"v\"}' safe text ' cookie: 'tok='=s2 users'",
                "{\"k\": \"v\"}' safe text ' cookie: [REDACTED]",
                &["tok=", "s2"][..],
            ),
            (
                "{\"k\": \"v\"}' safe text ' cookie: 'tok='&s2 users'",
                "{\"k\": \"v\"}' safe text ' cookie: [REDACTED]",
                &["tok=", "s2"][..],
            ),
            (
                "{\"k\": \"v\"}' safe text ' cookie: 'tok='s2' s3",
                "{\"k\": \"v\"}' safe text ' cookie: [REDACTED]",
                &["tok=", "s2", "s3"][..],
            ),
            (
                "{\"k\": \"v\"}' safe text ' cookie: s1 'tok=' s2 users'",
                "{\"k\": \"v\"}' safe text ' cookie: [REDACTED]",
                &["s1", "tok=", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: ' sid_'=secret",
                "a='line1\n{}' cookie: [REDACTED]",
                &["sid_", "secret"][..],
            ),
            (
                "a='line1\n{}' cookie: ' auth-token-'=secret",
                "a='line1\n{}' cookie: [REDACTED]",
                &["auth-token-", "secret"][..],
            ),
            (
                "a='line1\n{}' cookie: ' sid_'&secret",
                "a='line1\n{}' cookie: [REDACTED]",
                &["sid_", "secret"][..],
            ),
            (
                "a='line1\n{}' cookie: ' sid_':secret",
                "a='line1\n{}' cookie: [REDACTED]",
                &["sid_", "secret"][..],
            ),
            (
                "a='line1\n{}' cookie: ' s1é'=s2",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1é", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: ' s1's2",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: ',s1's2",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: k=' 's1 's2'",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "{\"k\": \"v\"}' safe text ' cookie: ' s1'=s2 ' s3",
                "{\"k\": \"v\"}' safe text ' cookie: [REDACTED]",
                &["s1", "s2", "s3"][..],
            ),
            (
                "{\"k\": \"v\"}' safe text, ' cookie: 's1' s2",
                "{\"k\": \"v\"}' safe text, ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "{\"k\": \"v\"}' safe text ' cookie: s1 ' s2 '",
                "{\"k\": \"v\"}' safe text ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: s1 ' s2 ' users'",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: ' ''='s2",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s2"][..],
            ),
            (
                "a='line1\n{}' cookie: ' 's1' 's2",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: ' s1\\\\'=s2",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: 'sid=YWJj=' session=top_secret '",
                "a='line1\n{}' cookie: [REDACTED]",
                &["sid=YWJj=", "top_secret"][..],
            ),
            (
                "a='line1\n{}' cookie: 'sid=YWJj==' session=top_secret '",
                "a='line1\n{}' cookie: [REDACTED]",
                &["sid=YWJj==", "top_secret"][..],
            ),
            (
                "a='line1\n{}' cookie: 's1:' s2 '",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1:", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: a='b=' s2 '",
                "a='line1\n{}' cookie: [REDACTED]",
                &["b=", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: 's1=' s2 ' 's3'",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1=", "s2", "s3"][..],
            ),
            (
                "a='line1\n{}' cookie: 's1=' s2; s3 '",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1=", "s2", "s3"][..],
            ),
            (
                "a='line1\n{}' cookie: 's1= ' s2 '",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1=", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: 's1: ' s2 '",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1:", "s2"][..],
            ),
            (
                "a='line1\n{}' foo:' cookie: 's1' s2",
                "a='line1\n{}' foo:' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' foo=' cookie: 's1' s2",
                "a='line1\n{}' foo=' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' foo:t ' cookie: 's1' s2",
                "a='line1\n{}' foo:t ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "{\"k\": \"v\"}' safe text ' cookie: 's1=' s2 '",
                "{\"k\": \"v\"}' safe text ' cookie: [REDACTED]",
                &["s1=", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie:\x0b' ''='s2",
                "a='line1\n{}' cookie:\x0b[REDACTED]",
                &["s2"][..],
            ),
            (
                "a='line1\n{}' cookie:\x0b' 's1' 's2",
                "a='line1\n{}' cookie:\x0b[REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie:\x0c' sid_'=secret",
                "a='line1\n{}' cookie:\x0c[REDACTED]",
                &["sid_", "secret"][..],
            ),
            (
                "a='line1\n{}' cookie: k=\x0b' s1's2",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: k=\x0c' s1's2",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "{\"k\": \"v\"}' safe text ' cookie:\x0b' s1'=s2 ' s3",
                "{\"k\": \"v\"}' safe text ' cookie:\x0b[REDACTED]",
                &["s1", "s2", "s3"][..],
            ),
            (
                "a='line1\n{}' cookie:\\t ' ''='s2",
                "a='line1\n{}' cookie:\\t [REDACTED]",
                &["s2"][..],
            ),
            (
                "a='line1\n{}' cookie:\\\\t ' sid_'=secret",
                "a='line1\n{}' cookie:\\\\t [REDACTED]",
                &["sid_", "secret"][..],
            ),
            (
                "a='line1\n{}' cookie: k=\\t ' s1's2",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie:' 's1 's2'",
                "a='line1\n{}' cookie:[REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie:' 's1' 's2",
                "a='line1\n{}' cookie:[REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie:' 's1' s2",
                "a='line1\n{}' cookie:[REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie:' 's1'",
                "a='line1\n{}' cookie:[REDACTED]",
                &["s1"][..],
            ),
            (
                "a='line1\n{}' cookie=' 's1' 's2",
                "a='line1\n{}' cookie=[REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: k=' 's1' 's2",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: k=' 's1' s2",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: k=' s1's2",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: ' 'sid=YWJj='",
                "a='line1\n{}' cookie: [REDACTED]",
                &["sid=YWJj="][..],
            ),
            (
                "a='line1\n{}' cookie: ' 'sid=YWJj=='",
                "a='line1\n{}' cookie: [REDACTED]",
                &["sid=YWJj=="][..],
            ),
            (
                "a='line1\n{}' cookie: ' 's1:'",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1:"][..],
            ),
            (
                "a='line1\n{}' cookie: ' 's1=' 's2'",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1=", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: ' 's1=' s2",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1=", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: ' 's1_'",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1_"][..],
            ),
            (
                "a='line1\n{}' cookie: k=' 's1=' 's2'",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1=", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: s1 'a=' s2 '",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' foo:\\t ' cookie: 's1' s2",
                "a='line1\n{}' foo:\\t ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' foo: ' cookie: 's1' s2",
                "a='line1\n{}' foo: ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' foo= ' cookie: 's1' s2",
                "a='line1\n{}' foo= ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' max_token:' cookie: 's1' s2",
                "a='line1\n{}' max_token:' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' \\ncookie: ' sid_'=secret",
                "a='line1\n{}' \\ncookie: [REDACTED]",
                &["sid_", "secret"][..],
            ),
            (
                "a='line1\n{}' cookie : ' sid_'=secret",
                "a='line1\n{}' cookie : [REDACTED]",
                &["sid_", "secret"][..],
            ),
            (
                "a='line1\n{}' \"token\": ' 's1 's2'",
                "a='line1\n{}' \"token\": '[REDACTED]'s1 's2'",
                &["\"token\": ' '"][..],
            ),
            (
                "a='line1\n{}' token\\\\t: ' cookie: 's1' s2",
                "a='line1\n{}' token\\\\t: ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie\\\\t: a= ' cookie: 's1' s2",
                "a='line1\n{}' cookie\\\\t: a= ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' password=\"cookie:x=1\" foo= ' cookie: 's1' s2",
                "a='line1\n{}' password=\"[REDACTED]\" foo= ' cookie: [REDACTED]",
                &["cookie:x=1", "s1", "s2"][..],
            ),
            (
                "a='line1\n{}' key=\"cookie:x=1\" foo= ' cookie: 's1' s2",
                "a='line1\n{}' key=\"[REDACTED]\" foo= ' cookie: [REDACTED]",
                &["cookie:x=1", "s1", "s2"][..],
            ),
            (
                "a='line1\n{}' password=cookie:x=1 foo= ' cookie: 's1' s2",
                "a='line1\n{}' password=[REDACTED] foo= ' cookie: [REDACTED]",
                &["cookie:x=1", "s1", "s2"][..],
            ),
            (
                "a='line1\n{}' password=[\"a\", \"cookie: x=1\"] foo= ' cookie: 's1' s2",
                "a='line1\n{}' password=[REDACTED] foo= ' cookie: [REDACTED]",
                &["cookie: x=1", "s1", "s2"][..],
            ),
            (
                "a='line1\n{}' Bearer cookie: foo= ' cookie: 's1' s2",
                "a='line1\n{}' Bearer [REDACTED] foo= ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' authorization: Bearer cookie: foo= ' cookie: 's1' s2",
                "a='line1\n{}' authorization: [REDACTED] foo= ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' \"token:ns\": ' 's1 's2'",
                "a='line1\n{}' \"token:ns\": '[REDACTED]'s1 's2'",
                &["\"token:ns\": ' '"][..],
            ),
            (
                "a='line1\n{}' \"a.b.token\": ' 's1 's2'",
                "a='line1\n{}' \"a.b.token\": '[REDACTED]'s1 's2'",
                &["\"a.b.token\": ' '"][..],
            ),
            (
                "a='line1\n{}' \\\"token\\\": ' 's1 's2'",
                "a='line1\n{}' \\\"token\\\": '[REDACTED]'s1 's2'",
                &["\\\"token\\\": ' '"][..],
            ),
            (
                "a='line1\n{}' \"cookie\": \"x\" foo= ' cookie: 's1' s2",
                "a='line1\n{}' \"cookie\": \"[REDACTED]\" foo= ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' \\non_secret: ' cookie: 's1' s2",
                "a='line1\n{}' \\non_secret: ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' \"\" \\\"token\": \" \\\" ' cookie: 's1' s2",
                "a='line1\n{}' \"\" \\\"token\": \" \\\" ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' \"\" \"token\\\": \" ' cookie: 's1' s2",
                "a='line1\n{}' \"\" \"token\\\": \" ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' `` `token\\`: ` ' cookie: 's1' s2",
                "a='line1\n{}' `` `token\\`: ` ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' password={\"a\":1}cookie: x= ' s0 cookie: s1 's2",
                "a='line1\n{}' password=[REDACTED] x= ' s0 cookie: [REDACTED]",
                &["s2"][..],
            ),
            (
                "a='line1\n{}' password=[\"a\"]cookie: x= ' s0 cookie: s1 's2",
                "a='line1\n{}' password=[REDACTED] x= ' s0 cookie: [REDACTED]",
                &["s2"][..],
            ),
            (
                "a='line1\n{}' Bearer {\"a\":1}cookie: x= ' s0 cookie: s1 's2",
                "a='line1\n{}' Bearer [REDACTED] x= ' s0 cookie: [REDACTED]",
                &["s2"][..],
            ),
            (
                "a='line1\n{}' password=Bearer {\"a\":1}cookie: x= ' s0 cookie: s1 's2",
                "a='line1\n{}' password=[REDACTED] x= ' s0 cookie: [REDACTED]",
                &["s2"][..],
            ),
            (
                "a='line1\n{}' password=[a]cookie:x=1 foo= ' cookie: 's1' s2",
                "a='line1\n{}' password=[REDACTED] foo= ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' \"x_token:bearer:\": ' a \"x\" ' cookie: 's1' s2",
                "a='line1\n{}' \"x_token:bearer:\": '[REDACTED]' cookie: [REDACTED]",
                &["a \"x\"", "s1", "s2"][..],
            ),
            (
                "a='line1\n{}' \"x_token:bearer:\": ' 's1 's2'",
                "a='line1\n{}' \"x_token:bearer:\": '[REDACTED]'s1 's2'",
                &["\"x_token:bearer:\": ' '"][..],
            ),
            (
                "a='line1\n{}' Bearer ' cookie: 's1' s2",
                "a='line1\n{}' Bearer ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' Basic ' cookie: 's1' s2",
                "a='line1\n{}' Basic ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' Bearer: ' cookie: 's1' s2",
                "a='line1\n{}' Bearer: ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' authorization =foo ' cookie: 's1' s2",
                "a='line1\n{}' authorization =[REDACTED] ' cookie: [REDACTED]",
                &["foo", "s1", "s2"][..],
            ),
            (
                "a='line1\n{}' authorization: Bearer ' cookie: 's1' s2",
                "a='line1\n{}' authorization: [REDACTED] ' cookie: [REDACTED]",
                &["Bearer", "s1", "s2"][..],
            ),
            (
                "a='line1\n{}' token= ' cookie: 's1' s2",
                "a='line1\n{}' token= ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' password=\\cookie:x=1 foo= ' cookie: 's1' s2",
                "a='line1\n{}' password=[REDACTED] foo= ' cookie: [REDACTED]",
                &["cookie:x=1", "s1", "s2"][..],
            ),
            (
                "a='line1\n{}' Bearer \\cookie:x=1 foo= ' cookie: 's1' s2",
                "a='line1\n{}' Bearer [REDACTED] foo= ' cookie: [REDACTED]",
                &["cookie:x=1", "s1", "s2"][..],
            ),
            (
                "a='line1\n{}' token=\\a token=\\b token=\\c password=\"cookie:x=1\" foo= ' cookie: 's1' s2",
                "a='line1\n{}' token=[REDACTED] token=[REDACTED] token=[REDACTED] password=\"[REDACTED]\" foo= ' cookie: [REDACTED]",
                &["cookie:x=1", "s1", "s2"][..],
            ),
            (
                "a='line1\n{}' key=\\a key=\\b key=\\c password=\"cookie:x=1\" foo= ' cookie: 's1' s2",
                "a='line1\n{}' key=\\a key=\\b key=\\c password=\"[REDACTED]\" foo= ' cookie: [REDACTED]",
                &["cookie:x=1", "s1", "s2"][..],
            ),
            (
                "a='line1\n{}' token: 'cookie: x=1 ' foo= ' cookie: 's1' s2",
                "a='line1\n{}' token: '[REDACTED]' foo= ' cookie: [REDACTED]",
                &["cookie: x=1", "s1", "s2"][..],
            ),
            (
                "a='line1\n{}' password='x cookie: y=1 ' foo= ' cookie: 's1' s2",
                "a='line1\n{}' password='[REDACTED]' foo= ' cookie: [REDACTED]",
                &["cookie: y=1", "s1", "s2"][..],
            ),
            (
                "a='line1\n{}' key='cookie: x=1 ' foo= ' cookie: 's1' s2",
                "a='line1\n{}' key='[REDACTED]' foo= ' cookie: [REDACTED]",
                &["cookie: x=1", "s1", "s2"][..],
            ),
            (
                "a='line1\n{}' Bearer 'cookie: x=1 ' foo= ' cookie: 's1' s2",
                "a='line1\n{}' Bearer '[REDACTED]' foo= ' cookie: [REDACTED]",
                &["cookie: x=1", "s1", "s2"][..],
            ),
            (
                "a='line1\n{}' https://u:cookie:p@example.com foo= ' cookie: 's1' s2",
                "a='line1\n{}' https://u:[REDACTED]@example.com foo= ' cookie: [REDACTED]",
                &["cookie:p", "s1", "s2"][..],
            ),
            (
                "a='line1\n{}' password=\\x\"cookie:x=1\" foo= ' cookie: 's1' s2",
                "a='line1\n{}' password=[REDACTED]\"cookie:[REDACTED]\" foo= ' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' token=\" cookie: \" token=\" cookie: \" token=\" cookie: \" password=\"cookie:x=1\" foo= ' cookie: 's1' s2",
                "a='line1\n{}' token=\" cookie: \" token=\" cookie: \" token=\" cookie: \" password=\"[REDACTED]\" foo= ' cookie: [REDACTED]",
                &["cookie:x=1", "s1", "s2"][..],
            ),
            (
                "a='line1\n{}' password=\"x\"token: ' 's1 's2'",
                "a='line1\n{}' password=\"[REDACTED]\"token: '[REDACTED]'s1 's2'",
                &["token: ' '"][..],
            ),
            (
                "a='line1\n{}' password=\"x\"token\": ' 's1 's2'",
                "a='line1\n{}' password=\"[REDACTED]\"token\": '[REDACTED]'s1 's2'",
                &["token\": ' '"][..],
            ),
            (
                "a='line1\n{}' \"cookie: \"a ' b\" cookie: x= 's1's2",
                "a='line1\n{}' \"cookie: \"[REDACTED]\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' \"set-cookie: \"a ' b\" cookie: x= ' s1's2",
                "a='line1\n{}' \"set-cookie: \"[REDACTED]\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' \"cookie: {\"a\":\" ' b\"}\" cookie: x= ' s1's2",
                "a='line1\n{}' \"cookie: [REDACTED]\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' \"cookie: {\"a\":\" ' b\"} cookie: x= ' s1's2",
                "a='line1\n{}' \"cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' \"cookie: [\" ' b\"]\" cookie: x= ' s1's2",
                "a='line1\n{}' \"cookie: [REDACTED]\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' cookie: { a= ' s1's2",
                "a='line1\n{}' cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='\"line1\n{}' x\" cookie: a=1 \" b= ' s1's2\"",
                "a='\"line1\n{}' x\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='`line1\n{}' x` cookie: a=1 ` b= ' s1's2`",
                "a='`line1\n{}' x` cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='\\\"line1\n{}' x\\\" cookie: a=1 \\\" b= ' s1's2\\\"",
                "a='\\\"line1\n{}' x\\\" cookie: [REDACTED]",
                &["s1", "s2"][..],
            ),
            (
                "a='line1\n{}' aisw_1234567890abcdef1234567890abcdef'x cookie: a= ' s1's2",
                "a='line1\n{}' aisw_[REDACTED]'x cookie: [REDACTED]",
                &["1234567890abcdef1234567890abcdef", "s1", "s2"][..],
            ),
            (
                "a='line1\n{}' eyJhbGciOiJ.eyJzdWIiOiJ.sig123'x cookie: a= ' s1's2",
                "a='line1\n{}' [REDACTED]'x cookie: [REDACTED]",
                &["sig123", "s1", "s2"][..],
            ),
            (
                "a='line1\n{}' sk-proj1234567890abcdef1234'x cookie: a= ' s1's2",
                "a='line1\n{}' [REDACTED]'x cookie: [REDACTED]",
                &["proj1234567890abcdef1234", "s1", "s2"][..],
            ),
            (
                "a='line1\n{}' ghp_1234567890abcdef1234567890'x cookie: a= ' s1's2",
                "a='line1\n{}' [REDACTED]'x cookie: [REDACTED]",
                &["1234567890abcdef1234567890", "s1", "s2"][..],
            ),
            (
                "a='line1\n{}' ya29.a0AfH6SMBx1234567890'x cookie: a= ' s1's2",
                "a='line1\n{}' [REDACTED]'x cookie: [REDACTED]",
                &["a0AfH6SMBx1234567890", "s1", "s2"][..],
            ),
            (
                "a='line1\n{}' Cookie: x=\" ' \" ; sid=TOPSECRET123",
                "a='line1\n{}' Cookie: [REDACTED]",
                &["TOPSECRET123"][..],
            ),
            (
                "a='line1\n{}' Cookie: a=1 ' b=2; sid=TOPSECRET123",
                "a='line1\n{}' Cookie: [REDACTED]",
                &["TOPSECRET123"][..],
            ),
            (
                "a='line1\n{}' Cookie: {\"a\":\"1\"} ' b; sid=TOPSECRET123",
                "a='line1\n{}' Cookie: [REDACTED]",
                &["TOPSECRET123"][..],
            ),
            (
                "a='line1\n{}' cookie: x=\" ' \"\n  sid=TOPSECRET123",
                "a='line1\n{}' cookie: [REDACTED]",
                &["TOPSECRET123"][..],
            ),
            (
                "a='line1\n{}' cookie: \"a ' TOPSECRET123",
                "a='line1\n{}' cookie: [REDACTED]",
                &["TOPSECRET123"][..],
            ),
            (
                "a='line1\n{}' Set-Cookie: s=1; attr=\"foo ' bar\"; sid=TOPSECRET123",
                "a='line1\n{}' Set-Cookie: [REDACTED]",
                &["TOPSECRET123"][..],
            ),
            (
                "a=`line1\n{}` Cookie: x=' ` '; sid=TOPSECRET123",
                "a=`line1\n{}` Cookie: [REDACTED]",
                &["TOPSECRET123"][..],
            ),
            (
                "a=`line1\n{}` Cookie: a=` TOPSECRET123",
                "a=`line1\n{}` Cookie: [REDACTED]",
                &["TOPSECRET123"][..],
            ),
            (
                "a=\\\"line1\n{}\\\" Cookie: x=' \\\" '; sid=TOPSECRET123",
                "a=\\\"line1\n{}\\\" Cookie: [REDACTED]",
                &["TOPSECRET123"][..],
            ),
            (
                "a=\"line1\n{}\" \"Cookie: a=1; b=2\" safe=\"ok\"",
                "a=\"line1\n{}\" \"Cookie: [REDACTED]\" safe=\"ok\"",
                &["a=1"][..],
            ),
        ];
        for (input, expected, forbidden) in secret_cases {
            let out = redact_sensitive_text(input);
            assert_eq!(out, expected, "mismatch for input `{input}`");
            assert_eq!(
                redact_sensitive_text(&out),
                out,
                "not idempotent for `{input}`"
            );
            for secret in forbidden {
                assert!(!out.contains(secret), "leaked `{secret}` in `{out}`");
            }
        }
        let pad200 = "x".repeat(200);
        let starve3 = format!(
            "a='({{\"k0\": \"api_key: [\n  \\\"s0\\\"\n]\", \"p0\": \"{pad200}\"}}, {{\"k1\": \"api_key: [\n  \\\"s1\\\"\n]\", \"p1\": \"{pad200}\"}}, {{\"k2\": \"api_key: [\n  \\\"s2\\\"\n]\", \"p2\": \"{pad200}\"}})' api_key=[\n  \"SECRET_TAIL\"\n]"
        );
        let expected_starve3 = format!(
            "a='({{\"k0\": \"api_key: [REDACTED]\", \"p0\": \"{pad200}\"}}, {{\"k1\": \"api_key: [REDACTED]\", \"p1\": \"{pad200}\"}}, {{\"k2\": \"api_key: [REDACTED]\", \"p2\": \"{pad200}\"}})' api_key=[REDACTED]"
        );
        let pure_array_6 = format!(
            "a='([{}], \"t\")' cookie: 's9' s8",
            (0..6)
                .map(|idx| format!("\"api_key: [\n  \\\"s{idx}\\\"\n]\""))
                .collect::<Vec<_>>()
                .join(", ")
        );
        let expected_pure_array_6 = format!(
            "a='([{}], \"t\")' cookie: [REDACTED]",
            ["\"api_key: [REDACTED]\""; 6].join(", ")
        );
        let pad300 = "p".repeat(300);
        let single_line_pad = format!(
            "a='([\"api_key: [\n  \\\"s1\\\"\n]\", \"v{pad300}\"], \"w\")' cookie: 's2' s3 api_key=[\n  \"SECRET_TAIL\"\n]"
        );
        let expected_single_line_pad = format!(
            "a='([\"api_key: [REDACTED]\", \"v{pad300}\"], \"w\")' cookie: [REDACTED]\n]"
        );
        let alt_stray_prefix = "a\" a\\\" ".repeat(200);
        let alt_stray = format!("{alt_stray_prefix}cookie: \\\"s1\\\" s2");
        let expected_alt_stray = format!("{alt_stray_prefix}cookie: [REDACTED]");
        let cross_line_d1_prefix = format!("{}{}", "a\\\" ".repeat(6), "p".repeat(400));
        let cross_line_d1 =
            format!("{cross_line_d1_prefix}\na=\\\"line1\nbar\\\" cookie: \\\"s1\\\" s2");
        let expected_cross_line_d1 =
            format!("{cross_line_d1_prefix}\na=\\\"line1\nbar\\\" cookie: [REDACTED]");
        let nonstrict_tail = "a".repeat(45_000);
        let nonstrict_d0_sq = format!(
            "{}{nonstrict_tail}",
            "x;\"{}' \\u0074oken=s1\";".repeat(600)
        );
        let expected_nonstrict_d0_sq = format!(
            "{}{nonstrict_tail}",
            "x;\"{}' token=[REDACTED]\";".repeat(600)
        );
        let nonstrict_d3_dq = format!(
            "{}{nonstrict_tail}",
            "x;\"a\\\\\\\" \\u0074oken=s1\";".repeat(600)
        );
        let expected_nonstrict_d3_dq = format!(
            "{}{nonstrict_tail}",
            "x;\"a\\\\\\\" token=[REDACTED]\";".repeat(600)
        );
        for (input, expected, forbidden) in [
            (
                starve3.as_str(),
                expected_starve3.as_str(),
                &["s0", "s1", "s2", "SECRET_TAIL"][..],
            ),
            (
                pure_array_6.as_str(),
                expected_pure_array_6.as_str(),
                &["s0", "s1", "s2", "s3", "s4", "s5", "s9", "s8"][..],
            ),
            (
                single_line_pad.as_str(),
                expected_single_line_pad.as_str(),
                &["s1", "s2", "s3", "SECRET_TAIL"][..],
            ),
            (
                alt_stray.as_str(),
                expected_alt_stray.as_str(),
                &["s1", "s2"][..],
            ),
            (
                cross_line_d1.as_str(),
                expected_cross_line_d1.as_str(),
                &["s1", "s2"][..],
            ),
            (
                nonstrict_d0_sq.as_str(),
                expected_nonstrict_d0_sq.as_str(),
                &["s1"][..],
            ),
            (
                nonstrict_d3_dq.as_str(),
                expected_nonstrict_d3_dq.as_str(),
                &["s1"][..],
            ),
        ] {
            let started = std::time::Instant::now();
            let out = redact_sensitive_text(input);
            assert!(
                started.elapsed() < DEBUG_STRESS_BUDGET,
                "stress redaction exceeded budget: {:?}",
                started.elapsed()
            );
            assert_eq!(out, expected, "mismatch for stress input");
            assert_eq!(
                redact_sensitive_text(&out),
                out,
                "not idempotent for stress input"
            );
            for secret in forbidden {
                assert!(!out.contains(secret), "leaked `{secret}` in `{out}`");
            }
        }
        let eof_input = "a='([\"api_key: [\n  \\\"s1\\\"\n]\", \"";
        let mut eof_ctx = ScanContext::new(eof_input.len());
        eof_ctx.quote_stack.push((b'\'', 0));
        eof_ctx.container_stack.push((b'(', 1));
        eof_ctx.container_stack.push((b'[', 1));
        let budget_before = eof_ctx.multiline_quote_scan_budget;
        let eof_next = eof_input.find(", \"").expect("tail marker");
        assert_eq!(
            find_multiline_closing_quote_len(eof_input.as_bytes(), eof_next, 1, &mut eof_ctx),
            None
        );
        assert_eq!(eof_ctx.multiline_quote_scan_budget, budget_before);
        let exhausted_prefix = format!("{}{}", "api_key=[\n".repeat(3), "pad ".repeat(200));
        for (tail, exp_tail, forbidden) in [
            (
                r#"err="x\u002dapi\u002dkey=[1"]LIVE_SECRET""#,
                "[REDACTED]\"[REDACTED]\"",
                &["LIVE_SECRET"][..],
            ),
            (
                r#"err="x\u002dapi\u002dkey={a:1"}LIVE_SECRET""#,
                "[REDACTED]\"[REDACTED]\"",
                &["LIVE_SECRET"][..],
            ),
            (
                r#"err="x\u002dapi\u002dkey=[1"]LIVE_SECRET" api_key=[1", "OTHER_SECRET"]"#,
                "api_key=[REDACTED]",
                &["LIVE_SECRET", "OTHER_SECRET"][..],
            ),
            (
                r#"err="x\u002dapi\u002dkey=[1" status=200 msg=done]"#,
                "\" status=200 msg=done]",
                &[][..],
            ),
        ] {
            let input = format!("{exhausted_prefix}\n{tail}");
            let out = redact_sensitive_text(&input);
            for secret in forbidden {
                assert!(!out.contains(secret), "leaked `{secret}` after exhausted budget: `{out}`");
            }
            assert!(out.ends_with(exp_tail), "unexpected `{out}`");
            assert_eq!(redact_sensitive_text(&out), out);
        }
        let mut nested_containers =
            r#"err="x\u002dapi\u002dkey=[{deep_container_secret}]""#.to_string();
        for _ in 0..10 {
            let escaped = serde_json::to_string(&format!("wrap[{nested_containers}]")).unwrap();
            nested_containers = format!("err={escaped}");
        }
        let nested_containers_start = std::time::Instant::now();
        let nested_containers_out = redact_sensitive_text(&nested_containers);
        assert!(nested_containers_start.elapsed() < DEBUG_STRESS_BUDGET);
        assert!(!nested_containers_out.contains("deep_container_secret"));
        assert!(nested_containers_out.contains("[REDACTED]"));
        assert_eq!(redact_sensitive_text(&nested_containers_out), nested_containers_out);
        let repeated_mismatched_decoded =
            format!("bad \" near \"{}\"", "tok\\u0065n=[\\n}".repeat(5_000));
        let decoded_mismatch_start = std::time::Instant::now();
        let decoded_mismatch_out = redact_sensitive_text(&repeated_mismatched_decoded);
        assert!(
            decoded_mismatch_start.elapsed() < DEBUG_STRESS_BUDGET,
            "mismatched decoded container stress took too long"
        );
        assert_eq!(
            decoded_mismatch_out,
            format!("bad \" near \"{}\"", "token=[REDACTED]\\n}".repeat(5_000))
        );
        assert_eq!(
            redact_sensitive_text(&decoded_mismatch_out),
            decoded_mismatch_out
        );
        let aisw_pem_out = redact_sensitive_text(
            r#"bad " near aisw_\u002d----BEGIN A-----\nsecret\n-----END A----- " ok"#,
        );
        assert_eq!(aisw_pem_out, r#"bad " near aisw_[REDACTED] " ok"#);
        assert_eq!(redact_sensitive_text(&aisw_pem_out), aisw_pem_out);
        let container_idempotent = r#"{"headers":{"x-api-key":[REDACTED]}}"#;
        assert_eq!(
            redact_sensitive_text(container_idempotent),
            container_idempotent
        );

        let glued_bridge = r#"api_key=foo\\\\\"bar!token=\"sk-2\""#;
        let glued_out = redact_sensitive_text(glued_bridge);
        assert_eq!(glued_out, r#"api_key=[REDACTED]token=\"[REDACTED]\""#);
        assert_eq!(redact_sensitive_text(&glued_out), glued_out);
        assert!(
            !glued_out.contains("foo")
                && !glued_out.contains("bar")
                && !glued_out.contains("sk-2")
        );

        let safe_cases = [
            "maxToken=100",
            r#"promptCacheKey="pck-1""#,
            r#"publicKey="ssh-ed25519 AAAA""#,
            "tokenCount=5",
            "nonSecret=false",
            r#"secretType="opaque""#,
            r#"idempotencyKey="idem-1""#,
            r#"keyId="k1""#,
            r#"{"ok":"line1\nmaxToken=100\rnonSecret=false\tsecretType=opaque"}"#,
            r#"{"path":"C:\\nonSecret=false"}"#,
            r#"{"path":"C:\\non_secret=false"}"#,
            r#"{"path":"C:\\tokenCount=5"}"#,
            r#"key=\\temp"#,
            r#"Bearer ""#,
            r#"bad \` near key=\\temp"#,
            r#"\"foo\":key=\\temp"#,
            r#"https://host:8080\nsupport@example.com"#,
            r"D:\app\nonSecret=false",
            r"D:\app\non_secret=false",
            r"C:\\\nonSecret=false",
            r#"{"path":"\"x\" C:\\nonSecret=false"}"#,
            r"D:\app\rmaxToken=100",
            r"D:\app\tmaxToken=100",
            r#"{"ok":"line1\rmaxToken=100\tmaxToken=100"}"#,
            r#"{"public\u005fkey": "ssh-ed25519 AAAA"}"#,
            r#"{"foo\u002dbar": "ok"}"#,
            r#"{"a":1,"foo\u002dbar": "ok"}"#,
            r#"\"api_key=[REDACTED]\""#,
        ];
        for safe in safe_cases {
            assert_eq!(
                redact_sensitive_text(safe),
                safe,
                "false positive redaction on `{safe}`"
            );
        }

        let budget_cutoff_input = format!(
            "{}api_key=[\"\\\"{}",
            "api_key=[\n\n".repeat(4),
            "a".repeat(50_000)
        );
        let budget_cutoff_expected = format!(
            "{}api_key=[REDACTED]",
            "api_key=[REDACTED]\n\n".repeat(4)
        );
        let t_budget = std::time::Instant::now();
        let budget_cutoff_out = redact_sensitive_text(&budget_cutoff_input);
        assert!(t_budget.elapsed() < DEBUG_STRESS_BUDGET);
        assert_eq!(budget_cutoff_out, budget_cutoff_expected);
        assert_eq!(redact_sensitive_text(&budget_cutoff_out), budget_cutoff_out);

        let repeated_container = format!("token=\"{}\"a\"]", "[\"a\"] ".repeat(40_000));
        let t_rep = std::time::Instant::now();
        let repeated_out = redact_sensitive_text(&repeated_container);
        assert!(t_rep.elapsed() < DEBUG_STRESS_BUDGET);
        assert_eq!(repeated_out, "token=\"[REDACTED]\"a\"]");
        assert_eq!(redact_sensitive_text(&repeated_out), repeated_out);

        let tail_ws_input = format!(
            "bad \" near api_key=[\"\" \"a\"{}\"b\" \"c\"]",
            " ".repeat(50_000)
        );
        let t_tail = std::time::Instant::now();
        let tail_ws_out = redact_sensitive_text(&tail_ws_input);
        assert!(t_tail.elapsed() < DEBUG_STRESS_BUDGET);
        assert_eq!(
            tail_ws_out,
            format!(
                "bad \" near api_key=[REDACTED]\"\" \"a\"{}\"b\" \"c\"]",
                " ".repeat(50_000)
            )
        );
        assert_eq!(redact_sensitive_text(&tail_ws_out), tail_ws_out);

        let long_auth_ws = format!(
            "bad \" near x_token=1 \\n Authorization:{}DPoP \" my_secret\"",
            " ".repeat(260)
        );
        let long_auth_out = redact_sensitive_text(&long_auth_ws);
        assert_eq!(
            long_auth_out,
            format!(
                "bad \" near x_token=[REDACTED] \\n Authorization:{}[REDACTED]",
                " ".repeat(260)
            )
        );
        assert!(!long_auth_out.contains("my_secret"));
        assert_eq!(redact_sensitive_text(&long_auth_out), long_auth_out);

        let repeated_dangling = r#"bad " near x_token=1 \n Bearer " my_secret" "#.repeat(5_000);
        let t_dangling = std::time::Instant::now();
        let repeated_dangling_out = redact_sensitive_text(&repeated_dangling);
        assert!(t_dangling.elapsed() < DEBUG_STRESS_BUDGET);
        assert!(!repeated_dangling_out.contains("my_secret"));
        assert_eq!(
            redact_sensitive_text(&repeated_dangling_out),
            repeated_dangling_out
        );

        let assert_non_strict_stress = |unit: &str, expected_unit: &str, repeats: usize| {
            let input = format!("{}ok", unit.repeat(repeats));
            let expected = format!("{}ok", expected_unit.repeat(repeats));
            let started = std::time::Instant::now();
            let out = redact_sensitive_text(&input);
            assert!(started.elapsed() < DEBUG_STRESS_BUDGET);
            assert_eq!(out, expected);
            assert_eq!(redact_sensitive_text(&out), out);
        };
        assert_non_strict_stress(
            "bad \", near token\\u003d1 api_key=[ \"\na\"\n",
            "bad \", near token=[REDACTED] api_key=[REDACTED]\"\na\"\n",
            5_000,
        );
        assert_non_strict_stress(
            r#"bad " near x_token=1 \n api_key=[\n  \"hello\n  ", live_secret_val"\n] "#,
            r#"bad " near x_token=[REDACTED] \n api_key=[REDACTED] "#,
            3_000,
        );
        assert_non_strict_stress(
            "bad \", near token=1\\u0020api_key=[ \"\na\"\n",
            "bad \", near token=[REDACTED]\"\na\"\n",
            5_000,
        );

        assert_eq!(
            redact_and_truncate("token=sk-secret ok", 20),
            "token=[REDACTED] ok"
        );
        assert_eq!(
            redact_and_truncate("Authorization:\rBearer\x0bsk-secret", 64),
            "Authorization: [REDACTED]"
        );
        assert_eq!(
            redact_and_truncate("abcdefghijklmnopqrstuvwxyz", 5),
            "abcde..."
        );
    }

    #[test]
    fn sanitize_config_error_detail_strips_paths_secrets_and_control_chars() {
        let detail = r#"Access denied while moving \\?\C:\Users\John Doe\AppData\Local\AI Account Switcher\state.json (os error 5) with Bearer secret_jwt aisw_AbCdEf123456"#;
        let clean = sanitize_config_error_detail(detail);
        assert!(!clean.contains("John Doe"));
        assert!(!clean.contains("Users"));
        assert!(!clean.contains("state.json"));
        assert!(!clean.contains("secret_jwt"));
        assert!(!clean.contains("AbCdEf123456"));
        assert!(clean.contains("os error 5"));
        assert!(clean.contains("[REDACTED]"));

        assert_eq!(
            sanitize_config_error_detail(
                "c:/users/Alice/AppData/Local/state.json\r\n\t\\\\server\\share\\vault.dpapi"
            ),
            "[REDACTED] [REDACTED]"
        );
        assert_eq!(sanitize_config_error_detail(" \r\n\0 "), "disk I/O error");

        let with_leading_colon =
            sanitize_config_error_detail(r"D:\Projects\custom dir\proxy-keys.dpapi: Permission denied");
        assert!(!with_leading_colon.contains("custom dir"));
        assert!(!with_leading_colon.contains("proxy-keys.dpapi"));
        assert_eq!(with_leading_colon, "[REDACTED]: Permission denied");

        let unc = sanitize_config_error_detail(r"UNC failure on \\fileserver\team\keys.dpapi (os error 53)");
        assert!(!unc.contains("fileserver"));
        assert!(!unc.contains("keys.dpapi"));
        assert!(unc.contains("os error 53"));
        assert!(unc.contains("[REDACTED]"));

        let long_msg = "x".repeat(220);
        let bounded = sanitize_config_error_detail(&long_msg);
        assert_eq!(bounded.chars().count(), 160);
        assert!(bounded.ends_with("..."));

        let linear_stress = format!(r"C:\Users\{} (os error 5)", " ".repeat(50_000));
        let started = std::time::Instant::now();
        let cleaned_stress = sanitize_config_error_detail(&linear_stress);
        assert!(started.elapsed() < DEBUG_STRESS_BUDGET);
        assert_eq!(cleaned_stress, "[REDACTED] (os error 5)");

        let no_delim_stress = format!(r"C:\Users\{}", " ".repeat(50_000));
        let no_delim_start = std::time::Instant::now();
        let no_delim_out = sanitize_config_error_detail(&no_delim_stress);
        assert!(no_delim_start.elapsed() < DEBUG_STRESS_BUDGET);
        assert_eq!(no_delim_out, "[REDACTED]");

        for (detail_in, expected, forbidden) in [
            (
                r"C:\Users\Alice\app api_key: sk_live_secret",
                "[REDACTED]: [REDACTED]",
                &["Alice", "sk_live_secret"][..],
            ),
            (
                r"C:\Users\Alice\app Set-Cookie: session=sid_secret; HttpOnly",
                "[REDACTED]: [REDACTED]",
                &["Alice", "sid_secret"][..],
            ),
            (
                r#"C:\Users\Alice\app token="my secret""#,
                r#"[REDACTED]"[REDACTED]""#,
                &["Alice", "my secret"][..],
            ),
            (
                r"C:\Users\Alice\file.json\napi_key: secret_val",
                "[REDACTED]: [REDACTED]",
                &["Alice", "file.json", "secret_val"][..],
            ),
            (
                r"D:\Projects\app Authorization: CustomScheme tok_secret",
                "[REDACTED]: [REDACTED]",
                &["Projects", "tok_secret"][..],
            ),
            (
                r"token=C:\Users\John Doe\AppData\Local\state.json",
                "token=[REDACTED]",
                &["John Doe", "state.json"][..],
            ),
            (
                r"Bearer C:\Users\John Doe\state.json",
                "Bearer [REDACTED]",
                &["John Doe", "state.json"][..],
            ),
            (
                r#"bad " near "C:\/Users\/John Doe\/state.json api_key=", "sk-2""#,
                r#"bad " near "[REDACTED] api_key="[REDACTED]"sk-2""#,
                &["John Doe", "state.json"][..],
            ),
            (
                r#"bad " near "\u0043:\\Users\\John Doe\\app api_key=", "sk-2""#,
                r#"bad " near "[REDACTED]"[REDACTED]"sk-2""#,
                &["John Doe"][..],
            ),
            (
                r#"SyntaxError: unexpected " before {"error": "\u0043:\\Users\\Alice\\state.json"}"#,
                r#"SyntaxError: unexpected " before {"error": "[REDACTED]"}"#,
                &["Alice", "state.json"][..],
            ),
            (
                "SyntaxError: unexpected \"\n{\"error\": \"token\\u003dSECRET_123\"}",
                "SyntaxError: unexpected \" {\"error\": \"token=[REDACTED]\"}",
                &["SECRET_123"][..],
            ),
        ] {
            let sanitized = sanitize_config_error_detail(detail_in);
            assert_eq!(sanitized, expected, "mismatch for `{detail_in}`");
            assert_eq!(
                sanitize_config_error_detail(&sanitized),
                sanitized,
                "not idempotent for `{detail_in}`"
            );
            for secret in forbidden {
                assert!(!sanitized.contains(secret), "leaked `{secret}` in `{sanitized}`");
            }
        }

        let nested_u_path =
            sanitize_config_error_detail(r#"{"err":"Failed \u0043:/Temp/secret_dir/file.txt"}"#);
        assert_eq!(nested_u_path, r#"{"err":"Failed [REDACTED]"}"#);
        assert!(!nested_u_path.contains("secret_dir") && !nested_u_path.contains("file.txt"));

        let nested_unc_path = sanitize_config_error_detail(
            r#"{"err":"UNC \u005c\u005cfileserver\u005cteam\u005ckeys.dpapi"}"#,
        );
        assert_eq!(nested_unc_path, r#"{"err":"UNC [REDACTED]"}"#);
        assert!(!nested_unc_path.contains("fileserver") && !nested_unc_path.contains("keys.dpapi"));

        let non_strict_u43 =
            sanitize_config_error_detail(r#"bad " near Bearer \u0043:\\Users\\John Doe\\state.json " ok"#);
        assert_eq!(non_strict_u43, r#"bad " near Bearer [REDACTED] " ok"#);
        assert_eq!(sanitize_config_error_detail(&non_strict_u43), non_strict_u43);

        let non_strict_slash =
            sanitize_config_error_detail(r#"bad " near Bearer C:\/Users\/John Doe\/state.json " ok"#);
        assert_eq!(non_strict_slash, r#"bad " near Bearer [REDACTED] " ok"#);
        assert_eq!(
            sanitize_config_error_detail(&non_strict_slash),
            non_strict_slash
        );

        let non_strict_path_cut = sanitize_config_error_detail(
            r#"bad " near Bearer \u0043:\\Users\\John Doe\\state.json \n api_key=[\n  live_secret_val\n  ""#,
        );
        assert_eq!(
            non_strict_path_cut,
            r#"bad " near Bearer [REDACTED] \n api_key=[REDACTED]""#
        );
        assert_eq!(
            sanitize_config_error_detail(&non_strict_path_cut),
            non_strict_path_cut
        );

        let dotless_path_pem_json = sanitize_config_error_detail(
            r#"{"err":"C:\\Users\\Alice\\key -----BEGIN PRIVATE KEY-----\nMIIEsecret\n-----END PRIVATE KEY-----"}"#,
        );
        assert_eq!(dotless_path_pem_json, r#"{"err":"[REDACTED]"}"#);
        assert!(!dotless_path_pem_json.contains("MIIEsecret"));
        assert_eq!(
            sanitize_config_error_detail(&dotless_path_pem_json),
            dotless_path_pem_json
        );

        let dotless_path_pem_ns = sanitize_config_error_detail(
            r#"bad " near C:\\Users\\Alice\\key -----BEGIN PRIVATE KEY-----\nMIIEsecret\n-----END PRIVATE KEY----- " ok"#,
        );
        assert_eq!(dotless_path_pem_ns, r#"bad " near [REDACTED]" ok"#);
        assert!(!dotless_path_pem_ns.contains("MIIEsecret"));
        assert_eq!(
            sanitize_config_error_detail(&dotless_path_pem_ns),
            dotless_path_pem_ns
        );
    }

    #[test]
    fn line_quote_parity_cache_and_multiline_mask_invariants() {
        let parity_input = b"a\" b\" c\"\nd\" e\"";
        let mut p_ctx = ScanContext::new(parity_input.len());
        assert!(has_odd_remaining_quotes_on_line(parity_input, 1, b'"', 0, &mut p_ctx));
        assert_eq!(
            p_ctx.line_quote_parity[SLOT_DQ_D0].map(|e| (e.pos, e.line_end, e.odd)),
            Some((1, 8, true))
        );
        assert!(has_odd_remaining_quotes_on_line(parity_input, 1, b'"', 0, &mut p_ctx));
        assert!(has_odd_remaining_quotes_on_line(parity_input, 7, b'"', 0, &mut p_ctx));
        assert_eq!(
            p_ctx.line_quote_parity[SLOT_DQ_D0].map(|e| (e.pos, e.line_end, e.odd)),
            Some((7, 8, true))
        );
        assert!(has_odd_remaining_quotes_on_line(parity_input, 1, b'"', 0, &mut p_ctx));
        assert_eq!(
            p_ctx.line_quote_parity[SLOT_DQ_D0].map(|e| (e.pos, e.line_end, e.odd)),
            Some((1, 8, true))
        );
        assert!(!has_odd_remaining_quotes_on_line(parity_input, 4, b'"', 0, &mut p_ctx));
        assert_eq!(
            p_ctx.line_quote_parity[SLOT_DQ_D0].map(|e| (e.pos, e.line_end, e.odd)),
            Some((4, 8, false))
        );
        let cloned_p_ctx = p_ctx.clone();
        assert!(has_odd_remaining_quotes_on_line(parity_input, 13, b'"', 0, &mut p_ctx));
        assert_eq!(
            p_ctx.line_quote_parity[SLOT_DQ_D0].map(|e| (e.pos, e.line_end, e.odd)),
            Some((13, 14, true))
        );
        assert!(!has_odd_remaining_quotes_on_line(parity_input, 4, b'"', 0, &mut p_ctx));
        assert_eq!(
            p_ctx.line_quote_parity[SLOT_DQ_D0].map(|e| (e.pos, e.line_end, e.odd)),
            Some((4, 8, false))
        );
        assert_eq!(
            cloned_p_ctx.line_quote_parity[SLOT_DQ_D0].map(|e| (e.pos, e.line_end, e.odd)),
            Some((4, 8, false))
        );

        let mut dst_ctx = ScanContext::new(16);
        let mut sim_ctx = ScanContext::new(16);
        sim_ctx.multiline_fail_budget = 7;
        sim_ctx.multiline_quote_scan_budget = 11;
        sim_ctx.single_line_fail_budget = 13;
        sim_ctx.line_quote_parity[SLOT_DQ_D3] = Some(LineQuoteParity {
            pos: 2,
            line_end: 10,
            odd: true,
        });
        sim_ctx.line_quote_decisions[SLOT_SQ_D0] = Some(std::rc::Rc::new(SqLineParityCache {
            start: 1,
            line_end: 9,
            decisions: vec![(1, true)],
        }));
        sim_ctx.unclosed_before_nl_mask = (1u16 << SLOT_DQ_D3) | (1u16 << SLOT_SQ_D0);
        dst_ctx.absorb_lookahead_state(&sim_ctx);
        assert_eq!(dst_ctx.multiline_fail_budget, 7);
        assert_eq!(dst_ctx.multiline_quote_scan_budget, 11);
        assert_eq!(dst_ctx.single_line_fail_budget, 13);
        assert_eq!(
            dst_ctx.line_quote_parity[SLOT_DQ_D3].map(|e| (e.pos, e.line_end, e.odd)),
            Some((2, 10, true))
        );
        let copied_sq = dst_ctx.line_quote_decisions[SLOT_SQ_D0]
            .as_ref()
            .expect("sq cache copied");
        assert_eq!(copied_sq.start, 1);
        assert_eq!(copied_sq.line_end, 9);
        assert_eq!(copied_sq.decisions, vec![(1, true)]);
        assert_eq!(dst_ctx.unclosed_before_nl_mask, 0);

        let mut sync_clear_ctx = ScanContext::new(8);
        sync_clear_ctx.quote_stack = vec![(b'\'', 0), (b'"', 0), (b'`', 0)];
        sync_clear_ctx.container_stack = vec![(b'[', 1)];
        sync_ctx_after_range(b"x\n", 0, 2, None, 1, &mut sync_clear_ctx);
        assert_eq!(
            sync_clear_ctx.unclosed_before_nl_mask,
            (1u16 << SLOT_SQ_D0) | (1u16 << SLOT_DQ_D0)
        );
        assert!(sync_clear_ctx.quote_stack.is_empty());
        assert!(sync_clear_ctx.container_stack.is_empty());

        let mut sync_trunc_ctx = ScanContext::new(8);
        sync_trunc_ctx.quote_stack = vec![(b'\'', 0), (b'"', 0)];
        sync_ctx_after_range(b"x\n'", 0, 2, None, 0, &mut sync_trunc_ctx);
        assert_eq!(sync_trunc_ctx.unclosed_before_nl_mask, 1u16 << SLOT_DQ_D0);
        assert_eq!(sync_trunc_ctx.quote_stack, vec![(b'\'', 0)]);

        let mut sync_explicit_trunc_ctx = ScanContext::new(8);
        sync_explicit_trunc_ctx.quote_stack = vec![(b'\'', 0), (b'"', 0)];
        sync_ctx_after_range(b"x\n'", 0, 2, Some(1), 0, &mut sync_explicit_trunc_ctx);
        assert_eq!(sync_explicit_trunc_ctx.unclosed_before_nl_mask, 0);
        assert_eq!(sync_explicit_trunc_ctx.quote_stack, vec![(b'\'', 0)]);
    }

    #[test]
    fn redact_sensitive_text_and_msg40_handle_standalone_jwts_and_profile_paths() {
        let jwt3 = concat!(
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0.",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        );
        let jwe5 = "eyJhbGciOiJSU0EtT0FFUCJ9.eyJlbmMiOiJBMTI4In0.dGVzdGl2.Y2lwaGVydGV4dA.dGFnMTIz";
        let jwe_dir = "eyJhbGciOiJkaXIifQ..dGVzdGl2.Y2lwaGVydGV4dA.dGFnMTIz";
        let jwt_cases = [
            (format!("jwt {jwt3}"), "jwt [REDACTED]"),
            (format!("enc {jwe5}"), "enc [REDACTED]"),
            (format!("dir {jwe_dir}"), "dir [REDACTED]"),
            ("pair eyJhbGci.eyJzdWIi end".to_string(), "pair [REDACTED] end"),
            (
                "Lỗi xác thực (eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig1234).".to_string(),
                "Lỗi xác thực ([REDACTED]).",
            ),
            (
                r#"{"msg":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig1234","api_key":"sk-1"}"#
                    .to_string(),
                r#"{"msg":"[REDACTED]","api_key":"[REDACTED]"}"#,
            ),
            // Short 3rd segment (< 4) with `eyJ` in 2nd segment still redacts 2-part prefix like `tryRedactBareToken` in `src/utils/redact.ts`
            ("eyJhbGci.eyJsub12.sig".to_string(), "[REDACTED].sig"),
            (format!(r"err\n{jwt3}"), r"err\n[REDACTED]"),
            (format!(r"err\t{jwt3}"), r"err\t[REDACTED]"),
            (format!(r"err\\n{jwt3}"), r"err\\n[REDACTED]"),
        ];
        for (input, expected) in jwt_cases {
            let out = redact_sensitive_text(&input);
            assert_eq!(out, expected, "mismatch for JWT input `{input}`");
            assert_eq!(
                redact_sensitive_text(&out),
                out,
                "not idempotent for `{input}`"
            );
        }

        let safe_jwt_boundaries = [
            "eyJshort",
            "fooeyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig1234",
            "foo-eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig1234",
            "foo.eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig1234",
            "eyJhbGci.abcdef12",
            "eyJhbGci.abcdef12.com",
            "eyJhbGci..dGVzdGl2.Y2lwaGVy",
        ];
        for safe in safe_jwt_boundaries {
            assert_eq!(
                redact_sensitive_text(safe),
                safe,
                "false positive JWT redaction on `{safe}`"
            );
        }

        // O(n) stress guard against quadratic backtracking on `-` / `.` separators
        let stress_dash = "eyJ-".repeat(30_000);
        let t0 = std::time::Instant::now();
        let dash_out = redact_sensitive_text(&stress_dash);
        assert!(t0.elapsed() < DEBUG_STRESS_BUDGET);
        assert_eq!(dash_out, stress_dash);

        let stress_dot = "eyJaaa.".repeat(20_000);
        let t1 = std::time::Instant::now();
        let dot_out = redact_sensitive_text(&stress_dot);
        assert!(t1.elapsed() < DEBUG_STRESS_BUDGET);
        assert_eq!(dot_out, "[REDACTED].");

        let stress_short_seg2 = "eyJaaa.x.".repeat(20_000);
        let t2 = std::time::Instant::now();
        let seg2_out = redact_sensitive_text(&stress_short_seg2);
        assert!(t2.elapsed() < DEBUG_STRESS_BUDGET);
        assert_eq!(seg2_out, stress_short_seg2);

        // Paths containing secrets/JWT/KV/Unicode/markers must not truncate mid-path
        for secret_path in [
            r"C:\Users\aisw_AbCdEf123456\AppData\Local\state.json",
            r"C:\Users\Nguyễn Văn A\aisw_AbCdEf123456\state.json",
            r"C:\Users\John\[REDACTED_KEY]\state.json",
            r"C:\Users\John\[REDACTED_PEM]\state.json",
            r"D:\Projects\eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig1234\John Doe\proxy-keys.dpapi",
            r"\\fileserver\token=123\John Doe\vault.dpapi",
        ] {
            let clean = sanitize_config_error_detail(secret_path);
            assert_eq!(clean, "[REDACTED]", "path tail leaked in `{clean}`");
        }

        // Paths after escaped whitespace (`\n`, `\r`, `\t`, `\\n`) must not bypass prefix check
        for (raw, forbidden) in [
            (r"open\nD:\Projects\custom dir\proxy-keys.dpapi", "custom dir"),
            (r"err\t\\fileserver\team\keys.dpapi", "fileserver"),
            (r"err\rusers\Alice\state.json", "Alice"),
            (r"open\\nD:\Projects\custom dir\proxy-keys.dpapi", "proxy-keys.dpapi"),
        ] {
            let clean = sanitize_config_error_detail(raw);
            assert!(!clean.contains(forbidden), "escaped ws bypass `{forbidden}` in `{clean}`");
            assert!(clean.contains("[REDACTED]"), "missing [REDACTED] in `{clean}`");
        }

        let a = crate::models::format_msg40(r"C:\Users\John Doe\AppData\state.json");
        assert_eq!(
            a,
            "Không thể lưu cấu hình cục bộ ([REDACTED]). Mọi thay đổi chưa lưu đã được hoàn tác."
        );
        let msg41_a = crate::models::format_msg41(r"C:\Users\John Doe\AppData\state.json");
        assert_eq!(
            msg41_a,
            "Không thể lưu cấu hình cục bộ và hoàn tác hoàn toàn thay đổi ([REDACTED]). Vui lòng kiểm tra lại trạng thái Proxy và Settings."
        );

        let b = crate::models::format_msg40("token bearer nonaisw_token_9876543210abcdef");
        assert!(!b.contains("nonaisw_token_9876543210abcdef"), "leaked bearer in `{b}`");
        assert!(b.contains("[REDACTED]"), "missing [REDACTED] in `{b}`");

        let c = crate::models::format_msg40(&format!("jwt {jwt3}"));
        assert_eq!(
            c,
            "Không thể lưu cấu hình cục bộ (jwt [REDACTED]). Mọi thay đổi chưa lưu đã được hoàn tác."
        );
        assert_eq!(
            crate::models::format_msg41(&format!("jwt {jwt3}")),
            "Không thể lưu cấu hình cục bộ và hoàn tác hoàn toàn thay đổi (jwt [REDACTED]). Vui lòng kiểm tra lại trạng thái Proxy và Settings."
        );

        let d = crate::models::format_msg40("key aisw_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6");
        assert!(!d.contains("A1b2C3d4"), "leaked aisw key in `{d}`");
        assert!(d.contains("aisw_[REDACTED]"), "missing aisw_[REDACTED] in `{d}`");

        // Secret keywords immediately before spaced Windows paths must strip paths completely
        for (raw_msg, forbidden_parts) in [
            (
                r"Bearer C:\Users\John Doe\AppData\Local\auth.json",
                &["John", "Doe", "AppData", "auth.json"][..],
            ),
            (
                r"token=C:\Users\John Doe\AppData\Local\state.json",
                &["John", "Doe", "AppData", "state.json"][..],
            ),
            (
                r"api_key=D:\Projects\custom dir\proxy-keys.dpapi",
                &["Projects", "custom dir", "proxy-keys.dpapi"][..],
            ),
            (
                r"token=sec\\nC:\Users\John Doe\state.json",
                &["sec", "John", "Doe", "state.json"][..],
            ),
        ] {
            let clean = sanitize_config_error_detail(raw_msg);
            for part in forbidden_parts {
                assert!(!clean.contains(part), "leaked `{part}` in `{clean}`");
            }
            assert!(clean.contains("[REDACTED]"), "missing [REDACTED] in `{clean}`");
        }

        // Adjacent Windows paths separated by whitespace or escaped whitespace stay split cleanly
        assert_eq!(
            strip_windows_paths(r"C:\Users\Alice\nD:\Projects\custom dir\proxy-keys.dpapi"),
            r"[REDACTED]\n[REDACTED]"
        );
        assert_eq!(
            strip_windows_paths(
                r"C:\Users\John\AppData\Local\AI Account Switcher\auth.json\nD:\Projects\custom dir\proxy-keys.dpapi"
            ),
            r"[REDACTED]\n[REDACTED]"
        );
        let moved = sanitize_config_error_detail(
            r"Failed moving C:\Users\John\AppData\Local\AI Account Switcher to D:\Vault\John Doe\proxy-keys.dpapi",
        );
        for part in ["John", "Doe", "AppData", "Vault", "proxy-keys.dpapi"] {
            assert!(!moved.contains(part), "leaked `{part}` in `{moved}`");
        }
        assert_eq!(moved, "Failed moving [REDACTED] [REDACTED]");
        assert_eq!(
            strip_windows_paths(r"C:\Users\Alice\n\\?\D:\Vault\secret.dpapi"),
            r"[REDACTED]\n[REDACTED]"
        );
        assert_eq!(
            strip_windows_paths(r"C:\Users\Alice to \\fileserver\Bob\secret.dpapi"),
            "[REDACTED] [REDACTED]"
        );
        for preserved_single in [
            r"C:\Users\John\temp\auth.json",
            r"C:\\Users\\John Doe\\AppData\\Local\\state.json",
        ] {
            assert_eq!(strip_windows_paths(preserved_single), "[REDACTED]");
        }

        // Apostrophes inside Windows profile/dir names vs closing single quotes
        assert_eq!(
            sanitize_config_error_detail(r"C:\Users\O'Connor\AppData\Local\state.json"),
            "[REDACTED]"
        );
        assert_eq!(
            sanitize_config_error_detail(r"C:\Users\John's PC\proxy-keys.dpapi"),
            "[REDACTED]"
        );
        assert_eq!(
            sanitize_config_error_detail(r"Failed to open 'C:\Users\O'Connor\state.json': denied"),
            "Failed to open '[REDACTED]': denied"
        );

        // Rust/TS parity: Bearer:/Basic:, Cookie/Set-Cookie, and bare tokens
        assert_eq!(
            redact_sensitive_text("Bearer: secret-tok and Basic: dXNlcjpwYXNz and Bearer:nospace"),
            "Bearer: [REDACTED] and Basic: [REDACTED] and Bearer:[REDACTED]"
        );
        assert_eq!(
            redact_sensitive_text(
                "Cookie: sid=abc; tok=xyz\nSet-Cookie: session=secret; Path=/; HttpOnly"
            ),
            "Cookie: [REDACTED]\nSet-Cookie: [REDACTED]"
        );
        assert_eq!(
            redact_sensitive_text("Set-Cookie: sid=\"top_secret_123\"; Path=/; HttpOnly"),
            "Set-Cookie: [REDACTED]"
        );
        assert_eq!(
            redact_sensitive_text(r#"{"error":"Cookie: sid=\"secret_val\"; auth=xyz"}"#),
            r#"{"error":"Cookie: [REDACTED]"}"#
        );
        assert_eq!(
            redact_sensitive_text(r#"{"error":"Cookie: foo\\"}"#),
            r#"{"error":"Cookie: [REDACTED]"}"#
        );
        assert_eq!(
            redact_sensitive_text(r#"{"Cookie": "sid=\"secret\"; auth=xyz", "user": "bob"}"#),
            r#"{"Cookie": "[REDACTED]", "user": "bob"}"#
        );
        assert_eq!(
            redact_sensitive_text(r#"{"set-cookie": ["session=secret_val", "csrf=tok"]}"#),
            r#"{"set-cookie": [REDACTED]}"#
        );
        assert_eq!(redact_sensitive_text("Cookie: [REDACTED]"), "Cookie: [REDACTED]");

        for (bare_in, bare_expected) in [
            ("sk-proj-1234567890abcdef".to_string(), "[REDACTED]"),
            ("ya29.abcdef12345678".to_string(), "[REDACTED]"),
            ("ghp_1234567890ab".to_string(), "[REDACTED]"),
            ("github_pat_1234567890ab".to_string(), "[REDACTED]"),
            ("sk-proj-1234567890ab.".to_string(), "[REDACTED]."),
            (r"err\nsk-proj-1234567890abcdef".to_string(), r"err\n[REDACTED]"),
            (format!(r"\n{jwt3}"), r"\n[REDACTED]"),
        ] {
            assert_eq!(redact_sensitive_text(&bare_in), bare_expected);
        }
        for safe_bare in [
            format!("errn{jwt3}"),
            "sk-short123".to_string(),
            "foo-sk-proj-1234567890abcdef".to_string(),
        ] {
            assert_eq!(redact_sensitive_text(&safe_bare), safe_bare);
        }
        let sk_stress = "sk-".repeat(30_000);
        let t_sk = std::time::Instant::now();
        let sk_out = redact_sensitive_text(&sk_stress);
        assert!(t_sk.elapsed() < DEBUG_STRESS_BUDGET);
        assert_eq!(sk_out, "[REDACTED]");

        let sk_neg_stress = "foo-sk-".repeat(25_000);
        let t_sk_neg = std::time::Instant::now();
        let sk_neg_out = redact_sensitive_text(&sk_neg_stress);
        assert!(t_sk_neg.elapsed() < DEBUG_STRESS_BUDGET);
        assert_eq!(sk_neg_out, sk_neg_stress);

        let sk_dot_stress = format!("sk-{}", ".".repeat(40_000));
        let t_sk_dot = std::time::Instant::now();
        let sk_dot_out = redact_sensitive_text(&sk_dot_stress);
        assert!(t_sk_dot.elapsed() < DEBUG_STRESS_BUDGET);
        assert_eq!(sk_dot_out, sk_dot_stress);

        // Multiline Cookie/Set-Cookie (obs-fold & multiline containers), Authorization: Bearer:, & apostrophe paths
        for (cookie_in, cookie_expected) in [
            ("Cookie:\n  sid=secret", "Cookie:\n  [REDACTED]"),
            (
                "Set-Cookie:\r\n  session=secret; HttpOnly",
                "Set-Cookie:\r\n  [REDACTED]",
            ),
            ("Cookie: a=1;\r\n  sid=secret", "Cookie: [REDACTED]"),
            ("Cookie:\n  \"sid=secret\"", "Cookie:\n  \"[REDACTED]\""),
            (
                "Cookie:\n  \"sid=secret\"; auth=xyz",
                "Cookie:\n  [REDACTED]",
            ),
            ("Cookie: [REDACTED]\n  sid=secret", "Cookie: [REDACTED]"),
            (
                "  Cookie: [REDACTED]\n  X-Request-Id: req-123",
                "  Cookie: [REDACTED]\n  X-Request-Id: req-123",
            ),
            (
                "Cookie:\nAuthorization: Bearer tok",
                "Cookie:\nAuthorization: [REDACTED]",
            ),
            ("Cookie:\n\n  safe text", "Cookie:\n\n  safe text"),
            (
                "set-cookie: [\n  \"session=secret_val\",\n  \"csrf=tok\"\n]",
                "set-cookie: [REDACTED]",
            ),
            (
                "set-cookie:\n  [\n    \"session=secret_val\"\n  ]\nX-Safe: ok",
                "set-cookie:\n  [REDACTED]\nX-Safe: ok",
            ),
            (
                "cookie:\n{\n  \"sid\": \"secret_val\"\n}",
                "cookie:\n[REDACTED]",
            ),
            (
                "{\"set-cookie\": [\n  \"session=secret_val\"\n]}",
                "{\"set-cookie\": [REDACTED]}",
            ),
            ("Cookie: [REDACTED]  ", "Cookie: [REDACTED]  "),
            (
                "Authorization: Bearer: secret-tok",
                "Authorization: [REDACTED]",
            ),
            (
                "Proxy-Authorization: Basic: dXNlcjpwYXNz",
                "Proxy-Authorization: [REDACTED]",
            ),
            (r"Bearer\\\tmy_secret", r"Bearer\\\t[REDACTED]"),
            (r"Authorization: Bearer\\\tmy_secret", "Authorization: [REDACTED]"),
            (r"Authorization: Bearer \\\tmy_secret", "Authorization: [REDACTED]"),
            (r"Authorization: Bearer:\\\tmy_secret", "Authorization: [REDACTED]"),
            (r"Authorization: Bearer:\\tmy_secret", "Authorization: [REDACTED]"),
            (r#"token=\\\t"secret_value""#, r#"token=\\\t"[REDACTED]""#),
            (r"token=\\\tmy_secret", r"token=\\\t[REDACTED]"),
            (r"Authorization: \\\tmy_secret", r"Authorization: \\\t[REDACTED]"),
            (r"Cookie:\t[REDACTED]", r"Cookie:\t[REDACTED]"),
            (r"Cookie:\\\t[REDACTED]", r"Cookie:\\\t[REDACTED]"),
            ("Cookie:\\t\n\n  safe text", "Cookie:\\t\n\n  safe text"),
            ("Cookie:\\\\\\t\n\n  safe text", "Cookie:\\\\\\t\n\n  safe text"),
            (
                r#"{"outer":"{\"err\":\"Cookie: sid=abc\\\\\", \"user\": \"bob\"}"}"#,
                r#"{"outer":"{\"err\":\"Cookie: [REDACTED]\", \"user\": \"bob\"}"}"#,
            ),
            (
                r#"{"outer":"{\"err\":\"Cookie: sid=abc\\\\\", \"user\": \"bob\""#,
                r#"{"outer":"{\"err\":\"Cookie: [REDACTED]\\\\\", \"user\": \"bob\""#,
            ),
            (
                r#"\\"api_key\\": \\"secret\\""#,
                r#"\\"api_key\\": \\"[REDACTED]""#,
            ),
            (
                r#"\\\\\"api_key\\\\\": \\\\\"secret\\\\\""#,
                r#"\\\\\"api_key\\\\\": \\\\\"[REDACTED]\""#,
            ),
            (
                r#"Authorization: Bearer \\"my secret\\""#,
                r#"Authorization: [REDACTED]"#,
            ),
            (
                r#"Bearer \\"my secret\\""#,
                r#"Bearer \\"[REDACTED]""#,
            ),
            (
                r#"{"error": "Authorization: Bearer \\", "user": "bob"}"#,
                r#"{"error": "Authorization: [REDACTED]", "user": "bob"}"#,
            ),
            (
                "{\"err\":\"Cookie:\n  [sid=secret\", \"safe\":\"ok\"",
                "{\"err\":\"Cookie:\n  [REDACTED]\", \"safe\":\"ok\"",
            ),
            ("Cookie: sid=abc\\", "Cookie: [REDACTED]"),
            (
                concat!("\"'`", r#"\"\\\"Cookie: sid=secret\\\", safe=ok"#),
                concat!("\"'`", r#"\"\\\"Cookie: [REDACTED]\\\", safe=ok"#),
            ),
            (
                r#"msg="api_key: [" + "user=bob""#,
                r#"msg="api_key: [REDACTED]" + "user=bob""#,
            ),
            (
                "msg=\"Cookie:\n  [sid=secret\\\\\"foo \"safe\":\"ok\"",
                "msg=\"Cookie:\n  [REDACTED]",
            ),
            (
                r#"msg="Cookie: [sid=secret\\"foo "safe":"ok""#,
                r#"msg="Cookie: [REDACTED]"foo "safe":"ok""#,
            ),
            (
                r#"{"outer":"{\"err\":\"api_key=[a\\\\\"","safe":"ok"}"#,
                r#"{"outer":"{\"err\":\"api_key=[REDACTED]\"","safe":"ok"}"#,
            ),
            (
                r#"{"outer":"{\"err\":\"Cookie: [a\\\\\"","safe":"ok"}"#,
                r#"{"outer":"{\"err\":\"Cookie: [REDACTED]\"","safe":"ok"}"#,
            ),
            (
                r#"msg="api_key=[\"\n\", \"sk-live-secret\"]""#,
                r#"msg="api_key=[REDACTED]""#,
            ),
            (
                r#"msg="api_key=["\n", "sk-live-secret"]""#,
                r#"msg="api_key=[REDACTED]""#,
            ),
            (
                r#"{"access_token": [1, }, "raw_leak"]}"#,
                r#"{"access_token": [REDACTED]}"#,
            ),
            (
                r#"msg="api_key: ["; token=" "sk-1""#,
                r#"msg="api_key: [REDACTED]"; token="[REDACTED]"sk-1""#,
            ),
            (
                r#"msg="api_key: ["; token="sk-1""#,
                r#"msg="api_key: [REDACTED]"; token="[REDACTED]""#,
            ),
            (
                r#"msg="api_key: [" " "user=bob""#,
                r#"msg="api_key: [REDACTED]" " "user=bob""#,
            ),
            (
                r#"{"msg":"api_key=[\"\n\", \"sk-live-secret\"]"}"#,
                r#"{"msg":"api_key=[REDACTED]"}"#,
            ),
            (
                "api_key=[\"\n\", \"sk-live-secret\"]",
                "api_key=[REDACTED]",
            ),
            (
                r#"msg="api_key: [" "; user=bob"#,
                r#"msg="api_key: [REDACTED]" "; user=bob"#,
            ),
            (
                "msg=\"api_key: [\" \"\nuser=bob",
                "msg=\"api_key: [REDACTED]\" \"\nuser=bob",
            ),
            (
                "msg=\"api_key: [\"\n\", user=bob\"",
                "msg=\"api_key: [REDACTED]\"\n\", user=bob\"",
            ),
            (
                r#"{"err":"\"token\"\t: \"secret\""#,
                r#"{"err":"\"token\"\t: \"[REDACTED]\""#,
            ),
            (
                "https://http://user:pass@host",
                "https://http://user:[REDACTED]@host",
            ),
            ("http://a://:secret@host", "http://a://:[REDACTED]@host"),
            (
                "a.upstream.service.connector.https://:my_secret@host/v1",
                "a.upstream.service.connector.https://:[REDACTED]@host/v1",
            ),
            (
                "https://token:my_secret@proxy.local/v1",
                "https://token:[REDACTED]@proxy.local/v1",
            ),
            (
                "https://api_key:my_secret@proxy.local/v1",
                "https://api_key:[REDACTED]@proxy.local/v1",
            ),
            (
                r#"\" [ 'missing api_key=\'', 'hello' ] \""#,
                r#"\" [ 'missing api_key=\'', 'hello' ] \""#,
            ),
            (
                r#"{"arr": [{"msg": "missing api_key="}, "hello"]}"#,
                r#"{"arr": [{"msg": "missing api_key="}, "hello"]}"#,
            ),
            (
                r#"{"arr": [["missing api_key="], "hello"]}"#,
                r#"{"arr": [["missing api_key="], "hello"]}"#,
            ),
            (
                r#"{"arr": [{"msg": "missing api_key="}, {"k": "v"}]}"#,
                r#"{"arr": [{"msg": "missing api_key="}, {"k": "v"}]}"#,
            ),
            (
                r#"{"arr": [{"msg": "missing api_key="}, {"k": "v"}, "hello"]}"#,
                r#"{"arr": [{"msg": "missing api_key="}, {"k": "v"}, "hello"]}"#,
            ),
            (
                r"token=abc\\nsk-proj-1234567890abcdef",
                r"token=[REDACTED]\\n[REDACTED]",
            ),
            (
                r"token=abc\\n\\tBearer my_secret",
                r"token=[REDACTED]\\n\\tBearer [REDACTED]",
            ),
            (
                r#"token=abc\\n\"token\":\"secret\""#,
                r#"token=[REDACTED]\\n\"token\":\"[REDACTED]\""#,
            ),
            (
                "{\n  \"access_token\":\n  \"ya29.super-secret-value\",\n  \"user\":\"ok\"\n}",
                "{\n  \"access_token\":\n  \"[REDACTED]\",\n  \"user\":\"ok\"\n}",
            ),
            (
                "{\n  \"access_token\"\n  :\n  \"sec-val\"\n}",
                "{\n  \"access_token\"\n  :\n  \"[REDACTED]\"\n}",
            ),
            (
                "{\n  \"access_token\":\n  {\"value\": \"raw-secret [keep-depth]\"}\n}",
                "{\n  \"access_token\":\n  [REDACTED]\n}",
            ),
            (
                r#"{"error": "bad \" near api_key=[\"\"\\t, \"sk-secret\"]"}"#,
                r#"{"error": "bad \" near api_key=[REDACTED]"}"#,
            ),
            (
                "Bearer -----BEGIN PRIVATE KEY-----\nMIIEsecret\n-----END PRIVATE KEY-----",
                "Bearer [REDACTED_PEM]",
            ),
            (
                r#"token=[\""\t, sk-live-secret123456]"#,
                r#"token=[REDACTED]"#,
            ),
            (
                r#"token=[""\t, sk-live-secret123456]"#,
                "token=[REDACTED]",
            ),
            (
                r#"token=[\"\"\t, sk-live-secret123456]"#,
                "token=[REDACTED]",
            ),
            (
                r#"token=[\\\"\\\"\\\t, sk-live-secret123456]"#,
                "token=[REDACTED]",
            ),
            (
                "{\n  \"access_token\": [\n    \"raw-secret-1\"\n  ]\n}",
                "{\n  \"access_token\": [REDACTED]\n}",
            ),
            (
                "{\n  \"api_key\": {\n    \"value\": \"raw-secret-1\"\n  }\n}",
                "{\n  \"api_key\": [REDACTED]\n}",
            ),
            (
                "{\n  \"access_token\": [\n    \"raw-secret-1\",\n    \"raw-secret-2",
                "{\n  \"access_token\": [REDACTED]\n    \"raw-secret-1\",\n    \"raw-secret-2",
            ),
            (
                "api_key: [\n  \"raw-secret-1\"\n]",
                "api_key: [REDACTED]",
            ),
            (
                "api_key: [\nuser=bob",
                "api_key: [REDACTED]\nuser=bob",
            ),
            (
                "msg=\"api_key: [\"\nuser=bob",
                "msg=\"api_key: [REDACTED]\"\nuser=bob",
            ),
            (
                "req_1-https://user:secret@host/v1",
                "req_1-https://user:[REDACTED]@host/v1",
            ),
            (
                "1.https://:secret@host",
                "1.https://:[REDACTED]@host",
            ),
            (
                "http://123.https://user:secret@host",
                "http://123.https://user:[REDACTED]@host",
            ),
            (
                "1foo://user:secret@host",
                "1foo://user:secret@host",
            ),
            (
                "`https://proxy.local`:alice@example.com",
                "`https://proxy.local`:alice@example.com",
            ),
            (
                "<https://proxy.local>,alice@example.com",
                "<https://proxy.local>,alice@example.com",
            ),
            (
                r#"{"error":"token\u003dmy_secret"}"#,
                r#"{"error":"token=[REDACTED]"}"#,
            ),
            (
                r"token=`abc\` safe=ok",
                r"token=`[REDACTED]` safe=ok",
            ),
            (
                r"token=abc\\ntoken\\t: secret",
                r"token=[REDACTED]\\ntoken\\t: secret",
            ),
            (
                r#"\"token=abc\\ntoken\\t: secret\""#,
                r#"\"token=[REDACTED]\\ntoken\\t: [REDACTED]\""#,
            ),
            (
                r#"token=abc\\n"token"         : "secret""#,
                r#"token=[REDACTED]\\n"token"         : "[REDACTED]""#,
            ),
            (
                "token=abc\\\\nBearer         sk-secret",
                "token=[REDACTED]\\\\nBearer         [REDACTED]",
            ),
            (
                "token=abc\\\\nBearer         \nhello",
                "token=[REDACTED]         \nhello",
            ),
            (
                r#"\"api_key\": \\tmy_secret"#,
                r#"\"api_key\": \\t[REDACTED]"#,
            ),
            (
                r#"{"outer":"{\"err\":\"token=\\\\tmy_secret"#,
                r#"{"outer":"{\"err\":\"token=\\\\t[REDACTED]"#,
            ),
            (
                "x \"token=\n  \"\"",
                "x \"token=\n  \"[REDACTED]\"",
            ),
            (
                "x \"token=\n  \"sk-secret\"\"",
                "x \"token=\n  \"[REDACTED]\"\"",
            ),
            (
                r"err\token=my_secret",
                r"err\token=[REDACTED]",
            ),
            (
                r"D:\app\token=my_secret",
                r"D:\app\token=[REDACTED]",
            ),
            (
                r"err\\\token=my_secret",
                r"err\\\token=[REDACTED]",
            ),
            (
                r#"{"error": "api_key=[\"a\nb\", \"my_secret_value\"]"}"#,
                r#"{"error": "api_key=[REDACTED]"}"#,
            ),
            (
                r#"{"error": "bad \" near api_key=[\"a\nb\", \"my_secret_value\"]"}"#,
                r#"{"error": "bad \" near api_key=[REDACTED]"}"#,
            ),
            (
                r"api_key=[REDACTED]sk-1234567890abcdef",
                r"api_key=[REDACTED][REDACTED]",
            ),
            (
                r#"api_key=[REDACTED]{token="sk-1"}"#,
                r#"api_key=[REDACTED]{token="[REDACTED]"}"#,
            ),
        ] {
            let out = redact_sensitive_text(cookie_in);
            assert_eq!(out, cookie_expected, "mismatch for `{cookie_in}`");
            assert_eq!(
                redact_sensitive_text(&out),
                out,
                "not idempotent for `{cookie_in}`"
            );
        }

        let raw_ns_chain = format!("token=abc\\\\n{}Bearer sk-tail", "a.".repeat(30_000));
        let raw_ns_start = std::time::Instant::now();
        let raw_ns_out = redact_sensitive_text(&raw_ns_chain);
        assert!(raw_ns_start.elapsed() < DEBUG_STRESS_BUDGET);
        assert!(!raw_ns_out.contains("sk-tail"));
        assert!(raw_ns_out.ends_with("Bearer [REDACTED]"));

        let multiline_unclosed_stress = "api_key=[\n".repeat(25_000);
        let ml_stress_start = std::time::Instant::now();
        let ml_stress_out = redact_sensitive_text(&multiline_unclosed_stress);
        assert!(
            ml_stress_start.elapsed() < DEBUG_STRESS_BUDGET,
            "multiline unclosed container stress took too long"
        );
        assert_eq!(ml_stress_out, "api_key=[REDACTED]\n".repeat(25_000));

        let multiline_quote_unclosed_stress = "api_key=[\"a\n".repeat(25_000);
        let ml_quote_stress_start = std::time::Instant::now();
        let ml_quote_stress_out = redact_sensitive_text(&multiline_quote_unclosed_stress);
        assert!(
            ml_quote_stress_start.elapsed() < DEBUG_STRESS_BUDGET,
            "multiline unclosed quoted container stress took too long"
        );
        assert_eq!(ml_quote_stress_out, "api_key=[REDACTED]\n".repeat(25_000));

        for depth_count in [6usize, 10, 12] {
            let mut nested =
                serde_json::json!({ "token": "deep_secret_value", "cookie": "sid=deep_cookie" })
                    .to_string();
            for _ in 0..depth_count {
                nested = serde_json::json!({ "wrapped": nested }).to_string();
            }
            let deep_start = std::time::Instant::now();
            let redacted_deep = redact_sensitive_text(&nested);
            assert!(deep_start.elapsed() < DEBUG_STRESS_BUDGET);
            assert!(redacted_deep.contains("\"wrapped\""));
            assert!(redacted_deep.contains("[REDACTED]"));
            assert!(!redacted_deep.contains("deep_secret_value"));
            assert!(!redacted_deep.contains("deep_cookie"));
            assert_eq!(redact_sensitive_text(&redacted_deep), redacted_deep);
        }

        let mut nested_escaped = r#"{"secret":"token\u003ddeep_escaped_secret"}"#.to_string();
        for _ in 0..10 {
            nested_escaped = serde_json::json!({ "wrapped": nested_escaped }).to_string();
        }
        let deep_esc_out = redact_sensitive_text(&nested_escaped);
        assert!(deep_esc_out.contains("\"wrapped\""));
        assert!(deep_esc_out.contains("[REDACTED]"));
        assert!(!deep_esc_out.contains("deep_escaped_secret"));
        assert_eq!(redact_sensitive_text(&deep_esc_out), deep_esc_out);

        let deep_container = format!("token={}secret{}", "[".repeat(40), "]".repeat(40));
        assert_eq!(redact_sensitive_text(&deep_container), "token=[REDACTED]");

        let backslash_container = format!("token=[{}]", "\\".repeat(50_000));
        let container_start = std::time::Instant::now();
        let container_out = redact_sensitive_text(&backslash_container);
        assert!(
            container_start.elapsed() < DEBUG_STRESS_BUDGET,
            "redact_sensitive_text took too long on backslash container"
        );
        assert_eq!(container_out, "token=[REDACTED]");

        let backslash_quote_container = format!("token=[{}\"]", "\\".repeat(50_000));
        let container_q_start = std::time::Instant::now();
        let container_q_out = redact_sensitive_text(&backslash_quote_container);
        assert!(
            container_q_start.elapsed() < DEBUG_STRESS_BUDGET,
            "redact_sensitive_text took too long on backslash-quote container"
        );
        assert_eq!(container_q_out, "token=[REDACTED]");

        let single_line_decoded_stress = r#"x="token=[a\n","#.repeat(8_000);
        let single_line_decoded_start = std::time::Instant::now();
        let single_line_decoded_out = redact_sensitive_text(&single_line_decoded_stress);
        assert!(
            single_line_decoded_start.elapsed() < DEBUG_STRESS_BUDGET,
            "single-line unclosed decoded container stress took too long"
        );
        assert_eq!(
            single_line_decoded_out,
            r#"x="token=[REDACTED]\n","#.repeat(8_000)
        );
        assert_eq!(
            redact_sensitive_text(&single_line_decoded_out),
            single_line_decoded_out
        );

        let mut indented_cookie_stress = String::new();
        for k in 0..400 {
            indented_cookie_stress.push_str(&" ".repeat(k));
            indented_cookie_stress.push_str("cookie:\n");
            indented_cookie_stress.push_str(&" ".repeat(k));
            indented_cookie_stress.push_str("x:\n");
        }
        let cookie_stress_start = std::time::Instant::now();
        let cookie_stress_out = redact_sensitive_text(&indented_cookie_stress);
        assert!(
            cookie_stress_start.elapsed() < DEBUG_STRESS_BUDGET,
            "indented cookie newline stress took too long"
        );
        assert_eq!(cookie_stress_out, indented_cookie_stress);
        assert_eq!(
            redact_sensitive_text(&cookie_stress_out),
            cookie_stress_out
        );

        let single_line_cookie_stress = format!("\"{}", "cookie: a\"\"".repeat(20_000));
        let single_cookie_start = std::time::Instant::now();
        let single_cookie_out = redact_sensitive_text(&single_line_cookie_stress);
        assert!(
            single_cookie_start.elapsed() < DEBUG_STRESS_BUDGET,
            "single-line enclosed cookie value stress took too long"
        );
        assert_eq!(
            single_cookie_out,
            format!("\"{}", "cookie: [REDACTED]\"\"".repeat(20_000))
        );
        assert_eq!(
            redact_sensitive_text(&single_cookie_out),
            single_cookie_out
        );

        let single_line_empty_cookie_stress = format!("\"{}", "cookie: \"\" ".repeat(20_000));
        let single_empty_cookie_start = std::time::Instant::now();
        let single_empty_cookie_out = redact_sensitive_text(&single_line_empty_cookie_stress);
        assert!(
            single_empty_cookie_start.elapsed() < DEBUG_STRESS_BUDGET,
            "single-line empty enclosed cookie stress took too long"
        );
        assert_eq!(single_empty_cookie_out, single_line_empty_cookie_stress);
        assert_eq!(
            redact_sensitive_text(&single_empty_cookie_out),
            single_empty_cookie_out
        );

        for (pat, expected_out) in [
            ("cookie: x ", "a='line1\n{}' cookie: [REDACTED] "),
            ("cookie: { ", "a='line1\n{}' cookie: [REDACTED]"),
        ] {
            let sq_cookie_stress = format!("a='line1\n{{}}' {}", pat.repeat(4_000));
            let sq_cookie_start = std::time::Instant::now();
            let sq_cookie_out = redact_sensitive_text(&sq_cookie_stress);
            assert!(
                sq_cookie_start.elapsed() < DEBUG_STRESS_BUDGET,
                "stray-quote repeated `{pat}` stress took too long"
            );
            assert_eq!(sq_cookie_out, expected_out);
            assert_eq!(redact_sensitive_text(&sq_cookie_out), sq_cookie_out);
        }

        let bt_cookie_stress = format!("a=`line1\n{{}}` {}", "Cookie: a=` x ".repeat(4_000));
        let bt_cookie_start = std::time::Instant::now();
        let bt_cookie_out = redact_sensitive_text(&bt_cookie_stress);
        assert!(
            bt_cookie_start.elapsed() < DEBUG_STRESS_BUDGET,
            "stray-backtick repeated Cookie stress took too long"
        );
        assert_eq!(bt_cookie_out, "a=`line1\n{}` Cookie: [REDACTED] ");
        assert_eq!(redact_sensitive_text(&bt_cookie_out), bt_cookie_out);

        for (raw, expected) in [
            (
                "a=`line1\n{}` p1` Cookie: a=`1; sid=TOPSECRET123",
                "a=`line1\n{}` p1` Cookie: [REDACTED]",
            ),
            (
                "a=\"line1\n{}\" x\" y\" Cookie: z=a\"b; sid=TOPSECRET123",
                "a=\"line1\n{}\" x\" y\" Cookie: [REDACTED]",
            ),
            (
                "a=\\\"line1\n{}\\\" x\\\" Cookie: y=a\\\"b; sid=TOPSECRET123",
                "a=\\\"line1\n{}\\\" x\\\" Cookie: [REDACTED]",
            ),
            (
                "a=\\'line1\n{}\\' x\\' Cookie: y=a\\'b; sid=TOPSECRET123",
                "a=\\'line1\n{}\\' x\\' Cookie: [REDACTED]",
            ),
            (
                "x\" }' Cookie: a=1 ' ; z=\"1; sid=TOPSECRET123",
                "x\" }' Cookie: [REDACTED]",
            ),
            (
                "a='line1\n{}' y\" Cookie: a=1; b=\"2 ' sid=TOPSECRET123 token='\"' token='\"'",
                "a='line1\n{}' y\" Cookie: [REDACTED]",
            ),
        ] {
            let out = redact_sensitive_text(raw);
            assert_eq!(out, expected, "cross-quote cookie mismatch for `{raw}`");
            assert!(!out.contains("TOPSECRET123"), "leaked secret for `{raw}`");
            assert_eq!(redact_sensitive_text(&out), out);
        }

        let cross_quote_stress = format!(
            "x` {}",
            "y\" Cookie: a=\" x` \\n d\" ".repeat(4_001)
        );
        let cross_quote_start = std::time::Instant::now();
        let cross_quote_out = redact_sensitive_text(&cross_quote_stress);
        assert!(
            cross_quote_start.elapsed() < DEBUG_STRESS_BUDGET,
            "cross-quote cookie stress took too long"
        );
        assert_eq!(
            cross_quote_out,
            format!("x` {}", "y\" Cookie: [REDACTED] \\n d\" ".repeat(4_001))
        );
        assert_eq!(redact_sensitive_text(&cross_quote_out), cross_quote_out);

        assert_eq!(
            sanitize_config_error_detail(r"'C:\Users\Alice'\nPermission denied"),
            r"'[REDACTED]'\nPermission denied"
        );
        assert_eq!(
            sanitize_config_error_detail(r"'C:\Users\Alice'\nD:\Users\Bob\state.json"),
            r"'[REDACTED]'\n[REDACTED]"
        );
        assert_eq!(
            sanitize_config_error_detail(r"C:\Users\James'\state.json"),
            "[REDACTED]"
        );
        for (path_in, path_expected) in [
            (
                r#"{"err": "Failed \"C:\Users\Alice\state.json\"", "token": "sk-secret"}"#,
                r#"{"err": "Failed \"[REDACTED]\"", "token": "[REDACTED]"}"#,
            ),
            (
                r#"{"err": "C:\\Users\\Alice\\file.json\nPermission denied"}"#,
                r#"{"err": "[REDACTED]\nPermission denied"}"#,
            ),
            (
                r#"{"err": "C:\\Users\\Alice\\file.json\npermission denied"}"#,
                r#"{"err": "[REDACTED]\npermission denied"}"#,
            ),
            (
                r"C:\Users\Alice\file.json\nPermission denied",
                r"[REDACTED]\nPermission denied",
            ),
            (
                r"C:\\Users\\Alice\\new_folder\\state.json",
                "[REDACTED]",
            ),
            (
                r#"{"C:\/Users\/Alice\/state.json": "ok"}"#,
                r#"{"[REDACTED]": "ok"}"#,
            ),
            (
                r#"{"\u0043:/Temp/secret_dir/file.txt": "ok"}"#,
                r#"{"[REDACTED]": "ok"}"#,
            ),
            (
                r#"{"C:\/Users\/token\/state.json": "ok"}"#,
                r#"{"[REDACTED]": "ok"}"#,
            ),
        ] {
            let path_out = sanitize_config_error_detail(path_in);
            assert_eq!(path_out, path_expected, "mismatch for `{path_in}`");
            assert_eq!(sanitize_config_error_detail(&path_out), path_out);
        }
    }
}
