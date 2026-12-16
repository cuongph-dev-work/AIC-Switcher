use crate::models::{
    ErrorCode, ErrorPayload, DEFAULT_KEY_PREFIX, MSG17_CREDENTIAL_STORE, MSG20_NOT_FOUND,
};
use crate::store::{atomic_write_bytes, read_file_bytes_retry, Store};
use rand::distributions::{Alphanumeric, DistString};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};
use std::sync::Mutex;
use windows_sys::Win32::Foundation::{GetLastError, LocalFree, ERROR_NOT_FOUND, FILETIME, HLOCAL};
use windows_sys::Win32::Security::Credentials::{
    CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE,
    CRED_TYPE_GENERIC,
};
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

pub const ANTIGRAVITY_CRED_TARGET: &str = "gemini:antigravity-unified";

static PROXY_KEY_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, PartialEq, Eq)]
pub struct ProxyKeyLoaded {
    pub secret: String,
    pub key_prefix: String,
    pub key_last4: String,
}

impl ProxyKeyLoaded {
    pub fn into_secret(mut self) -> String {
        std::mem::take(&mut self.secret)
    }
}

impl Drop for ProxyKeyLoaded {
    fn drop(&mut self) {
        zeroize_string(&mut self.secret);
    }
}

impl fmt::Debug for ProxyKeyLoaded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyKeyLoaded")
            .field("secret", &"[REDACTED]")
            .field("key_prefix", &self.key_prefix)
            .field("key_last4", &self.key_last4)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct RotatedProxyKey {
    pub secret: String,
    pub key_prefix: String,
    pub key_last4: String,
    pub previous_cipher_bytes: Option<Vec<u8>>,
}

impl RotatedProxyKey {
    pub fn into_secret(mut self) -> String {
        std::mem::take(&mut self.secret)
    }
}

impl Drop for RotatedProxyKey {
    fn drop(&mut self) {
        zeroize_string(&mut self.secret);
        if let Some(ref mut prev) = self.previous_cipher_bytes {
            zeroize_vec(prev);
        }
    }
}

impl fmt::Debug for RotatedProxyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotatedProxyKey")
            .field("secret", &"[REDACTED]")
            .field("key_prefix", &self.key_prefix)
            .field("key_last4", &self.key_last4)
            .field(
                "previous_cipher_bytes",
                &self
                    .previous_cipher_bytes
                    .as_ref()
                    .map(|b| format!("<{} bytes>", b.len())),
            )
            .finish()
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WinCredentialRecord {
    pub cred_type: u32,
    pub target_name: String,
    #[serde(default)]
    pub user_name: Option<String>,
    pub persist: u32,
    pub credential_blob: Vec<u8>,
}

impl WinCredentialRecord {
    pub fn into_secret(mut self) -> Vec<u8> {
        std::mem::take(&mut self.credential_blob)
    }
}

impl Drop for WinCredentialRecord {
    fn drop(&mut self) {
        zeroize_vec(&mut self.credential_blob);
    }
}

impl fmt::Debug for WinCredentialRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WinCredentialRecord")
            .field("cred_type", &self.cred_type)
            .field("target_name", &self.target_name)
            .field("user_name", &self.user_name)
            .field("persist", &self.persist)
            .field("credential_blob", &"[REDACTED]")
            .finish()
    }
}

fn zeroize_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        unsafe {
            ptr::write_volatile(byte, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

fn zeroize_vec(buf: &mut Vec<u8>) {
    zeroize_bytes(buf.as_mut_slice());
    buf.clear();
}

pub(crate) fn zeroize_string(s: &mut String) {
    // SAFETY: Writing NUL (0x00) bytes across the full byte slice leaves valid UTF-8.
    unsafe {
        zeroize_bytes(s.as_bytes_mut());
    }
    s.clear();
}

struct LocalFreeGuard {
    ptr: *mut u8,
    len: usize,
    wipe_on_drop: bool,
}

impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            if self.wipe_on_drop && self.len > 0 {
                let slice = unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) };
                zeroize_bytes(slice);
            }
            unsafe {
                LocalFree(self.ptr as HLOCAL);
            }
        }
    }
}

struct CredFreeGuard(*mut CREDENTIALW);

impl Drop for CredFreeGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let cred = &*self.0;
                if !cred.CredentialBlob.is_null() && cred.CredentialBlobSize > 0 {
                    let slice = std::slice::from_raw_parts_mut(
                        cred.CredentialBlob,
                        cred.CredentialBlobSize as usize,
                    );
                    zeroize_bytes(slice);
                }
                CredFree(self.0 as _);
            }
        }
    }
}

fn str_to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn wide_ptr_to_string(ptr: *const u16) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    Some(String::from_utf16_lossy(slice))
}

fn cred_err() -> ErrorPayload {
    ErrorPayload::new(ErrorCode::ErrCredentialStore, MSG17_CREDENTIAL_STORE)
}

pub fn dpapi_encrypt(plain: &[u8]) -> Result<Vec<u8>, ErrorPayload> {
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plain.len()).map_err(|_| cred_err())?,
        pbData: if plain.is_empty() {
            ptr::null_mut()
        } else {
            plain.as_ptr() as *mut u8
        },
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            ptr::null(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    let _guard = LocalFreeGuard {
        ptr: out_blob.pbData,
        len: out_blob.cbData as usize,
        wipe_on_drop: false,
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err(cred_err());
    }
    let cipher = unsafe {
        std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec()
    };
    Ok(cipher)
}

pub fn dpapi_decrypt(cipher: &[u8]) -> Result<Vec<u8>, ErrorPayload> {
    if cipher.is_empty() {
        return Err(cred_err());
    }
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(cipher.len()).map_err(|_| cred_err())?,
        pbData: cipher.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    let _guard = LocalFreeGuard {
        ptr: out_blob.pbData,
        len: out_blob.cbData as usize,
        wipe_on_drop: true,
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err(cred_err());
    }
    let plain = unsafe {
        std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec()
    };
    Ok(plain)
}

fn generate_proxy_secret() -> String {
    let mut random_suffix = Alphanumeric.sample_string(&mut OsRng, 32);
    let secret = format!("{DEFAULT_KEY_PREFIX}{random_suffix}");
    zeroize_string(&mut random_suffix);
    secret
}

fn extract_key_last4(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    let start = chars.len().saturating_sub(4);
    chars[start..].iter().collect()
}

fn is_valid_proxy_secret(secret: &str) -> bool {
    secret.starts_with(DEFAULT_KEY_PREFIX)
        && secret.len() >= DEFAULT_KEY_PREFIX.len() + 4
        && !secret
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
}

fn decrypt_proxy_secret_bytes(cipher: &[u8]) -> Result<String, ErrorPayload> {
    let mut plain = dpapi_decrypt(cipher)?;
    let utf8_res = std::str::from_utf8(&plain)
        .map(str::to_string)
        .map_err(|_| cred_err());
    zeroize_vec(&mut plain);
    let mut secret = utf8_res?;
    if !is_valid_proxy_secret(&secret) {
        zeroize_string(&mut secret);
        return Err(cred_err());
    }
    Ok(secret)
}

pub fn load_or_init_proxy_key(store: &Store) -> Result<ProxyKeyLoaded, ErrorPayload> {
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = store.proxy_key_path();
    let secret = match read_file_bytes_retry(&path).map_err(|_| cred_err())? {
        Some(cipher) => decrypt_proxy_secret_bytes(&cipher)?,
        None => {
            let mut secret = generate_proxy_secret();
            let cipher = match dpapi_encrypt(secret.as_bytes()) {
                Ok(c) => c,
                Err(err) => {
                    zeroize_string(&mut secret);
                    return Err(err);
                }
            };
            if atomic_write_bytes(&path, &cipher).is_err() {
                zeroize_string(&mut secret);
                return Err(cred_err());
            }
            secret
        }
    };
    Ok(ProxyKeyLoaded {
        key_last4: extract_key_last4(&secret),
        key_prefix: DEFAULT_KEY_PREFIX.to_string(),
        secret,
    })
}

pub fn read_proxy_key(store: &Store) -> Result<String, ErrorPayload> {
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = store.proxy_key_path();
    match read_file_bytes_retry(&path).map_err(|_| cred_err())? {
        Some(cipher) => decrypt_proxy_secret_bytes(&cipher),
        None => Err(ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND)),
    }
}

pub fn rotate_proxy_key(store: &Store) -> Result<RotatedProxyKey, ErrorPayload> {
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = store.proxy_key_path();
    let previous_cipher_bytes = read_file_bytes_retry(&path).map_err(|_| cred_err())?;

    let mut secret = generate_proxy_secret();
    let cipher = match dpapi_encrypt(secret.as_bytes()) {
        Ok(c) => c,
        Err(err) => {
            zeroize_string(&mut secret);
            return Err(err);
        }
    };
    if atomic_write_bytes(&path, &cipher).is_err() {
        zeroize_string(&mut secret);
        return Err(cred_err());
    }

    Ok(RotatedProxyKey {
        key_last4: extract_key_last4(&secret),
        key_prefix: DEFAULT_KEY_PREFIX.to_string(),
        secret,
        previous_cipher_bytes,
    })
}

pub fn restore_proxy_key_bytes(
    store: &Store,
    previous_cipher_bytes: Option<&[u8]>,
) -> Result<(), ErrorPayload> {
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = store.proxy_key_path();
    match previous_cipher_bytes {
        Some(bytes) => atomic_write_bytes(&path, bytes).map_err(|_| cred_err()),
        None => match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(_) => Err(cred_err()),
        },
    }
}

fn cred_read_target(target: &str) -> Result<Option<WinCredentialRecord>, ErrorPayload> {
    let target_w = str_to_wide_null(target);
    let mut pcred: *mut CREDENTIALW = ptr::null_mut();
    let ok = unsafe { CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut pcred) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        if err == ERROR_NOT_FOUND {
            return Ok(None);
        }
        return Err(cred_err());
    }
    if pcred.is_null() {
        return Ok(None);
    }
    let _guard = CredFreeGuard(pcred);
    let cred = unsafe { &*pcred };
    let target_name = unsafe { wide_ptr_to_string(cred.TargetName) }
        .unwrap_or_else(|| target.to_string());
    let user_name = unsafe { wide_ptr_to_string(cred.UserName) };
    let credential_blob = if cred.CredentialBlob.is_null() || cred.CredentialBlobSize == 0 {
        Vec::new()
    } else {
        unsafe {
            std::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize)
                .to_vec()
        }
    };
    Ok(Some(WinCredentialRecord {
        cred_type: cred.Type,
        target_name,
        user_name,
        persist: cred.Persist,
        credential_blob,
    }))
}

fn cred_write_target(target: &str, record: &WinCredentialRecord) -> Result<(), ErrorPayload> {
    // Always enforce the caller-supplied target and CRED_TYPE_GENERIC regardless of record metadata.
    let target_w = str_to_wide_null(target);
    let user_w = record.user_name.as_deref().map(str_to_wide_null);
    let blob_size = u32::try_from(record.credential_blob.len()).map_err(|_| cred_err())?;

    let cred = CREDENTIALW {
        Flags: 0,
        Type: CRED_TYPE_GENERIC,
        TargetName: target_w.as_ptr() as *mut u16,
        Comment: ptr::null_mut(),
        LastWritten: FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        },
        CredentialBlobSize: blob_size,
        CredentialBlob: if record.credential_blob.is_empty() {
            ptr::null_mut()
        } else {
            record.credential_blob.as_ptr() as *mut u8
        },
        Persist: if record.persist == 0 {
            CRED_PERSIST_LOCAL_MACHINE
        } else {
            record.persist
        },
        AttributeCount: 0,
        Attributes: ptr::null_mut(),
        TargetAlias: ptr::null_mut(),
        UserName: user_w
            .as_ref()
            .map_or(ptr::null_mut(), |v| v.as_ptr() as *mut u16),
    };

    let ok = unsafe { CredWriteW(&cred, 0) };
    if ok == 0 {
        return Err(cred_err());
    }
    Ok(())
}

fn cred_delete_target(target: &str) -> Result<(), ErrorPayload> {
    let target_w = str_to_wide_null(target);
    let ok = unsafe { CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        if err != ERROR_NOT_FOUND {
            return Err(cred_err());
        }
    }
    Ok(())
}

pub fn cred_read_antigravity() -> Result<Option<WinCredentialRecord>, ErrorPayload> {
    cred_read_target(ANTIGRAVITY_CRED_TARGET)
}

pub fn cred_write_antigravity(record: &WinCredentialRecord) -> Result<(), ErrorPayload> {
    cred_write_target(ANTIGRAVITY_CRED_TARGET, record)
}

pub fn cred_delete_antigravity() -> Result<(), ErrorPayload> {
    cred_delete_target(ANTIGRAVITY_CRED_TARGET)
}

pub fn save_agy_cred_dpapi(
    store: &Store,
    account_id: &str,
    record: &WinCredentialRecord,
) -> Result<(), ErrorPayload> {
    let cred_path = store.antigravity_cred_path(account_id)?;
    let mut encoded = serde_json::to_vec(record).map_err(|_| cred_err())?;
    let cipher_res = dpapi_encrypt(&encoded);
    zeroize_vec(&mut encoded);
    let cipher = cipher_res?;
    atomic_write_bytes(&cred_path, &cipher).map_err(|_| cred_err())
}

pub fn load_agy_cred_dpapi(
    store: &Store,
    account_id: &str,
) -> Result<WinCredentialRecord, ErrorPayload> {
    let path = store.antigravity_cred_path(account_id)?;
    let cipher = read_file_bytes_retry(&path)
        .map_err(|_| cred_err())?
        .ok_or_else(cred_err)?;
    let mut plain = dpapi_decrypt(&cipher)?;
    let parsed = serde_json::from_slice(&plain).map_err(|_| cred_err());
    zeroize_vec(&mut plain);
    parsed
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_key_boundary(b: u8) -> bool {
    !is_ident_byte(b) && b != b'-'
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

fn classify_sensitive_key(full_key: &str) -> SensitiveKeyKind {
    if full_key.is_empty() {
        return SensitiveKeyKind::None;
    }
    let compact: String = full_key
        .bytes()
        .filter(|&b| b != b'-' && b != b'_')
        .map(|b| b.to_ascii_lowercase() as char)
        .collect();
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
    if NON_SECRET_COMPACT.contains(&compact.as_str()) {
        return SensitiveKeyKind::None;
    }
    if full_key.eq_ignore_ascii_case("key") {
        return SensitiveKeyKind::QuotedOnly;
    }
    const SECRET_EXACT_COMPACT: &[&str] = &[
        "authorization",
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
    ];
    if SECRET_EXACT_COMPACT.contains(&compact.as_str()) {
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
        && (1..=24).contains(&tok.len())
        && tok.as_bytes()[0].is_ascii_alphabetic()
        && tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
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

fn is_escaped_ws_seq_at(bytes: &[u8], i: usize, kind_bytes: &[u8]) -> bool {
    i + 1 < bytes.len()
        && bytes[i] == b'\\'
        && kind_bytes.contains(&bytes[i + 1])
        && count_trailing_backslashes(bytes, i).is_multiple_of(2)
}

fn skip_horiz_ws(bytes: &[u8], mut pos: usize) -> usize {
    let len = bytes.len();
    while pos < len {
        if matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        } else if is_escaped_ws_seq_at(bytes, pos, b"t") {
            pos += 2;
        } else {
            break;
        }
    }
    pos
}

/// Parses a quoted value starting at `pos`, supporting plain (`"` / `'` / `` ` ``),
/// 1-level JSON-escaped (`\"` / `\'`), and 2-level nested JSON-escaped (`\\\"` / `\\\'`) quotes.
/// Returns `(val_start, val_end, next_i)`.
fn parse_quoted_value_span(bytes: &[u8], pos: usize) -> Option<(usize, usize, usize)> {
    let len = bytes.len();
    let (bs_depth, q, open_len) = if pos + 3 < len
        && &bytes[pos..pos + 3] == b"\\\\\\"
        && matches!(bytes[pos + 3], b'"' | b'\'')
        && count_trailing_backslashes(bytes, pos).is_multiple_of(2)
    {
        (3usize, bytes[pos + 3], 4usize)
    } else if pos + 1 < len
        && bytes[pos] == b'\\'
        && matches!(bytes[pos + 1], b'"' | b'\'')
        && count_trailing_backslashes(bytes, pos).is_multiple_of(2)
    {
        (1usize, bytes[pos + 1], 2usize)
    } else if pos < len && matches!(bytes[pos], b'"' | b'\'' | b'`') {
        (0usize, bytes[pos], 1usize)
    } else {
        return None;
    };

    let val_start = pos + open_len;
    let mut val_end = val_start;
    while val_end < len && !matches!(bytes[val_end], b'\r' | b'\n') {
        if bytes[val_end] == b'\\' {
            let k = count_leading_backslashes(bytes, val_end);
            let bs_end = val_end + k;
            let next_b = bytes.get(bs_end).copied();
            if bs_depth > 0 && next_b == Some(q) {
                if bs_depth == 1 && k % 2 == 1 {
                    return Some((val_start, bs_end - 1, bs_end + 1));
                }
                if bs_depth == 3 && k % 4 == 3 {
                    return Some((val_start, bs_end - 3, bs_end + 1));
                }
                if bs_depth == 3 && k % 4 == 1 {
                    return Some((val_start, bs_end - 1, bs_end - 1));
                }
            }
            val_end = if k % 2 == 1 && matches!(next_b, Some(b) if !matches!(b, b'\r' | b'\n')) {
                bs_end + 1
            } else {
                bs_end
            };
            continue;
        }
        if bytes[val_end] == q {
            let next_i = if bs_depth == 0 { val_end + 1 } else { val_end };
            return Some((val_start, val_end, next_i));
        }
        val_end += 1;
    }

    Some((val_start, val_end, val_end))
}

fn is_enclosing_quote_delimiter(bytes: &[u8], pos: usize, val_start: usize) -> bool {
    let peek = skip_horiz_ws(bytes, val_start);
    peek >= bytes.len()
        || matches!(bytes[peek], b',' | b'}' | b']' | b';' | b'\r' | b'\n')
        || is_escaped_ws_seq_at(bytes, peek, b"rn")
        || (val_start > pos + 1 && matches!(bytes[peek], b'"' | b'\''))
}

/// Parses a quoted token immediately after `<auth_scheme><ws>`, rejecting empty quotes
/// or closing quotes of an enclosing JSON/quoted message before `,` / `}` / `]` / newline / EOF.
fn parse_auth_scheme_quoted_span(bytes: &[u8], pos: usize) -> Option<(usize, usize, usize)> {
    let (val_start, val_end, next_i) = parse_quoted_value_span(bytes, pos)?;
    if val_start == val_end || is_enclosing_quote_delimiter(bytes, pos, val_start) {
        return None;
    }
    Some((val_start, val_end, next_i))
}

/// Parses a quoted `key=val` / `key:val` value, rejecting an enclosing string's closing quote
/// (e.g. `{"error": "missing token=", "access_token": "..."}`) while preserving legitimate empty
/// quoted values (`{"api_key": "", ...}`).
fn parse_kv_quoted_value_span(bytes: &[u8], pos: usize) -> Option<(usize, usize, usize)> {
    let (val_start, val_end, next_i) = parse_quoted_value_span(bytes, pos)?;
    if val_start != val_end && is_enclosing_quote_delimiter(bytes, pos, val_start) {
        return None;
    }
    Some((val_start, val_end, next_i))
}

fn has_escaped_ws_before(bytes: &[u8], i: usize) -> bool {
    i >= 2 && matches!(bytes[i - 1], b'n' | b'r' | b't') && count_trailing_backslashes(bytes, i - 1) % 2 == 1
}

fn has_double_escaped_ws_before(bytes: &[u8], i: usize) -> bool {
    i >= 3
        && matches!(bytes[i - 1], b'n' | b'r' | b't')
        && bytes[i - 2] == b'\\'
        && bytes[i - 3] == b'\\'
        && count_trailing_backslashes(bytes, i - 3).is_multiple_of(2)
}

fn starts_with_horiz_ws(bytes: &[u8], pos: usize) -> bool {
    skip_horiz_ws(bytes, pos) > pos
}

fn starts_auth_directive_ci(bytes: &[u8], pos: usize) -> bool {
    let rest = &bytes[pos..];
    (rest.len() >= 7 && rest[..6].eq_ignore_ascii_case(b"bearer") && starts_with_horiz_ws(bytes, pos + 6))
        || (rest.len() >= 6 && rest[..5].eq_ignore_ascii_case(b"basic") && starts_with_horiz_ws(bytes, pos + 5))
        || (rest.len() >= 14
            && rest[..13].eq_ignore_ascii_case(b"authorization")
            && (rest.get(13) == Some(&b':') || rest.get(13) == Some(&b'=')))
}

fn is_boundary_at(bytes: &[u8], i: usize) -> bool {
    i == 0 || is_key_boundary(bytes[i - 1]) || has_escaped_ws_before(bytes, i)
}

fn is_aisw_boundary_at(bytes: &[u8], i: usize) -> bool {
    i == 0 || !is_ident_byte(bytes[i - 1]) || has_escaped_ws_before(bytes, i)
}

fn scan_unquoted_token_end(bytes: &[u8], start: usize) -> usize {
    const PRESERVED_MARKERS: &[&[u8]] = &[b"[REDACTED_PEM]", b"[REDACTED_KEY]", b"[REDACTED]"];
    let len = bytes.len();
    let mut end = start;
    while end < len {
        if let Some(m) = PRESERVED_MARKERS
            .iter()
            .find(|&&m| bytes[end..].starts_with(m))
        {
            end += m.len();
            continue;
        }
        if bytes[end] == b'\\' {
            let k = count_leading_backslashes(bytes, end);
            let bs_end = end + k;
            let next_b = bytes.get(bs_end).copied();
            if k % 2 == 1 {
                if matches!(next_b, Some(b'"' | b'\'' | b'n' | b'r' | b't')) {
                    return bs_end - 1;
                }
            } else if k == 2
                && matches!(next_b, Some(b'n' | b'r' | b't'))
                && bs_end + 1 < len
                && starts_auth_directive_ci(bytes, bs_end + 1)
            {
                // Preserve double-escaped newlines in nested JSON before a new auth directive.
                return end;
            }
            end = bs_end;
            continue;
        }
        if bytes[end].is_ascii_whitespace()
            || matches!(
                bytes[end],
                b'&' | b',' | b';' | b'"' | b'\'' | b'`' | b')' | b'}' | b']'
            )
        {
            break;
        }
        end += 1;
    }
    end
}

fn redact_pem_blocks(input: &str) -> std::borrow::Cow<'_, str> {
    const PEM_BEGIN_BYTES: &[u8] = b"-----BEGIN ";
    const PEM_END_BYTES: &[u8] = b"-----END ";
    let bytes = input.as_bytes();
    let Some(first) = find_ascii_ignore_case(bytes, 0, PEM_BEGIN_BYTES) else {
        return std::borrow::Cow::Borrowed(input);
    };
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    out.push_str(&input[..first]);
    let mut i = first;

    while i < len {
        if i + PEM_BEGIN_BYTES.len() <= len
            && bytes[i..i + PEM_BEGIN_BYTES.len()].eq_ignore_ascii_case(PEM_BEGIN_BYTES)
        {
            if let Some(end_pos) = find_ascii_ignore_case(bytes, i + PEM_BEGIN_BYTES.len(), PEM_END_BYTES) {
                let mut q = end_pos + PEM_END_BYTES.len();
                let pem_end = loop {
                    if q >= len {
                        break len;
                    }
                    if bytes[q] == b'\n' {
                        break q + 1;
                    }
                    if bytes[q..].starts_with(b"-----") {
                        let mut k = q + 5;
                        while k < len && bytes[k] == b'-' {
                            k += 1;
                        }
                        if k + 6 <= len && bytes[k..k + 6].eq_ignore_ascii_case(b"BEGIN ") {
                            break k - 5;
                        }
                        break q + 5;
                    }
                    q += 1;
                };
                out.push_str("[REDACTED_PEM]");
                i = pem_end;
                continue;
            }
            out.push_str("[REDACTED_PEM]");
            return std::borrow::Cow::Owned(out);
        }

        if let Some(next_pos) = find_ascii_ignore_case(bytes, i, PEM_BEGIN_BYTES) {
            out.push_str(&input[i..next_pos]);
            i = next_pos;
        } else {
            out.push_str(&input[i..]);
            break;
        }
    }

    std::borrow::Cow::Owned(out)
}

fn try_redact_aisw_token(input: &str, bytes: &[u8], i: usize, out: &mut String) -> Option<usize> {
    if !input[i..].starts_with("aisw_") || !is_aisw_boundary_at(bytes, i) {
        return None;
    }
    let mut end = i + 5;
    while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'-')) {
        end += 1;
    }
    if end == i + 5 {
        return None;
    }
    out.push_str("aisw_[REDACTED]");
    Some(end)
}

fn try_redact_standalone_auth(input: &str, bytes: &[u8], i: usize, out: &mut String) -> Option<usize> {
    if !is_boundary_at(bytes, i) && !has_double_escaped_ws_before(bytes, i) {
        return None;
    }
    let len = bytes.len();
    let (scheme_prefix, scheme_len) = if i + 6 < len && bytes[i..i + 6].eq_ignore_ascii_case(b"bearer") {
        ("Bearer ", 6usize)
    } else if i + 5 < len && bytes[i..i + 5].eq_ignore_ascii_case(b"basic") {
        ("Basic ", 5usize)
    } else {
        return None;
    };

    let after_kw = i + scheme_len;
    let tok_start = skip_horiz_ws(bytes, after_kw);
    if tok_start == after_kw || tok_start >= len {
        return None;
    }

    if let Some((val_start, val_end, next_i)) = parse_auth_scheme_quoted_span(bytes, tok_start) {
        out.push_str(scheme_prefix);
        out.push_str(&input[tok_start..val_start]);
        if input[val_start..val_end].trim() == "[REDACTED_PEM]" {
            out.push_str("[REDACTED_PEM]");
        } else {
            out.push_str("[REDACTED]");
        }
        out.push_str(&input[val_end..next_i]);
        return Some(next_i);
    }

    let tok_end = scan_unquoted_token_end(bytes, tok_start);
    if tok_end == tok_start {
        return None;
    }
    out.push_str(scheme_prefix);
    out.push_str("[REDACTED]");
    Some(tok_end)
}

fn try_redact_uri_credentials(input: &str, bytes: &[u8], i: usize, out: &mut String) -> Option<usize> {
    if !input[i..].starts_with("://") {
        return None;
    }
    let mut scheme_start = i;
    while scheme_start > 0 && is_scheme_char(bytes[scheme_start - 1]) {
        scheme_start -= 1;
    }
    if scheme_start == i || !bytes[scheme_start].is_ascii_alphabetic() {
        return None;
    }
    let auth_start = i + 3;
    let mut auth_end = auth_start;
    while auth_end < bytes.len()
        && !matches!(
            bytes[auth_end],
            b'/' | b'?' | b'#' | b'"' | b'\'' | b' ' | b'\t' | b'\r' | b'\n'
        )
        && !bytes[auth_end..].starts_with(b"://")
    {
        auth_end += 1;
    }
    let at_rel = bytes[auth_start..auth_end].iter().rposition(|&b| b == b'@')?;
    let userinfo = &input[auth_start..auth_start + at_rel];
    let colon_rel = userinfo.find(':')?;
    out.push_str("://");
    out.push_str(&userinfo[..=colon_rel]);
    out.push_str("[REDACTED]@");
    Some(auth_start + at_rel + 1)
}

fn resolve_kv_value_pos(bytes: &[u8], key_end: usize, open_quote: Option<(u8, usize)>) -> Option<usize> {
    let len = bytes.len();
    let mut pos = key_end;
    match open_quote {
        Some((q, 0)) if pos < len && bytes[pos] == q => pos += 1,
        Some((q, 1)) if pos + 1 < len && bytes[pos] == b'\\' && bytes[pos + 1] == q => pos += 2,
        Some((q, 3))
            if pos + 3 < len && &bytes[pos..pos + 3] == b"\\\\\\" && bytes[pos + 3] == q =>
        {
            pos += 4
        }
        _ => {}
    }
    pos = skip_horiz_ws(bytes, pos);
    if pos >= len || !matches!(bytes[pos], b'=' | b':') {
        return None;
    }
    Some(skip_horiz_ws(bytes, pos + 1))
}

fn extend_kv_auth_scheme_span(
    input: &str,
    bytes: &[u8],
    full_key: &str,
    pos: usize,
    val_end: usize,
) -> usize {
    let first_tok = &input[pos..val_end];
    let is_auth_header = ends_with_ignore_ascii_case(full_key, "authorization");
    if !is_auth_scheme_word(first_tok, is_auth_header) {
        return val_end;
    }
    let ws = skip_horiz_ws(bytes, val_end);
    if ws <= val_end || ws >= bytes.len() {
        return val_end;
    }
    if let Some((_, _, next_i)) = parse_auth_scheme_quoted_span(bytes, ws) {
        return next_i;
    }
    let tok2_end = scan_unquoted_token_end(bytes, ws);
    if tok2_end > ws {
        tok2_end
    } else {
        val_end
    }
}

fn try_redact_key_value(
    input: &str,
    bytes: &[u8],
    i: usize,
    open_quote: Option<(u8, usize)>,
    out: &mut String,
) -> Option<usize> {
    let double_esc_boundary = has_double_escaped_ws_before(bytes, i);
    if !is_boundary_at(bytes, i) && !double_esc_boundary {
        return None;
    }
    let mut key_end = i;
    while key_end < bytes.len() && !is_key_boundary(bytes[key_end]) {
        key_end += 1;
    }
    if key_end == i {
        return None;
    }
    let full_key = &input[i..key_end];
    if double_esc_boundary
        && !is_boundary_at(bytes, i)
        && !ends_with_ignore_ascii_case(full_key, "authorization")
    {
        return None;
    }
    let val_pos = resolve_kv_value_pos(bytes, key_end, open_quote)?;
    let key_kind = classify_sensitive_key(full_key);
    if key_kind == SensitiveKeyKind::None {
        return None;
    }
    if let Some((val_start, val_end, next_i)) = parse_kv_quoted_value_span(bytes, val_pos) {
        out.push_str(&input[i..val_start]);
        if input[val_start..val_end].trim() == "[REDACTED_PEM]" {
            out.push_str("[REDACTED_PEM]");
        } else {
            out.push_str("[REDACTED]");
        }
        out.push_str(&input[val_end..next_i]);
        return Some(next_i);
    }
    if key_kind != SensitiveKeyKind::Secret || val_pos >= bytes.len() {
        return None;
    }
    let raw_end = scan_unquoted_token_end(bytes, val_pos);
    if raw_end == val_pos {
        return None;
    }
    let final_end = if &input[val_pos..raw_end] == "[REDACTED_PEM]" {
        raw_end
    } else {
        extend_kv_auth_scheme_span(input, bytes, full_key, val_pos, raw_end)
    };
    let replacement = if &input[val_pos..final_end] == "[REDACTED_PEM]" {
        "[REDACTED_PEM]"
    } else {
        "[REDACTED]"
    };
    out.push_str(&input[i..val_pos]);
    out.push_str(replacement);
    Some(final_end)
}

/// Linear-time `O(n)` secret redaction covering `aisw_...`, `Bearer ...` / `Basic ...`,
/// `key="..."` / `key=...` (plain and JSON-escaped), `scheme://:secret@host`, and PEM blocks.
pub fn redact_sensitive_text(input: &str) -> String {
    let pem_cleaned = redact_pem_blocks(input);
    let input = pem_cleaned.as_ref();
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut open_quote: Option<(u8, usize)> = None;
    let mut trailing_backslashes = 0usize;

    while i < len {
        // Consume JSON-escaped \n / \r / \t as a single delimiter unit so the trailing letter
        // is not misread as the start of an identifier key.
        if bytes[i] == b'\\'
            && trailing_backslashes.is_multiple_of(2)
            && i + 1 < len
            && matches!(bytes[i + 1], b'n' | b'r' | b't')
        {
            out.push_str(&input[i..i + 2]);
            open_quote = None;
            trailing_backslashes = 0;
            i += 2;
            continue;
        }

        if let Some(next_i) = try_redact_aisw_token(input, bytes, i, &mut out)
            .or_else(|| try_redact_standalone_auth(input, bytes, i, &mut out))
            .or_else(|| try_redact_uri_credentials(input, bytes, i, &mut out))
            .or_else(|| try_redact_key_value(input, bytes, i, open_quote, &mut out))
        {
            i = next_i;
            open_quote = None;
            trailing_backslashes = 0;
            continue;
        }

        let ch = input[i..].chars().next().unwrap();
        if ch == '\\' {
            trailing_backslashes += 1;
            open_quote = None;
        } else if matches!(ch, '"' | '\'' | '`') {
            let depth = if trailing_backslashes.is_multiple_of(2) {
                0
            } else if trailing_backslashes % 4 == 3 {
                3
            } else {
                1
            };
            trailing_backslashes = 0;
            open_quote = Some((ch as u8, depth));
        } else {
            trailing_backslashes = 0;
            if !(ch.is_ascii() && (is_ident_byte(ch as u8) || matches!(ch, '-' | '.' | '/' | ':'))) {
                open_quote = None;
            }
        }
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use uuid::Uuid;

    fn temp_store(tag: &str) -> (PathBuf, Store) {
        let dir = std::env::temp_dir().join(format!("aisw-vault-{tag}-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        (dir, store)
    }

    #[test]
    fn dpapi_roundtrip_secret_and_binary_record_and_rejects_tamper() {
        let secret = format!("aisw_{}", "a1b2c3d4".repeat(8));
        let cipher = dpapi_encrypt(secret.as_bytes()).unwrap();
        assert_ne!(cipher, secret.as_bytes());
        let plain = dpapi_decrypt(&cipher).unwrap();
        assert_eq!(plain, secret.as_bytes());

        let binary_record = WinCredentialRecord {
            cred_type: CRED_TYPE_GENERIC,
            target_name: ANTIGRAVITY_CRED_TARGET.to_string(),
            user_name: Some("alice@example.com".to_string()),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            credential_blob: vec![0x00, 0xFF, 0x10, 0x80, 0xAB, 0xCD, 0xEF],
        };
        let encoded = serde_json::to_vec(&binary_record).unwrap();
        let rec_cipher = dpapi_encrypt(&encoded).unwrap();
        let rec_plain = dpapi_decrypt(&rec_cipher).unwrap();
        let decoded: WinCredentialRecord = serde_json::from_slice(&rec_plain).unwrap();
        assert_eq!(decoded, binary_record);

        let mut tampered = cipher.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        let err = dpapi_decrypt(&tampered).unwrap_err();
        assert_eq!(err.code, ErrorCode::ErrCredentialStore);
    }

    #[test]
    fn proxy_key_lifecycle_init_read_rotate_and_rollback() {
        let (dir, store) = temp_store("proxy-key");
        let missing_err = read_proxy_key(&store).unwrap_err();
        assert_eq!(missing_err.code, ErrorCode::ErrNotFound);

        let init = load_or_init_proxy_key(&store).unwrap();
        assert!(init.secret.starts_with("aisw_"));
        assert_eq!(init.secret.len(), 37);
        assert_eq!(init.key_prefix, "aisw_");
        assert_eq!(init.key_last4, &init.secret[init.secret.len() - 4..]);

        let again = load_or_init_proxy_key(&store).unwrap();
        assert_eq!(again.secret, init.secret);
        assert_eq!(read_proxy_key(&store).unwrap(), init.secret);

        let rotated = rotate_proxy_key(&store).unwrap();
        assert_ne!(rotated.secret, init.secret);
        assert!(rotated.previous_cipher_bytes.is_some());
        assert_eq!(read_proxy_key(&store).unwrap(), rotated.secret);

        restore_proxy_key_bytes(&store, rotated.previous_cipher_bytes.as_deref()).unwrap();
        assert_eq!(read_proxy_key(&store).unwrap(), init.secret);

        // Corrupt proxy-key.dpapi must still allow rotate_proxy_key to recover.
        fs::write(store.proxy_key_path(), b"corrupt-bytes").unwrap();
        assert_eq!(
            load_or_init_proxy_key(&store).unwrap_err().code,
            ErrorCode::ErrCredentialStore
        );
        let recovered = rotate_proxy_key(&store).unwrap();
        assert_eq!(read_proxy_key(&store).unwrap(), recovered.secret);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn agy_cred_dpapi_and_win32_credential_manager_roundtrip() {
        let (dir, store) = temp_store("agy-cred");
        let rec = WinCredentialRecord {
            cred_type: CRED_TYPE_GENERIC,
            target_name: ANTIGRAVITY_CRED_TARGET.to_string(),
            user_name: Some("dev@example.com".to_string()),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            credential_blob: vec![1, 2, 3, 4, 5],
        };
        save_agy_cred_dpapi(&store, "agy_deadbeef", &rec).unwrap();
        let loaded = load_agy_cred_dpapi(&store, "agy_deadbeef").unwrap();
        assert_eq!(loaded, rec);

        // Path traversal in account_id must be rejected.
        let bad = save_agy_cred_dpapi(&store, "../evil", &rec).unwrap_err();
        assert_eq!(bad.code, ErrorCode::ErrValidation);

        // Win32 Credential Manager roundtrip on isolated test target.
        let test_target = format!("aisw-test:cred-{}", Uuid::new_v4());
        assert!(cred_read_target(&test_target).unwrap().is_none());
        let win_rec = WinCredentialRecord {
            cred_type: CRED_TYPE_GENERIC,
            target_name: test_target.clone(),
            user_name: Some("tester@example.com".to_string()),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            credential_blob: b"secret-token-bytes".to_vec(),
        };
        cred_write_target(&test_target, &win_rec).unwrap();
        let read_back = cred_read_target(&test_target).unwrap().unwrap();
        assert_eq!(read_back, win_rec);
        cred_delete_target(&test_target).unwrap();
        assert!(cred_read_target(&test_target).unwrap().is_none());
        // Deleting missing target is idempotent.
        cred_delete_target(&test_target).unwrap();

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn debug_redaction_and_secret_validation_and_cred_target_enforcement() {
        let loaded = ProxyKeyLoaded {
            secret: "aisw_VerySecretTokenValue1234567890".into(),
            key_prefix: "aisw_".into(),
            key_last4: "7890".into(),
        };
        let loaded_dbg = format!("{loaded:?}");
        assert!(loaded_dbg.contains("[REDACTED]"));
        assert!(!loaded_dbg.contains("VerySecretTokenValue"));

        let rotated = RotatedProxyKey {
            secret: "aisw_RotatedSecretTokenValue987654".into(),
            key_prefix: "aisw_".into(),
            key_last4: "7654".into(),
            previous_cipher_bytes: Some(vec![1, 2, 3, 4]),
        };
        let rotated_dbg = format!("{rotated:?}");
        assert!(rotated_dbg.contains("[REDACTED]"));
        assert!(!rotated_dbg.contains("RotatedSecretTokenValue"));

        let cred_rec = WinCredentialRecord {
            cred_type: CRED_TYPE_GENERIC,
            target_name: "aisw-test:debug".into(),
            user_name: Some("dev@example.com".into()),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            credential_blob: b"super-sensitive-oauth-blob".to_vec(),
        };
        let cred_dbg = format!("{cred_rec:?}");
        assert!(cred_dbg.contains("[REDACTED]"));
        assert!(!cred_dbg.contains("115, 117, 112")); // 's','u','p' bytes

        // Forged target_name / cred_type inside record must be ignored by cred_write_target.
        let real_target = format!("aisw-test:enforced-{}", Uuid::new_v4());
        let forged_target = format!("aisw-test:forged-{}", Uuid::new_v4());
        struct CredCleanup(String);
        impl Drop for CredCleanup {
            fn drop(&mut self) {
                let _ = cred_delete_target(&self.0);
            }
        }
        let _clean_real = CredCleanup(real_target.clone());
        let _clean_forged = CredCleanup(forged_target.clone());

        let forged_rec = WinCredentialRecord {
            cred_type: 999,
            target_name: forged_target.clone(),
            user_name: Some("forged@example.com".into()),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            credential_blob: b"opaque-payload".to_vec(),
        };
        cred_write_target(&real_target, &forged_rec).unwrap();
        assert!(cred_read_target(&forged_target).unwrap().is_none());
        let stored = cred_read_target(&real_target).unwrap().unwrap();
        assert_eq!(stored.target_name, real_target);
        assert_eq!(stored.cred_type, CRED_TYPE_GENERIC);
        assert_eq!(stored.credential_blob, b"opaque-payload");

        // Whitespace or control characters inside decrypted proxy secret must be rejected.
        let (dir, store) = temp_store("bad-secret-ws");
        for bad_secret in ["aisw_abcd efgh1234", "aisw_abcd\nefgh1234", "aisw_abcd\x1b[31m"] {
            let cipher = dpapi_encrypt(bad_secret.as_bytes()).unwrap();
            atomic_write_bytes(&store.proxy_key_path(), &cipher).unwrap();
            let err = read_proxy_key(&store).unwrap_err();
            assert_eq!(err.code, ErrorCode::ErrCredentialStore);
        }

        // rotate_proxy_key must propagate non-NotFound fs::read errors rather than swallowing them.
        let _ = fs::remove_file(store.proxy_key_path());
        fs::create_dir_all(store.proxy_key_path()).unwrap();
        let rot_err = rotate_proxy_key(&store).unwrap_err();
        assert_eq!(rot_err.code, ErrorCode::ErrCredentialStore);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn into_secret_and_drop_zeroize_and_redact_sensitive_text_covers_all_patterns() {
        let loaded = ProxyKeyLoaded {
            secret: "aisw_SecretValue1234567890".into(),
            key_prefix: "aisw_".into(),
            key_last4: "7890".into(),
        };
        assert_eq!(loaded.into_secret(), "aisw_SecretValue1234567890");

        let rotated = RotatedProxyKey {
            secret: "aisw_Rotated1234567890".into(),
            key_prefix: "aisw_".into(),
            key_last4: "7890".into(),
            previous_cipher_bytes: Some(vec![1, 2, 3, 4]),
        };
        assert_eq!(rotated.into_secret(), "aisw_Rotated1234567890");

        let cred = WinCredentialRecord {
            cred_type: CRED_TYPE_GENERIC,
            target_name: ANTIGRAVITY_CRED_TARGET.into(),
            user_name: Some("dev@example.com".into()),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            credential_blob: b"opaque-secret-blob".to_vec(),
        };
        assert_eq!(cred.into_secret(), b"opaque-secret-blob".to_vec());

        // Redaction checks
        let text = concat!(
            "Failed with aisw_AbCdEf123456 and bearer eyJhbGciOi.payload.sig; ",
            "key=\"quotedSecret1\" key='quotedSecret2' ",
            "{\"access_token\":\"tok_123\",\"refresh_token\":\"ref_456\"} ",
            "https://:dsnpass@proxy.local:8080/v1 redis://user:pass99@db.local:6379 ",
            "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQE\n-----END PRIVATE KEY-----\n",
            "benign key=model Vietnamese: Lỗi kết nối"
        );
        let redacted = redact_sensitive_text(text);
        assert!(!redacted.contains("AbCdEf123456"));
        assert!(!redacted.contains("eyJhbGciOi"));
        assert!(!redacted.contains("quotedSecret1"));
        assert!(!redacted.contains("quotedSecret2"));
        assert!(!redacted.contains("tok_123"));
        assert!(!redacted.contains("ref_456"));
        assert!(!redacted.contains("dsnpass"));
        assert!(!redacted.contains("pass99"));
        assert!(!redacted.contains("MIIEvQIBADANBgkqhkiG9w0BAQE"));
        assert!(redacted.contains("aisw_[REDACTED]"));
        assert!(redacted.contains("Bearer [REDACTED]"));
        assert!(redacted.contains("key=\"[REDACTED]\""));
        assert!(redacted.contains("key='[REDACTED]'"));
        assert!(redacted.contains("https://:[REDACTED]@proxy.local:8080/v1"));
        assert!(redacted.contains("redis://user:[REDACTED]@db.local:6379"));
        assert!(redacted.contains("[REDACTED_PEM]"));
        assert!(redacted.contains("benign key=model Vietnamese: Lỗi kết nối"));

        // Authorization headers with schemes & dashed/camelCase JSON keys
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
    fn proxy_key_lock_serializes_concurrent_init_and_rotate() {
        let (dir, store) = temp_store("proxy-lock-concurrent");
        let handles: Vec<_> = (0..4)
            .map(|i| {
                let st = store.clone();
                std::thread::spawn(move || {
                    if i % 2 == 0 {
                        let _ = load_or_init_proxy_key(&st).unwrap();
                    } else {
                        let _ = rotate_proxy_key(&st).unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let final_key = read_proxy_key(&store).unwrap();
        assert!(final_key.starts_with("aisw_"));
        let _ = fs::remove_dir_all(&dir);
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
            ("Bearer -----BEGIN PRIVATE KEY-----\nMIIEsecret\n-----END PRIVATE KEY-----", "Bearer [REDACTED]", &["MIIEsecret"][..]),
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
        ];
        for safe in safe_cases {
            assert_eq!(
                redact_sensitive_text(safe),
                safe,
                "false positive redaction on `{safe}`"
            );
        }

        // Crafted multi-:// input must remain O(n) and still redact valid URI credentials.
        let multi_scheme = format!("{}https://:dsnpass@host/v1", "a://".repeat(5_000));
        let start = std::time::Instant::now();
        let multi_redacted = redact_sensitive_text(&multi_scheme);
        assert!(start.elapsed() < std::time::Duration::from_millis(500));
        assert!(!multi_redacted.contains("dsnpass"));
        assert!(multi_redacted.ends_with("https://:[REDACTED]@host/v1"));

        // Crafted single-line repeated PEM blocks must also stay O(n).
        let multi_pem = "-----BEGIN A----------END A-----".repeat(5_000);
        let start = std::time::Instant::now();
        let pem_redacted = redact_sensitive_text(&multi_pem);
        assert!(start.elapsed() < std::time::Duration::from_millis(500));
        assert_eq!(pem_redacted, "[REDACTED_PEM]".repeat(5_000));
    }

    #[test]
    fn redact_sensitive_text_covers_camelcase_passwd_basic_and_lowercase_pem() {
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
            (r#"basic "dXNlcjpwYXNz""#, r#"Basic "[REDACTED]""#, &["dXNlcjpwYXNz"][..]),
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
                r#"{"error":"{\"msg\":\"rejected Basic dXNlcjpwYXNz\"}"}"#,
                r#"{"error":"{\"msg\":\"rejected Basic [REDACTED]\"}"}"#,
                &["dXNlcjpwYXNz"][..],
            ),
            // Backslash parity, double-escaped nested JSON, escaped tabs, hierarchical keys, and standalone access keys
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
                r#"{"error":"Bearer [REDACTED]"}"#,
                &["tok1", "sk-2"][..],
            ),
            (
                r#"{"error":"Bearer\tsk-secret-123"}"#,
                r#"{"error":"Bearer [REDACTED]"}"#,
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
                r#"{"error": "Bearer ", "access_token": "eyJ.abc.123"}"#,
                r#"{"error": "Bearer ", "access_token": "[REDACTED]"}"#,
                &["eyJ.abc.123"][..],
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
        ];
        for (input, expected, forbidden) in secret_cases {
            let out = redact_sensitive_text(input);
            assert_eq!(out, expected, "mismatch for input `{input}`");
            for secret in forbidden {
                assert!(!out.contains(secret), "leaked `{secret}` in `{out}`");
            }
        }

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
        ];
        for safe in safe_cases {
            assert_eq!(
                redact_sensitive_text(safe),
                safe,
                "false positive redaction on `{safe}`"
            );
        }
    }
}
