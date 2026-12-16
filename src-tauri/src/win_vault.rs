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

/// Linear-time `O(n)` secret redaction covering `aisw_...`, `Bearer ...`,
/// quoted `key="..."` / `key='...'` (and common token/secret keys), `scheme://:secret@host`,
/// and multiline PEM blocks.
pub fn redact_sensitive_text(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        // 1. PEM blocks: -----BEGIN ...----- ... -----END ...-----
        if input[i..].starts_with("-----BEGIN ") {
            if let Some(end_rel) = input[i + 11..].find("-----END ") {
                let after_end = i + 11 + end_rel + 9;
                let line_end = input[after_end..]
                    .find('\n')
                    .map(|n| after_end + n + 1)
                    .unwrap_or(len);
                out.push_str("[REDACTED_PEM]");
                i = line_end;
                continue;
            } else {
                out.push_str("[REDACTED_PEM]");
                break;
            }
        }

        // 2. Proxy secret keys: aisw_<alnum/_/-+>
        if input[i..].starts_with("aisw_") && (i == 0 || !is_ident_byte(bytes[i - 1])) {
            let mut end = i + 5;
            while end < len && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'-')) {
                end += 1;
            }
            if end > i + 5 {
                out.push_str("aisw_[REDACTED]");
                i = end;
                continue;
            }
        }

        // 3. Bearer tokens: case-insensitive "Bearer <token>"
        if i + 7 <= len
            && bytes[i..i + 6].eq_ignore_ascii_case(b"bearer")
            && matches!(bytes[i + 6], b' ' | b'\t')
            && (i == 0 || (!is_ident_byte(bytes[i - 1]) && bytes[i - 1] != b'-'))
        {
            let mut tok_start = i + 7;
            while tok_start < len && matches!(bytes[tok_start], b' ' | b'\t') {
                tok_start += 1;
            }
            let mut tok_end = tok_start;
            while tok_end < len
                && !bytes[tok_end].is_ascii_whitespace()
                && !matches!(bytes[tok_end], b'"' | b'\'' | b',' | b';')
            {
                tok_end += 1;
            }
            if tok_end > tok_start {
                out.push_str("Bearer [REDACTED]");
                i = tok_end;
                continue;
            }
        }

        // 4. URI credentials: scheme://[user]:secret@host
        if input[i..].starts_with("://") {
            let mut scheme_start = i;
            while scheme_start > 0 && is_scheme_char(bytes[scheme_start - 1]) {
                scheme_start -= 1;
            }
            if scheme_start < i && bytes[scheme_start].is_ascii_alphabetic() {
                let auth_start = i + 3;
                let mut auth_end = auth_start;
                while auth_end < len
                    && !matches!(
                        bytes[auth_end],
                        b'/' | b'?' | b'#' | b'"' | b'\'' | b' ' | b'\t' | b'\r' | b'\n'
                    )
                {
                    auth_end += 1;
                }
                if let Some(at_rel) = bytes[auth_start..auth_end].iter().rposition(|&b| b == b'@') {
                    let userinfo = &input[auth_start..auth_start + at_rel];
                    if let Some(colon_rel) = userinfo.find(':') {
                        out.push_str("://");
                        out.push_str(&userinfo[..=colon_rel]);
                        out.push_str("[REDACTED]@");
                        i = auth_start + at_rel + 1;
                        continue;
                    }
                }
            }
        }

        // 5. Quoted key="..." / key='...' and sensitive key-value pairs
        if i == 0 || is_key_boundary(bytes[i - 1]) {
            const SENSITIVE_KEYS: &[&str] = &[
                "refresh_token",
                "client_secret",
                "authorization",
                "access_token",
                "refreshToken",
                "accessToken",
                "x-api-key",
                "id_token",
                "password",
                "idToken",
                "api_key",
                "api-key",
                "apikey",
                "apiKey",
                "secret",
                "token",
                "key",
            ];
            let matched_key = SENSITIVE_KEYS
                .iter()
                .filter(|&&k| {
                    let kl = k.len();
                    i + kl <= len
                        && bytes[i..i + kl].eq_ignore_ascii_case(k.as_bytes())
                        && (i + kl == len || is_key_boundary(bytes[i + kl]))
                })
                .max_by_key(|k| k.len());
            if let Some(&key_name) = matched_key {
                let mut pos = i + key_name.len();
                // Allow optional closing quote on JSON keys like `"api_key": "..."`
                let had_open_quote = i > 0 && matches!(bytes[i - 1], b'"' | b'\'');
                if had_open_quote && pos < len && bytes[pos] == bytes[i - 1] {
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
                    if pos < len && matches!(bytes[pos], b'"' | b'\'') {
                        let q = bytes[pos];
                        let val_start = pos + 1;
                        let mut val_end = val_start;
                        let mut escaped = false;
                        while val_end < len && !matches!(bytes[val_end], b'\r' | b'\n') {
                            if escaped {
                                escaped = false;
                            } else if bytes[val_end] == b'\\' {
                                escaped = true;
                            } else if bytes[val_end] == q {
                                break;
                            }
                            val_end += 1;
                        }
                        out.push_str(&input[i..val_start]);
                        out.push_str("[REDACTED]");
                        if val_end < len && bytes[val_end] == q {
                            out.push(q as char);
                            i = val_end + 1;
                        } else {
                            i = val_end;
                        }
                        continue;
                    } else if key_name != "key" && pos < len {
                        let mut val_end = pos;
                        while val_end < len
                            && !bytes[val_end].is_ascii_whitespace()
                            && !matches!(bytes[val_end], b'&' | b',' | b';' | b'"' | b'\'' | b')')
                        {
                            val_end += 1;
                        }
                        if val_end > pos {
                            let first_tok = &input[pos..val_end];
                            if key_name == "authorization"
                                && (first_tok.eq_ignore_ascii_case("bearer")
                                    || first_tok.eq_ignore_ascii_case("basic")
                                    || first_tok.eq_ignore_ascii_case("token"))
                            {
                                let mut ws = val_end;
                                while ws < len && matches!(bytes[ws], b' ' | b'\t') {
                                    ws += 1;
                                }
                                if ws > val_end && ws < len {
                                    if matches!(bytes[ws], b'"' | b'\'') {
                                        let q = bytes[ws];
                                        let mut tok2_end = ws + 1;
                                        let mut escaped = false;
                                        while tok2_end < len
                                            && !matches!(bytes[tok2_end], b'\r' | b'\n')
                                        {
                                            if escaped {
                                                escaped = false;
                                            } else if bytes[tok2_end] == b'\\' {
                                                escaped = true;
                                            } else if bytes[tok2_end] == q {
                                                tok2_end += 1;
                                                break;
                                            }
                                            tok2_end += 1;
                                        }
                                        val_end = tok2_end;
                                    } else {
                                        let mut tok2_end = ws;
                                        while tok2_end < len
                                            && !bytes[tok2_end].is_ascii_whitespace()
                                            && !matches!(
                                                bytes[tok2_end],
                                                b'&' | b',' | b';' | b'"' | b'\'' | b')'
                                            )
                                        {
                                            tok2_end += 1;
                                        }
                                        if tok2_end > ws {
                                            val_end = tok2_end;
                                        }
                                    }
                                }
                            }
                            out.push_str(&input[i..pos]);
                            out.push_str("[REDACTED]");
                            i = val_end;
                            continue;
                        }
                    }
                }
            }
        }

        let ch = input[i..].chars().next().unwrap();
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
}
