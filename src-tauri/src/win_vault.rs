use crate::models::{
    format_msg40, is_valid_strict_proxy_secret, normalize_rfc3339_utc, validate_proxy_key_id,
    ErrorCode, ErrorPayload, ProxyApiKeyMeta, DEFAULT_KEY_PREFIX, MAX_PROXY_EXTRA_KEYS,
    MSG17_CREDENTIAL_STORE, MSG20_NOT_FOUND, MSG34_MAX_PROXY_EXTRA_KEYS,
};
use crate::store::{
    atomic_write_bytes, atomic_write_private_bytes, normalize_stored_state, read_file_bytes_retry,
    Store, StoredState,
};
use chrono::Utc;
use rand::distributions::{Alphanumeric, DistString};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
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

#[cfg(test)]
#[derive(Clone, PartialEq, Eq)]
pub struct RotatedProxyKey {
    pub secret: String,
    pub key_prefix: String,
    pub key_last4: String,
    pub previous_cipher_bytes: Option<Vec<u8>>,
}

#[cfg(test)]
impl RotatedProxyKey {
    pub fn into_secret(mut self) -> String {
        std::mem::take(&mut self.secret)
    }
}

#[cfg(test)]
impl Drop for RotatedProxyKey {
    fn drop(&mut self) {
        zeroize_string(&mut self.secret);
        if let Some(ref mut prev) = self.previous_cipher_bytes {
            zeroize_vec(prev);
        }
    }
}

#[cfg(test)]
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

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExtraKeyStoreFile {
    pub version: u32,
    pub secrets: HashMap<String, String>,
}

impl Drop for ExtraKeyStoreFile {
    fn drop(&mut self) {
        for secret in self.secrets.values_mut() {
            zeroize_string(secret);
        }
        self.secrets.clear();
    }
}

impl fmt::Debug for ExtraKeyStoreFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtraKeyStoreFile")
            .field("version", &self.version)
            .field("secret_count", &self.secrets.len())
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

pub struct BootKeysSyncOutcome {
    pub state_outcome: crate::store::StateLoadOutcome,
    pub proxy_key_ok: bool,
    pub proxy_key_warning: bool,
    pub extra_key_warning: bool,
}

pub struct StartProxyKeysOutcome {
    pub primary_secret: String,
    pub primary_hash: [u8; 32],
    pub primary_key_prefix: String,
    pub primary_key_last4: String,
    pub extra_hashes: Vec<(String, [u8; 32])>,
    pub extra_key_warning: bool,
}

impl Drop for StartProxyKeysOutcome {
    fn drop(&mut self) {
        zeroize_string(&mut self.primary_secret);
        zeroize_bytes(&mut self.primary_hash);
    }
}

impl fmt::Debug for StartProxyKeysOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartProxyKeysOutcome")
            .field("primary_secret", &"[REDACTED]")
            .field("primary_key_prefix", &self.primary_key_prefix)
            .field("primary_key_last4", &"[REDACTED]")
            .field("extra_hash_count", &self.extra_hashes.len())
            .field("extra_key_warning", &self.extra_key_warning)
            .finish()
    }
}

pub struct RotatePrimaryKeyTxOutcome {
    pub secret: String,
    pub primary_hash: [u8; 32],
    pub snapshot_state: StoredState,
}

impl Drop for RotatePrimaryKeyTxOutcome {
    fn drop(&mut self) {
        zeroize_string(&mut self.secret);
        zeroize_bytes(&mut self.primary_hash);
    }
}

impl fmt::Debug for RotatePrimaryKeyTxOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotatePrimaryKeyTxOutcome")
            .field("secret", &"[REDACTED]")
            .field("key_last4", &"[REDACTED]")
            .finish()
    }
}

pub struct CreateExtraKeyTxOutcome {
    pub key: ProxyApiKeyMeta,
    pub secret: String,
    pub key_hash: [u8; 32],
    pub snapshot_state: StoredState,
    pub extra_key_warning: bool,
}

impl Drop for CreateExtraKeyTxOutcome {
    fn drop(&mut self) {
        zeroize_string(&mut self.secret);
        zeroize_bytes(&mut self.key_hash);
    }
}

impl fmt::Debug for CreateExtraKeyTxOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateExtraKeyTxOutcome")
            .field("key", &self.key)
            .field("secret", &"[REDACTED]")
            .field("extra_key_warning", &self.extra_key_warning)
            .finish()
    }
}

pub struct DeleteExtraKeyTxOutcome {
    pub snapshot_state: StoredState,
    pub extra_key_warning: bool,
}

#[derive(Debug)]
pub struct VaultTxFailure {
    pub error: ErrorPayload,
    pub double_fault: bool,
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

pub fn sha256_secret(secret: &str) -> [u8; 32] {
    Sha256::digest(secret.as_bytes()).into()
}

pub fn generate_strict_proxy_secret() -> String {
    let mut random_suffix = Alphanumeric.sample_string(&mut OsRng, 32);
    let secret = format!("{DEFAULT_KEY_PREFIX}{random_suffix}");
    zeroize_string(&mut random_suffix);
    secret
}

pub fn generate_proxy_key_id(existing_ids: &HashSet<String>) -> Result<String, ErrorPayload> {
    for _ in 0..4096 {
        let mut buf = [0u8; 4];
        OsRng.fill_bytes(&mut buf);
        let candidate = format!("pkey_{:08x}", u32::from_be_bytes(buf));
        if !existing_ids.contains(&candidate) {
            return Ok(candidate);
        }
    }
    Err(cred_err())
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

/// Strictly parses DPAPI-encrypted `proxy-keys.dpapi` payload into `ExtraKeyStoreFile`,
/// rejecting unknown fields, missing fields, `version != 1`, invalid `pkey_{8hex}` IDs,
/// or non-string secret values, and zeroes decrypted plaintext bytes unconditionally.
pub fn read_extra_keys_store_strict(cipher: &[u8]) -> Result<ExtraKeyStoreFile, ErrorPayload> {
    let mut plain = dpapi_decrypt(cipher)?;
    let parsed = (|| -> Result<ExtraKeyStoreFile, ErrorPayload> {
        let text = std::str::from_utf8(&plain).map_err(|_| cred_err())?;
        let store_file: ExtraKeyStoreFile = serde_json::from_str(text).map_err(|_| cred_err())?;
        if store_file.version != 1 {
            return Err(cred_err());
        }
        for id in store_file.secrets.keys() {
            if validate_proxy_key_id(id).is_err() {
                return Err(cred_err());
            }
        }
        Ok(store_file)
    })();
    zeroize_vec(&mut plain);
    parsed
}

fn encrypt_extra_keys_store(store_file: &ExtraKeyStoreFile) -> Result<Vec<u8>, ErrorPayload> {
    let mut plain = serde_json::to_vec(store_file).map_err(|_| cred_err())?;
    let encrypted = dpapi_encrypt(&plain);
    zeroize_vec(&mut plain);
    encrypted
}

fn restore_dpapi_file_bytes(path: &Path, previous_cipher: Option<&[u8]>) -> Result<(), ErrorPayload> {
    match previous_cipher {
        Some(bytes) => atomic_write_private_bytes(path, bytes).map_err(|_| cred_err()),
        None => match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(_) => Err(cred_err()),
        },
    }
}

fn compute_extra_keys_read_view(
    store: &Store,
    configured_keys: &[ProxyApiKeyMeta],
    include_hashes: bool,
) -> (Vec<(String, [u8; 32])>, bool) {
    let path = store.proxy_keys_path();
    let read_res = read_file_bytes_retry(&path);
    let cipher_opt = match read_res {
        Ok(opt) => opt,
        Err(_) => return (Vec::new(), true),
    };

    let Some(cipher) = cipher_opt else {
        let missing_configured = !configured_keys.is_empty();
        return (Vec::new(), missing_configured);
    };

    let Ok(extra_store) = read_extra_keys_store_strict(&cipher) else {
        return (Vec::new(), true);
    };

    let mut hashes = Vec::new();
    let mut has_warning = false;

    // Ignore orphan entries in proxy-keys.dpapi not present in configured_keys.
    for meta in configured_keys {
        match extra_store.secrets.get(&meta.id) {
            Some(secret) if is_valid_strict_proxy_secret(secret) => {
                if include_hashes && meta.enabled {
                    hashes.push((meta.id.clone(), sha256_secret(secret)));
                }
            }
            _ => {
                has_warning = true;
            }
        }
    }

    (hashes, has_warning)
}

#[cfg(test)]
pub fn load_or_init_proxy_key(store: &Store) -> Result<ProxyKeyLoaded, ErrorPayload> {
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    load_or_init_proxy_key_inner(store, true)
}

fn load_or_init_proxy_key_inner(
    store: &Store,
    allow_create_if_missing: bool,
) -> Result<ProxyKeyLoaded, ErrorPayload> {
    let path = store.proxy_key_path();
    let secret = match read_file_bytes_retry(&path).map_err(|_| cred_err())? {
        Some(cipher) => decrypt_proxy_secret_bytes(&cipher)?,
        None if allow_create_if_missing => {
            let mut secret = generate_strict_proxy_secret();
            let cipher = match dpapi_encrypt(secret.as_bytes()) {
                Ok(c) => c,
                Err(err) => {
                    zeroize_string(&mut secret);
                    return Err(err);
                }
            };
            if atomic_write_private_bytes(&path, &cipher).is_err() {
                zeroize_string(&mut secret);
                return Err(cred_err());
            }
            secret
        }
        None => return Err(cred_err()),
    };
    Ok(ProxyKeyLoaded {
        key_last4: extract_key_last4(&secret),
        key_prefix: DEFAULT_KEY_PREFIX.to_string(),
        secret,
    })
}

/// Loads/normalizes `state.json` and verifies Primary & Extra DPAPI key stores under
/// strict `PROXY_KEY_LOCK -> STATE_IO_LOCK` ordering without ever keeping plaintext extra keys in RAM.
pub fn sync_boot_state_and_keys_tx(
    store: &Store,
    allow_create_primary: bool,
) -> Result<BootKeysSyncOutcome, ErrorPayload> {
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut state_outcome = store.load_state_resilient().map_err(|_| cred_err())?;

    let primary_res = load_or_init_proxy_key_inner(store, allow_create_primary);
    let proxy_key_ok = primary_res.is_ok();
    let proxy_key_warning = !proxy_key_ok;

    if let Ok(mut loaded) = primary_res {
        let needs_meta_sync = state_outcome.state.proxy_config.key_prefix != loaded.key_prefix
            || state_outcome.state.proxy_config.key_last4 != loaded.key_last4;
        if needs_meta_sync {
            let prefix = loaded.key_prefix.clone();
            let last4 = loaded.key_last4.clone();
            let _ = store.update_state(|st| {
                st.proxy_config.key_prefix = prefix.clone();
                st.proxy_config.key_last4 = last4.clone();
                Ok(())
            });
            state_outcome.state.proxy_config.key_prefix = loaded.key_prefix.clone();
            state_outcome.state.proxy_config.key_last4 = loaded.key_last4.clone();
        }
        zeroize_string(&mut loaded.secret);
    }

    let (_hashes, extra_key_warning) =
        compute_extra_keys_read_view(store, &state_outcome.state.proxy_config.extra_keys, false);

    Ok(BootKeysSyncOutcome {
        state_outcome,
        proxy_key_ok,
        proxy_key_warning,
        extra_key_warning,
    })
}

/// Reads Primary Key and valid enabled Extra Key SHA-256 hashes under `PROXY_KEY_LOCK`
/// for activating the HTTP proxy listener (`CMD-14`).
pub fn load_keys_for_start_locked(
    store: &Store,
    allow_init_primary: bool,
    configured_extra_keys: &[ProxyApiKeyMeta],
) -> Result<StartProxyKeysOutcome, ErrorPayload> {
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let loaded = load_or_init_proxy_key_inner(store, allow_init_primary)?;
    let primary_secret = loaded.into_secret();
    let primary_hash = sha256_secret(&primary_secret);
    let primary_key_last4 = extract_key_last4(&primary_secret);
    let _ = store.update_state_if_changed(|st| {
        let needs_sync = st.proxy_config.key_prefix != DEFAULT_KEY_PREFIX
            || st.proxy_config.key_last4 != primary_key_last4;
        if needs_sync {
            st.proxy_config.key_prefix = DEFAULT_KEY_PREFIX.to_string();
            st.proxy_config.key_last4 = primary_key_last4.clone();
        }
        Ok((needs_sync, ()))
    });
    let (extra_hashes, extra_key_warning) =
        compute_extra_keys_read_view(store, configured_extra_keys, true);

    Ok(StartProxyKeysOutcome {
        primary_secret,
        primary_hash,
        primary_key_prefix: DEFAULT_KEY_PREFIX.to_string(),
        primary_key_last4,
        extra_hashes,
        extra_key_warning,
    })
}

/// Recomputes `MSG35` `extra_key_warning` under `PROXY_KEY_LOCK` without retaining any secrets.
pub fn recompute_extra_key_warning_locked(
    store: &Store,
    configured_extra_keys: &[ProxyApiKeyMeta],
) -> bool {
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    compute_extra_keys_read_view(store, configured_extra_keys, false).1
}

pub fn read_proxy_key(store: &Store) -> Result<String, ErrorPayload> {
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = store.proxy_key_path();
    match read_file_bytes_retry(&path).map_err(|_| cred_err())? {
        Some(cipher) => decrypt_proxy_secret_bytes(&cipher),
        None => Err(ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND)),
    }
}

#[cfg(test)]
pub fn rotate_proxy_key(store: &Store) -> Result<RotatedProxyKey, ErrorPayload> {
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = store.proxy_key_path();
    let previous_cipher_bytes = read_file_bytes_retry(&path).map_err(|_| cred_err())?;

    let mut secret = generate_strict_proxy_secret();
    let cipher = match dpapi_encrypt(secret.as_bytes()) {
        Ok(c) => c,
        Err(err) => {
            zeroize_string(&mut secret);
            return Err(err);
        }
    };
    if atomic_write_private_bytes(&path, &cipher).is_err() {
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

#[cfg(test)]
pub fn restore_proxy_key_bytes(
    store: &Store,
    previous_cipher_bytes: Option<&[u8]>,
) -> Result<(), ErrorPayload> {
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    restore_dpapi_file_bytes(&store.proxy_key_path(), previous_cipher_bytes)
}

/// Atomically rotates the Primary Key (`proxy-key.dpapi`) and updates `state.json`
/// under `PROXY_KEY_LOCK -> STATE_IO_LOCK` (`3 -> 4`), rolling back raw DPAPI bytes
/// cleanly on `state.json` write error (`MSG40`), or signaling double-fault (`MSG17`).
pub fn rotate_primary_key_tx(store: &Store) -> Result<RotatePrimaryKeyTxOutcome, VaultTxFailure> {
    rotate_primary_key_tx_with(store, &|st_store, prefix, last4| {
        st_store
            .update_state(|st| {
                st.proxy_config.key_prefix = prefix.to_string();
                st.proxy_config.key_last4 = last4.to_string();
                normalize_stored_state(st);
                Ok(st.clone())
            })
            .map_err(|e| format!("{e:#}"))
    })
}

fn rotate_primary_key_tx_with<F>(
    store: &Store,
    update_state_fn: &F,
) -> Result<RotatePrimaryKeyTxOutcome, VaultTxFailure>
where
    F: Fn(&Store, &str, &str) -> Result<StoredState, String>,
{
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = store.proxy_key_path();
    let previous_cipher = read_file_bytes_retry(&path).map_err(|_| VaultTxFailure {
        error: cred_err(),
        double_fault: false,
    })?;

    let mut secret = generate_strict_proxy_secret();
    let new_last4 = extract_key_last4(&secret);
    let cipher = match dpapi_encrypt(secret.as_bytes()) {
        Ok(c) => c,
        Err(err) => {
            zeroize_string(&mut secret);
            return Err(VaultTxFailure {
                error: err,
                double_fault: false,
            });
        }
    };
    if atomic_write_private_bytes(&path, &cipher).is_err() {
        zeroize_string(&mut secret);
        return Err(VaultTxFailure {
            error: cred_err(),
            double_fault: false,
        });
    }

    match update_state_fn(store, DEFAULT_KEY_PREFIX, &new_last4) {
        Ok(snapshot_state) => {
            let primary_hash = sha256_secret(&secret);
            Ok(RotatePrimaryKeyTxOutcome {
                secret,
                primary_hash,
                snapshot_state,
            })
        }
        Err(detail) => {
            zeroize_string(&mut secret);
            if restore_dpapi_file_bytes(&path, previous_cipher.as_deref()).is_ok() {
                Err(VaultTxFailure {
                    error: ErrorPayload::new(ErrorCode::ErrUpstream, format_msg40(&detail)),
                    double_fault: false,
                })
            } else {
                Err(VaultTxFailure {
                    error: cred_err(),
                    double_fault: true,
                })
            }
        }
    }
}

enum CreateStateErr {
    HitCap,
    Io(String),
}

#[derive(Debug)]
struct HitCapError;

impl fmt::Display for HitCapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Proxy extra key limit reached")
    }
}

impl std::error::Error for HitCapError {}

/// Creates a new Secondary API Key (`CMD-37`) under `PROXY_KEY_LOCK -> STATE_IO_LOCK`,
/// refusing to overwrite corrupt `proxy-keys.dpapi` and cleanly rolling back or reporting
/// double-fault (`MSG17`) when `state.json` fails.
pub fn create_extra_key_tx(
    store: &Store,
    clean_name: &str,
) -> Result<CreateExtraKeyTxOutcome, VaultTxFailure> {
    create_extra_key_tx_with(store, clean_name, &|st_store, meta| {
        st_store
            .update_state(|st| {
                if st.proxy_config.extra_keys.len() >= MAX_PROXY_EXTRA_KEYS {
                    return Err(HitCapError.into());
                }
                st.proxy_config.extra_keys.push(meta.clone());
                normalize_stored_state(st);
                Ok(st.clone())
            })
            .map_err(|e| {
                if e.downcast_ref::<HitCapError>().is_some() {
                    CreateStateErr::HitCap
                } else {
                    CreateStateErr::Io(format!("{e:#}"))
                }
            })
    })
}

fn create_extra_key_tx_with<F>(
    store: &Store,
    clean_name: &str,
    append_state_fn: &F,
) -> Result<CreateExtraKeyTxOutcome, VaultTxFailure>
where
    F: Fn(&Store, &ProxyApiKeyMeta) -> Result<StoredState, CreateStateErr>,
{
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let state_ids: HashSet<String> = store
        .inspect_state(|st| {
            if st.proxy_config.extra_keys.len() >= MAX_PROXY_EXTRA_KEYS {
                return Err(VaultTxFailure {
                    error: ErrorPayload::new(ErrorCode::ErrConflict, MSG34_MAX_PROXY_EXTRA_KEYS),
                    double_fault: false,
                });
            }
            Ok(st
                .proxy_config
                .extra_keys
                .iter()
                .map(|k| k.id.clone())
                .collect())
        })
        .map_err(|e| VaultTxFailure {
            error: ErrorPayload::new(ErrorCode::ErrUpstream, format_msg40(&format!("{e:#}"))),
            double_fault: false,
        })??;

    let keys_path = store.proxy_keys_path();
    let previous_cipher = read_file_bytes_retry(&keys_path).map_err(|_| VaultTxFailure {
        error: cred_err(),
        double_fault: false,
    })?;

    let mut extra_store = match previous_cipher.as_deref() {
        Some(cipher) => {
            let parsed = read_extra_keys_store_strict(cipher).map_err(|err| VaultTxFailure {
                error: err,
                double_fault: false,
            })?;
            // Reject overwrite if any existing secret violates strict ^aisw_[A-Za-z0-9]{32}$.
            if !parsed
                .secrets
                .values()
                .all(|sec| is_valid_strict_proxy_secret(sec))
            {
                return Err(VaultTxFailure {
                    error: cred_err(),
                    double_fault: false,
                });
            }
            parsed
        }
        None => ExtraKeyStoreFile {
            version: 1,
            secrets: HashMap::new(),
        },
    };

    let mut all_ids = state_ids;
    all_ids.extend(extra_store.secrets.keys().cloned());
    let key_id = generate_proxy_key_id(&all_ids).map_err(|err| VaultTxFailure {
        error: err,
        double_fault: false,
    })?;

    let mut secret = generate_strict_proxy_secret();
    let key_last4 = extract_key_last4(&secret);
    let created_at = normalize_rfc3339_utc(Some(&Utc::now().to_rfc3339())).unwrap_or_default();
    let meta = ProxyApiKeyMeta {
        id: key_id.clone(),
        name: clean_name.to_string(),
        key_prefix: DEFAULT_KEY_PREFIX.to_string(),
        key_last4,
        enabled: true,
        created_at,
        last_used_at: None,
    };

    extra_store.secrets.insert(key_id, secret.clone());
    let new_cipher = match encrypt_extra_keys_store(&extra_store) {
        Ok(c) => c,
        Err(err) => {
            zeroize_string(&mut secret);
            return Err(VaultTxFailure {
                error: err,
                double_fault: false,
            });
        }
    };
    if atomic_write_private_bytes(&keys_path, &new_cipher).is_err() {
        zeroize_string(&mut secret);
        return Err(VaultTxFailure {
            error: cred_err(),
            double_fault: false,
        });
    }

    match append_state_fn(store, &meta) {
        Ok(snapshot_state) => {
            let extra_key_warning = snapshot_state.proxy_config.extra_keys.iter().any(|k| {
                !extra_store
                    .secrets
                    .get(&k.id)
                    .is_some_and(|s| is_valid_strict_proxy_secret(s))
            });
            let key_hash = sha256_secret(&secret);
            Ok(CreateExtraKeyTxOutcome {
                key: meta,
                secret,
                key_hash,
                snapshot_state,
                extra_key_warning,
            })
        }
        Err(CreateStateErr::HitCap) => {
            zeroize_string(&mut secret);
            if restore_dpapi_file_bytes(&keys_path, previous_cipher.as_deref()).is_ok() {
                Err(VaultTxFailure {
                    error: ErrorPayload::new(ErrorCode::ErrConflict, MSG34_MAX_PROXY_EXTRA_KEYS),
                    double_fault: false,
                })
            } else {
                Err(VaultTxFailure {
                    error: cred_err(),
                    double_fault: true,
                })
            }
        }
        Err(CreateStateErr::Io(detail)) => {
            zeroize_string(&mut secret);
            if restore_dpapi_file_bytes(&keys_path, previous_cipher.as_deref()).is_ok() {
                Err(VaultTxFailure {
                    error: ErrorPayload::new(ErrorCode::ErrUpstream, format_msg40(&detail)),
                    double_fault: false,
                })
            } else {
                Err(VaultTxFailure {
                    error: cred_err(),
                    double_fault: true,
                })
            }
        }
    }
}

enum DeleteStateErr {
    NotFound,
    Io(String),
}

#[derive(Debug)]
struct NotFoundError;

impl fmt::Display for NotFoundError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Proxy extra key not found")
    }
}

impl std::error::Error for NotFoundError {}

/// Deletes a Secondary API Key (`CMD-41`) under `PROXY_KEY_LOCK -> STATE_IO_LOCK`,
/// refusing overwrite if `proxy-keys.dpapi` schema or other remaining secrets are invalid.
pub fn delete_extra_key_tx(
    store: &Store,
    key_id: &str,
) -> Result<DeleteExtraKeyTxOutcome, VaultTxFailure> {
    delete_extra_key_tx_with(store, key_id, &|st_store, target_id| {
        st_store
            .update_state(|st| {
                let before = st.proxy_config.extra_keys.len();
                st.proxy_config.extra_keys.retain(|k| k.id != target_id);
                if st.proxy_config.extra_keys.len() == before {
                    return Err(NotFoundError.into());
                }
                normalize_stored_state(st);
                Ok(st.clone())
            })
            .map_err(|e| {
                if e.downcast_ref::<NotFoundError>().is_some() {
                    DeleteStateErr::NotFound
                } else {
                    DeleteStateErr::Io(format!("{e:#}"))
                }
            })
    })
}

fn delete_extra_key_tx_with<F>(
    store: &Store,
    key_id: &str,
    remove_state_fn: &F,
) -> Result<DeleteExtraKeyTxOutcome, VaultTxFailure>
where
    F: Fn(&Store, &str) -> Result<StoredState, DeleteStateErr>,
{
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let exists_in_state = store
        .inspect_state(|st| st.proxy_config.extra_keys.iter().any(|k| k.id == key_id))
        .map_err(|e| VaultTxFailure {
            error: ErrorPayload::new(ErrorCode::ErrUpstream, format_msg40(&format!("{e:#}"))),
            double_fault: false,
        })?;
    if !exists_in_state {
        return Err(VaultTxFailure {
            error: ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND),
            double_fault: false,
        });
    }

    let keys_path = store.proxy_keys_path();
    let previous_cipher = read_file_bytes_retry(&keys_path).map_err(|_| VaultTxFailure {
        error: cred_err(),
        double_fault: false,
    })?;

    let mut dpapi_modified = false;
    let remaining_valid_ids: Option<HashSet<String>> = match previous_cipher.as_deref() {
        None => None,
        Some(cipher) => {
            let mut parsed = read_extra_keys_store_strict(cipher).map_err(|err| VaultTxFailure {
                error: err,
                double_fault: false,
            })?;
            // Every OTHER remaining entry must satisfy strict secret format before allowing write.
            let others_valid = parsed
                .secrets
                .iter()
                .filter(|(k, _)| k.as_str() != key_id)
                .all(|(_, v)| is_valid_strict_proxy_secret(v));
            if !others_valid {
                return Err(VaultTxFailure {
                    error: cred_err(),
                    double_fault: false,
                });
            }
            if let Some(mut removed_secret) = parsed.secrets.remove(key_id) {
                zeroize_string(&mut removed_secret);
                let new_cipher = encrypt_extra_keys_store(&parsed).map_err(|err| VaultTxFailure {
                    error: err,
                    double_fault: false,
                })?;
                atomic_write_private_bytes(&keys_path, &new_cipher).map_err(|_| {
                    VaultTxFailure {
                        error: cred_err(),
                        double_fault: false,
                    }
                })?;
                dpapi_modified = true;
            }
            Some(parsed.secrets.keys().cloned().collect())
        }
    };

    match remove_state_fn(store, key_id) {
        Ok(snapshot_state) => {
            let extra_key_warning = match remaining_valid_ids {
                None => !snapshot_state.proxy_config.extra_keys.is_empty(),
                Some(valid_ids) => snapshot_state
                    .proxy_config
                    .extra_keys
                    .iter()
                    .any(|k| !valid_ids.contains(&k.id)),
            };
            Ok(DeleteExtraKeyTxOutcome {
                snapshot_state,
                extra_key_warning,
            })
        }
        Err(DeleteStateErr::NotFound) => {
            if dpapi_modified
                && restore_dpapi_file_bytes(&keys_path, previous_cipher.as_deref()).is_err()
            {
                return Err(VaultTxFailure {
                    error: cred_err(),
                    double_fault: true,
                });
            }
            Err(VaultTxFailure {
                error: ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND),
                double_fault: false,
            })
        }
        Err(DeleteStateErr::Io(detail)) => {
            if dpapi_modified
                && restore_dpapi_file_bytes(&keys_path, previous_cipher.as_deref()).is_err()
            {
                return Err(VaultTxFailure {
                    error: cred_err(),
                    double_fault: true,
                });
            }
            Err(VaultTxFailure {
                error: ErrorPayload::new(ErrorCode::ErrUpstream, format_msg40(&detail)),
                double_fault: false,
            })
        }
    }
}

/// Reveals a Secondary API Key plaintext secret (`CMD-38`) under `PROXY_KEY_LOCK`,
/// enforcing both `state.json` presence and strict DPAPI store/secret format.
pub fn reveal_extra_key_locked(store: &Store, key_id: &str) -> Result<String, ErrorPayload> {
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let exists_in_state = store
        .inspect_state(|st| st.proxy_config.extra_keys.iter().any(|k| k.id == key_id))
        .map_err(|_| cred_err())?;
    if !exists_in_state {
        return Err(ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND));
    }

    let path = store.proxy_keys_path();
    let Some(cipher) = read_file_bytes_retry(&path).map_err(|_| cred_err())? else {
        return Err(ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND));
    };
    let mut extra_store = read_extra_keys_store_strict(&cipher)?;
    match extra_store.secrets.remove(key_id) {
        Some(mut secret) => {
            if is_valid_strict_proxy_secret(&secret) {
                Ok(secret)
            } else {
                zeroize_string(&mut secret);
                Err(cred_err())
            }
        }
        None => Err(ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND)),
    }
}

/// Validates and computes SHA-256 hash of a Secondary API Key (`CMD-39 enabled == true`)
/// under `PROXY_KEY_LOCK` and immediately zeroes decrypted plaintext secrets.
pub fn load_extra_key_hash_locked(
    store: &Store,
    key_id: &str,
) -> Result<[u8; 32], ErrorPayload> {
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = store.proxy_keys_path();
    let Some(cipher) = read_file_bytes_retry(&path).map_err(|_| cred_err())? else {
        return Err(ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND));
    };
    let extra_store = read_extra_keys_store_strict(&cipher)?;
    match extra_store.secrets.get(key_id) {
        Some(secret) => {
            if is_valid_strict_proxy_secret(secret) {
                Ok(sha256_secret(secret))
            } else {
                Err(cred_err())
            }
        }
        None => Err(ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND)),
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
    fn into_secret_and_drop_zeroize_clear_secrets() {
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
    fn extra_key_store_strict_parsing_create_reveal_delete_and_orphan_rules() {
        let (dir, store) = temp_store("extra-keys-crud");

        // Fresh install without proxy-keys.dpapi and empty extraKeys has no warning.
        let boot_fresh = sync_boot_state_and_keys_tx(&store, true).unwrap();
        assert!(boot_fresh.proxy_key_ok);
        assert!(!boot_fresh.proxy_key_warning);
        assert!(!boot_fresh.extra_key_warning);

        // Create -> Reveal -> LoadHash -> StartKeys -> Delete roundtrip.
        let created = create_extra_key_tx(&store, "MacBook Pro").unwrap();
        assert!(is_valid_strict_proxy_secret(&created.secret));
        assert_eq!(created.key.name, "MacBook Pro");
        assert!(created.key.enabled);
        assert!(!created.extra_key_warning);
        assert_eq!(created.key_hash, sha256_secret(&created.secret));

        let revealed = reveal_extra_key_locked(&store, &created.key.id).unwrap();
        assert_eq!(revealed, created.secret);
        let hash = load_extra_key_hash_locked(&store, &created.key.id).unwrap();
        assert_eq!(hash, created.key_hash);

        let started = load_keys_for_start_locked(
            &store,
            false,
            &created.snapshot_state.proxy_config.extra_keys,
        )
        .unwrap();
        assert!(!started.extra_key_warning);
        assert_eq!(started.extra_hashes.len(), 1);
        assert_eq!(started.extra_hashes[0].0, created.key.id);

        // Strict schema rejects unknown field, missing version/secrets, version != 1, bad id.
        for bad_json in [
            r#"{"version":1,"secrets":{},"unknown":1}"#,
            r#"{"secrets":{}}"#,
            r#"{"version":1}"#,
            r#"{"version":2,"secrets":{}}"#,
            r#"{"version":1,"secrets":{"not_pkey":"aisw_12345678901234567890123456789012"}}"#,
            r#"{"version":1,"secrets":{"pkey_0123abcd":123}}"#,
        ] {
            let cipher = dpapi_encrypt(bad_json.as_bytes()).unwrap();
            assert_eq!(
                read_extra_keys_store_strict(&cipher).unwrap_err().code,
                ErrorCode::ErrCredentialStore
            );
        }

        // Delete clean.
        let deleted = delete_extra_key_tx(&store, &created.key.id).unwrap();
        assert!(deleted.snapshot_state.proxy_config.extra_keys.is_empty());
        assert!(!deleted.extra_key_warning);
        assert_eq!(
            reveal_extra_key_locked(&store, &created.key.id)
                .unwrap_err()
                .code,
            ErrorCode::ErrNotFound
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extra_key_store_handles_corrupt_entries_orphans_cap_and_rollbacks() {
        let (dir, store) = temp_store("extra-keys-edge");
        let valid_secret = format!("aisw_{}", "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56");

        // Corrupt existing DPAPI store blocks CMD-37 overwrite.
        atomic_write_private_bytes(&store.proxy_keys_path(), b"corrupt-bytes").unwrap();
        let create_corrupt = create_extra_key_tx(&store, "Blocked").unwrap_err();
        assert_eq!(create_corrupt.error.code, ErrorCode::ErrCredentialStore);
        assert!(!create_corrupt.double_fault);
        assert_eq!(fs::read(store.proxy_keys_path()).unwrap(), b"corrupt-bytes");

        // Orphan entry with bad secret is ignored by read path (no MSG35), yet blocks CMD-37 write.
        let store_with_orphan = ExtraKeyStoreFile {
            version: 1,
            secrets: HashMap::from([("pkey_deadbeef".to_string(), "aisw_short".to_string())]),
        };
        let cipher_orphan = encrypt_extra_keys_store(&store_with_orphan).unwrap();
        atomic_write_private_bytes(&store.proxy_keys_path(), &cipher_orphan).unwrap();
        assert!(!recompute_extra_key_warning_locked(&store, &[]));
        let create_bad_existing = create_extra_key_tx(&store, "StillBlocked").unwrap_err();
        assert_eq!(create_bad_existing.error.code, ErrorCode::ErrCredentialStore);

        // Clean store: test CMD-41 deleting a bad target key when another remaining key is valid.
        let clean_id = "pkey_11112222".to_string();
        let bad_target_id = "pkey_33334444".to_string();
        store
            .update_state(|st| {
                st.proxy_config.extra_keys = vec![
                    ProxyApiKeyMeta {
                        id: clean_id.clone(),
                        name: "Clean".into(),
                        key_prefix: "aisw_".into(),
                        key_last4: "Op56".into(),
                        enabled: true,
                        created_at: "2026-12-18T00:00:00+00:00".into(),
                        last_used_at: None,
                    },
                    ProxyApiKeyMeta {
                        id: bad_target_id.clone(),
                        name: "CorruptSecret".into(),
                        key_prefix: "aisw_".into(),
                        key_last4: "1234".into(),
                        enabled: true,
                        created_at: "2026-12-18T00:00:00+00:00".into(),
                        last_used_at: None,
                    },
                ];
                Ok(())
            })
            .unwrap();
        let store_mixed = ExtraKeyStoreFile {
            version: 1,
            secrets: HashMap::from([
                (clean_id.clone(), valid_secret.clone()),
                (bad_target_id.clone(), "bad-format".to_string()),
            ]),
        };
        let cipher_mixed = encrypt_extra_keys_store(&store_mixed).unwrap();
        atomic_write_private_bytes(&store.proxy_keys_path(), &cipher_mixed).unwrap();

        // Boot read flags warning for bad_target_id, while CMD-41 allows deleting bad_target_id cleanly.
        let boot = sync_boot_state_and_keys_tx(&store, true).unwrap();
        assert!(boot.extra_key_warning);
        let del_bad = delete_extra_key_tx(&store, &bad_target_id).unwrap();
        assert!(!del_bad.extra_key_warning);
        assert_eq!(del_bad.snapshot_state.proxy_config.extra_keys.len(), 1);

        // State write rollback test for create_extra_key_tx (clean MSG40 rollback).
        let before_bytes = fs::read(store.proxy_keys_path()).unwrap();
        let rollback_err = create_extra_key_tx_with(&store, "RollbackMe", &|_, _| {
            Err(CreateStateErr::Io(r"C:\Users\Alice\state.json: Access denied".into()))
        })
        .unwrap_err();
        assert!(!rollback_err.double_fault);
        assert_eq!(rollback_err.error.code, ErrorCode::ErrUpstream);
        assert!(!rollback_err.error.message.contains("Alice"));
        assert_eq!(fs::read(store.proxy_keys_path()).unwrap(), before_bytes);

        // State write HitCap rollback test -> ERR_CONFLICT MSG34.
        let cap_err = create_extra_key_tx_with(&store, "AtCap", &|_, _| {
            Err(CreateStateErr::HitCap)
        })
        .unwrap_err();
        assert!(!cap_err.double_fault);
        assert_eq!(cap_err.error.code, ErrorCode::ErrConflict);
        assert_eq!(cap_err.error.message, MSG34_MAX_PROXY_EXTRA_KEYS);
        assert_eq!(fs::read(store.proxy_keys_path()).unwrap(), before_bytes);

        // State.json already containing 20 extraKeys rejects create_extra_key_tx cleanly before touching DPAPI.
        let cap_dir = dir.join("cap-20");
        let cap_store = Store::for_test(cap_dir).unwrap();
        cap_store
            .update_state(|st| {
                st.proxy_config.extra_keys = (0..MAX_PROXY_EXTRA_KEYS)
                    .map(|i| ProxyApiKeyMeta {
                        id: format!("pkey_{i:08x}"),
                        name: format!("Key {i}"),
                        key_prefix: "aisw_".into(),
                        key_last4: "Ab12".into(),
                        enabled: true,
                        created_at: "2026-12-18T00:00:00+00:00".into(),
                        last_used_at: None,
                    })
                    .collect();
                Ok(())
            })
            .unwrap();
        let cap_real_err = create_extra_key_tx(&cap_store, "Key 21").unwrap_err();
        assert!(!cap_real_err.double_fault);
        assert_eq!(cap_real_err.error.code, ErrorCode::ErrConflict);
        assert_eq!(cap_real_err.error.message, MSG34_MAX_PROXY_EXTRA_KEYS);
        assert!(!cap_store.proxy_keys_path().exists());

        // Rotate primary key TX clean rollback vs corrupt pre-existing file recovery.
        atomic_write_private_bytes(&store.proxy_key_path(), b"corrupt-primary").unwrap();
        let rot_fail = rotate_primary_key_tx_with(&store, &|_, _, _| {
            Err(r"C:\Users\Alice\state.json: failed".into())
        })
        .unwrap_err();
        assert!(!rot_fail.double_fault);
        assert_eq!(rot_fail.error.code, ErrorCode::ErrUpstream);
        assert_eq!(fs::read(store.proxy_key_path()).unwrap(), b"corrupt-primary");

        // Double-fault when DPAPI file path cannot be restored (e.g., store directory deleted).
        let df_dir = dir.join("df");
        let df_store = Store::for_test(df_dir.clone()).unwrap();
        let rot_df = rotate_primary_key_tx_with(&df_store, &|st, _, _| {
            let _ = fs::remove_file(st.proxy_key_path());
            let _ = fs::create_dir_all(st.proxy_key_path());
            Err("disk error".into())
        })
        .unwrap_err();
        assert!(rot_df.double_fault);
        assert_eq!(rot_df.error.code, ErrorCode::ErrCredentialStore);
        assert_eq!(rot_df.error.message, MSG17_CREDENTIAL_STORE);

        // Reload after removing primary key with allow_create=false keeps warning=true & does not regenerate.
        let no_regen_store_dir = dir.join("no-regen");
        let no_regen_store = Store::for_test(no_regen_store_dir).unwrap();
        let no_regen = sync_boot_state_and_keys_tx(&no_regen_store, false).unwrap();
        assert!(!no_regen.proxy_key_ok);
        assert!(no_regen.proxy_key_warning);
        assert!(!no_regen_store.proxy_key_path().exists());

        // Initializing primary key via load_keys_for_start_locked(..., true, ...) syncs keyPrefix/keyLast4 to state.json.
        let start_sync = load_keys_for_start_locked(&no_regen_store, true, &[]).unwrap();
        let synced_state = no_regen_store.load_state_resilient().unwrap().state;
        assert_eq!(synced_state.proxy_config.key_prefix, start_sync.primary_key_prefix);
        assert_eq!(synced_state.proxy_config.key_last4, start_sync.primary_key_last4);

        let _ = fs::remove_dir_all(&dir);
    }
}
