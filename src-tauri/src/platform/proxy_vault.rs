use crate::models::{
    format_msg40, is_valid_strict_proxy_secret, normalize_rfc3339_utc, validate_proxy_key_id,
    ErrorCode, ErrorPayload, ProxyApiKeyMeta, DEFAULT_KEY_PREFIX, MAX_PROXY_EXTRA_KEYS,
    MSG20_NOT_FOUND, MSG34_MAX_PROXY_EXTRA_KEYS,
};
#[cfg(test)]
use crate::platform::types::RotatedProxyKey;
use crate::platform::types::{
    cred_err, extract_key_last4, is_valid_proxy_secret, zeroize_bytes, zeroize_string,
    zeroize_vec, ProxyKeyLoaded,
};
use crate::store::{normalize_stored_state, StateLoadOutcome, Store, StoredState};
use chrono::Utc;
use rand::distributions::{Alphanumeric, DistString};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Mutex;

static PROXY_KEY_LOCK: Mutex<()> = Mutex::new(());

pub(crate) trait ProxyKeyBackend {
    fn read_primary_raw(&self, store: &Store) -> Result<Option<Vec<u8>>, ErrorPayload>;
    fn write_primary_plain(&self, store: &Store, plain: &[u8]) -> Result<(), ErrorPayload>;
    fn decrypt_primary_raw(&self, raw: &[u8]) -> Result<Vec<u8>, ErrorPayload>;
    fn restore_primary_raw(&self, store: &Store, prev: Option<&[u8]>) -> Result<(), ErrorPayload>;

    fn read_extra_raw(&self, store: &Store) -> Result<Option<Vec<u8>>, ErrorPayload>;
    fn write_extra_plain(&self, store: &Store, plain: &[u8]) -> Result<(), ErrorPayload>;
    fn decrypt_extra_raw(&self, raw: &[u8]) -> Result<Vec<u8>, ErrorPayload>;
    fn restore_extra_raw(&self, store: &Store, prev: Option<&[u8]>) -> Result<(), ErrorPayload>;
}

struct ZeroizeOptVec(Option<Vec<u8>>);

impl ZeroizeOptVec {
    fn as_deref(&self) -> Option<&[u8]> {
        self.0.as_deref()
    }
}

impl Drop for ZeroizeOptVec {
    fn drop(&mut self) {
        if let Some(ref mut buf) = self.0 {
            zeroize_vec(buf);
        }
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
    pub state_outcome: StateLoadOutcome,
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

pub(crate) enum CreateStateErr {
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

fn decrypt_proxy_secret_bytes_with<B: ProxyKeyBackend>(
    backend: &B,
    raw: &[u8],
) -> Result<String, ErrorPayload> {
    let mut plain = backend.decrypt_primary_raw(raw)?;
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

fn parse_extra_keys_store_strict_plain(plain: &[u8]) -> Result<ExtraKeyStoreFile, ErrorPayload> {
    let text = std::str::from_utf8(plain).map_err(|_| cred_err())?;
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
}

pub(crate) fn read_extra_keys_store_strict_with<B: ProxyKeyBackend>(
    backend: &B,
    raw: &[u8],
) -> Result<ExtraKeyStoreFile, ErrorPayload> {
    let mut plain = backend.decrypt_extra_raw(raw)?;
    let parsed = parse_extra_keys_store_strict_plain(&plain);
    zeroize_vec(&mut plain);
    parsed
}

fn write_extra_keys_store_with<B: ProxyKeyBackend>(
    backend: &B,
    store: &Store,
    store_file: &ExtraKeyStoreFile,
) -> Result<(), ErrorPayload> {
    let mut plain = serde_json::to_vec(store_file).map_err(|_| cred_err())?;
    let res = backend.write_extra_plain(store, &plain);
    zeroize_vec(&mut plain);
    res
}

fn compute_extra_keys_read_view_with<B: ProxyKeyBackend>(
    backend: &B,
    store: &Store,
    configured_keys: &[ProxyApiKeyMeta],
    include_hashes: bool,
) -> (Vec<(String, [u8; 32])>, bool) {
    let raw_opt = match backend.read_extra_raw(store) {
        Ok(opt) => opt,
        Err(_) => return (Vec::new(), true),
    };

    let Some(raw) = raw_opt else {
        let missing_configured = !configured_keys.is_empty();
        return (Vec::new(), missing_configured);
    };

    let parsed = read_extra_keys_store_strict_with(backend, &raw);
    let _wipe_raw = ZeroizeOptVec(Some(raw));
    let Ok(extra_store) = parsed else {
        return (Vec::new(), true);
    };

    let mut hashes = Vec::new();
    let mut has_warning = false;

    // Ignore orphan entries not present in configured_keys.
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

fn load_or_init_proxy_key_inner<B: ProxyKeyBackend>(
    backend: &B,
    store: &Store,
    allow_create_if_missing: bool,
) -> Result<ProxyKeyLoaded, ErrorPayload> {
    let secret = match backend.read_primary_raw(store)? {
        Some(raw) => {
            let res = decrypt_proxy_secret_bytes_with(backend, &raw);
            let _wipe_raw = ZeroizeOptVec(Some(raw));
            res?
        }
        None if allow_create_if_missing => {
            let mut secret = generate_strict_proxy_secret();
            if let Err(err) = backend.write_primary_plain(store, secret.as_bytes()) {
                zeroize_string(&mut secret);
                return Err(err);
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

#[cfg(test)]
pub(crate) fn load_or_init_proxy_key_with<B: ProxyKeyBackend>(
    backend: &B,
    store: &Store,
) -> Result<ProxyKeyLoaded, ErrorPayload> {
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    load_or_init_proxy_key_inner(backend, store, true)
}

pub(crate) fn sync_boot_state_and_keys_tx_with<B: ProxyKeyBackend>(
    backend: &B,
    store: &Store,
    allow_create_primary: bool,
) -> Result<BootKeysSyncOutcome, ErrorPayload> {
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut state_outcome = store.load_state_resilient().map_err(|_| cred_err())?;

    let primary_res = load_or_init_proxy_key_inner(backend, store, allow_create_primary);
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

    let (_hashes, extra_key_warning) = compute_extra_keys_read_view_with(
        backend,
        store,
        &state_outcome.state.proxy_config.extra_keys,
        false,
    );

    Ok(BootKeysSyncOutcome {
        state_outcome,
        proxy_key_ok,
        proxy_key_warning,
        extra_key_warning,
    })
}

pub(crate) fn load_keys_for_start_locked_with<B: ProxyKeyBackend>(
    backend: &B,
    store: &Store,
    allow_init_primary: bool,
    configured_extra_keys: &[ProxyApiKeyMeta],
) -> Result<StartProxyKeysOutcome, ErrorPayload> {
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let loaded = load_or_init_proxy_key_inner(backend, store, allow_init_primary)?;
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
        compute_extra_keys_read_view_with(backend, store, configured_extra_keys, true);

    Ok(StartProxyKeysOutcome {
        primary_secret,
        primary_hash,
        primary_key_prefix: DEFAULT_KEY_PREFIX.to_string(),
        primary_key_last4,
        extra_hashes,
        extra_key_warning,
    })
}

pub(crate) fn recompute_extra_key_warning_locked_with<B: ProxyKeyBackend>(
    backend: &B,
    store: &Store,
    configured_extra_keys: &[ProxyApiKeyMeta],
) -> bool {
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    compute_extra_keys_read_view_with(backend, store, configured_extra_keys, false).1
}

pub(crate) fn read_proxy_key_with<B: ProxyKeyBackend>(
    backend: &B,
    store: &Store,
) -> Result<String, ErrorPayload> {
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    match backend.read_primary_raw(store)? {
        Some(raw) => {
            let res = decrypt_proxy_secret_bytes_with(backend, &raw);
            let _wipe_raw = ZeroizeOptVec(Some(raw));
            res
        }
        None => Err(ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND)),
    }
}

#[cfg(test)]
pub(crate) fn rotate_proxy_key_with<B: ProxyKeyBackend>(
    backend: &B,
    store: &Store,
) -> Result<RotatedProxyKey, ErrorPayload> {
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut previous_cipher_bytes = backend.read_primary_raw(store)?;
    let mut secret = generate_strict_proxy_secret();
    if let Err(err) = backend.write_primary_plain(store, secret.as_bytes()) {
        zeroize_string(&mut secret);
        if let Some(ref mut prev) = previous_cipher_bytes {
            zeroize_vec(prev);
        }
        return Err(err);
    }
    Ok(RotatedProxyKey {
        key_last4: extract_key_last4(&secret),
        key_prefix: DEFAULT_KEY_PREFIX.to_string(),
        secret,
        previous_cipher_bytes,
    })
}

#[cfg(test)]
pub(crate) fn restore_proxy_key_bytes_with<B: ProxyKeyBackend>(
    backend: &B,
    store: &Store,
    previous_cipher_bytes: Option<&[u8]>,
) -> Result<(), ErrorPayload> {
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    backend.restore_primary_raw(store, previous_cipher_bytes)
}

pub(crate) fn rotate_primary_key_tx_with<B, F>(
    backend: &B,
    store: &Store,
    update_state_fn: &F,
) -> Result<RotatePrimaryKeyTxOutcome, VaultTxFailure>
where
    B: ProxyKeyBackend,
    F: Fn(&Store, &str, &str) -> Result<StoredState, String>,
{
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let previous_raw = ZeroizeOptVec(backend.read_primary_raw(store).map_err(|_| VaultTxFailure {
        error: cred_err(),
        double_fault: false,
    })?);

    let mut secret = generate_strict_proxy_secret();
    let new_last4 = extract_key_last4(&secret);
    if let Err(err) = backend.write_primary_plain(store, secret.as_bytes()) {
        zeroize_string(&mut secret);
        return Err(VaultTxFailure {
            error: err,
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
            if backend
                .restore_primary_raw(store, previous_raw.as_deref())
                .is_ok()
            {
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

pub(crate) fn rotate_primary_key_tx_default<B: ProxyKeyBackend>(
    backend: &B,
    store: &Store,
) -> Result<RotatePrimaryKeyTxOutcome, VaultTxFailure> {
    rotate_primary_key_tx_with(backend, store, &|st_store, prefix, last4| {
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

pub(crate) fn create_extra_key_tx_with<B, F>(
    backend: &B,
    store: &Store,
    clean_name: &str,
    append_state_fn: &F,
) -> Result<CreateExtraKeyTxOutcome, VaultTxFailure>
where
    B: ProxyKeyBackend,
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

    let previous_raw = ZeroizeOptVec(backend.read_extra_raw(store).map_err(|_| VaultTxFailure {
        error: cred_err(),
        double_fault: false,
    })?);

    let mut extra_store = match previous_raw.as_deref() {
        Some(raw) => {
            let parsed = read_extra_keys_store_strict_with(backend, raw).map_err(|err| {
                VaultTxFailure {
                    error: err,
                    double_fault: false,
                }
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
    if let Err(err) = write_extra_keys_store_with(backend, store, &extra_store) {
        zeroize_string(&mut secret);
        return Err(VaultTxFailure {
            error: err,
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
            if backend
                .restore_extra_raw(store, previous_raw.as_deref())
                .is_ok()
            {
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
            if backend
                .restore_extra_raw(store, previous_raw.as_deref())
                .is_ok()
            {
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

pub(crate) fn create_extra_key_tx_default<B: ProxyKeyBackend>(
    backend: &B,
    store: &Store,
    clean_name: &str,
) -> Result<CreateExtraKeyTxOutcome, VaultTxFailure> {
    create_extra_key_tx_with(backend, store, clean_name, &|st_store, meta| {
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

fn delete_extra_key_tx_with<B, F>(
    backend: &B,
    store: &Store,
    key_id: &str,
    remove_state_fn: &F,
) -> Result<DeleteExtraKeyTxOutcome, VaultTxFailure>
where
    B: ProxyKeyBackend,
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

    let previous_raw = ZeroizeOptVec(backend.read_extra_raw(store).map_err(|_| VaultTxFailure {
        error: cred_err(),
        double_fault: false,
    })?);

    let mut store_modified = false;
    let remaining_valid_ids: Option<HashSet<String>> = match previous_raw.as_deref() {
        None => None,
        Some(raw) => {
            let mut parsed = read_extra_keys_store_strict_with(backend, raw).map_err(|err| {
                VaultTxFailure {
                    error: err,
                    double_fault: false,
                }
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
                write_extra_keys_store_with(backend, store, &parsed).map_err(|err| {
                    VaultTxFailure {
                        error: err,
                        double_fault: false,
                    }
                })?;
                store_modified = true;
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
            if store_modified
                && backend
                    .restore_extra_raw(store, previous_raw.as_deref())
                    .is_err()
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
            if store_modified
                && backend
                    .restore_extra_raw(store, previous_raw.as_deref())
                    .is_err()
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

pub(crate) fn delete_extra_key_tx_default<B: ProxyKeyBackend>(
    backend: &B,
    store: &Store,
    key_id: &str,
) -> Result<DeleteExtraKeyTxOutcome, VaultTxFailure> {
    delete_extra_key_tx_with(backend, store, key_id, &|st_store, target_id| {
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

pub(crate) fn reveal_extra_key_locked_with<B: ProxyKeyBackend>(
    backend: &B,
    store: &Store,
    key_id: &str,
) -> Result<String, ErrorPayload> {
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let exists_in_state = store
        .inspect_state(|st| st.proxy_config.extra_keys.iter().any(|k| k.id == key_id))
        .map_err(|_| cred_err())?;
    if !exists_in_state {
        return Err(ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND));
    }

    let Some(raw) = backend.read_extra_raw(store)? else {
        return Err(ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND));
    };
    let parsed = read_extra_keys_store_strict_with(backend, &raw);
    let _wipe_raw = ZeroizeOptVec(Some(raw));
    let mut extra_store = parsed?;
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

pub(crate) fn load_extra_key_hash_locked_with<B: ProxyKeyBackend>(
    backend: &B,
    store: &Store,
    key_id: &str,
) -> Result<[u8; 32], ErrorPayload> {
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(raw) = backend.read_extra_raw(store)? else {
        return Err(ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND));
    };
    let parsed = read_extra_keys_store_strict_with(backend, &raw);
    let _wipe_raw = ZeroizeOptVec(Some(raw));
    let extra_store = parsed?;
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
