use crate::models::{ErrorCode, ErrorPayload, ProxyApiKeyMeta};
pub use crate::platform::proxy_vault::{
    generate_proxy_key_id, generate_strict_proxy_secret, sha256_secret, BootKeysSyncOutcome,
    CreateExtraKeyTxOutcome, DeleteExtraKeyTxOutcome, ExtraKeyStoreFile,
    RotatePrimaryKeyTxOutcome, StartProxyKeysOutcome, VaultTxFailure,
};
use crate::platform::proxy_vault::{
    create_extra_key_tx_default, delete_extra_key_tx_default, load_extra_key_hash_locked_with,
    load_keys_for_start_locked_with, read_extra_keys_store_strict_with, read_proxy_key_with,
    recompute_extra_key_warning_locked_with, reveal_extra_key_locked_with,
    rotate_primary_key_tx_default, sync_boot_state_and_keys_tx_with, ProxyKeyBackend,
};
pub use crate::platform::types::{
    zeroize_bytes, zeroize_string, zeroize_vec, ProxyKeyLoaded, RotatedProxyKey,
    WinCredentialRecord,
};
use crate::platform::types::{
    cred_err, KEYCHAIN_PROXY_EXTRA_KEYS_ACCOUNT, KEYCHAIN_PROXY_KEY_ACCOUNT, KEYCHAIN_SERVICE,
};
use crate::store::Store;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
const MSG_AGY_UNSUPPORTED: &str =
    "Antigravity credential storage is not supported on macOS (manual mode only).";

type TestKeychainMap = HashMap<(PathBuf, &'static str), Vec<u8>>;

fn test_keychain_store() -> &'static Mutex<TestKeychainMap> {
    static MAP: OnceLock<Mutex<TestKeychainMap>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn test_keychain_locked_roots() -> &'static Mutex<HashMap<PathBuf, bool>> {
    static LOCKED: OnceLock<Mutex<HashMap<PathBuf, bool>>> = OnceLock::new();
    LOCKED.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(test)]
pub fn set_test_keychain_locked(store: &Store, locked: bool) {
    let mut map = test_keychain_locked_roots()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if locked {
        map.insert(store.root().to_path_buf(), true);
    } else {
        map.remove(store.root());
    }
}

fn is_test_keychain_locked(root: &Path) -> bool {
    test_keychain_locked_roots()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(root)
        .copied()
        .unwrap_or(false)
}

fn keychain_get(store: &Store, account: &'static str) -> Result<Option<Vec<u8>>, ErrorPayload> {
    if store.is_test() {
        if is_test_keychain_locked(store.root()) {
            return Err(cred_err());
        }
        let guard = test_keychain_store()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        return Ok(guard.get(&(store.root().to_path_buf(), account)).cloned());
    }

    match security_framework::passwords::get_generic_password(KEYCHAIN_SERVICE, account) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(None),
        Err(_) => Err(cred_err()),
    }
}

fn keychain_set(
    store: &Store,
    account: &'static str,
    bytes: &[u8],
) -> Result<(), ErrorPayload> {
    if store.is_test() {
        if is_test_keychain_locked(store.root()) {
            return Err(cred_err());
        }
        let mut guard = test_keychain_store()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(mut prev) = guard.insert((store.root().to_path_buf(), account), bytes.to_vec())
        {
            zeroize_vec(&mut prev);
        }
        return Ok(());
    }

    security_framework::passwords::set_generic_password(KEYCHAIN_SERVICE, account, bytes)
        .map_err(|_| cred_err())
}

fn keychain_delete(store: &Store, account: &'static str) -> Result<(), ErrorPayload> {
    if store.is_test() {
        if is_test_keychain_locked(store.root()) {
            return Err(cred_err());
        }
        let mut guard = test_keychain_store()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(mut prev) = guard.remove(&(store.root().to_path_buf(), account)) {
            zeroize_vec(&mut prev);
        }
        return Ok(());
    }

    match security_framework::passwords::delete_generic_password(KEYCHAIN_SERVICE, account) {
        Ok(()) => Ok(()),
        Err(err) if err.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(()),
        Err(_) => Err(cred_err()),
    }
}

struct MacKeychainBackend;

impl ProxyKeyBackend for MacKeychainBackend {
    fn read_primary_raw(&self, store: &Store) -> Result<Option<Vec<u8>>, ErrorPayload> {
        keychain_get(store, KEYCHAIN_PROXY_KEY_ACCOUNT)
    }

    fn write_primary_plain(&self, store: &Store, plain: &[u8]) -> Result<(), ErrorPayload> {
        keychain_set(store, KEYCHAIN_PROXY_KEY_ACCOUNT, plain)
    }

    fn decrypt_primary_raw(&self, raw: &[u8]) -> Result<Vec<u8>, ErrorPayload> {
        Ok(raw.to_vec())
    }

    fn restore_primary_raw(&self, store: &Store, prev: Option<&[u8]>) -> Result<(), ErrorPayload> {
        match prev {
            Some(bytes) => keychain_set(store, KEYCHAIN_PROXY_KEY_ACCOUNT, bytes),
            None => keychain_delete(store, KEYCHAIN_PROXY_KEY_ACCOUNT),
        }
    }

    fn read_extra_raw(&self, store: &Store) -> Result<Option<Vec<u8>>, ErrorPayload> {
        keychain_get(store, KEYCHAIN_PROXY_EXTRA_KEYS_ACCOUNT)
    }

    fn write_extra_plain(&self, store: &Store, plain: &[u8]) -> Result<(), ErrorPayload> {
        keychain_set(store, KEYCHAIN_PROXY_EXTRA_KEYS_ACCOUNT, plain)
    }

    fn decrypt_extra_raw(&self, raw: &[u8]) -> Result<Vec<u8>, ErrorPayload> {
        Ok(raw.to_vec())
    }

    fn restore_extra_raw(&self, store: &Store, prev: Option<&[u8]>) -> Result<(), ErrorPayload> {
        match prev {
            Some(bytes) => keychain_set(store, KEYCHAIN_PROXY_EXTRA_KEYS_ACCOUNT, bytes),
            None => keychain_delete(store, KEYCHAIN_PROXY_EXTRA_KEYS_ACCOUNT),
        }
    }
}

pub fn read_extra_keys_store_strict(raw: &[u8]) -> Result<ExtraKeyStoreFile, ErrorPayload> {
    read_extra_keys_store_strict_with(&MacKeychainBackend, raw)
}

#[cfg(test)]
pub fn load_or_init_proxy_key(store: &Store) -> Result<ProxyKeyLoaded, ErrorPayload> {
    crate::platform::proxy_vault::load_or_init_proxy_key_with(&MacKeychainBackend, store)
}

pub fn sync_boot_state_and_keys_tx(
    store: &Store,
    allow_create_primary: bool,
) -> Result<BootKeysSyncOutcome, ErrorPayload> {
    sync_boot_state_and_keys_tx_with(&MacKeychainBackend, store, allow_create_primary)
}

pub fn load_keys_for_start_locked(
    store: &Store,
    allow_init_primary: bool,
    configured_extra_keys: &[ProxyApiKeyMeta],
) -> Result<StartProxyKeysOutcome, ErrorPayload> {
    load_keys_for_start_locked_with(
        &MacKeychainBackend,
        store,
        allow_init_primary,
        configured_extra_keys,
    )
}

pub fn recompute_extra_key_warning_locked(
    store: &Store,
    configured_extra_keys: &[ProxyApiKeyMeta],
) -> bool {
    recompute_extra_key_warning_locked_with(&MacKeychainBackend, store, configured_extra_keys)
}

pub fn read_proxy_key(store: &Store) -> Result<String, ErrorPayload> {
    read_proxy_key_with(&MacKeychainBackend, store)
}

#[cfg(test)]
pub fn rotate_proxy_key(store: &Store) -> Result<RotatedProxyKey, ErrorPayload> {
    crate::platform::proxy_vault::rotate_proxy_key_with(&MacKeychainBackend, store)
}

#[cfg(test)]
pub fn restore_proxy_key_bytes(
    store: &Store,
    previous_cipher_bytes: Option<&[u8]>,
) -> Result<(), ErrorPayload> {
    crate::platform::proxy_vault::restore_proxy_key_bytes_with(
        &MacKeychainBackend,
        store,
        previous_cipher_bytes,
    )
}

pub fn rotate_primary_key_tx(store: &Store) -> Result<RotatePrimaryKeyTxOutcome, VaultTxFailure> {
    rotate_primary_key_tx_default(&MacKeychainBackend, store)
}

pub fn create_extra_key_tx(
    store: &Store,
    clean_name: &str,
) -> Result<CreateExtraKeyTxOutcome, VaultTxFailure> {
    create_extra_key_tx_default(&MacKeychainBackend, store, clean_name)
}

pub fn delete_extra_key_tx(
    store: &Store,
    key_id: &str,
) -> Result<DeleteExtraKeyTxOutcome, VaultTxFailure> {
    delete_extra_key_tx_default(&MacKeychainBackend, store, key_id)
}

pub fn reveal_extra_key_locked(store: &Store, key_id: &str) -> Result<String, ErrorPayload> {
    reveal_extra_key_locked_with(&MacKeychainBackend, store, key_id)
}

pub fn load_extra_key_hash_locked(
    store: &Store,
    key_id: &str,
) -> Result<[u8; 32], ErrorPayload> {
    load_extra_key_hash_locked_with(&MacKeychainBackend, store, key_id)
}

pub fn cred_read_antigravity() -> Result<Option<WinCredentialRecord>, ErrorPayload> {
    Err(ErrorPayload::new(
        ErrorCode::UnsupportedPlatform,
        MSG_AGY_UNSUPPORTED,
    ))
}

pub fn cred_write_antigravity(_record: &WinCredentialRecord) -> Result<(), ErrorPayload> {
    Err(ErrorPayload::new(
        ErrorCode::UnsupportedPlatform,
        MSG_AGY_UNSUPPORTED,
    ))
}

pub fn cred_delete_antigravity() -> Result<(), ErrorPayload> {
    Err(ErrorPayload::new(
        ErrorCode::UnsupportedPlatform,
        MSG_AGY_UNSUPPORTED,
    ))
}

pub fn save_agy_cred_dpapi(
    _store: &Store,
    _account_id: &str,
    _record: &WinCredentialRecord,
) -> Result<(), ErrorPayload> {
    Err(ErrorPayload::new(
        ErrorCode::UnsupportedPlatform,
        MSG_AGY_UNSUPPORTED,
    ))
}

pub fn load_agy_cred_dpapi(
    _store: &Store,
    _account_id: &str,
) -> Result<WinCredentialRecord, ErrorPayload> {
    Err(ErrorPayload::new(
        ErrorCode::UnsupportedPlatform,
        MSG_AGY_UNSUPPORTED,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::is_valid_strict_proxy_secret;
    use crate::platform::proxy_vault::{create_extra_key_tx_with, CreateStateErr};
    use crate::platform::types::MSG_MACOS_KEYCHAIN_ERR;
    use std::fs;
    use uuid::Uuid;

    fn temp_store(tag: &str) -> (PathBuf, Store) {
        let dir = std::env::temp_dir().join(format!("aisw-mac-vault-{tag}-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        (dir, store)
    }

    #[test]
    fn keychain_proxy_key_lifecycle_init_read_rotate_and_rollback() {
        let (dir, store) = temp_store("lifecycle");
        let missing = read_proxy_key(&store).unwrap_err();
        assert_eq!(missing.code, ErrorCode::ErrNotFound);

        let init = load_or_init_proxy_key(&store).unwrap();
        assert!(init.secret.starts_with("aisw_"));
        assert_eq!(init.secret.len(), 37);
        assert_eq!(read_proxy_key(&store).unwrap(), init.secret);
        assert!(!store.proxy_key_path().exists());

        let rotated = rotate_proxy_key(&store).unwrap();
        assert_ne!(rotated.secret, init.secret);
        assert!(rotated.previous_cipher_bytes.is_some());
        assert_eq!(read_proxy_key(&store).unwrap(), rotated.secret);

        restore_proxy_key_bytes(&store, rotated.previous_cipher_bytes.as_deref()).unwrap();
        assert_eq!(read_proxy_key(&store).unwrap(), init.secret);

        restore_proxy_key_bytes(&store, None).unwrap();
        assert_eq!(
            read_proxy_key(&store).unwrap_err().code,
            ErrorCode::ErrNotFound
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn keychain_extra_keys_crud_rollback_and_isolation_from_primary() {
        let (dir, store) = temp_store("extra-crud");
        let boot = sync_boot_state_and_keys_tx(&store, true).unwrap();
        assert!(boot.proxy_key_ok);
        assert!(!boot.extra_key_warning);
        let primary = read_proxy_key(&store).unwrap();

        let created = create_extra_key_tx(&store, "Office Mac").unwrap();
        assert!(is_valid_strict_proxy_secret(&created.secret));
        assert!(!store.proxy_keys_path().exists());
        assert_eq!(read_proxy_key(&store).unwrap(), primary);
        assert_eq!(
            reveal_extra_key_locked(&store, &created.key.id).unwrap(),
            created.secret
        );
        assert_eq!(
            load_extra_key_hash_locked(&store, &created.key.id).unwrap(),
            created.key_hash
        );

        let started = load_keys_for_start_locked(
            &store,
            false,
            &created.snapshot_state.proxy_config.extra_keys,
        )
        .unwrap();
        assert_eq!(started.extra_hashes.len(), 1);
        assert!(!started.extra_key_warning);

        // State write error cleanly rolls back Keychain extra keys store.
        let before = keychain_get(&store, KEYCHAIN_PROXY_EXTRA_KEYS_ACCOUNT)
            .unwrap()
            .unwrap();
        let rb_err =
            create_extra_key_tx_with(&MacKeychainBackend, &store, "Rollback", &|_, _| {
                Err(CreateStateErr::Io("disk full".into()))
            })
            .unwrap_err();
        assert!(!rb_err.double_fault);
        assert_eq!(rb_err.error.code, ErrorCode::ErrUpstream);
        assert_eq!(
            keychain_get(&store, KEYCHAIN_PROXY_EXTRA_KEYS_ACCOUNT)
                .unwrap()
                .unwrap(),
            before
        );

        // Locked keychain fails closed without creating plaintext files.
        set_test_keychain_locked(&store, true);
        let locked_err = create_extra_key_tx(&store, "Locked").unwrap_err();
        assert_eq!(locked_err.error.code, ErrorCode::ErrCredentialStore);
        assert!(!store.proxy_keys_path().exists());
        set_test_keychain_locked(&store, false);

        let deleted = delete_extra_key_tx(&store, &created.key.id).unwrap();
        assert!(deleted.snapshot_state.proxy_config.extra_keys.is_empty());
        assert_eq!(
            reveal_extra_key_locked(&store, &created.key.id)
                .unwrap_err()
                .code,
            ErrorCode::ErrNotFound
        );

        let _ = keychain_delete(&store, KEYCHAIN_PROXY_KEY_ACCOUNT);
        let _ = keychain_delete(&store, KEYCHAIN_PROXY_EXTRA_KEYS_ACCOUNT);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn locked_or_denied_keychain_never_falls_back_to_plaintext() {
        let (dir, store) = temp_store("locked");
        set_test_keychain_locked(&store, true);

        let err = load_or_init_proxy_key(&store).unwrap_err();
        assert_eq!(err.code, ErrorCode::ErrCredentialStore);
        assert_eq!(err.message, MSG_MACOS_KEYCHAIN_ERR);
        assert!(!store.proxy_key_path().exists());

        set_test_keychain_locked(&store, false);
        let init = load_or_init_proxy_key(&store).unwrap();
        assert!(init.secret.starts_with("aisw_"));

        let _ = restore_proxy_key_bytes(&store, None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn antigravity_vault_methods_return_unsupported_platform() {
        let (dir, store) = temp_store("agy-unsupported");
        let dummy = WinCredentialRecord {
            cred_type: 1,
            target_name: "t".into(),
            user_name: None,
            persist: 1,
            credential_blob: vec![1, 2, 3],
        };
        assert_eq!(
            cred_read_antigravity().unwrap_err().code,
            ErrorCode::UnsupportedPlatform
        );
        assert_eq!(
            cred_write_antigravity(&dummy).unwrap_err().code,
            ErrorCode::UnsupportedPlatform
        );
        assert_eq!(
            cred_delete_antigravity().unwrap_err().code,
            ErrorCode::UnsupportedPlatform
        );
        assert_eq!(
            save_agy_cred_dpapi(&store, "agy_1", &dummy).unwrap_err().code,
            ErrorCode::UnsupportedPlatform
        );
        assert_eq!(
            load_agy_cred_dpapi(&store, "agy_1").unwrap_err().code,
            ErrorCode::UnsupportedPlatform
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
