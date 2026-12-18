use crate::models::{ErrorCode, ErrorPayload, DEFAULT_KEY_PREFIX, MSG20_NOT_FOUND};
pub use crate::platform::types::{
    zeroize_bytes, zeroize_string, zeroize_vec, ProxyKeyLoaded, RotatedProxyKey,
    WinCredentialRecord,
};
use crate::platform::types::{
    cred_err, extract_key_last4, generate_proxy_secret, is_valid_proxy_secret,
    KEYCHAIN_PROXY_KEY_ACCOUNT, KEYCHAIN_SERVICE,
};
use crate::store::Store;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
const MSG_AGY_UNSUPPORTED: &str =
    "Antigravity credential storage is not supported on macOS (manual mode only).";

static PROXY_KEY_LOCK: Mutex<()> = Mutex::new(());

fn test_keychain_store() -> &'static Mutex<HashMap<PathBuf, Vec<u8>>> {
    static MAP: OnceLock<Mutex<HashMap<PathBuf, Vec<u8>>>> = OnceLock::new();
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

fn keychain_get(store: &Store) -> Result<Option<Vec<u8>>, ErrorPayload> {
    if store.is_test() {
        if is_test_keychain_locked(store.root()) {
            return Err(cred_err());
        }
        let guard = test_keychain_store()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        return Ok(guard.get(store.root()).cloned());
    }

    match security_framework::passwords::get_generic_password(
        KEYCHAIN_SERVICE,
        KEYCHAIN_PROXY_KEY_ACCOUNT,
    ) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(None),
        Err(_) => Err(cred_err()),
    }
}

fn keychain_set(store: &Store, bytes: &[u8]) -> Result<(), ErrorPayload> {
    if store.is_test() {
        if is_test_keychain_locked(store.root()) {
            return Err(cred_err());
        }
        let mut guard = test_keychain_store()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(mut prev) = guard.insert(store.root().to_path_buf(), bytes.to_vec()) {
            zeroize_vec(&mut prev);
        }
        return Ok(());
    }

    security_framework::passwords::set_generic_password(
        KEYCHAIN_SERVICE,
        KEYCHAIN_PROXY_KEY_ACCOUNT,
        bytes,
    )
    .map_err(|_| cred_err())
}

fn keychain_delete(store: &Store) -> Result<(), ErrorPayload> {
    if store.is_test() {
        if is_test_keychain_locked(store.root()) {
            return Err(cred_err());
        }
        let mut guard = test_keychain_store()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(mut prev) = guard.remove(store.root()) {
            zeroize_vec(&mut prev);
        }
        return Ok(());
    }

    match security_framework::passwords::delete_generic_password(
        KEYCHAIN_SERVICE,
        KEYCHAIN_PROXY_KEY_ACCOUNT,
    ) {
        Ok(()) => Ok(()),
        Err(err) if err.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(()),
        Err(_) => Err(cred_err()),
    }
}

fn parse_secret_bytes(mut plain: Vec<u8>) -> Result<String, ErrorPayload> {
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
    let secret = match keychain_get(store)? {
        Some(bytes) => parse_secret_bytes(bytes)?,
        None => {
            let mut secret = generate_proxy_secret();
            if let Err(err) = keychain_set(store, secret.as_bytes()) {
                zeroize_string(&mut secret);
                return Err(err);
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
    match keychain_get(store)? {
        Some(bytes) => parse_secret_bytes(bytes),
        None => Err(ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND)),
    }
}

pub fn rotate_proxy_key(store: &Store) -> Result<RotatedProxyKey, ErrorPayload> {
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut previous_cipher_bytes = keychain_get(store)?;
    let mut secret = generate_proxy_secret();
    if let Err(err) = keychain_set(store, secret.as_bytes()) {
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

pub fn restore_proxy_key_bytes(
    store: &Store,
    previous_cipher_bytes: Option<&[u8]>,
) -> Result<(), ErrorPayload> {
    let _guard = PROXY_KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    match previous_cipher_bytes {
        Some(bytes) => keychain_set(store, bytes),
        None => keychain_delete(store),
    }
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
        assert_eq!(read_proxy_key(&store).unwrap_err().code, ErrorCode::ErrNotFound);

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
