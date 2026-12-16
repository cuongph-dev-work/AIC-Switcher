use crate::models::{
    validate_account_id, ErrorCode, ErrorPayload, DEFAULT_KEY_PREFIX, MSG17_CREDENTIAL_STORE,
    MSG20_NOT_FOUND,
};
use crate::store::{atomic_write_bytes, Store};
use rand::distributions::{Alphanumeric, DistString};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::ptr;
use windows_sys::Win32::Foundation::{GetLastError, LocalFree, ERROR_NOT_FOUND, FILETIME, HLOCAL};
use windows_sys::Win32::Security::Credentials::{
    CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE,
    CRED_TYPE_GENERIC,
};
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

pub const ANTIGRAVITY_CRED_TARGET: &str = "gemini:antigravity-unified";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyKeyLoaded {
    pub secret: String,
    pub key_prefix: String,
    pub key_last4: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotatedProxyKey {
    pub secret: String,
    pub key_prefix: String,
    pub key_last4: String,
    pub previous_cipher_bytes: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WinCredentialRecord {
    pub cred_type: u32,
    pub target_name: String,
    #[serde(default)]
    pub user_name: Option<String>,
    pub persist: u32,
    pub credential_blob: Vec<u8>,
}

struct LocalFreeGuard(*mut u8);

impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
        }
    }
}

struct CredFreeGuard(*mut CREDENTIALW);

impl Drop for CredFreeGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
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

fn cred_err(detail: impl Into<String>) -> ErrorPayload {
    let _ = detail.into();
    ErrorPayload::new(ErrorCode::ErrCredentialStore, MSG17_CREDENTIAL_STORE)
}

pub fn dpapi_encrypt(plain: &[u8]) -> Result<Vec<u8>, ErrorPayload> {
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plain.len()).map_err(|_| cred_err("DPAPI input too large"))?,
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
    let _guard = LocalFreeGuard(out_blob.pbData);
    if ok == 0 || out_blob.pbData.is_null() {
        let err = unsafe { GetLastError() };
        return Err(cred_err(format!("CryptProtectData failed: win32 {err}")));
    }
    let cipher = unsafe {
        std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec()
    };
    Ok(cipher)
}

pub fn dpapi_decrypt(cipher: &[u8]) -> Result<Vec<u8>, ErrorPayload> {
    if cipher.is_empty() {
        return Err(cred_err("Empty DPAPI ciphertext"));
    }
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(cipher.len()).map_err(|_| cred_err("DPAPI ciphertext too large"))?,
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
    let _guard = LocalFreeGuard(out_blob.pbData);
    if ok == 0 || out_blob.pbData.is_null() {
        let err = unsafe { GetLastError() };
        return Err(cred_err(format!("CryptUnprotectData failed: win32 {err}")));
    }
    let plain = unsafe {
        std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec()
    };
    Ok(plain)
}

fn generate_proxy_secret() -> String {
    let random_suffix = Alphanumeric.sample_string(&mut OsRng, 32);
    format!("{DEFAULT_KEY_PREFIX}{random_suffix}")
}

fn extract_key_last4(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    let start = chars.len().saturating_sub(4);
    chars[start..].iter().collect()
}

fn decrypt_proxy_secret_file(path: &Path) -> Result<String, ErrorPayload> {
    let cipher = fs::read(path)
        .map_err(|e| cred_err(format!("Failed to read proxy-key.dpapi: {e}")))?;
    let plain = dpapi_decrypt(&cipher)?;
    let secret = String::from_utf8(plain)
        .map_err(|_| cred_err("proxy-key.dpapi is not valid UTF-8"))?;
    if !secret.starts_with(DEFAULT_KEY_PREFIX) || secret.len() < DEFAULT_KEY_PREFIX.len() + 4 {
        return Err(cred_err("proxy-key.dpapi has invalid secret format"));
    }
    Ok(secret)
}

pub fn load_or_init_proxy_key(store: &Store) -> Result<ProxyKeyLoaded, ErrorPayload> {
    let path = store.proxy_key_path();
    let secret = if !path.exists() {
        let secret = generate_proxy_secret();
        let cipher = dpapi_encrypt(secret.as_bytes())?;
        atomic_write_bytes(&path, &cipher)
            .map_err(|e| cred_err(format!("Failed to write proxy-key.dpapi: {e}")))?;
        secret
    } else {
        decrypt_proxy_secret_file(&path)?
    };
    Ok(ProxyKeyLoaded {
        key_last4: extract_key_last4(&secret),
        key_prefix: DEFAULT_KEY_PREFIX.to_string(),
        secret,
    })
}

pub fn read_proxy_key(store: &Store) -> Result<String, ErrorPayload> {
    let path = store.proxy_key_path();
    if !path.exists() {
        return Err(ErrorPayload::new(ErrorCode::ErrNotFound, MSG20_NOT_FOUND));
    }
    decrypt_proxy_secret_file(&path)
}

pub fn rotate_proxy_key(store: &Store) -> Result<RotatedProxyKey, ErrorPayload> {
    let path = store.proxy_key_path();
    let previous_cipher_bytes = if path.exists() {
        fs::read(&path).ok()
    } else {
        None
    };

    let secret = generate_proxy_secret();
    let cipher = dpapi_encrypt(secret.as_bytes())?;
    atomic_write_bytes(&path, &cipher)
        .map_err(|e| cred_err(format!("Failed to write rotated proxy-key.dpapi: {e}")))?;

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
    let path = store.proxy_key_path();
    match previous_cipher_bytes {
        Some(bytes) => atomic_write_bytes(&path, bytes)
            .map_err(|e| cred_err(format!("Failed to restore proxy-key.dpapi: {e}"))),
        None => {
            if path.exists() {
                fs::remove_file(&path)
                    .map_err(|e| cred_err(format!("Failed to remove proxy-key.dpapi: {e}")))?;
            }
            Ok(())
        }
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
        return Err(cred_err(format!("CredReadW failed: win32 {err}")));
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
    let effective_target = if record.target_name.trim().is_empty() {
        target
    } else {
        record.target_name.as_str()
    };
    let target_w = str_to_wide_null(effective_target);
    let user_w = record.user_name.as_deref().map(str_to_wide_null);
    let blob_size = u32::try_from(record.credential_blob.len())
        .map_err(|_| cred_err("Credential blob too large"))?;

    let cred = CREDENTIALW {
        Flags: 0,
        Type: if record.cred_type == 0 {
            CRED_TYPE_GENERIC
        } else {
            record.cred_type
        },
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
        let err = unsafe { GetLastError() };
        return Err(cred_err(format!("CredWriteW failed: win32 {err}")));
    }
    Ok(())
}

fn cred_delete_target(target: &str) -> Result<(), ErrorPayload> {
    let target_w = str_to_wide_null(target);
    let ok = unsafe { CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        if err != ERROR_NOT_FOUND {
            return Err(cred_err(format!("CredDeleteW failed: win32 {err}")));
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
    let id = validate_account_id(account_id)?;
    let encoded = serde_json::to_vec(record)
        .map_err(|e| cred_err(format!("Failed to serialize credential record: {e}")))?;
    let cipher = dpapi_encrypt(&encoded)?;
    atomic_write_bytes(&store.antigravity_cred_path(id), &cipher)
        .map_err(|e| cred_err(format!("Failed to persist cred.dpapi: {e}")))
}

pub fn load_agy_cred_dpapi(
    store: &Store,
    account_id: &str,
) -> Result<WinCredentialRecord, ErrorPayload> {
    let id = validate_account_id(account_id)?;
    let path = store.antigravity_cred_path(id);
    let cipher = fs::read(&path)
        .map_err(|e| cred_err(format!("Failed to read cred.dpapi: {e}")))?;
    let plain = dpapi_decrypt(&cipher)?;
    serde_json::from_slice(&plain)
        .map_err(|e| cred_err(format!("Failed to parse cred.dpapi payload: {e}")))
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
}
