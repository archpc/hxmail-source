//! macOS Keychain access for the read-only Fastmail JMAP token.
//!
//! Scope is deliberately narrow: one generic-password item, service
//! `ai.hermes.hxmail.fastmail`, account `fastmail-readonly`. Every query and
//! every write pins `kSecAttrSynchronizable = false` and the item is created
//! with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, so the token never
//! leaves this device and never syncs through iCloud.
//!
//! Nothing in this module logs, prints, formats or returns secret bytes except
//! `read_token`, whose caller is responsible for the value. `Debug` and
//! `Display` implementations are written by hand and contain only OSStatus
//! numbers and static text.

use core_foundation::base::TCFType;
use core_foundation::string::CFString;
use core_foundation_sys::base::{kCFAllocatorDefault, CFGetTypeID, CFIndex, CFRelease, CFTypeRef};
use core_foundation_sys::data::{
    CFDataCreate, CFDataGetBytePtr, CFDataGetLength, CFDataGetTypeID, CFDataRef,
};
use core_foundation_sys::dictionary::{
    kCFTypeDictionaryKeyCallBacks, kCFTypeDictionaryValueCallBacks, CFDictionaryCreateMutable,
    CFDictionaryRef, CFDictionarySetValue, CFMutableDictionaryRef,
};
use core_foundation_sys::number::{kCFBooleanFalse, kCFBooleanTrue};
use core_foundation_sys::string::CFStringRef;
use security_framework_sys::access_control::kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
use security_framework_sys::base::{errSecAuthFailed, errSecItemNotFound, errSecSuccess};
use security_framework_sys::item::{
    kSecAttrAccount, kSecAttrService, kSecAttrSynchronizable, kSecClass, kSecClassGenericPassword,
    kSecMatchLimit, kSecReturnData, kSecValueData,
};
use security_framework_sys::keychain_item::{
    SecItemAdd, SecItemCopyMatching, SecItemDelete, SecItemUpdate,
};
use std::ffi::c_void;
use std::fmt;
use std::ptr;

pub const SERVICE: &str = "ai.hermes.hxmail.fastmail";
pub const ACCOUNT: &str = "fastmail-readonly";

// Not exported by security-framework-sys at this version; values are from
// `<Security/SecBase.h>`.
const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;
const ERR_SEC_USER_CANCELED: i32 = -128;
const ERR_SEC_NOT_AVAILABLE: i32 = -25291;
const ERR_SEC_DECODE: i32 = -26275;
const ERR_SEC_SUCCESS: i32 = errSecSuccess;
const ERR_SEC_ITEM_NOT_FOUND: i32 = errSecItemNotFound;
const ERR_SEC_AUTH_FAILED: i32 = errSecAuthFailed;

/// Result of a non-revealing probe of the token item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenStatus {
    Present,
    Missing,
    Locked,
    Error(String),
}

impl fmt::Display for TokenStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TokenStatus::Present => f.write_str("present"),
            TokenStatus::Missing => f.write_str("missing"),
            TokenStatus::Locked => f.write_str("locked"),
            TokenStatus::Error(msg) => write!(f, "error: {msg}"),
        }
    }
}

/// A keychain failure that never carries secret material.
#[derive(Clone, PartialEq, Eq)]
pub enum KeychainError {
    Missing,
    Locked,
    Status(i32),
    InvalidUtf8,
    EmptySecret,
}

impl fmt::Debug for KeychainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for KeychainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeychainError::Missing => f.write_str("no token item in the keychain"),
            KeychainError::Locked => f.write_str("the keychain is locked"),
            KeychainError::Status(code) => write!(f, "keychain error (OSStatus {code})"),
            KeychainError::InvalidUtf8 => f.write_str("the stored token is not valid UTF-8"),
            KeychainError::EmptySecret => f.write_str("refusing to store an empty token"),
        }
    }
}

impl std::error::Error for KeychainError {}

extern "C" {
    static kSecAttrAccessible: CFStringRef;
    static kSecMatchLimitOne: CFStringRef;
    static kSecReturnAttributes: CFStringRef;
}

struct Dict(CFMutableDictionaryRef);

impl Dict {
    fn new() -> Self {
        let d = unsafe {
            CFDictionaryCreateMutable(
                kCFAllocatorDefault,
                0,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            )
        };
        Dict(d)
    }

    fn set(&self, key: CFStringRef, value: *const c_void) {
        unsafe { CFDictionarySetValue(self.0, key as *const c_void, value) }
    }

    fn set_str(&self, key: CFStringRef, value: &str) {
        let s = CFString::new(value);
        self.set(key, s.as_concrete_TypeRef() as *const c_void);
    }

    fn set_bool(&self, key: CFStringRef, value: bool) {
        let b = unsafe {
            if value {
                kCFBooleanTrue
            } else {
                kCFBooleanFalse
            }
        };
        self.set(key, b as *const c_void);
    }

    fn set_data(&self, key: CFStringRef, value: &[u8]) {
        let data =
            unsafe { CFDataCreate(kCFAllocatorDefault, value.as_ptr(), value.len() as CFIndex) };
        if data.is_null() {
            return;
        }
        self.set(key, data as *const c_void);
        unsafe { CFRelease(data as CFTypeRef) };
    }

    fn as_ref(&self) -> CFDictionaryRef {
        self.0
    }
}

impl Drop for Dict {
    fn drop(&mut self) {
        unsafe { CFRelease(self.0 as CFTypeRef) }
    }
}

/// The base query that every operation starts from. This is the one place that
/// pins the service, account, class, and the non-synchronizable scope.
fn base_query(service: &str, account: &str) -> Dict {
    let class = unsafe { kSecClass };
    let service_key = unsafe { kSecAttrService };
    let account_key = unsafe { kSecAttrAccount };
    let sync_key = unsafe { kSecAttrSynchronizable };
    let generic_password = unsafe { kSecClassGenericPassword };
    let d = Dict::new();
    d.set(class, generic_password as *const c_void);
    d.set_str(service_key, service);
    d.set_str(account_key, account);
    d.set_bool(sync_key, false);
    d
}

fn classify(status: i32) -> Result<(), KeychainError> {
    match status {
        ERR_SEC_SUCCESS => Ok(()),
        ERR_SEC_ITEM_NOT_FOUND => Err(KeychainError::Missing),
        ERR_SEC_INTERACTION_NOT_ALLOWED
        | ERR_SEC_AUTH_FAILED
        | ERR_SEC_USER_CANCELED
        | ERR_SEC_NOT_AVAILABLE => Err(KeychainError::Locked),
        other => Err(KeychainError::Status(other)),
    }
}

/// A token-store backend. The real implementation talks to the Security
/// framework; unit tests substitute an in-memory one so the suite never
/// touches (or prompts for) the developer's login keychain.
trait Backend {
    fn has_item(&self, service: &str, account: &str) -> Result<bool, KeychainError>;
    fn copy_secret(&self, service: &str, account: &str) -> Result<Option<Vec<u8>>, KeychainError>;
}

struct RealBackend;

impl Backend for RealBackend {
    fn has_item(&self, service: &str, account: &str) -> Result<bool, KeychainError> {
        let query = base_query(service, account);
        let return_attrs = unsafe { kSecReturnAttributes };
        let match_limit = unsafe { kSecMatchLimit };
        let limit_one = unsafe { kSecMatchLimitOne };
        query.set(return_attrs, unsafe { kCFBooleanTrue as *const c_void });
        query.set(match_limit, limit_one as *const c_void);
        let mut result: CFTypeRef = ptr::null();
        let status = unsafe { SecItemCopyMatching(query.as_ref(), &mut result) };
        if !result.is_null() {
            unsafe { CFRelease(result) };
        }
        match status {
            ERR_SEC_SUCCESS => Ok(true),
            ERR_SEC_ITEM_NOT_FOUND => Ok(false),
            other => Err(classify(other).unwrap_err()),
        }
    }

    fn copy_secret(&self, service: &str, account: &str) -> Result<Option<Vec<u8>>, KeychainError> {
        let query = base_query(service, account);
        let return_data = unsafe { kSecReturnData };
        let match_limit = unsafe { kSecMatchLimit };
        let limit_one = unsafe { kSecMatchLimitOne };
        query.set(return_data, unsafe { kCFBooleanTrue as *const c_void });
        query.set(match_limit, limit_one as *const c_void);
        let mut result: CFTypeRef = ptr::null();
        let status = unsafe { SecItemCopyMatching(query.as_ref(), &mut result) };
        match status {
            ERR_SEC_SUCCESS => {}
            ERR_SEC_ITEM_NOT_FOUND => return Ok(None),
            other => return Err(classify(other).unwrap_err()),
        }
        if result.is_null() {
            return Err(KeychainError::Status(status));
        }
        let is_data = unsafe { CFGetTypeID(result) == CFDataGetTypeID() };
        if !is_data {
            unsafe { CFRelease(result) };
            return Err(KeychainError::Status(ERR_SEC_DECODE));
        }
        let data = result as CFDataRef;
        let len = unsafe { CFDataGetLength(data) };
        let ptr = unsafe { CFDataGetBytePtr(data) };
        let bytes = if ptr.is_null() || len <= 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(ptr, len as usize) }.to_vec()
        };
        unsafe { CFRelease(result) };
        Ok(Some(bytes))
    }
}

fn token_status_with<B: Backend>(backend: &B) -> TokenStatus {
    match backend.has_item(SERVICE, ACCOUNT) {
        Ok(true) => TokenStatus::Present,
        Ok(false) => TokenStatus::Missing,
        Err(KeychainError::Missing) => TokenStatus::Missing,
        Err(KeychainError::Locked) => TokenStatus::Locked,
        Err(other) => TokenStatus::Error(other.to_string()),
    }
}

/// Probe the token item without returning or formatting any secret bytes.
pub fn token_status() -> TokenStatus {
    token_status_with(&RealBackend)
}

/// Read the token. The caller owns the returned string and must never log it.
pub fn read_token() -> Result<String, KeychainError> {
    match RealBackend.copy_secret(SERVICE, ACCOUNT)? {
        None => Err(KeychainError::Missing),
        Some(bytes) => String::from_utf8(bytes).map_err(|_| KeychainError::InvalidUtf8),
    }
}

/// Create or replace the token item. Existing items are updated in place so
/// their access-control list is preserved.
pub fn store_token(secret: &str) -> Result<(), KeychainError> {
    if secret.is_empty() {
        return Err(KeychainError::EmptySecret);
    }
    let query = base_query(SERVICE, ACCOUNT);
    let value_data = unsafe { kSecValueData };
    let accessible_key = unsafe { kSecAttrAccessible };
    let accessible_value = unsafe { kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly };
    let update = Dict::new();
    update.set_data(value_data, secret.as_bytes());
    update.set(accessible_key, accessible_value as *const c_void);
    let status = unsafe { SecItemUpdate(query.as_ref(), update.as_ref()) };
    match status {
        ERR_SEC_SUCCESS => Ok(()),
        ERR_SEC_ITEM_NOT_FOUND => {
            let add = base_query(SERVICE, ACCOUNT);
            add.set_data(value_data, secret.as_bytes());
            add.set(accessible_key, accessible_value as *const c_void);
            let status = unsafe { SecItemAdd(add.as_ref(), ptr::null_mut()) };
            classify(status)
        }
        other => Err(classify(other).unwrap_err()),
    }
}

/// Remove the token item. A missing item is success: deletion is idempotent.
pub fn delete_token() -> Result<(), KeychainError> {
    let query = base_query(SERVICE, ACCOUNT);
    let status = unsafe { SecItemDelete(query.as_ref()) };
    match status {
        ERR_SEC_SUCCESS | ERR_SEC_ITEM_NOT_FOUND => Ok(()),
        other => Err(classify(other).unwrap_err()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        value: Result<Option<Vec<u8>>, KeychainError>,
    }

    impl Backend for Fake {
        fn has_item(&self, _s: &str, _a: &str) -> Result<bool, KeychainError> {
            self.value.clone().map(|v| v.is_some())
        }
        fn copy_secret(&self, _s: &str, _a: &str) -> Result<Option<Vec<u8>>, KeychainError> {
            self.value.clone()
        }
    }

    #[test]
    fn ksec_attr_accessible_links_real_security_framework_pdmn_key() {
        let cf = unsafe { CFString::wrap_under_get_rule(kSecAttrAccessible) };
        assert_eq!(cf.to_string(), "pdmn");
        let m1 = unsafe { CFString::wrap_under_get_rule(kSecMatchLimitOne) };
        assert_eq!(m1.to_string(), "m_LimitOne");
    }

    #[test]
    fn status_is_present_missing_or_locked_and_never_carries_the_secret() {
        let present = Fake {
            value: Ok(Some(b"super-secret-token".to_vec())),
        };
        assert_eq!(token_status_with(&present), TokenStatus::Present);
        assert!(!format!("{:?}", token_status_with(&present)).contains("super-secret"));

        let missing = Fake { value: Ok(None) };
        assert_eq!(token_status_with(&missing), TokenStatus::Missing);

        let locked = Fake {
            value: Err(KeychainError::Locked),
        };
        assert_eq!(token_status_with(&locked), TokenStatus::Locked);

        let broken = Fake {
            value: Err(KeychainError::Status(-1)),
        };
        let status = token_status_with(&broken);
        assert!(matches!(status, TokenStatus::Error(_)));
        assert!(!format!("{status:?}").contains("super-secret"));
    }

    #[test]
    fn error_display_carries_only_status_codes() {
        let err = KeychainError::Status(-25308);
        let text = format!("{err} {err:?}");
        assert!(text.contains("-25308"));
        assert!(!text.contains("token"));
    }

    #[test]
    fn empty_secret_is_refused_before_touching_the_keychain() {
        assert_eq!(store_token(""), Err(KeychainError::EmptySecret));
    }
}
