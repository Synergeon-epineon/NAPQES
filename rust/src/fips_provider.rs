//! CAVP-validated provider backend for FIPS 140-3 builds (`fips_provider`).
//!
//! Every AEAD HMAC-SHA256 and every DRBG draw goes to the platform's
//! validated provider instead of the pure-Rust `hmac`/`sha2`/`rand` crates:
//!
//! | Platform | HMAC-SHA256 | DRBG |
//! |---|---|---|
//! | Windows 10+ | CNG HMAC-SHA256 pseudo-handle | `BCryptGenRandom` (system-preferred RNG) |
//! | Linux / macOS | OpenSSL 3 FIPS provider, `EVP_MAC` "HMAC" | `RAND_bytes` |
//!
//! An HMAC key is absorbed once into a provider context, which is duplicated
//! for each message (the provider-side equivalent of the pure-Rust one-block
//! shortcut). Output is byte-identical to the pure-Rust path; KAT-0 and the
//! v8 KATs check it at power-on. A provider failure is an unrecoverable module
//! error, so it panics.

#[cfg(target_os = "windows")]
mod cng {
    use windows_sys::Win32::Security::Cryptography::{
        BCryptCreateHash, BCryptDestroyHash, BCryptDuplicateHash, BCryptFinishHash, BCryptGenRandom,
        BCryptHashData, BCRYPT_HASH_HANDLE, BCRYPT_HMAC_SHA256_ALG_HANDLE, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
    };

    /// CNG pseudo-handles always use the primitive provider, which is the
    /// validated one; whether the Windows build is on a certificate is a
    /// deployment condition (CMVP_SUBMISSION.md B-2).
    pub(super) fn environment_check() -> Result<(), &'static str> {
        Ok(())
    }

    /// Keyed CNG HMAC-SHA256 object; CNG wipes the key state on destroy.
    pub(super) struct Key(BCRYPT_HASH_HANDLE);

    impl Key {
        pub(super) fn new(key: &[u8]) -> Self {
            let key_len = u32::try_from(key.len()).expect("HMAC key longer than u32::MAX");
            let mut h: BCRYPT_HASH_HANDLE = std::ptr::null_mut();
            // SAFETY: `key` is valid for `key_len` bytes; CNG allocates the hash object.
            let status = unsafe {
                BCryptCreateHash(BCRYPT_HMAC_SHA256_ALG_HANDLE, &mut h, std::ptr::null_mut(), 0, key.as_ptr(), key_len, 0)
            };
            assert_eq!(status, 0, "CNG BCryptCreateHash failed: {status:#010x}");
            Key(h)
        }

        pub(super) fn mac(&self, data: &[u8]) -> [u8; 32] {
            let mut h: BCRYPT_HASH_HANDLE = std::ptr::null_mut();
            let mut out = [0u8; 32];
            // SAFETY: `self.0` is a live keyed hash; `h` is destroyed before returning.
            unsafe {
                let status = BCryptDuplicateHash(self.0, &mut h, std::ptr::null_mut(), 0, 0);
                assert_eq!(status, 0, "CNG BCryptDuplicateHash failed: {status:#010x}");
                for chunk in data.chunks(u32::MAX as usize) {
                    let status = BCryptHashData(h, chunk.as_ptr(), chunk.len() as u32, 0);
                    assert_eq!(status, 0, "CNG BCryptHashData failed: {status:#010x}");
                }
                let status = BCryptFinishHash(h, out.as_mut_ptr(), 32, 0);
                BCryptDestroyHash(h);
                assert_eq!(status, 0, "CNG BCryptFinishHash failed: {status:#010x}");
            }
            out
        }
    }

    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: the handle came from BCryptCreateHash and is destroyed once.
            unsafe { BCryptDestroyHash(self.0) };
        }
    }

    /// SP 800-90A CTR_DRBG of the CNG system-preferred RNG.
    pub(super) fn random_bytes(buf: &mut [u8]) {
        for chunk in buf.chunks_mut(u32::MAX as usize) {
            // SAFETY: the pointer is valid for `chunk.len()` writable bytes.
            let status = unsafe {
                BCryptGenRandom(std::ptr::null_mut(), chunk.as_mut_ptr(), chunk.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG)
            };
            assert_eq!(status, 0, "CNG BCryptGenRandom failed: {status:#010x}");
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod ossl {
    use openssl_sys as ffi;
    use std::sync::OnceLock;

    /// HMAC fetched from the FIPS provider and its `digest=SHA2-256` parameter.
    struct Shared {
        mac: *mut ffi::EVP_MAC,
        params: *mut ffi::OSSL_PARAM,
    }
    // SAFETY: both are created once, never mutated or freed afterwards, and
    // OpenSSL allows a fetched EVP_MAC and a parameter array to be read from
    // any thread.
    unsafe impl Send for Shared {}
    unsafe impl Sync for Shared {}

    fn shared() -> Result<&'static Shared, &'static str> {
        static SHARED: OnceLock<Result<Shared, &'static str>> = OnceLock::new();
        SHARED
            .get_or_init(|| {
                openssl::init();
                // SAFETY: null selects the default library context; strings are NUL-terminated.
                unsafe {
                    let mac = ffi::EVP_MAC_fetch(std::ptr::null_mut(), c"HMAC".as_ptr(), c"fips=yes".as_ptr());
                    if mac.is_null() {
                        return Err("OpenSSL FIPS provider is not loaded (no FIPS HMAC)");
                    }
                    let bld = ffi::OSSL_PARAM_BLD_new();
                    let pushed = !bld.is_null()
                        && ffi::OSSL_PARAM_BLD_push_utf8_string(bld, c"digest".as_ptr(), c"SHA2-256".as_ptr(), 0) == 1;
                    let params = if pushed { ffi::OSSL_PARAM_BLD_to_param(bld) } else { std::ptr::null_mut() };
                    ffi::OSSL_PARAM_BLD_free(bld);
                    if params.is_null() {
                        ffi::EVP_MAC_free(mac);
                        return Err("OpenSSL could not build the HMAC parameters");
                    }
                    Ok(Shared { mac, params })
                }
            })
            .as_ref()
            .map_err(|e| *e)
    }

    /// The default library context must require `fips=yes`, so no operation
    /// can fall back to the non-validated default provider, and the FIPS
    /// provider must supply HMAC.
    pub(super) fn environment_check() -> Result<(), &'static str> {
        openssl::init();
        // SAFETY: a null context selects the default library context.
        if unsafe { ffi::EVP_default_properties_is_fips_enabled(std::ptr::null_mut()) } != 1 {
            return Err("OpenSSL default properties do not require fips=yes (set OPENSSL_CONF to a FIPS configuration)");
        }
        shared().map(|_| ())
    }

    /// Keyed `EVP_MAC_CTX`; freeing it cleanses the key state.
    pub(super) struct Key(*mut ffi::EVP_MAC_CTX);

    impl Key {
        pub(super) fn new(key: &[u8]) -> Self {
            let s = shared().expect("FIPS provider check must pass before HMAC");
            // SAFETY: `s.mac` and `s.params` live for the process; `key` is valid for its length.
            unsafe {
                let ctx = ffi::EVP_MAC_CTX_new(s.mac);
                assert!(!ctx.is_null(), "OpenSSL EVP_MAC_CTX_new failed");
                if ffi::EVP_MAC_init(ctx, key.as_ptr(), key.len(), s.params) != 1 {
                    ffi::EVP_MAC_CTX_free(ctx);
                    panic!("OpenSSL EVP_MAC_init failed (key of {} bytes)", key.len());
                }
                Key(ctx)
            }
        }

        pub(super) fn mac(&self, data: &[u8]) -> [u8; 32] {
            let mut out = [0u8; 32];
            let mut len = 0usize;
            // SAFETY: `self.0` is a live keyed context; the duplicate is freed before returning.
            unsafe {
                let ctx = ffi::EVP_MAC_CTX_dup(self.0);
                assert!(!ctx.is_null(), "OpenSSL EVP_MAC_CTX_dup failed");
                let ok = ffi::EVP_MAC_update(ctx, data.as_ptr(), data.len()) == 1
                    && ffi::EVP_MAC_final(ctx, out.as_mut_ptr(), &mut len, out.len()) == 1;
                ffi::EVP_MAC_CTX_free(ctx);
                assert!(ok && len == 32, "OpenSSL HMAC computation failed");
            }
            out
        }
    }

    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: the context came from EVP_MAC_CTX_new and is freed once.
            unsafe { ffi::EVP_MAC_CTX_free(self.0) };
        }
    }

    /// DRBG of the OpenSSL FIPS provider (SP 800-90A).
    pub(super) fn random_bytes(buf: &mut [u8]) {
        openssl::rand::rand_bytes(buf).expect("OpenSSL RAND_bytes failed");
    }
}

#[cfg(target_os = "windows")]
use cng as backend;
#[cfg(not(target_os = "windows"))]
use ossl as backend;

/// Checks once per process that the validated provider is the one in use.
pub(crate) fn environment_check() -> Result<(), &'static str> {
    static RESULT: std::sync::OnceLock<Result<(), &'static str>> = std::sync::OnceLock::new();
    *RESULT.get_or_init(backend::environment_check)
}

fn require_environment() {
    if let Err(e) = environment_check() {
        panic!("FIPS provider check failed: {e}");
    }
}

/// HMAC-SHA256 key absorbed into the validated provider.
pub(crate) struct ProviderHmacKey(backend::Key);

impl ProviderHmacKey {
    pub(crate) fn new(key: &[u8]) -> Self {
        require_environment();
        Self(backend::Key::new(key))
    }

    pub(crate) fn mac(&self, data: &[u8]) -> [u8; 32] {
        self.0.mac(data)
    }
}

/// One-shot HMAC-SHA256 through the validated provider.
pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    ProviderHmacKey::new(key).mac(data)
}

/// RNG backed by the provider's approved DRBG; replaces `rand::thread_rng`
/// (a user-space ChaCha12 generator, not SP 800-90A) in FIPS builds.
pub(crate) struct ProviderRng;

impl rand::RngCore for ProviderRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        require_environment();
        backend::random_bytes(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl rand::CryptoRng for ProviderRng {}
