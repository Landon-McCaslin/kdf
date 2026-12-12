#![forbid(unsafe_code)]

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use std::fmt;
use zeroize::Zeroizing;

pub const KDF_VERSION: u32 = 1;

pub const KEY_LEN: usize = 32;

pub const MAX_KEY_LEN: usize = 255 * 32;

pub const SALT_LEN: usize = 16;

const ROOT_LEN: usize = 32;
const ROOT_DOMAIN: &[u8] = b"mastery/kdf/v1/root";
const KEY_DOMAIN: &[u8] = b"mastery/kdf/v1/key";
const SIZED_KEY_DOMAIN: &[u8] = b"mastery/kdf/v1/sized-key";

/// Argon2id resource costs. Changing any field changes the derived keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkFactor {
    pub memory_kib: u32,
    pub iterations: u32,
    // Does not guarantee actual parallelism
    pub parallelism: u32,
}

impl Default for WorkFactor {
    fn default() -> Self {
        Self {
            memory_kib: 64 * 1024,
            iterations: 3,
            parallelism: 1,
        }
    }
}

#[derive(Debug)]
pub enum KdfError {
    SaltTooShort,
    Argon2(argon2::Error),
    Random(getrandom::Error),
}

impl fmt::Display for KdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SaltTooShort => write!(f, "salt must contain at least {SALT_LEN} bytes"),
            Self::Argon2(error) => write!(f, "Argon2 key derivation failed: {error}"),
            Self::Random(error) => write!(f, "salt generation failed: {error}"),
        }
    }
}

impl std::error::Error for KdfError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SaltTooShort => None,
            Self::Argon2(error) => Some(error),
            Self::Random(error) => Some(error),
        }
    }
}

/// Key length is outside the supported range of 1 through [`MAX_KEY_LEN`] bytes.
#[derive(Debug)]
pub struct InvalidKeyLength;

impl fmt::Display for InvalidKeyLength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "key length must be 1 through {MAX_KEY_LEN} bytes")
    }
}

impl std::error::Error for InvalidKeyLength {}

/// Salt just uses a call to random from the OS
pub fn generate_salt() -> Result<[u8; SALT_LEN], KdfError> {
    let mut salt = [0; SALT_LEN];
    getrandom::fill(&mut salt).map_err(KdfError::Random)?;
    Ok(salt)
}

/// Secret root material from which keys can be derived without rerunning Argon2.
pub struct KeyDeriver {
    root: Zeroizing<[u8; ROOT_LEN]>,
}

impl KeyDeriver {
    /// Perform Argon2id v1.3 with the given password, salt, and work factor.
    pub fn new(password: &[u8], salt: &[u8], work_factor: WorkFactor) -> Result<Self, KdfError> {
        if salt.len() < SALT_LEN {
            return Err(KdfError::SaltTooShort);
        }
        let params = Params::new(
            work_factor.memory_kib,
            work_factor.iterations,
            work_factor.parallelism,
            Some(ROOT_LEN),
        )
        .map_err(KdfError::Argon2)?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut root = Zeroizing::new([0; ROOT_LEN]);
        argon2
            .hash_password_into(password, salt, root.as_mut())
            .map_err(KdfError::Argon2)?;
        Ok(Self { root })
    }

    /// Derive a deterministic 256-bit key for a purpose and index.
    pub fn derive_key(&self, context: &[u8], index: u64) -> DerivedKey {
        let mut bytes = Zeroizing::new([0; KEY_LEN]);
        self.expand_key(context, index, bytes.as_mut());
        DerivedKey { bytes }
    }

    /// Derive a deterministic key of 1 through [`MAX_KEY_LEN`] bytes.
    pub fn derive_key_with_length(
        &self,
        context: &[u8],
        index: u64,
        key_length: usize,
    ) -> Result<VariableLengthKey, InvalidKeyLength> {
        if !(1..=MAX_KEY_LEN).contains(&key_length) {
            return Err(InvalidKeyLength);
        }
        let mut bytes = Zeroizing::new(vec![0; key_length]);
        self.expand_key(context, index, bytes.as_mut_slice());
        Ok(VariableLengthKey { bytes })
    }

    fn expand_key(&self, context: &[u8], index: u64, output: &mut [u8]) {
        let hkdf = Hkdf::<Sha256>::new(Some(ROOT_DOMAIN), self.root.as_ref());
        let index = index.to_be_bytes();
        let key_length = (output.len() as u16).to_be_bytes();
        // Keep the original HKDF input for existing 32-byte keys.
        let info: &[&[u8]] = if output.len() == KEY_LEN {
            &[KEY_DOMAIN, &index, context]
        } else {
            &[SIZED_KEY_DOMAIN, &key_length, &index, context]
        };
        hkdf.expand_multi_info(info, output)
            .expect("key length is within HKDF-SHA256's output limit");
    }
}

// A 32-byte secret key whose owned buffer is zeroized on drop.
pub struct DerivedKey {
    bytes: Zeroizing<[u8; KEY_LEN]>,
}

impl DerivedKey {
    // Return raw bytes of key if needed elsewhere
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.bytes
    }
}

/// A secret key of the requested length whose owned buffer is zeroized on drop.
pub struct VariableLengthKey {
    bytes: Zeroizing<Vec<u8>>,
}

impl VariableLengthKey {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}
