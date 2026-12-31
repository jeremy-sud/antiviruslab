//! Authenticated encryption (`ChaCha20-Poly1305`) and zeroized key management
//! for isolated quarantine artifacts.
//!
//! Each quarantined file is encrypted with a fresh 96-bit CSPRNG nonce and bound
//! via Additional Authenticated Data (AAD) to its quarantine entry UUID and original
//! `SHA-256` digest, preventing ciphertext substitution or tampering.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;

use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use zeroize::Zeroizing;

use crate::error::{QuarantineError, QuarantineResult};

/// Required byte length of the 256-bit ChaCha20-Poly1305 vault master key.
pub const MASTER_KEY_LEN: usize = 32;

/// Required byte length of a ChaCha20-Poly1305 96-bit AEAD nonce.
pub const NONCE_LEN: usize = 12;

/// Domain separation prefix embedded in every AEAD Additional Authenticated Data block.
const AAD_DOMAIN_PREFIX: &[u8] = b"aegis-edr-quarantine-v1:";

/// 256-bit symmetric master key held inside a [`Zeroizing`] memory guard so key
/// material is scrubbed automatically on drop.
#[derive(Clone)]
pub struct VaultKey {
    bytes: Zeroizing<[u8; MASTER_KEY_LEN]>,
}

impl std::fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VaultKey([REDACTED])")
    }
}

impl VaultKey {
    /// Generates a cryptographically secure random 256-bit key using the OS CSPRNG.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn generate() -> Self {
        let generated = ChaCha20Poly1305::generate_key(&mut OsRng);
        let mut raw = [0u8; MASTER_KEY_LEN];
        raw.copy_from_slice(generated.as_slice());
        Self {
            bytes: Zeroizing::new(raw),
        }
    }

    /// Constructs a [`VaultKey`] from an explicit 32-byte array.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn from_bytes(bytes: [u8; MASTER_KEY_LEN]) -> Self {
        Self {
            bytes: Zeroizing::new(bytes),
        }
    }

    /// Loads an existing 32-byte master key from `path`, or atomically generates and
    /// persists a new key with `0o600` owner-only permissions on Unix if missing.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn load_or_create(path: &Path) -> QuarantineResult<Self> {
        if path.exists() {
            let raw = fs::read(path).map_err(|err| QuarantineError::io_with_path(path, err))?;
            let key_bytes: [u8; MASTER_KEY_LEN] = raw.as_slice().try_into().map_err(|_| {
                QuarantineError::InvalidKey(format!(
                    "expected {} bytes in '{}', found {} bytes",
                    MASTER_KEY_LEN,
                    path.display(),
                    raw.len()
                ))
            })?;
            return Ok(Self::from_bytes(key_bytes));
        }

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|err| QuarantineError::io_with_path(parent, err))?;
        }

        let key = Self::generate();
        write_restricted_file(path, key.as_bytes())?;
        Ok(key)
    }

    /// Returns a slice view of the raw 32-byte key material.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn as_bytes(&self) -> &[u8; MASTER_KEY_LEN] {
        &self.bytes
    }
}

/// Ciphertext output of AEAD ChaCha20-Poly1305 encryption paired with its unique 96-bit nonce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedBlob {
    /// Unique 96-bit random nonce used for this encryption operation.
    pub nonce: [u8; NONCE_LEN],
    /// Ciphertext concatenated with the 16-byte Poly1305 authentication tag.
    pub ciphertext: Vec<u8>,
}

/// Constructs domain-separated Additional Authenticated Data (AAD) binding an encrypted
/// quarantine blob to its catalog entry UUID and original `SHA-256` digest.
///
/// Complexity: $O(|entry\_id| + |sha256|)$ time and space.
pub fn build_aad(entry_id: &str, sha256: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_DOMAIN_PREFIX.len() + entry_id.len() + 1 + sha256.len());
    aad.extend_from_slice(AAD_DOMAIN_PREFIX);
    aad.extend_from_slice(entry_id.as_bytes());
    aad.push(b':');
    aad.extend_from_slice(sha256.as_bytes());
    aad
}

/// Encrypts `plaintext` with `ChaCha20-Poly1305` under `key`, generating a fresh 96-bit
/// CSPRNG nonce and authenticating `aad`.
///
/// Complexity: $O(|plaintext| + |aad|)$ time and $O(|plaintext|)$ output space.
pub fn encrypt_blob(
    key: &VaultKey,
    plaintext: &[u8],
    aad: &[u8],
) -> QuarantineResult<EncryptedBlob> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key.as_bytes()));
    let generated_nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);

    let ciphertext = cipher
        .encrypt(
            &generated_nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| QuarantineError::Crypto("ChaCha20-Poly1305 encryption failed".to_string()))?;

    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(generated_nonce.as_slice());

    Ok(EncryptedBlob { nonce, ciphertext })
}

/// Decrypts and authenticates `ciphertext` with `ChaCha20-Poly1305` using `key`, `nonce`, and `aad`.
///
/// Any modification to the ciphertext, Poly1305 tag, nonce, or AAD fails with
/// [`QuarantineError::Crypto`].
///
/// Complexity: $O(|ciphertext| + |aad|)$ time and $O(|ciphertext|)$ output space.
pub fn decrypt_blob(
    key: &VaultKey,
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
) -> QuarantineResult<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key.as_bytes()));
    let nonce_ref = Nonce::from_slice(nonce);

    cipher
        .decrypt(
            nonce_ref,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| {
            QuarantineError::Crypto(
                "ChaCha20-Poly1305 decryption or authentication tag verification failed"
                    .to_string(),
            )
        })
}

/// Parses a 24-character hex string into a 12-byte ChaCha20-Poly1305 nonce.
///
/// Complexity: $O(1)$ time and space.
pub fn decode_nonce_hex(nonce_hex: &str) -> QuarantineResult<[u8; NONCE_LEN]> {
    let raw = hex::decode(nonce_hex)
        .map_err(|err| QuarantineError::Crypto(format!("invalid nonce hex encoding: {err}")))?;
    raw.as_slice().try_into().map_err(|_| {
        QuarantineError::Crypto(format!(
            "invalid nonce length: expected {NONCE_LEN} bytes, found {}",
            raw.len()
        ))
    })
}

/// Writes `bytes` to `path` with strict owner-only (`0o600` on Unix, NTFS DACL on Windows)
/// permissions and calls `sync_all`.
pub(crate) fn write_restricted_file(path: &Path, bytes: &[u8]) -> QuarantineResult<()> {
    let mut file = create_restricted_file(path)?;
    file.write_all(bytes)
        .map_err(|err| QuarantineError::io_with_path(path, err))?;
    file.sync_all()
        .map_err(|err| QuarantineError::io_with_path(path, err))?;
    drop(file);
    crate::acl::enforce_restricted_file_acl(path)?;
    Ok(())
}

#[cfg(unix)]
fn create_restricted_file(path: &Path) -> QuarantineResult<File> {
    use std::os::unix::fs::OpenOptionsExt;

    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|err| QuarantineError::io_with_path(path, err))
}

#[cfg(not(unix))]
fn create_restricted_file(path: &Path) -> QuarantineResult<File> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(|err| QuarantineError::io_with_path(path, err))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_tamper_detection() -> QuarantineResult<()> {
        let key = VaultKey::generate();
        let aad = build_aad("entry-123", "deadbeef");
        let plaintext = b"hostile payload safely sealed";

        let encrypted = encrypt_blob(&key, plaintext, &aad)?;
        assert_ne!(encrypted.ciphertext.as_slice(), plaintext);

        let decrypted = decrypt_blob(&key, &encrypted.nonce, &encrypted.ciphertext, &aad)?;
        assert_eq!(decrypted.as_slice(), plaintext);

        // Flipping 1 bit in ciphertext must fail AEAD authentication.
        let mut tampered = encrypted.ciphertext.clone();
        tampered[0] ^= 0x01;
        assert!(matches!(
            decrypt_blob(&key, &encrypted.nonce, &tampered, &aad),
            Err(QuarantineError::Crypto(_))
        ));

        // Mismatched AAD must fail AEAD authentication.
        let wrong_aad = build_aad("entry-999", "deadbeef");
        assert!(matches!(
            decrypt_blob(&key, &encrypted.nonce, &encrypted.ciphertext, &wrong_aad),
            Err(QuarantineError::Crypto(_))
        ));
        Ok(())
    }

    #[test]
    fn key_persists_and_reloads_identically() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let key_path = dir.path().join("master.key");

        let first = VaultKey::load_or_create(&key_path)?;
        let second = VaultKey::load_or_create(&key_path)?;
        assert_eq!(first.as_bytes(), second.as_bytes());
        Ok(())
    }
}
