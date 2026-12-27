//! ML-KEM-768 key wrapping + chunked AES-256-GCM.
use std::{io::Write, path::Path};

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm,
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use ml_kem::{
    kem::{Decapsulate, Encapsulate},
    DecapsulationKey768, Seed,
};
use zeroize::Zeroizing;

pub const CHUNK: usize = 64 * 1024;
pub const TAG: usize = 16;
pub type FileKey = Zeroizing<[u8; 32]>;

pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| anyhow!("rng: {e}"))?;
    Ok(b)
}

pub struct MasterKey(DecapsulationKey768);

pub struct Wrapped {
    pub kem_ct: Vec<u8>,
    pub key_ct: Vec<u8>,
}

impl MasterKey {
    pub fn from_seed(seed: [u8; 64]) -> Self {
        Self(DecapsulationKey768::from_seed(Seed::from(seed)))
    }

    /// Loads the 64-byte seed. Creates it (mode 0600) only if `may_create`.
    pub fn load(path: &Path, may_create: bool) -> Result<Self> {
        if path.exists() {
            let bytes = Zeroizing::new(std::fs::read(path)?);
            let seed: [u8; 64] = bytes.as_slice().try_into().context("key file must be 64 bytes")?;
            return Ok(Self::from_seed(seed));
        }
        ensure!(may_create, "key file missing but encrypted files exist; restore it");
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let seed = Zeroizing::new(random::<64>()?);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut f = opts.open(path)?;
        f.write_all(seed.as_slice())?;
        f.sync_all()?;
        Ok(Self::from_seed(*seed))
    }

    pub fn wrap(&self, file_id: &str, key: &FileKey) -> Result<Wrapped> {
        let (kem_ct, shared) = self.0.encapsulation_key().encapsulate();
        // The shared secret is fresh per call, so a fixed nonce is never reused.
        let key_ct = cipher(shared.as_slice())?
            .encrypt(&[0u8; 12].into(), Payload { msg: key.as_slice(), aad: file_id.as_bytes() })
            .map_err(|_| anyhow!("key wrap failed"))?;
        Ok(Wrapped { kem_ct: kem_ct.to_vec(), key_ct })
    }

    pub fn unwrap(&self, file_id: &str, w: &Wrapped) -> Result<FileKey> {
        let Ok(ct) = w.kem_ct.as_slice().try_into() else {
            bail!("bad KEM ciphertext length");
        };
        let shared = self.0.decapsulate(&ct);
        let plain = Zeroizing::new(
            cipher(shared.as_slice())?
                .decrypt(&[0u8; 12].into(), Payload { msg: &w.key_ct, aad: file_id.as_bytes() })
                .map_err(|_| anyhow!("key unwrap failed"))?,
        );
        Ok(Zeroizing::new(plain.as_slice().try_into()?))
    }
}

fn cipher(key: &[u8]) -> Result<Aes256Gcm> {
    Aes256Gcm::new_from_slice(key).map_err(|_| anyhow!("bad key length"))
}

/// Nonce = chunk index + "is last" flag. Unique because each file has its own key.
fn nonce(index: u64, last: bool) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[3..11].copy_from_slice(&index.to_be_bytes());
    n[11] = last as u8;
    n
}

pub struct ChunkCipher {
    cipher: Aes256Gcm,
    file_id: String,
}

impl ChunkCipher {
    pub fn new(key: &FileKey, file_id: &str) -> Result<Self> {
        Ok(Self { cipher: cipher(key.as_slice())?, file_id: file_id.to_owned() })
    }

    pub fn seal(&self, index: u64, last: bool, plain: &[u8]) -> Result<Vec<u8>> {
        self.cipher
            .encrypt(&nonce(index, last).into(), Payload { msg: plain, aad: self.file_id.as_bytes() })
            .map_err(|_| anyhow!("encrypt failed"))
    }

    pub fn open(&self, index: u64, last: bool, sealed: &[u8]) -> Result<Vec<u8>> {
        self.cipher
            .decrypt(&nonce(index, last).into(), Payload { msg: sealed, aad: self.file_id.as_bytes() })
            .map_err(|_| anyhow!("chunk {index} failed authentication"))
    }
}

pub fn chunk_count(size: u64) -> u64 {
    size.div_ceil(CHUNK as u64).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_roundtrip_and_binding() {
        let master = MasterKey::from_seed([1; 64]);
        let key = Zeroizing::new([9; 32]);
        let w = master.wrap("file-a", &key).unwrap();
        assert_eq!(w.kem_ct.len(), 1088);
        assert_eq!(*master.unwrap("file-a", &w).unwrap(), *key);
        assert!(master.unwrap("file-b", &w).is_err());
        assert!(MasterKey::from_seed([2; 64]).unwrap("file-a", &w).is_err());
    }

    #[test]
    fn chunk_rejects_tamper_reorder_truncation() {
        let c = ChunkCipher::new(&Zeroizing::new([3; 32]), "f").unwrap();
        let mut ct = c.seal(0, false, b"hello").unwrap();
        assert_eq!(c.open(0, false, &ct).unwrap(), b"hello");
        assert!(c.open(1, false, &ct).is_err());
        assert!(c.open(0, true, &ct).is_err());
        ct[0] ^= 1;
        assert!(c.open(0, false, &ct).is_err());
    }

    #[test]
    fn chunk_counts() {
        let c = CHUNK as u64;
        for (size, n) in [(0, 1), (1, 1), (c, 1), (c + 1, 2), (3 * c, 3)] {
            assert_eq!(chunk_count(size), n);
        }
    }

    #[test]
    fn missing_key_is_not_silently_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k");
        assert!(MasterKey::load(&path, false).is_err());
        assert!(!path.exists());
    }
}
