//! The group state on disk: one file, `nonce (24) ‖ XChaCha20-Poly1305`
//! under a 32-byte key derived from the root key, associated data
//! `nido-inbox/v1/groups-state`, replaced atomically on every save.

use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use nido_inbox_core::mailbox::Token;
use nido_inbox_core::rng::os_rng;
use nido_inbox_core::PROTOCOL_LABEL;
use zeroize::Zeroizing;

use crate::Res;

pub struct SealedFile {
    path: PathBuf,
    key: Zeroizing<[u8; 32]>,
}

fn aad() -> String {
    format!("{PROTOCOL_LABEL}/groups-state")
}

impl SealedFile {
    pub fn new(path: &Path, key: [u8; 32]) -> Self {
        Self {
            path: path.to_path_buf(),
            key: Zeroizing::new(key),
        }
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new_from_slice(&*self.key).expect("32-byte key")
    }

    /// The opened contents, or `None` if there is no file yet.
    pub fn load(&self) -> Res<Option<Zeroizing<Vec<u8>>>> {
        if !self.path.exists() {
            return Ok(None);
        }
        let bytes = std::fs::read(&self.path)
            .map_err(|e| format!("reading {}: {e}", self.path.display()))?;
        if bytes.len() < 24 {
            return Err(format!("{} is truncated", self.path.display()));
        }
        let (nonce, ct) = bytes.split_at(24);
        let nonce: [u8; 24] = nonce.try_into().expect("24 bytes");
        let aad = aad();
        self.cipher()
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: ct,
                    aad: aad.as_bytes(),
                },
            )
            .map(|p| Some(Zeroizing::new(p)))
            .map_err(|_| {
                format!(
                    "{} does not open with this inbox's key",
                    self.path.display()
                )
            })
    }

    pub fn save(&self, plaintext: &[u8]) -> Res<()> {
        let mut nonce = [0u8; 24];
        let random = Token::generate(&mut os_rng().map_err(|e| e.to_string())?);
        nonce.copy_from_slice(&random.as_bytes()[..24]);
        let aad = aad();
        let ct = self
            .cipher()
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| "could not seal the group state".to_string())?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ct);
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, &out).map_err(|e| format!("writing {}: {e}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, &self.path)
            .map_err(|e| format!("writing {}: {e}", self.path.display()))
    }
}
