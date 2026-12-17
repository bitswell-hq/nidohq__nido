//! The CLI's home directory: where the key bundle, the sealed state and the
//! settings live.
//!
//! ```text
//! <home>/config.json   gateway and relay URLs, mail domain, how to unlock
//! <home>/bundle.json   the root key, wrapped by the passkey and by recovery
//! <home>/state.sealed  the alias list, sealed under the root key
//! ```

use std::path::{Path, PathBuf};

use nido_inbox_core::keys::{AeadCustody, KeyBundle, PrfSecret, RootKey, RootKeyCustody};
use nido_inbox_core::rng::os_rng;
use nido_inbox_core::state::{pickle, unpickle, InboxState};
use serde::{Deserialize, Serialize};

pub type Res<T> = Result<T, String>;

/// How this inbox's root key is unlocked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Unlock {
    /// A passkey's PRF output, handed in as `NIDO_INBOX_PRF_SECRET` (64 hex).
    Passkey,
    /// The labelled test key (test-stand-ins builds only).
    TestKey,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Config {
    pub gateway: String,
    pub relay: String,
    pub mail_domain: String,
    pub unlock: Unlock,
    /// File holding the gateway admin token, if alias changes are allowed
    /// from here.
    #[serde(default)]
    pub admin_token_file: Option<PathBuf>,
}

pub struct Home {
    pub dir: PathBuf,
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Res<T> {
    let bytes = std::fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("parsing {}: {e}", path.display()))
}

fn write_private(path: &Path, bytes: &[u8]) -> Res<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).map_err(|e| format!("writing {}: {e}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("writing {}: {e}", path.display()))
}

impl Home {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    pub fn exists(&self) -> bool {
        self.path("bundle.json").exists()
    }

    pub fn config(&self) -> Res<Config> {
        if !self.exists() {
            return Err(format!(
                "no inbox at {}: run `nido-inbox init` first",
                self.dir.display()
            ));
        }
        read_json(&self.path("config.json"))
    }

    pub fn save_config(&self, c: &Config) -> Res<()> {
        std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        write_private(
            &self.path("config.json"),
            &serde_json::to_vec_pretty(c).expect("serialisable"),
        )
    }

    pub fn bundle(&self) -> Res<KeyBundle> {
        read_json(&self.path("bundle.json"))
    }

    pub fn save_bundle(&self, b: &KeyBundle) -> Res<()> {
        write_private(
            &self.path("bundle.json"),
            &serde_json::to_vec_pretty(b).expect("serialisable"),
        )
    }

    pub fn load_state(&self, root: &RootKey) -> Res<InboxState> {
        let path = self.path("state.sealed");
        if !path.exists() {
            return Ok(InboxState::default());
        }
        let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
        unpickle(root, &bytes).map_err(|e| format!("opening {}: {e}", path.display()))
    }

    pub fn save_state(&self, root: &RootKey, state: &InboxState) -> Res<()> {
        let mut rng = os_rng().map_err(|e| e.to_string())?;
        let bytes = pickle(root, state, &mut rng).map_err(|e| e.to_string())?;
        write_private(&self.path("state.sealed"), &bytes)
    }

    /// Unlock the root key the configured way.
    pub fn unlock(&self, config: &Config) -> Res<RootKey> {
        let bundle = self.bundle()?;
        let prf = prf_secret(config.unlock, &bundle.prf_salt)?;
        AeadCustody
            .unwrap(&bundle, &prf)
            .map_err(|e| format!("unlocking the inbox: {e}"))
    }

    pub fn admin_token(&self, config: &Config) -> Res<String> {
        if let Ok(t) = std::env::var("NIDO_INBOX_ADMIN_TOKEN") {
            return Ok(t.trim().to_string());
        }
        let path = config
            .admin_token_file
            .as_ref()
            .ok_or("no admin token: set NIDO_INBOX_ADMIN_TOKEN or init with --admin-token-file")?;
        std::fs::read_to_string(path)
            .map(|s| s.trim().to_string())
            .map_err(|e| format!("reading {}: {e}", path.display()))
    }
}

/// The PRF secret for `salt`, the configured way.
pub fn prf_secret(unlock: Unlock, salt: &[u8; 32]) -> Res<PrfSecret> {
    match unlock {
        Unlock::Passkey => {
            let hex = std::env::var("NIDO_INBOX_PRF_SECRET").map_err(|_| {
                format!(
                    "this inbox is unlocked by a passkey: evaluate its PRF with salt {} and \
                     set NIDO_INBOX_PRF_SECRET to the 32-byte result (hex)",
                    hex::encode(salt)
                )
            })?;
            let bytes: [u8; 32] = hex::decode(hex.trim())
                .ok()
                .and_then(|v| v.try_into().ok())
                .ok_or("NIDO_INBOX_PRF_SECRET must be 64 hex characters")?;
            Ok(PrfSecret::from_bytes(bytes))
        }
        Unlock::TestKey => test_prf(salt),
    }
}

#[cfg(feature = "test-stand-ins")]
fn test_prf(salt: &[u8; 32]) -> Res<PrfSecret> {
    use nido_inbox_core::keys::{PrfSource, TestPrf, TEST_KEY_BANNER};
    eprintln!("{TEST_KEY_BANNER}");
    TestPrf.prf_secret(salt).map_err(|e| e.to_string())
}

#[cfg(not(feature = "test-stand-ins"))]
fn test_prf(_: &[u8; 32]) -> Res<PrfSecret> {
    Err("this inbox uses the labelled test key: rebuild with --features test-stand-ins".into())
}
