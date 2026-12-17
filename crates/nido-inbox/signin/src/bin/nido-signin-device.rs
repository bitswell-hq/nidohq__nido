//! `nido-signin-device`: the user's device in the Sign in with Nido demo.
//!
//! ```sh
//! nido-signin-device init  --home ./alice
//! nido-signin-device pool  --home ./alice --count 5 > pool.json   # upload to the provider
//! nido-signin-device inbox --home ./alice --relay http://127.0.0.1:8790
//! ```
//!
//! The root key is unlocked by the labelled test PRF, so this binary only
//! exists in `test-stand-ins` builds.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use nido_inbox_core::keys::{
    AeadCustody, KeyBundle, PrfSource, RecoveryKey, RootKey, RootKeyCustody, TestPrf,
    TEST_KEY_BANNER,
};
use nido_inbox_core::rng::os_rng;
use nido_inbox_core::state::{pickle, unpickle, InboxState};
use nido_inbox_relay::client::HttpMailbox;
use nido_inbox_signin::{new_pool, read_inbox};
use serde::{Deserialize, Serialize};

#[derive(Parser)]
#[command(about = "The user's device in the Sign in with Nido demo (test key)")]
struct Args {
    /// Directory holding this device's wrapped root key and sealed state.
    #[arg(long, global = true, default_value = ".")]
    home: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Make a root key, wrapped by the test PRF and a recovery key.
    Init,
    /// Derive new aliases for the provider to hand out; prints the pool JSON.
    Pool {
        #[arg(long, default_value_t = 5)]
        count: usize,
        #[arg(long, default_value = nido_inbox_core::DEFAULT_MAIL_DOMAIN)]
        mail_domain: String,
    },
    /// Fetch and open the mail in every mailbox of this device's pool.
    Inbox {
        #[arg(long, env = "NIDO_RELAY_URL")]
        relay: String,
        /// The user's name address, if the provider gave a pool entry to it.
        #[arg(long)]
        name_address: Option<String>,
    },
}

#[derive(Serialize, Deserialize)]
struct Device {
    key_bundle: KeyBundle,
    /// The pickled [`InboxState`], hex.
    state: String,
}

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("nido-signin-device: {msg}");
    std::process::exit(1)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn device_file(home: &Path) -> PathBuf {
    home.join("device.json")
}

fn load(home: &Path) -> (Device, RootKey, InboxState) {
    let path = device_file(home);
    let bytes = std::fs::read(&path)
        .unwrap_or_else(|e| fail(format!("reading {}: {e} (run init first)", path.display())));
    let device: Device = serde_json::from_slice(&bytes).unwrap_or_else(|e| fail(e));
    let prf = TestPrf
        .prf_secret(&device.key_bundle.prf_salt)
        .unwrap_or_else(|e| fail(e));
    let root = AeadCustody
        .unwrap(&device.key_bundle, &prf)
        .unwrap_or_else(|e| fail(e));
    let pickled = hex::decode(&device.state).unwrap_or_else(|e| fail(e));
    let state = unpickle(&root, &pickled).unwrap_or_else(|e| fail(e));
    (device, root, state)
}

fn save(home: &Path, key_bundle: KeyBundle, root: &RootKey, state: &InboxState) {
    let mut rng = os_rng().unwrap_or_else(|e| fail(e));
    let pickled = pickle(root, state, &mut rng).unwrap_or_else(|e| fail(e));
    let device = Device {
        key_bundle,
        state: hex::encode(pickled),
    };
    let json = serde_json::to_vec_pretty(&device).expect("serialisable");
    let path = device_file(home);
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, json)
        .and_then(|_| std::fs::rename(&tmp, &path))
        .unwrap_or_else(|e| fail(format!("writing {}: {e}", path.display())));
}

fn main() {
    let args = Args::parse();
    eprintln!("{TEST_KEY_BANNER}");
    match args.command {
        Command::Init => {
            std::fs::create_dir_all(&args.home).unwrap_or_else(|e| fail(e));
            if device_file(&args.home).exists() {
                fail(format!(
                    "{} already exists",
                    device_file(&args.home).display()
                ));
            }
            let mut rng = os_rng().unwrap_or_else(|e| fail(e));
            let root = RootKey::generate(&mut rng);
            let salt = KeyBundle::new_prf_salt(&mut rng);
            let prf = TestPrf.prf_secret(&salt).unwrap_or_else(|e| fail(e));
            let recovery = RecoveryKey::generate(&mut rng);
            let bundle = AeadCustody
                .wrap(&root, salt, &prf, &recovery, &mut rng)
                .unwrap_or_else(|e| fail(e));
            save(&args.home, bundle, &root, &InboxState::default());
            eprintln!("device ready in {}", args.home.display());
        }
        Command::Pool { count, mail_domain } => {
            let (device, root, mut state) = load(&args.home);
            let mut rng = os_rng().unwrap_or_else(|e| fail(e));
            let (records, pool) = new_pool(&root, count, &mail_domain, now(), &mut rng);
            state.aliases.extend(records);
            save(&args.home, device.key_bundle, &root, &state);
            println!(
                "{}",
                serde_json::to_string_pretty(&pool).expect("serialisable")
            );
        }
        Command::Inbox {
            relay,
            name_address,
        } => {
            let (_, root, state) = load(&args.home);
            let mail = read_inbox(
                &root,
                &state.aliases,
                name_address.as_deref(),
                &HttpMailbox::new(&relay),
            )
            .unwrap_or_else(|e| fail(e));
            println!(
                "{}",
                serde_json::to_string_pretty(&mail).expect("serialisable")
            );
        }
    }
}
