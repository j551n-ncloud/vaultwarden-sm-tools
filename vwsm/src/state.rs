//! The login of a machine account, saved for the next command, since the server limits how often one can log in. One
//! file per access token, encrypted with the key of that token, so the file alone is of no use.

use std::{
    env,
    ffi::OsString,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

use bitwarden_crypto::SymmetricCryptoKey;
use chrono::Utc;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    api::{decrypt, encrypt},
    token::AccessToken,
};

/// A session which runs out sooner than this may do so before the command is done.
const MARGIN_SECONDS: i64 = 60;

/// Far more than a session needs.
const MAX_BYTES: u64 = 64 * 1024;

/// Where the sessions are saved. `None` if that is turned off or there is no such place.
pub fn folder() -> Option<PathBuf> {
    folder_from(env::var_os("VWSM_STATE_DIR"), env::var_os("XDG_STATE_HOME"), env::var_os("HOME"))
}

fn folder_from(own: Option<OsString>, state_home: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    if let Some(own) = own.filter(|own| !own.is_empty()) {
        return (own != "none").then(|| own.into());
    }
    let absolute = |path: Option<OsString>| path.map(PathBuf::from).filter(|path| path.is_absolute());
    let state = absolute(state_home).or_else(|| Some(absolute(home)?.join(".local/state")))?;
    Some(state.join("vwsm"))
}

/// What a command needs from a login.
pub(crate) struct Session {
    pub bearer: String,
    /// As the server sent it
    pub encrypted_payload: String,
}

/// The file of one access token for one server.
pub(crate) struct Store {
    folder: PathBuf,
    path: PathBuf,
    key: SymmetricCryptoKey,
    server: String,
    warn: fn(&str),
}

impl Store {
    pub fn new(folder: &Path, token: &AccessToken, server: &str, warn: fn(&str)) -> Self {
        Self {
            folder: folder.to_owned(),
            // A parsed UUID, so it can't name anything outside of the folder
            path: folder.join(token.id.to_string()),
            key: token.key(),
            server: server.to_owned(),
            warn,
        }
    }

    /// `None` for whatever can't or must not be used, then the command logs in.
    pub fn load(&self) -> Option<Session> {
        let text = read_own_file(&self.path)?;
        let json: Value = serde_json::from_str(&decrypt(&text, &self.key).ok()?).ok()?;
        let valid_for = json["expires_at"].as_i64()?.saturating_sub(Utc::now().timestamp());
        if json["server"] != self.server.as_str() || valid_for <= MARGIN_SECONDS {
            return None;
        }
        Some(Session {
            bearer: json["bearer"].as_str()?.to_owned(),
            encrypted_payload: json["encrypted_payload"].as_str()?.to_owned(),
        })
    }

    /// A failure only costs another login, so the command goes on.
    pub fn save(&self, session: &Session, expires_in: i64) {
        let json = json!({
            "server": self.server,
            "bearer": session.bearer,
            "expires_at": Utc::now().timestamp().saturating_add(expires_in),
            "encrypted_payload": session.encrypted_payload,
        });
        let saved = encrypt(&json.to_string(), &self.key).is_ok_and(|text| self.write(&text).is_ok());
        if !saved {
            (self.warn)(&format!(
                "Warning: cannot save the session in {}, the next command will log in again",
                self.folder.display()
            ));
        }
    }

    pub fn remove(&self) {
        // If it stays, the next login replaces it
        let _ = fs::remove_file(&self.path);
    }

    /// Through a file of its own which is renamed, so two commands at the same time never leave half a file.
    fn write(&self, text: &str) -> io::Result<()> {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        builder.mode(0o700);
        builder.recursive(true).create(&self.folder)?;

        let temporary = self.folder.join(format!(".{}.tmp", Uuid::new_v4()));
        let mut options = fs::File::options();
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.write(true).create_new(true).open(&temporary)?;
        let written = file.write_all(text.as_bytes()).and_then(|()| {
            drop(file);
            fs::rename(&temporary, &self.path)
        });
        if written.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        written
    }
}

/// The content, if it is a regular file, not a link, which belongs to this user and which nobody else can read.
fn read_own_file(path: &Path) -> Option<String> {
    if !path.symlink_metadata().ok()?.is_file() {
        return None;
    }
    let mut options = fs::File::options();
    // In case it is replaced after the check: no link, and no waiting for the writer of a pipe
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = options.read(true).open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() {
        return None;
    }
    // SAFETY: it has no arguments and can't fail
    #[cfg(unix)]
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
        return None;
    }
    let mut text = String::new();
    file.take(MAX_BYTES).read_to_string(&mut text).ok()?;
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::Seed;

    const SERVER: &str = "https://vault.example.com";

    fn token(id: Uuid) -> AccessToken {
        AccessToken {
            id,
            client_secret: "CLIENT-SECRET".to_owned(),
            seed: Seed::random(),
        }
    }

    fn session() -> Session {
        Session {
            bearer: "BEARER".to_owned(),
            encrypted_payload: "2.PAYLOAD".to_owned(),
        }
    }

    fn warned(_: &str) {
        panic!("Nothing should be warned about")
    }

    /// A store in a folder which isn't there yet, with a saved session.
    fn saved() -> (PathBuf, AccessToken, Store) {
        let folder = env::temp_dir().join(Uuid::new_v4().to_string());
        let token = token(Uuid::new_v4());
        let store = Store::new(&folder, &token, SERVER, warned);
        store.save(&session(), 3600);
        (folder, token, store)
    }

    #[test]
    fn a_saved_session_is_read_back() {
        let (folder, token, store) = saved();
        let loaded = store.load().unwrap();
        assert_eq!((loaded.bearer, loaded.encrypted_payload), ("BEARER".to_owned(), "2.PAYLOAD".to_owned()));
        let path = folder.join(token.id.to_string());
        let text = fs::read_to_string(&path).unwrap();
        for secret in ["BEARER", "PAYLOAD", "CLIENT-SECRET", SERVER] {
            assert!(!text.contains(secret), "{secret}");
        }
        // No temporary file is left
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
        #[cfg(unix)]
        {
            assert_eq!(folder.metadata().unwrap().mode() & 0o777, 0o700);
            assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
        }
        store.remove();
        assert!(store.load().is_none());
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_session_which_runs_out_is_not_used() {
        let (folder, _, store) = saved();
        for expires_in in [-10, 0, 30, MARGIN_SECONDS] {
            store.save(&session(), expires_in);
            assert!(store.load().is_none(), "{expires_in}");
        }
        store.save(&session(), MARGIN_SECONDS + 30);
        assert!(store.load().is_some());
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_session_of_another_server_or_key_is_not_used() {
        let (folder, token, _) = saved();
        assert!(Store::new(&folder, &token, "https://other.example.com", warned).load().is_none());
        // The same id, so the same file
        let other = self::token(token.id);
        assert!(Store::new(&folder, &other, SERVER, warned).load().is_none());
        assert!(Store::new(&folder, &token, SERVER, warned).load().is_some());
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_changed_file_is_not_used() {
        let (folder, _, store) = saved();
        let text = fs::read(&store.path).unwrap();
        let mut changed = text.clone();
        let middle = changed.len() / 2;
        changed[middle] = if changed[middle] == b'A' {
            b'B'
        } else {
            b'A'
        };
        for broken in [changed.as_slice(), &text[..text.len() / 2], b"", b"\xff", b"{}"] {
            fs::write(&store.path, broken).unwrap();
            assert!(store.load().is_none());
        }
        fs::write(&store.path, text).unwrap();
        assert!(store.load().is_some());
        fs::remove_dir_all(folder).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_file_which_others_can_read_is_not_used() {
        use std::os::unix::fs::PermissionsExt;

        let (folder, _, store) = saved();
        for mode in [0o640, 0o604, 0o620, 0o666] {
            fs::set_permissions(&store.path, fs::Permissions::from_mode(mode)).unwrap();
            assert!(store.load().is_none(), "{mode:o}");
        }
        fs::set_permissions(&store.path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(store.load().is_some());
        fs::remove_dir_all(folder).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_not_used() {
        let (folder, _, store) = saved();
        let target = folder.join("target");
        fs::rename(&store.path, &target).unwrap();
        std::os::unix::fs::symlink(&target, &store.path).unwrap();
        assert!(store.load().is_none());
        // Saving replaces the link, not what it points to
        let before = fs::read(&target).unwrap();
        store.save(&session(), 3600);
        assert!(store.load().is_some());
        assert!(store.path.symlink_metadata().unwrap().is_file());
        assert_eq!(fs::read(&target).unwrap(), before);
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn an_id_which_is_no_uuid_never_gets_into_a_path() {
        // The only way to a store is with a parsed token
        for id in ["..", "../escape", "a/b", ""] {
            assert!(format!("0.{id}.secret:X8vbvA0bduihIDe/qrzIQQ==").parse::<AccessToken>().is_err(), "{id}");
        }
    }

    #[test]
    fn a_folder_which_cannot_be_used_is_only_warned_about() {
        use std::sync::atomic::{AtomicBool, Ordering};

        static WARNED: AtomicBool = AtomicBool::new(false);
        let folder = env::temp_dir().join(Uuid::new_v4().to_string());
        fs::write(&folder, b"file instead of a directory").unwrap();
        let store = Store::new(&folder, &token(Uuid::new_v4()), SERVER, |line| {
            assert!(!line.contains("BEARER") && !line.contains("PAYLOAD"), "{line}");
            WARNED.store(true, Ordering::Relaxed);
        });
        store.save(&session(), 3600);
        assert!(WARNED.load(Ordering::Relaxed));
        assert!(store.load().is_none());
        fs::remove_file(folder).unwrap();
    }

    #[test]
    fn the_folder_comes_from_the_environment() {
        let root = env::temp_dir();
        let some = |path: &Path| Some(path.as_os_str().to_owned());
        let (own, state, home) = (root.join("own"), root.join("state"), root.join("home"));
        assert_eq!(folder_from(some(&own), some(&state), some(&home)), Some(own));
        assert_eq!(folder_from(None, some(&state), some(&home)), Some(state.join("vwsm")));
        assert_eq!(folder_from(None, None, some(&home)), Some(home.join(".local/state/vwsm")));
        assert_eq!(
            folder_from(Some("".into()), Some("relative".into()), some(&home)),
            folder_from(None, None, some(&home))
        );
        assert_eq!(folder_from(Some("none".into()), some(&state), some(&home)), None);
        assert_eq!(folder_from(None, None, None), None);
        assert_eq!(folder_from(None, None, Some("relative".into())), None);
    }
}
