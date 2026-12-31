//! The id of this device. The server lists every id it sees as a device of the account, so it is kept in a file.

use std::{
    env, fs,
    io::{self, Read, Seek, Write},
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use uuid::Uuid;

/// In the config folder of the user. If it can't be stored there, a new one each time still works.
pub(crate) fn id() -> Uuid {
    let config = env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| env::home_dir().map(|home| home.join(".config")));
    id_in(config.as_deref())
}

fn id_in(config: Option<&Path>) -> Uuid {
    let stored = config.ok_or_else(|| io::Error::other("No config directory")).and_then(stored_id);
    stored.unwrap_or_else(|error| {
        eprintln!("Warning: cannot store the device ID ({error}). Using a temporary device ID.");
        Uuid::new_v4()
    })
}

fn stored_id(config: &Path) -> io::Result<Uuid> {
    let dir = config.join("vwsm");
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    builder.recursive(true).create(&dir)?;
    if !dir.symlink_metadata()?.is_dir() {
        return Err(io::Error::other("Expected a directory for vwsm"));
    }
    #[cfg(unix)]
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;

    let path = dir.join("device-id");
    if let Ok(metadata) = path.symlink_metadata()
        && !metadata.is_file()
    {
        return Err(io::Error::other("Expected a regular device ID file"));
    }
    let mut options = fs::File::options();
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.read(true).write(true).create(true).truncate(false).open(path)?;
    #[cfg(unix)]
    {
        if file.metadata()?.nlink() != 1 {
            return Err(io::Error::other("The device ID file has multiple links"));
        }
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }

    // Two commands can start for the first time together.
    file.lock()?;
    let mut bytes = Vec::new();
    (&file).take(65).read_to_end(&mut bytes)?;
    if bytes.len() <= 64
        && let Ok(id) = Uuid::try_parse_ascii(bytes.trim_ascii())
        && !id.is_nil()
    {
        return Ok(id);
    }
    let id = Uuid::new_v4();
    file.rewind()?;
    file.set_len(0)?;
    writeln!(file, "{id}")?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_device_id_is_created_and_reused() {
        let config = env::temp_dir().join(Uuid::new_v4().to_string());
        let id = stored_id(&config).unwrap();
        let dir = config.join("vwsm");
        let path = dir.join("device-id");
        assert_eq!(fs::read_to_string(&path).unwrap().trim(), id.to_string());
        assert_eq!(stored_id(&config).unwrap(), id);
        #[cfg(unix)]
        {
            assert_eq!(dir.metadata().unwrap().mode() & 0o777, 0o700);
            assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
        }
        fs::remove_dir_all(config).unwrap();
    }

    #[test]
    fn a_broken_device_id_is_replaced() {
        let config = env::temp_dir().join(Uuid::new_v4().to_string());
        let path = config.join("vwsm/device-id");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        for broken in [b"".as_slice(), b"broken", b"\xff", &[b'x'; 100]] {
            fs::write(&path, broken).unwrap();
            let id = stored_id(&config).unwrap();
            assert_eq!(stored_id(&config).unwrap(), id);
        }
        fs::remove_dir_all(config).unwrap();
    }

    #[test]
    fn an_unwritable_location_gives_a_temporary_id() {
        let config = env::temp_dir().join(Uuid::new_v4().to_string());
        fs::write(&config, b"file instead of a directory").unwrap();
        assert!(stored_id(&config).is_err());
        assert_ne!(id_in(Some(&config)), id_in(Some(&config)));
        fs::remove_file(config).unwrap();
    }
}
