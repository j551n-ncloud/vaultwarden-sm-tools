//! Values from stdin or a prompt.

use std::io::Read;
#[cfg(unix)]
use std::{io, os::fd::AsRawFd};

use anyhow::{Result, anyhow, bail};

/// In bytes. The server accepts 35,000 characters of `2.<IV>|<data>|<MAC>`. That leaves 34,928 for the data, which is
/// base64 of full AES blocks of 16 bytes, with at least one byte of padding.
pub const MAX_LEN: usize = 26_191;

/// Stops reading once the value is too long. Unless `exact`, one line break at the end is removed, also one of Windows:
/// `echo` and here-strings add it, so it usually isn't part of the value.
pub fn read(input: impl Read, exact: bool) -> Result<String> {
    let mut value = Vec::new();
    // Two more for the line break, and one more to notice that there is more
    input.take(MAX_LEN as u64 + 3).read_to_end(&mut value)?;
    if !exact && value.ends_with(b"\n") {
        value.pop();
        if value.ends_with(b"\r") {
            value.pop();
        }
    }
    check_len(value.len())?;
    // Not the original error, since that one has the value in it
    String::from_utf8(value).map_err(|_| anyhow!("The value is not valid UTF-8 text"))
}

/// Asks on the terminal, without showing what is typed. Only one line works here: the rest of a longer paste would reach
/// the shell, which shows it, runs it and keeps it in its history. So that is thrown away and the value is refused.
pub fn prompt() -> Result<String> {
    #[cfg(unix)]
    let (value, more) = prompt_line()?;
    #[cfg(not(unix))]
    let (value, more) = (rpassword::prompt_password("Value: ")?, false);
    // One line which starts a PEM block can't be all of it
    if more || value.starts_with("-----BEGIN") {
        bail!("The value has several lines, so nothing was saved. Send it through stdin: vwsm ... < file")
    }
    check_len(value.len())?;
    Ok(value)
}

/// The first line, and whether there was more input after it, which is gone then.
#[cfg(unix)]
fn prompt_line() -> Result<(String, bool)> {
    let mut tty = std::fs::File::open("/dev/tty")?;
    let fd = tty.as_raw_fd();
    let set = |mode: &libc::termios| {
        // SAFETY: the descriptor is open, and the mode comes from `tcgetattr`
        match unsafe { libc::tcsetattr(fd, libc::TCSANOW, mode) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    };
    // SAFETY: a struct of numbers, which `tcgetattr` fills
    let mut original: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: the descriptor is open
    if unsafe { libc::tcgetattr(fd, &mut original) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    // Set before the prompt, which restores it afterwards: what still comes in is never shown, and an unfinished line can
    // be read too
    let mut quiet = original;
    quiet.c_lflag &= !(libc::ECHO | libc::ICANON);
    // A read gives up after 200 ms without input
    quiet.c_cc[libc::VMIN] = 0;
    quiet.c_cc[libc::VTIME] = 2;
    // Ctrl-C at the prompt must not end this before the terminal is as it was
    // SAFETY: no handler of our own, and there is only one thread
    let on_interrupt = unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) };
    set(&quiet)?;
    let line = rpassword::prompt_password("Value: ");
    let mut more = false;
    while let Ok(1..) = tty.read(&mut [0; 1024]) {
        more = true;
    }
    set(&original)?;
    // SAFETY: what was there before
    unsafe { libc::signal(libc::SIGINT, on_interrupt) };
    if line.as_ref().is_err_and(|error| error.kind() == io::ErrorKind::Interrupted) {
        // SAFETY: ends the process, like Ctrl-C does elsewhere
        unsafe { libc::raise(libc::SIGINT) };
    }
    Ok((line?, more))
}

pub fn check_len(len: usize) -> Result<()> {
    if len > MAX_LEN {
        bail!("The value is too long, the server accepts at most {MAX_LEN} bytes")
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use bitwarden_crypto::{SymmetricCryptoKey, SymmetricKeyAlgorithm};

    use super::*;
    use crate::api::encrypt;

    #[test]
    fn the_limit_is_what_the_server_accepts() {
        let key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
        assert!(encrypt(&"x".repeat(MAX_LEN), &key).unwrap().len() <= 35_000);
        assert!(encrypt(&"x".repeat(MAX_LEN + 1), &key).unwrap().len() > 35_000);
    }

    #[test]
    fn a_long_value_is_refused_without_reading_all_of_it() {
        let longest = "x".repeat(MAX_LEN);
        assert_eq!(read(longest.as_bytes(), true).unwrap(), longest);
        assert_eq!(read(format!("{longest}\n").as_bytes(), false).unwrap(), longest);
        assert_eq!(read(format!("{longest}\r\n").as_bytes(), false).unwrap(), longest);
        for (value, exact) in [
            (format!("{longest}\n"), true),
            (format!("{longest}x"), false),
            (format!("{longest}\r\nx"), false),
            (longest + "\n\n", false),
        ] {
            assert!(read(value.as_bytes(), exact).unwrap_err().to_string().contains("too long"));
        }
        // It never ends
        assert!(read(std::io::repeat(b'x'), false).is_err());
    }

    #[test]
    fn only_one_line_break_is_removed_and_only_unless_exact() {
        for (input, exact, value) in [
            ("a\n", false, "a"),
            ("a\r\n", false, "a"),
            (" a \r\nb\r\n\r\n", false, " a \r\nb\r\n"),
            ("a\r", false, "a\r"),
            ("a\r\n", true, "a\r\n"),
            ("a\n\n", false, "a\n"),
            ("a\n", true, "a\n"),
            ("\n", false, ""),
            ("", false, ""),
        ] {
            assert_eq!(read(input.as_bytes(), exact).unwrap(), value, "{input:?} {exact}");
        }
    }

    #[test]
    fn an_error_does_not_show_the_value() {
        let error = read(&b"hunter2\xff"[..], false).unwrap_err();
        assert!(!format!("{error:?}").contains("hunter2") && !format!("{error:?}").contains("104"), "{error:?}");
    }
}
