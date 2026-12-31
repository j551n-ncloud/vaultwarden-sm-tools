//! Values from stdin.

use std::io::Read;

use anyhow::{Result, anyhow, bail};

/// In bytes. The server accepts 35,000 characters of `2.<IV>|<data>|<MAC>`. That leaves 34,928 for the data, which is
/// base64 of full AES blocks of 16 bytes, with at least one byte of padding.
pub const MAX_LEN: usize = 26_191;

/// Stops reading once the value is too long. Unless `exact`, one line break at the end is removed: `echo` and
/// here-strings add it, so it usually isn't part of the value.
pub fn read(input: impl Read, exact: bool) -> Result<String> {
    let mut value = Vec::new();
    // One more for the line break, and one more to notice that there is more
    input.take(MAX_LEN as u64 + 2).read_to_end(&mut value)?;
    if !exact && value.last() == Some(&b'\n') {
        value.pop();
    }
    check_len(value.len())?;
    // Not the original error, since that one has the value in it
    String::from_utf8(value).map_err(|_| anyhow!("The value is not valid UTF-8 text"))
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
        for (value, exact) in
            [(format!("{longest}\n"), true), (format!("{longest}x"), false), (longest + "\n\n", false)]
        {
            assert!(read(value.as_bytes(), exact).unwrap_err().to_string().contains("too long"));
        }
        // It never ends
        assert!(read(std::io::repeat(b'x'), false).is_err());
    }

    #[test]
    fn only_one_line_break_is_removed_and_only_unless_exact() {
        for (input, exact, value) in
            [("a\n", false, "a"), ("a\n\n", false, "a\n"), ("a\n", true, "a\n"), ("\n", false, ""), ("", false, "")]
        {
            assert_eq!(read(input.as_bytes(), exact).unwrap(), value, "{input:?} {exact}");
        }
    }

    #[test]
    fn an_error_does_not_show_the_value() {
        let error = read(&b"hunter2\xff"[..], false).unwrap_err();
        assert!(!format!("{error:?}").contains("hunter2") && !format!("{error:?}").contains("104"), "{error:?}");
    }
}
