//! When a certificate in a value runs out. Whoever can write a secret chooses these bytes, so they aren't trusted.

use chrono::{DateTime, NaiveDateTime, Utc};
use data_encoding::BASE64;

use crate::api::format_expiry;

const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";

/// The earliest `notAfter` of the PEM certificates in the value. A block which can't be read is left out.
pub fn expiry(value: &str) -> Option<DateTime<Utc>> {
    let blocks = value.split(BEGIN).skip(1);
    blocks
        .filter_map(|block| {
            let base64: String = block.split_once(END)?.0.split_ascii_whitespace().collect();
            let der = BASE64.decode(base64.as_bytes()).ok()?;
            // The decoder also takes padding in the middle, which the web vault doesn't
            if BASE64.encode(&der) != base64 {
                return None;
            }
            not_after(&der)
        })
        .min()
}

/// The tag and the content of the DER element at the start of the input, which then continues after it.
fn element<'a>(input: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let [tag, first, rest @ ..] = *input else {
        return None;
    };
    let (mut len, mut rest) = (usize::from(*first), rest);
    // The long form has the number of bytes of the length first. Three are more than any value has
    if len >= 0x80 {
        let (bytes, after) = rest.split_at_checked(len - 0x80)?;
        if !(1..=3).contains(&bytes.len()) {
            return None;
        }
        len = bytes.iter().fold(0, |len, byte| len << 8 | usize::from(*byte));
        rest = after;
    }
    let (content, after) = rest.split_at_checked(len)?;
    *input = after;
    Some((*tag, content))
}

fn sequence<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    element(input).filter(|(tag, _)| *tag == 0x30).map(|(_, content)| content)
}

fn not_after(mut der: &[u8]) -> Option<DateTime<Utc>> {
    let mut certificate = sequence(&mut der)?;
    let mut signed = sequence(&mut certificate)?;
    // The version, which version 1 leaves out
    if signed.first() == Some(&0xa0) {
        element(&mut signed)?;
    }
    // Serial number, signature algorithm and issuer
    for _ in 0..3 {
        element(&mut signed)?;
    }
    let mut validity = sequence(&mut signed)?;
    // notBefore
    element(&mut validity)?;
    let (tag, time) = element(&mut validity)?;
    let time = std::str::from_utf8(time).ok()?.strip_suffix('Z')?;
    // chrono reads a second 60 as a leap second
    if !time.bytes().all(|byte| byte.is_ascii_digit()) || time.ends_with("60") {
        return None;
    }
    // UTCTime has two digits for the year, GeneralizedTime has four
    let century = match (tag, time.len()) {
        (0x17, 12) if time >= "50" => "19",
        (0x17, 12) => "20",
        (0x18, 14) => "",
        _ => return None,
    };
    Some(NaiveDateTime::parse_from_str(&format!("{century}{time}"), "%Y%m%d%H%M%S").ok()?.and_utc())
}

/// A stored date, which only counts if it is written exactly as `YYYY-MM-DDTHH:MM:SSZ` and exists.
pub(crate) fn parse_date(text: &str) -> Option<DateTime<Utc>> {
    let date = NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%SZ").ok()?.and_utc();
    // chrono is lenient, and reads a second 60 as a leap second
    (text.len() == 20 && !text.ends_with("60Z") && format_expiry(date) == text).then_some(date)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED25519: &str = include_str!("../tests/certs/ed25519.pem");
    const EC: &str = include_str!("../tests/certs/ec.pem");
    const RSA: &str = include_str!("../tests/certs/rsa.pem");
    const V1: &str = include_str!("../tests/certs/v1.pem");
    const EXPIRED: &str = include_str!("../tests/certs/expired.pem");

    fn date(value: &str) -> Option<String> {
        expiry(value).map(|date| date.format("%Y-%m-%dT%H:%M:%SZ").to_string())
    }

    fn der(pem: &str) -> Vec<u8> {
        let base64: String = pem.lines().filter(|line| !line.starts_with('-')).collect();
        BASE64.decode(base64.as_bytes()).unwrap()
    }

    #[test]
    fn the_date_is_the_earliest_one_of_the_certificates() {
        for (pem, not_after) in [
            // The last year of UTCTime and the first one of GeneralizedTime
            (ED25519, "2049-12-31T23:59:59Z"),
            (EC, "2050-01-01T00:00:00Z"),
            (RSA, "2027-03-01T12:00:00Z"),
            // Without the version field
            (V1, "2030-06-15T08:09:10Z"),
            (EXPIRED, "2026-06-01T00:00:00Z"),
        ] {
            assert_eq!(date(pem).as_deref(), Some(not_after));
        }
        let early = Some("2027-03-01T12:00:00Z".to_owned());
        assert_eq!(date(&format!("{EC}{RSA}{ED25519}")), early);
        assert_eq!(date(&RSA.replace('\n', "\r\n")), early);
        assert_eq!(date(&format!("Certificate:\n  Not After : soon\n{RSA}text")), early);
        // Not a real key, only the lines around it
        let key = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
        assert_eq!(date(&format!("{key}{RSA}")), early);
    }

    #[test]
    fn a_block_which_cannot_be_read_is_left_out() {
        let damaged = format!("{BEGIN}\nbm90IGEgY2VydGlmaWNhdGU=\n{END}\n");
        // Without its end
        let cut_off = &RSA[..RSA.len() / 2];
        for value in ["", "password", BEGIN, END, &damaged, cut_off, &format!("{BEGIN}\n!!!\n{END}")] {
            assert_eq!(date(value), None, "{value}");
        }
        let v1 = Some("2030-06-15T08:09:10Z".to_owned());
        assert_eq!(date(&format!("{damaged}{V1}")), v1);
        assert_eq!(date(&format!("{cut_off}\n{V1}")), v1);
    }

    #[test]
    fn only_the_same_blocks_as_the_web_vault_reads_count() {
        let pem = |base64: &str| format!("{BEGIN}\n{base64}\n{END}\n");
        let base64 = BASE64.encode(&der(V1));
        let v1 = Some("2030-06-15T08:09:10Z".to_owned());
        assert_eq!(date(&pem(&format!(" \t\x0c\r\n{base64}"))), v1);
        // Other white space, no padding, and padding in the middle
        for other in ['\x0b', '\u{a0}'] {
            assert_eq!(date(&pem(&format!("{other}{base64}"))), None);
        }
        let mut longer = der(V1);
        while longer.len() % 3 != 1 {
            longer.push(0);
        }
        let padded = BASE64.encode(&longer);
        assert_eq!(date(&pem(&padded)), v1);
        assert_eq!(date(&pem(padded.trim_end_matches('='))), None);
        assert_eq!(date(&pem(&format!("{padded}AAAA"))), None);

        // The same certificate with a length of 3 and of 4 bytes
        let with_length = |bytes: u8| {
            let der = der(V1);
            // It has a length of 1 byte
            assert_eq!(der[..2], [0x30, 0x81]);
            let mut longer = vec![0x30, 0x80 + bytes];
            longer.extend(std::iter::repeat_n(0, usize::from(bytes) - 1));
            longer.extend(&der[2..]);
            date(&pem(&BASE64.encode(&longer)))
        };
        assert_eq!(with_length(3), v1);
        assert_eq!(with_length(4), None);
    }

    #[test]
    fn times_with_two_digit_years_start_at_1950() {
        let with = |time: &[u8]| {
            let mut der = der(ED25519);
            let at = der.windows(13).position(|window| window == b"491231235959Z").unwrap();
            der[at..at + 13].copy_from_slice(time);
            not_after(&der).map(|date| date.to_rfc3339())
        };
        assert_eq!(with(b"500101000000Z").unwrap(), "1950-01-01T00:00:00+00:00");
        for invalid in [b"491231235960Z", b"491331235959Z", b"491231235959+", b"4912312359 9Z", b"+91231235959Z"] {
            assert_eq!(with(invalid), None);
        }
    }

    #[test]
    fn broken_certificates_do_not_panic() {
        for pem in [ED25519, V1] {
            let der = der(pem);
            assert!(not_after(&der).is_some());
            for end in 0..der.len() {
                assert_eq!(not_after(&der[..end]), None, "{end}");
            }
            for at in 0..der.len() {
                for byte in 0..=u8::MAX {
                    let mut changed = der.clone();
                    changed[at] = byte;
                    let _ = not_after(&changed);
                }
            }
        }
        // Lengths far beyond the input, and no length at all
        for der in [&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff][..], &[0x30, 0xff], &[0x30, 0x80, 0, 0]] {
            assert_eq!(not_after(der), None);
        }
    }
}
