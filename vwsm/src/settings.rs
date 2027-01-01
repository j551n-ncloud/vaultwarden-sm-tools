//! What the environment sets for the connection to the server. A setting which can't be used is an error, before any
//! request.

use std::{env, fs, io::Read, path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, anyhow, bail};
use rustls::{RootCertStore, pki_types::CertificateDer};
use ureq::tls::{Certificate, PemItem, RootCerts, parse_pem};

const TIMEOUT_VARIABLE: &str = "VWSM_REQUEST_TIMEOUT";
const CA_VARIABLE: &str = "VWSM_CA_FILE";

/// For one request, from the name lookup to the end of the answer.
const TIMEOUT: u64 = 60;
const MAX_TIMEOUT: u64 = 3600;
/// For the connection with TLS alone.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// In bytes. A full list of public authorities has about a quarter of that.
const MAX_CA_FILE: u64 = 1024 * 1024;

/// There is no way to have none, so that a job without anybody watching always ends.
pub(crate) fn timeout() -> Result<Duration> {
    let Some(value) = env::var_os(TIMEOUT_VARIABLE).filter(|value| !value.is_empty()) else {
        return Ok(Duration::from_secs(TIMEOUT));
    };
    value
        .to_str()
        .and_then(|value| value.parse().ok())
        .filter(|seconds| (1..=MAX_TIMEOUT).contains(seconds))
        .map(Duration::from_secs)
        .ok_or_else(|| anyhow!("{TIMEOUT_VARIABLE} has to be a whole number of seconds from 1 to {MAX_TIMEOUT}"))
}

/// The built-in authorities and those in the file, or `None` without a file.
pub(crate) fn roots() -> Result<Option<RootCerts>> {
    let Some(path) = env::var_os(CA_VARIABLE).filter(|path| !path.is_empty()) else {
        return Ok(None);
    };
    let own =
        read_certificates(Path::new(&path)).with_context(|| format!("{CA_VARIABLE}: can't use {}", path.display()))?;
    let built_in = webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().map(|root| Certificate::from_der(root.as_ref()));
    Ok(Some(RootCerts::Specific(Arc::new(built_in.chain(own).collect()))))
}

fn read_certificates(path: &Path) -> Result<Vec<Certificate<'static>>> {
    // Before it is opened: a pipe would block
    if !fs::metadata(path)?.is_file() {
        bail!("It is not a file")
    }
    let mut pem = Vec::new();
    fs::File::open(path)?.take(MAX_CA_FILE + 1).read_to_end(&mut pem)?;
    if pem.len() as u64 > MAX_CA_FILE {
        bail!("The file is too large")
    }
    let mut certificates = Vec::new();
    for item in parse_pem(&pem) {
        if let PemItem::Certificate(certificate) = item? {
            // ureq would skip one which it can't use, without an error
            RootCertStore::empty().add(CertificateDer::from(certificate.der()))?;
            certificates.push(certificate);
        }
    }
    if certificates.is_empty() {
        bail!("There is no PEM certificate in the file")
    }
    Ok(certificates)
}
