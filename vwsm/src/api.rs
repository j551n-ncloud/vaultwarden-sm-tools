//! The calls to the server. Everything is encrypted before it is sent and decrypted after it is received.

use std::{
    collections::HashSet,
    io::IsTerminal,
    net::{Ipv4Addr, Ipv6Addr},
    num::NonZeroU32,
    path::Path,
    sync::OnceLock,
};

use anyhow::{Context, Result, anyhow, bail};
#[allow(deprecated)]
use bitwarden_crypto::{
    BitwardenLegacyKeyBytes, EncString, HashPurpose, Kdf, KeyDecryptable, KeyEncryptable, MasterKey,
    Pkcs8PrivateKeyBytes, PrivateKey, SymmetricCryptoKey, UnsignedSharedKey,
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Value, json};
use ureq::{http::StatusCode, tls::TlsConfig};
use url::{Host, Url};
use uuid::Uuid;

use crate::{
    certificate, collection, names, settings,
    state::{Session, Store},
    token::{AccessToken, Seed},
    transfer,
};

/// The Bitwarden client version the server asks for at login. V2 encryption, which we don't support, starts at 2026.10.1,
/// so with this the server refuses those accounts with a clear message.
const CLIENT_VERSION: &str = "2026.10.0";

const LOGIN: &str = "/identity/connect/token";

/// In bytes.
const MAX_ANSWER: u64 = 100 * 1024 * 1024;

pub struct Client {
    agent: ureq::Agent,
    server: String,
    bearer: Option<String>,
    /// Only if `bearer` is a saved one
    saved: Option<Saved>,
}

/// What it takes to log in again if the server doesn't accept a saved session any more.
struct Saved {
    /// The organization of the machine account
    org: String,
    /// Whether a 404 was looked into already, which is done once
    checked: OnceLock<()>,
    id: String,
    client_secret: String,
    store: Store,
    /// The bearer of that login, which replaces the saved one
    renewed: OnceLock<String>,
}

impl Client {
    pub fn new(server: &str) -> Result<Self> {
        let (server, is_loopback) = check_server(server)?;
        // A redirect could send the login somewhere else
        let mut config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .accept("application/json")
            .max_redirects(0)
            .https_only(server.starts_with("https://"))
            // An unattended job must never hang
            .timeout_connect(Some(settings::CONNECT_TIMEOUT))
            .timeout_global(Some(settings::timeout()?));
        if let Some(roots) = settings::roots()? {
            config = config.tls_config(TlsConfig::builder().root_certs(roots).build());
        }
        if is_loopback {
            // http through a proxy would leave this computer unencrypted
            config = config.proxy(None);
        }
        Ok(Self {
            agent: config.build().into(),
            server,
            bearer: None,
            saved: None,
        })
    }

    pub fn get(&self, path: &str) -> Result<Value> {
        self.get_with(path, &[])
    }

    pub fn get_with(&self, path: &str, query: &[(&str, &str)]) -> Result<Value> {
        self.call(path, |bearer| {
            let mut request = self.agent.get(format!("{}{path}", self.server)).query_pairs(query.iter().copied());
            if let Some(bearer) = bearer {
                request = request.header("Authorization", format!("Bearer {bearer}"));
            }
            request.call()
        })
    }

    pub fn post(&self, path: &str, body: &Value) -> Result<Value> {
        self.send(|url| self.agent.post(url), path, body)
    }

    pub fn put(&self, path: &str, body: &Value) -> Result<Value> {
        self.send(|url| self.agent.put(url), path, body)
    }

    fn send(
        &self,
        method: impl Fn(String) -> ureq::RequestBuilder<ureq::typestate::WithBody>,
        path: &str,
        body: &Value,
    ) -> Result<Value> {
        self.call(path, |bearer| {
            let mut request = method(format!("{}{path}", self.server));
            if let Some(bearer) = bearer {
                request = request.header("Authorization", format!("Bearer {bearer}"));
            }
            request.send_json(body)
        })
    }

    /// Makes the request once more after a new login, but only if it was refused with a saved session: the token may be
    /// revoked, the server restarted or the clock wrong. A 401 means that nothing was done.
    ///
    /// An organization which was switched off has no paths, so a saved session gets 404, see [`Self::check_switched_off`].
    fn call(
        &self,
        path: &str,
        request: impl Fn(Option<&str>) -> Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    ) -> Result<Value> {
        let renewed = self.saved.as_ref().and_then(|saved| saved.renewed.get());
        let mut response = request(renewed.or(self.bearer.as_ref()).map(String::as_str))?;
        if response.status() == StatusCode::UNAUTHORIZED
            && renewed.is_none()
            && let Some(saved) = &self.saved
        {
            saved.store.remove();
            let (session, expires_in) = self.machine_login(&saved.id, &saved.client_secret)?;
            if let Some(expires_in) = expires_in {
                saved.store.save(&session, expires_in);
            }
            response = request(Some(saved.renewed.get_or_init(|| session.bearer)))?;
        } else if response.status() == StatusCode::NOT_FOUND
            && renewed.is_none()
            && let Some(saved) = &self.saved
        {
            self.check_switched_off(saved)?;
        }
        parse(path, response)
    }

    /// After a 404: is it that, or is the whole organization off? Most of the time something is just not there, and logins
    /// are limited. So the list of projects is asked first, which only answers 404 for an organization which is off, and
    /// only then a login tells. An error only if that login is refused: the 404 stays otherwise, and nothing is made
    /// twice.
    fn check_switched_off(&self, saved: &Saved) -> Result<()> {
        if saved.checked.set(()).is_err() {
            return Ok(());
        }
        let url = format!("{}/api/organizations/{}/projects", self.server, saved.org);
        let bearer = self.bearer.as_deref().unwrap_or_default();
        let list = self.agent.get(url).header("Authorization", format!("Bearer {bearer}")).call();
        if !list.is_ok_and(|list| list.status() == StatusCode::NOT_FOUND) {
            return Ok(());
        }
        let form = machine_form(&saved.id, &saved.client_secret);
        let Ok((status, json)) = self.request_login(&form) else {
            return Ok(());
        };
        if status == StatusCode::BAD_REQUEST {
            saved.store.remove();
            return check_login(status, &json, &form);
        }
        Ok(())
    }

    /// The session and for how many seconds it is valid, if the server says so.
    fn machine_login(&self, id: &str, client_secret: &str) -> Result<(Session, Option<i64>)> {
        let form = machine_form(id, client_secret);
        let (status, json) = self.request_login(&form)?;
        check_login(status, &json, &form)?;
        machine_session(&json)
    }

    fn request_login(&self, form: &[(&str, &str)]) -> Result<(StatusCode, Value)> {
        let request =
            self.agent.post(format!("{}{LOGIN}", self.server)).header("Bitwarden-Client-Version", CLIENT_VERSION);
        let mut response = request.send_form(form.iter().copied())?;
        let status = response.status();
        // An error isn't always JSON, for example from a proxy
        let json = serde_json::from_str(&response.body_mut().read_to_string()?).unwrap_or(Value::Null);
        Ok((status, json))
    }

    fn login(&mut self, form: &[(&str, &str)]) -> Result<Value> {
        let (status, json) = self.request_login(form)?;
        self.finish_login(status, json, form)
    }

    fn finish_login(&mut self, status: StatusCode, json: Value, form: &[(&str, &str)]) -> Result<Value> {
        check_login(status, &json, form)?;
        self.bearer = Some(text(&json, "access_token")?.to_owned());
        Ok(json)
    }

    /// Two requests if the account has a two-factor login: the server only tells after the first one.
    fn password_login(&mut self, email: &str, hash: &str, device: &str) -> Result<Value> {
        let mut form = vec![
            ("grant_type", "password"),
            ("scope", "api offline_access"),
            ("client_id", "cli"),
            ("username", email),
            ("password", hash),
            ("device_identifier", device),
            ("device_name", "vwsm"),
            ("device_type", "24"),
        ];
        let (status, json) = self.request_login(&form)?;
        let Some(providers) = two_factor_providers(status, &json) else {
            return self.finish_login(status, json, &form);
        };
        let provider = choose_provider(providers)?;
        let code = self.two_factor_code(provider, email, hash, device)?;
        if code.trim().is_empty() {
            bail!("The two-factor code is empty")
        }
        form.extend([("two_factor_provider", provider), ("two_factor_token", code.trim())]);
        self.login(&form)
    }

    fn two_factor_code(&self, provider: &str, email: &str, hash: &str, device: &str) -> Result<String> {
        match std::env::var("VWSM_TOTP") {
            Ok(code) => return Ok(code),
            Err(std::env::VarError::NotUnicode(_)) => bail!("VWSM_TOTP is not valid UTF-8"),
            Err(std::env::VarError::NotPresent) => {}
        }
        // The prompt uses the terminal itself, so stdin can still be a pipe with the value of a secret
        if !std::io::stdin().is_terminal() && !std::io::stderr().is_terminal() {
            bail!("This account needs a two-factor code. Without a terminal, set VWSM_TOTP")
        }
        let prompt = if provider == EMAIL {
            // Only here, since each new email makes the code of the last one invalid
            let body = json!({ "email": email, "masterPasswordHash": hash, "deviceIdentifier": device });
            self.post("/api/two-factor/send-email-login", &body).context("Can't request the two-factor email")?;
            "Code from the email: "
        } else {
            "Code from the authenticator app: "
        };
        Ok(rpassword::prompt_password(prompt)?)
    }
}

fn machine_form<'a>(id: &'a str, client_secret: &'a str) -> [(&'a str, &'a str); 4] {
    [
        ("grant_type", "client_credentials"),
        ("scope", "api.secrets"),
        ("client_id", id),
        ("client_secret", client_secret),
    ]
}

fn machine_session(json: &Value) -> Result<(Session, Option<i64>)> {
    let session = Session {
        bearer: text(json, "access_token")?.to_owned(),
        encrypted_payload: text(json, "encrypted_payload")?.to_owned(),
    };
    Ok((session, json["expires_in"].as_i64()))
}

fn check_login(status: StatusCode, json: &Value, form: &[(&str, &str)]) -> Result<()> {
    if !status.is_success() {
        bail!("{LOGIN}: {} {}", status.as_u16(), login_error(status, json, form))
    }
    Ok(())
}

/// Why the login was refused, as the server says it. That must not repeat a secret from the request, since it ends up on
/// the terminal and in logs.
fn login_error(status: StatusCode, json: &Value, form: &[(&str, &str)]) -> String {
    if status == StatusCode::TOO_MANY_REQUESTS {
        return "Too many logins, wait a minute and try again".to_owned();
    }
    if json["error"] == "invalid_client_version" {
        return "This account uses V2 encryption, which isn't supported".to_owned();
    }
    let message = json["message"].as_str().or(json["ErrorModel"]["Message"].as_str()).unwrap_or("no message");
    let has_secret = form.iter().any(|(field, value)| {
        ["password", "client_secret", "two_factor_token"].contains(field) && message.contains(value)
    });
    if has_secret {
        "The login was refused".to_owned()
    } else {
        message.to_owned()
    }
}

const AUTHENTICATOR: &str = "0";
const EMAIL: &str = "1";

/// The methods the account can use, if the server asks for a code.
fn two_factor_providers(status: StatusCode, json: &Value) -> Option<&[Value]> {
    if status != StatusCode::BAD_REQUEST
        || json["error"] != "invalid_grant"
        || json["error_description"] != "Two factor required."
    {
        return None;
    }
    let providers = json["TwoFactorProviders"].as_array()?;
    (!providers.is_empty() && providers.iter().all(Value::is_string)).then_some(providers)
}

fn choose_provider(providers: &[Value]) -> Result<&'static str> {
    // The app first, it doesn't need another request
    for id in [AUTHENTICATOR, EMAIL] {
        if providers.iter().any(|provider| provider == id) {
            return Ok(id);
        }
    }
    let names: Vec<_> = providers
        .iter()
        .map(|provider| match provider.as_str() {
            Some("2") => "Duo",
            Some("3") => "YubiKey",
            Some("4") => "security key (U2F)",
            Some("6") => "organization Duo",
            Some("7") => "security key (WebAuthn)",
            _ => "unknown method",
        })
        .collect();
    bail!("These two-factor methods are not supported yet: {}", names.join(", "))
}

/// An answer of the server which is no success, with the status as data: what is done about it must not depend on the
/// wording.
#[derive(Debug)]
struct Refused {
    path: String,
    status: StatusCode,
    message: String,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {} {}", self.path, self.status.as_u16(), self.message)
    }
}

impl std::error::Error for Refused {}

fn is_conflict(error: &anyhow::Error) -> bool {
    error.downcast_ref::<Refused>().is_some_and(|refused| refused.status == StatusCode::CONFLICT)
}

fn parse(path: &str, mut response: ureq::http::Response<ureq::Body>) -> Result<Value> {
    let status = response.status();
    // All entries of a large vault are more than the 10 MB of `read_to_string`
    let body = response.body_mut().with_config().limit(MAX_ANSWER).lossy_utf8(true).read_to_string()?;
    let json = serde_json::from_str(&body);
    if status.is_success() {
        // Some endpoints answer nothing
        return if body.is_empty() {
            Ok(Value::Null)
        } else {
            json.with_context(|| format!("{path}: not JSON"))
        };
    }
    let json: Value = json.unwrap_or(Value::Null);
    let message = json["message"].as_str().or(json["ErrorModel"]["Message"].as_str()).unwrap_or("no message");
    Err(Refused {
        path: path.to_owned(),
        status,
        message: message.to_owned(),
    }
    .into())
}

/// The address without the slash at the end, and whether it is this computer. Anything else has to use https, since the
/// login goes there.
fn check_server(server: &str) -> Result<(String, bool)> {
    let url = Url::parse(server).context("The address of the server is invalid")?;
    // `http://localhost:x@example.com` goes to example.com
    if !url.username().is_empty() || url.password().is_some() {
        bail!("The address of the server must not have a user name or password")
    }
    if url.query().is_some() || url.fragment().is_some() {
        bail!("The address of the server must not have a query or fragment")
    }
    let is_loopback = match url.host() {
        Some(Host::Domain(name)) => name == "localhost",
        Some(Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST,
        Some(Host::Ipv6(ip)) => ip == Ipv6Addr::LOCALHOST,
        None => bail!("The address of the server has no host"),
    };
    match url.scheme() {
        "https" => {}
        "http" if is_loopback => {}
        _ => bail!("The server has to use https"),
    }
    // What was checked, not what was typed
    Ok((url.as_str().trim_end_matches('/').to_owned(), is_loopback))
}

/// Vaultwarden answers some endpoints in PascalCase, so look for both.
fn text<'a>(json: &'a Value, name: &str) -> Result<&'a str> {
    let mut pascal = name.to_owned();
    pascal[..1].make_ascii_uppercase();
    json[name].as_str().or(json[&pascal].as_str()).ok_or_else(|| anyhow!("The answer has no {name}"))
}

fn data(list: &Value) -> Result<&Vec<Value>> {
    list["data"].as_array().ok_or_else(|| anyhow!("The answer has no data"))
}

/// The bulk endpoints answer 200 with an error for each id. An answer which doesn't name the id isn't a success either.
fn check_bulk(answer: &Value, id: &str) -> Result<()> {
    let result = data(answer)?.iter().find(|result| result["id"].as_str() == Some(id));
    match result.map(|result| result["error"].as_str()) {
        Some(None) => Ok(()),
        Some(Some(error)) => bail!("{id}: {error}"),
        None => bail!("{id}: no result"),
    }
}

/// Like the server writes dates.
fn format_date(date: DateTime<Utc>) -> String {
    date.to_rfc3339_opts(SecondsFormat::Micros, true)
}

/// How an expiry date is stored and shown.
pub fn format_expiry(date: DateTime<Utc>) -> String {
    date.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// The server can't read a value, so whoever writes one also writes when its certificate runs out.
fn add_expiry_date(body: &mut Value, value: &str, key: &SymmetricCryptoKey) -> Result<()> {
    if let Some(date) = certificate::expiry(value) {
        body["expiryDate"] = encrypt(&format_expiry(date), key)?.into();
    }
    Ok(())
}

pub fn decrypt(value: &str, key: &SymmetricCryptoKey) -> Result<String> {
    let value: EncString = value.parse()?;
    Ok(value.decrypt_with_key(key)?)
}

pub fn encrypt(value: &str, key: &SymmetricCryptoKey) -> Result<String> {
    Ok(value.encrypt_with_key(key)?.to_string())
}

/// The key the values of a vault entry are encrypted with: its own one, or else the organization key.
pub(crate) fn entry_key(entry: &Value, org_key: &SymmetricCryptoKey) -> Option<SymmetricCryptoKey> {
    let wrapped = match &entry["key"] {
        Value::Null => return Some(org_key.clone()),
        wrapped => wrapped.as_str()?.parse::<EncString>().ok()?,
    };
    let key: Vec<u8> = wrapped.decrypt_with_key(org_key).ok()?;
    SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(key)).ok()
}

/// What the connected vault entry has now, if the server sent it and it can be used.
fn entry_value(entry: &Value, org_key: &SymmetricCryptoKey) -> Option<String> {
    let key = entry_key(entry, org_key)?;
    decrypt(entry["value"].as_str()?, &key).ok().filter(|value| !value.is_empty())
}

/// The new value for the connected vault entry too, if the server lets this machine write it. With the revision of the
/// entry which was read, so the server leaves the entry alone if it changed since then.
fn vault_password(secret: &Value, org_key: &SymmetricCryptoKey, value: &str) -> Result<Option<Value>> {
    let entry = &secret["vaultEntry"];
    // A password is one line. Something else, like the output of a command which failed, is for a person to decide.
    if entry["mayChange"] != true || value.is_empty() || value.contains(['\r', '\n']) {
        return Ok(None);
    }
    // Never with another key: the entry would become unreadable
    let Some(key) = entry_key(entry, org_key) else {
        return Ok(None);
    };
    Ok(Some(json!({
        "password": encrypt(value, &key)?,
        "lastKnownRevisionDate": text(entry, "revisionDate")?,
    })))
}

/// What happened to a connected vault entry when the value of a secret changed.
#[derive(Debug, PartialEq, Eq)]
pub enum Vault {
    /// Also with a server which doesn't know connected secrets
    NotConnected,
    Changed,
    NotChanged,
    /// Connected, and the new value is the stored one, so neither was written
    SameValue,
    /// A rollback to the current value, so nothing was sent
    NothingToRestore,
}

impl Vault {
    fn from_answer(answer: &Value) -> Self {
        if answer["vaultEntryChanged"] == true {
            Self::Changed
        } else if answer["connected"] == true {
            Self::NotChanged
        } else {
            Self::NotConnected
        }
    }
}

/// Whether the secret stores this value already. One which can't be read counts as another one. The time the comparison
/// takes only depends on the lengths, not on how much of the values is equal.
fn is_stored(secret: &Value, org_key: &SymmetricCryptoKey, value: &str) -> bool {
    let Some(Ok(stored)) = secret["value"].as_str().map(|stored| decrypt(stored, org_key)) else {
        return false;
    };
    let difference = stored.bytes().zip(value.bytes()).fold(0, |difference, (a, b)| difference | (a ^ b));
    stored.len() == value.len() && std::hint::black_box(difference) == 0
}

/// The file of an export, and the ids of what a person has to know about.
#[derive(Default)]
pub struct Export {
    pub file: Value,
    /// Not in the file, since their names can't be decrypted
    pub unreadable_projects: Vec<String>,
    /// Not in the file
    pub unreadable_secrets: Vec<String>,
    /// In the file without the change of their vault entry
    pub outdated: Vec<String>,
    /// In the file, but an import refuses an empty value
    pub empty: Vec<String>,
}

pub struct ImportPlan {
    /// For each project of the file, the id of the one with its name which is there
    pub reused: Vec<Option<String>>,
    /// Secrets of the file whose name is there already, in the same project
    pub existing: usize,
}

/// What an import created.
#[derive(Default)]
pub struct Imported {
    pub projects: usize,
    pub secrets: usize,
}

pub struct Org {
    pub id: String,
    pub name: String,
    pub key: SymmetricCryptoKey,
}

/// A user, logged in with the master password.
pub struct UserSession {
    pub client: Client,
    pub orgs: Vec<Org>,
}

impl UserSession {
    pub fn login(server: &str, email: &str, password: &str) -> Result<Self> {
        let mut client = Client::new(server)?;
        let prelogin = client.post("/identity/accounts/prelogin", &json!({ "email": email }))?;
        let number = |name: &str| {
            prelogin[name]
                .as_u64()
                .and_then(|n| NonZeroU32::new(n.try_into().ok()?))
                .ok_or_else(|| anyhow!("No {name}"))
        };
        let kdf = match prelogin["kdf"].as_u64() {
            Some(0) => Kdf::PBKDF2 {
                iterations: number("kdfIterations")?,
            },
            Some(1) => Kdf::Argon2id {
                iterations: number("kdfIterations")?,
                memory: number("kdfMemory")?,
                parallelism: number("kdfParallelism")?,
            },
            _ => bail!("Unknown KDF"),
        };
        let master_key = MasterKey::derive(password, email, &kdf)?;
        let hash = master_key.derive_master_key_hash(password.as_bytes(), HashPurpose::ServerAuthorization).to_string();
        let login = client.password_login(email, &hash, &crate::device::id().to_string())?;

        let user_key =
            master_key.decrypt_user_key(text(&login, "key")?.parse()?).context("Can't unlock the user key")?;
        let private_key: EncString = text(&login, "privateKey")?.parse()?;
        let private_key: Vec<u8> = private_key.decrypt_with_key(&user_key).context("Can't unlock the private key")?;
        let private_key = PrivateKey::from_der(&Pkcs8PrivateKeyBytes::from(private_key.as_slice()))?;

        let profile = client.get("/api/accounts/profile")?;
        let mut orgs = Vec::new();
        for org in profile["organizations"].as_array().into_iter().flatten() {
            // Not confirmed yet, so there is no key
            let Some(wrapped) = org["key"].as_str().filter(|key| !key.is_empty()) else {
                continue;
            };
            let wrapped: UnsignedSharedKey = wrapped.parse()?;
            #[allow(deprecated)]
            let key = wrapped.decapsulate_key_unsigned(&private_key).context("Can't unlock an organization key")?;
            orgs.push(Org {
                id: text(org, "id")?.to_owned(),
                name: text(org, "name")?.to_owned(),
                key,
            });
        }
        Ok(Self {
            client,
            orgs,
        })
    }

    pub fn org(&self, id: &str) -> Result<&Org> {
        self.orgs.iter().find(|org| org.id == id).ok_or_else(|| anyhow!("You are not in that organization"))
    }

    /// For what the server would also give a member, as far as the member has access.
    pub fn check_owner_or_admin(&self, org: &Org) -> Result<()> {
        let profile = self.client.get("/api/accounts/profile")?;
        let mut all = profile["organizations"].as_array().into_iter().flatten();
        // 0 is an Owner, 1 an Admin
        if !all.any(|own| own["id"] == org.id.as_str() && matches!(own["type"].as_u64(), Some(0 | 1))) {
            bail!("Only an Owner or Admin of the organization can do this")
        }
        Ok(())
    }

    /// All projects, and all secrets which are not in the trash. Each read of a value is an event, like any other.
    pub fn export(&self, org: &Org) -> Result<Export> {
        let mut export = Export::default();
        let mut projects = Vec::new();
        let mut exported = HashSet::new();
        for (id, name) in self.projects(org)? {
            match name {
                Some(name) => {
                    projects.push(json!({ "id": id, "name": name }));
                    exported.insert(id);
                }
                None => export.unreadable_projects.push(id),
            }
        }
        let ids = self.secrets(org)?.iter().map(|s| Ok(text(s, "id")?.to_owned())).collect::<Result<Vec<_>>>()?;
        let mut secrets = Vec::new();
        // What the server accepts at once
        for chunk in ids.chunks(500) {
            let answer = self.client.post("/api/secrets/get-by-ids", &json!({ "ids": chunk }))?;
            for json in data(&answer)? {
                let id = text(json, "id")?;
                // Without it the value would be missing in the file, and nobody would know
                if !json["value"].is_string() {
                    bail!("The answer for the secret {id} has no value")
                }
                let Ok(secret) = Secret::from_json(json, &org.key) else {
                    export.unreadable_secrets.push(id.to_owned());
                    continue;
                };
                let value = secret.value.unwrap_or_default();
                if secret.outdated {
                    export.outdated.push(secret.id.clone());
                }
                if value.is_empty() {
                    export.empty.push(secret.id.clone());
                }
                let project = secret.project.filter(|project| exported.contains(project));
                secrets.push(json!({
                    "key": secret.name,
                    "value": value,
                    "note": secret.note.unwrap_or_default(),
                    "id": secret.id,
                    "projectIds": project.into_iter().collect::<Vec<_>>(),
                }));
            }
        }
        export.file = json!({ "projects": projects, "secrets": secrets });
        Ok(export)
    }

    /// What an import of this file would do. Nothing is written.
    pub fn plan_import(&self, org: &Org, file: &transfer::File) -> Result<ImportPlan> {
        // A project of the file with the name of one which is there goes into that one
        let there = self.projects(org)?;
        let reused = file
            .projects
            .iter()
            .map(|project| collection::named("project", &project.name, &there))
            .collect::<Result<Vec<_>>>()?;
        let secrets = list_secrets(&self.client, org, None)?.secrets;
        let names: HashSet<_> = secrets.iter().map(|s| (s.project.as_deref(), s.name.as_str())).collect();
        let existing = file
            .secrets
            .iter()
            .filter(|secret| match secret.project {
                Some(at) => reused[at].as_deref().is_some_and(|id| names.contains(&(Some(id), &*secret.name))),
                None => names.contains(&(None, &*secret.name)),
            })
            .count();
        Ok(ImportPlan {
            reused,
            existing,
        })
    }

    /// Creates the projects which are not reused, then all secrets. Stops at the first failure, and takes nothing back.
    /// `created` is called with the id and name of each new project.
    pub fn import(
        &self,
        org: &Org,
        file: &transfer::File,
        plan: &ImportPlan,
        mut created: impl FnMut(&str, &str),
    ) -> Result<Imported> {
        let mut done = Imported::default();
        let stopped = |what: &str, at: usize, name: &str, done: &Imported| {
            format!(
                "The import stopped at {}. Projects created: {}. Secrets created: {}. Nothing is taken back",
                transfer::described(what, at, Some(name)),
                done.projects,
                done.secrets
            )
        };
        let mut ids = plan.reused.clone();
        // By name, so that a project comes before those inside it, which take over its machine accounts
        let mut new: Vec<usize> = (0..ids.len()).filter(|&at| ids[at].is_none()).collect();
        new.sort_by_key(|&at| file.projects[at].name.trim_matches('/'));
        for at in new {
            let name = &file.projects[at].name;
            let id = self.create_project(org, name).with_context(|| stopped("project", at, name, &done))?;
            done.projects += 1;
            created(&id, name);
            ids[at] = Some(id);
        }
        for (at, secret) in file.secrets.iter().enumerate() {
            let project = secret.project.and_then(|project| ids[project].as_deref());
            secret_body(org, project, &secret.name, &secret.value)
                .and_then(|mut body| {
                    body["note"] = encrypt(&secret.note, &org.key)?.into();
                    post_secret(&self.client, org, body)
                })
                .with_context(|| stopped("secret", at, &secret.name, &done))?;
            done.secrets += 1;
        }
        Ok(done)
    }

    /// Switches the Secrets Manager of the organization on or off, which only an Owner can. Nothing is deleted.
    pub fn switch_secrets_manager(&self, org: &Org, enabled: bool) -> Result<()> {
        let path = format!("/api/organizations/{}/secrets-manager", org.id);
        let answer = self.client.put(&path, &json!({ "enabled": enabled }))?;
        if answer["enabled"] != enabled {
            bail!("The server did not switch the Secrets Manager")
        }
        Ok(())
    }

    pub fn create_project(&self, org: &Org, name: &str) -> Result<String> {
        let body = json!({ "name": encrypt(name, &org.key)? });
        let project = self.client.post(&format!("/api/organizations/{}/projects", org.id), &body)?;
        Ok(text(&project, "id")?.to_owned())
    }

    /// For what the server finds by its id alone, while what is sent is encrypted with the key of the organization. With
    /// an id of another organization, that would be the wrong key, and a token would even carry it to that machine.
    fn check_in_org(&self, org: &Org, list: &str, id: &str, what: &str) -> Result<()> {
        let answer = self.client.get(&format!("/api/organizations/{}/{list}", org.id))?;
        if !data(&answer)?.iter().any(|item| item["id"] == id) {
            bail!("There is no {what} {id} in the organization {}", org.id)
        }
        Ok(())
    }

    pub fn rename_project(&self, org: &Org, project: &str, name: &str) -> Result<()> {
        self.check_in_org(org, "projects", project, "project")?;
        self.client.put(&format!("/api/projects/{project}"), &json!({ "name": encrypt(name, &org.key)? }))?;
        Ok(())
    }

    pub fn delete_project(&self, project: &str) -> Result<()> {
        check_bulk(&self.client.post("/api/projects/delete", &json!([project]))?, project)
    }

    /// Id and name.
    pub fn list_machines(&self, org: &Org) -> Result<Vec<(String, String)>> {
        let list = self.client.get(&format!("/api/organizations/{}/service-accounts", org.id))?;
        data(&list)?.iter().map(|m| Ok((text(m, "id")?.to_owned(), decrypt(text(m, "name")?, &org.key)?))).collect()
    }

    pub fn rename_machine(&self, org: &Org, machine: &str, name: &str) -> Result<()> {
        self.check_in_org(org, "service-accounts", machine, "machine account")?;
        self.client.put(&format!("/api/service-accounts/{machine}"), &json!({ "name": encrypt(name, &org.key)? }))?;
        Ok(())
    }

    /// Its access tokens and grants go with it.
    pub fn delete_machine(&self, machine: &str) -> Result<()> {
        check_bulk(&self.client.post("/api/service-accounts/delete", &json!([machine]))?, machine)
    }

    /// Creates it together with what it has access to, so a refused grant leaves nothing behind. The bool allows
    /// writing.
    pub fn create_machine(&self, org: &Org, name: &str, projects: &[(&str, bool)]) -> Result<String> {
        let body = json!({ "name": encrypt(name, &org.key)?, "projectGrantedPolicyRequests": grants(projects) });
        let account = self.client.post(&format!("/api/organizations/{}/service-accounts", org.id), &body)?;
        Ok(text(&account, "id")?.to_owned())
    }

    /// Replaces what the machine account has access to. The bool allows writing.
    pub fn set_grants(&self, machine: &str, projects: &[(&str, bool)]) -> Result<()> {
        let body = json!({ "projectGrantedPolicyRequests": grants(projects) });
        self.client.put(&format!("/api/service-accounts/{machine}/granted-policies"), &body)?;
        Ok(())
    }

    /// Id and name of the projects. No name if it can't be decrypted.
    pub fn projects(&self, org: &Org) -> Result<Vec<(String, Option<String>)>> {
        let list = self.client.get(&format!("/api/organizations/{}/projects", org.id))?;
        data(&list)?
            .iter()
            .map(|project| {
                let name = project["name"].as_str().and_then(|name| decrypt(name, &org.key).ok());
                Ok((text(project, "id")?.to_owned(), name))
            })
            .collect()
    }

    /// Id and name of the machine accounts, ordered by name. The id stands for a name which can't be decrypted, so that
    /// one broken name doesn't keep the others from getting access.
    fn accounts(&self, org: &Org) -> Result<Vec<(String, String)>> {
        let list = self.client.get(&format!("/api/organizations/{}/service-accounts", org.id))?;
        let mut accounts = data(&list)?
            .iter()
            .map(|account| {
                let id = text(account, "id")?.to_owned();
                let name = account["name"].as_str().and_then(|name| decrypt(name, &org.key).ok());
                Ok((name.unwrap_or_else(|| id.clone()), id))
            })
            .collect::<Result<Vec<_>>>()?;
        accounts.sort();
        Ok(accounts.into_iter().map(|(name, id)| (id, name)).collect())
    }

    /// For a new project: each machine account with access to its parent gets the same permission for it.
    pub fn take_over_access(&self, org: &Org, project: &str, name: &str) -> Result<TakenOver> {
        let projects = self.projects(org).context("It could not be checked whether the project has a parent")?;
        let mut taken = TakenOver::default();
        let Some(parent) = collection::parent(name, &projects) else {
            return Ok(taken);
        };
        let accounts = self.accounts(org).context(
            "The machine accounts could not be listed, so look which of them have the parent before you add the project",
        )?;
        for (id, account) in accounts {
            let mut has_parent = false;
            match self.add_access(&id, parent, project, &mut has_parent) {
                Ok(true) => taken.given.push(account),
                Ok(false) => {}
                Err(error) if has_parent => taken.failed.push((account, error)),
                Err(error) => taken.unchecked.push((account, error)),
            }
        }
        Ok(taken)
    }

    /// The machine accounts which have access to `parent` but not to `project`, by name, and those which could not be
    /// checked, with the reason. One of these doesn't keep the others from being checked.
    pub fn accounts_without(&self, org: &Org, project: &str, parent: &str) -> Result<Without> {
        let mut without = Without::default();
        for (id, account) in self.accounts(org)? {
            let path = format!("/api/service-accounts/{id}/granted-policies");
            match self.client.get(&path).and_then(|access| policies(&access)) {
                Ok(access) => {
                    if access.iter().any(|(id, _)| id == parent) && !access.iter().any(|(id, _)| id == project) {
                        without.missing.push(account);
                    }
                }
                Err(error) => without.unchecked.push((account, error)),
            }
        }
        Ok(without)
    }

    /// Adds `project` with the permission of the parent, and changes nothing which is there. `false` if the machine
    /// account has no access to the parent. `has_parent` is set once it is known to have it, so that an error after that
    /// is told apart from one where nobody knows.
    fn add_access(&self, machine: &str, parent: &str, project: &str, has_parent: &mut bool) -> Result<bool> {
        let path = format!("/api/service-accounts/{machine}/granted-policies");
        let mut again = true;
        loop {
            let answer = self.client.get(&path)?;
            let access = policies(&answer)?;
            let Some(&(_, write)) = access.iter().find(|(id, _)| id == parent) else {
                return Ok(false);
            };
            *has_parent = true;
            if access.iter().any(|(id, _)| id == project) {
                return Ok(true);
            }
            // The server replaces all of it, so all of it goes back, and only if nobody changed it in between
            let mut all: Vec<_> = access.iter().map(|(id, write)| (id.as_str(), *write)).collect();
            all.push((project, write));
            let body = json!({
                "projectGrantedPolicyRequests": grants(&all),
                "lastKnownAccessVersion": text(&answer, "accessVersion")?,
            });
            match self.client.put(&path, &body) {
                Err(error) if again && is_conflict(&error) => again = false,
                result => return result.map(|_| true),
            }
        }
    }

    /// Id of the membership and email, of everybody in the organization.
    fn members(&self, org: &Org) -> Result<Vec<(String, String)>> {
        let list = self.client.get(&format!("/api/organizations/{}/users", org.id))?;
        data(&list)?.iter().map(|m| Ok((text(m, "id")?.to_owned(), text(m, "email")?.to_owned()))).collect()
    }

    /// Id and name. The server knows these names. It answers none while groups are off.
    fn groups(&self, org: &Org) -> Result<Vec<(String, String)>> {
        let list = self.client.get(&format!("/api/organizations/{}/groups", org.id))?;
        data(&list)?.iter().map(|g| Ok((text(g, "id")?.to_owned(), text(g, "name")?.to_owned()))).collect()
    }

    /// The id, and the name as the server has it. Emails are compared without case, group names exactly, see
    /// [`names::choose`] for names which look the same.
    fn grantee_entry(&self, org: &Org, grantee: Grantee) -> Result<(String, String)> {
        let all = match grantee {
            Grantee::Member(_) => self.members(org)?,
            Grantee::Group(_) => self.groups(org)?,
        };
        let (kind, called, wanted) = match grantee {
            Grantee::Member(email) => ("member", "email", email),
            Grantee::Group(name) => ("group", "name", name),
        };
        let stored: Vec<&str> = all.iter().map(|(_, name)| name.as_str()).collect();
        match names::choose(&stored, wanted, matches!(grantee, Grantee::Member(_))) {
            names::Chosen::One(at) => Ok(all[at].clone()),
            names::Chosen::Several(found) => bail!(
                "More than one {kind} has the {called} {wanted}, or one which looks the same. Give one of these: {}",
                found.join(", ")
            ),
            names::Chosen::Missing(alike) => {
                let mut message = format!("There is no {kind} {wanted} in the organization {}", org.id);
                if matches!(grantee, Grantee::Group(_)) {
                    message.push_str(", or groups are off");
                }
                if !alike.is_empty() {
                    message.push_str(&format!(". Names which only look like it: {}", alike.join(", ")));
                }
                bail!(message)
            }
        }
    }

    /// Gives a member or a group access to the project, or changes it. `None` takes it away. The other entries stay.
    pub fn set_access(&self, org: &Org, project: &str, grantee: Grantee, write: Option<bool>) -> Result<()> {
        const CHANGED: &str = "The members or groups changed meanwhile, nothing was changed. Run the command again";
        self.check_in_org(org, "projects", project, "project")?;
        let path = format!("/api/projects/{project}/granted-policies");
        let mut first: Option<String> = None;
        loop {
            let mut access = ProjectAccess::from_json(&self.client.get(&path)?)?;
            // Also before the second try: the name may belong to another one by now, and the one which had it before
            // must not get anything
            let found = self.grantee_entry(org, grantee);
            let (id, name) = if first.is_some() {
                found.context(CHANGED)?
            } else {
                found?
            };
            if first.as_ref().is_some_and(|first| *first != id) {
                bail!(CHANGED);
            }
            let entries = match grantee {
                Grantee::Member(_) => &mut access.members,
                Grantee::Group(_) => &mut access.groups,
            };
            let old = entries.iter().find(|(other, _)| *other == id).map(|&(_, write)| write);
            // The server would change nothing either
            if old == write {
                return Ok(());
            }
            entries.retain(|(other, _)| *other != id);
            entries.extend(write.map(|write| (id.clone(), write)));
            let mut body = access.request(&id, &name);
            // A removed entry is not among the others, so what is taken away is said, with the name it was chosen by
            if write.is_none() {
                let removed = match grantee {
                    Grantee::Member(_) => "userRemovedPolicyRequests",
                    Grantee::Group(_) => "groupRemovedPolicyRequests",
                };
                body[removed] = json!([{ "grantedId": id, "expectedName": name }]);
            }
            match self.client.put(&path, &body) {
                Err(error) if is_conflict(&error) => {
                    if first.is_some() {
                        return Err(error.context(CHANGED));
                    }
                    first = Some(id);
                }
                result => return result.map(|_| ()),
            }
        }
    }

    /// Who has access to the project: the members by email, then the groups by name.
    pub fn list_access(&self, org: &Org, project: &str) -> Result<Vec<AccessEntry>> {
        self.check_in_org(org, "projects", project, "project")?;
        // The entries are read first and the names after them, so one can be removed in between. Then all is read again
        for _ in 0..2 {
            if let Some(entries) = self.access_entries(org, project)? {
                return Ok(entries);
            }
        }
        bail!("The members or groups changed while they were read. Run the command again")
    }

    /// `None` if there is an entry without a name.
    fn access_entries(&self, org: &Org, project: &str) -> Result<Option<Vec<AccessEntry>>> {
        let access = ProjectAccess::from_json(&self.client.get(&format!("/api/projects/{project}/granted-policies"))?)?;
        let named = |kind: &'static str, entries: Vec<(String, bool)>, all: Vec<(String, String)>| {
            let mut named = entries
                .into_iter()
                .map(|(id, write)| {
                    let at = all.iter().position(|(other, _)| *other == id)?;
                    let stored: Vec<&str> = all.iter().map(|(_, name)| name.as_str()).collect();
                    Some(AccessEntry {
                        kind,
                        name: all[at].1.clone(),
                        // Among all of the organization, also those without an entry
                        printed: names::listed(&stored, at, kind == "member"),
                        write,
                    })
                })
                .collect::<Option<Vec<_>>>()?;
            named.sort_by(|a, b| a.name.cmp(&b.name));
            Some(named)
        };
        let mut all = Vec::new();
        if !access.members.is_empty() {
            let Some(members) = named("member", access.members, self.members(org)?) else {
                return Ok(None);
            };
            all.extend(members);
        }
        if !access.groups.is_empty() {
            let Some(groups) = named("group", access.groups, self.groups(org)?) else {
                return Ok(None);
            };
            all.extend(groups);
        }
        Ok(Some(all))
    }

    pub fn create_token(
        &self,
        org: &Org,
        machine: &str,
        name: &str,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<AccessToken> {
        self.check_in_org(org, "service-accounts", machine, "machine account")?;
        let seed = Seed::random();
        let (payload, key) = seed.wrap(&org.key)?;
        let body = json!({
            "name": encrypt(name, &org.key)?,
            "encryptedPayload": payload.to_string(),
            "key": key.to_string(),
            "expireAt": expires_at.map(format_date),
        });
        let token = self.client.post(&format!("/api/service-accounts/{machine}/access-tokens"), &body)?;
        Ok(AccessToken {
            id: text(&token, "id")?.parse()?,
            client_secret: text(&token, "clientSecret")?.to_owned(),
            seed,
        })
    }

    pub fn list_tokens(&self, org: &Org, machine: &str) -> Result<Vec<TokenInfo>> {
        let list = self.client.get(&format!("/api/service-accounts/{machine}/access-tokens"))?;
        data(&list)?
            .iter()
            .map(|token| {
                Ok(TokenInfo {
                    id: text(token, "id")?.to_owned(),
                    name: decrypt(text(token, "name")?, &org.key)?,
                    expires_at: token["expireAt"].as_str().map(str::to_owned),
                })
            })
            .collect()
    }

    /// Deletes these secrets for good. If one of them isn't in the trash or was changed since then, the server deletes
    /// none of that request.
    pub fn empty_trash(&self, org: &Org, trash: &SecretList) -> Result<()> {
        let seen = trash.secrets.iter().map(|secret| (&secret.id, &secret.revision));
        let secrets = seen
            .chain(trash.unreadable.iter().map(|secret| (&secret.id, &secret.revision)))
            .map(|(id, revision)| {
                let revision = revision.as_ref().ok_or_else(|| anyhow!("The answer has no revisionDate"))?;
                Ok(json!({ "id": id, "revisionDate": revision }))
            })
            .collect::<Result<Vec<_>>>()?;
        // What the server accepts at once
        let mut deleted = 0;
        for chunk in secrets.chunks(500) {
            let mut result = self.client.post(&format!("/api/secrets/{}/trash/empty", org.id), &json!(chunk));
            if deleted > 0 {
                result = result.with_context(|| format!("{deleted} of {} secrets are deleted already", secrets.len()));
            }
            result?;
            deleted += chunk.len();
        }
        Ok(())
    }

    /// Newest first, and at most [`MAX_EVENTS`].
    pub fn events(&self, org: &Org, start: DateTime<Utc>, end: DateTime<Utc>) -> Result<Vec<Event>> {
        let query = [("start", &*format_date(start)), ("end", &*format_date(end))];
        let list = self.client.get_with(&format!("/api/organizations/{}/sm-events", org.id), &query)?;
        Ok(data(&list)?.iter().map(Event::from_json).collect())
    }

    /// Id and name of the collections of the organization which the user can see. No name if it can't be decrypted.
    pub fn list_collections(&self, org: &Org) -> Result<Vec<(String, Option<String>)>> {
        let list = self.client.get("/api/collections")?;
        data(&list)?
            .iter()
            .filter(|collection| collection["organizationId"] == org.id.as_str())
            .map(|collection| {
                let name = collection["name"].as_str().and_then(|name| decrypt(name, &org.key).ok());
                Ok((text(collection, "id")?.to_owned(), name))
            })
            .collect()
    }

    /// The vault entries the user can see, as the server sends them.
    pub fn ciphers(&self) -> Result<Vec<Value>> {
        Ok(data(&self.client.get("/api/ciphers")?)?.clone())
    }

    /// The secrets of the organization as the server sends them, with their connections.
    pub fn secrets(&self, org: &Org) -> Result<Vec<Value>> {
        let list = self.client.get(&format!("/api/organizations/{}/secrets", org.id))?;
        list["secrets"].as_array().cloned().ok_or_else(|| anyhow!("The answer has no secrets"))
    }

    pub fn trash(&self, org: &Org) -> Result<SecretList> {
        let list = self.client.get(&format!("/api/secrets/{}/trash", org.id))?;
        SecretList::from_json(&list, &org.key, None)
    }

    pub fn restore(&self, org: &Org, secret: &str) -> Result<()> {
        self.client.post(&format!("/api/secrets/{}/trash/restore", org.id), &json!([secret]))?;
        Ok(())
    }

    pub fn revoke_token(&self, machine: &str, token: &str) -> Result<()> {
        self.client
            .post(&format!("/api/service-accounts/{machine}/access-tokens/revoke"), &json!({ "ids": [token] }))?;
        Ok(())
    }
}

fn grants(projects: &[(&str, bool)]) -> Vec<Value> {
    projects.iter().map(|(id, write)| json!({ "grantedId": id, "read": true, "write": write })).collect()
}

fn borrowed(entries: &[(String, bool)]) -> Vec<(&str, bool)> {
    entries.iter().map(|(id, write)| (id.as_str(), *write)).collect()
}

/// A member, by email, or a group, by name.
#[derive(Clone, Copy)]
pub enum Grantee<'a> {
    Member(&'a str),
    Group(&'a str),
}

/// One who has access to a project.
#[derive(Debug, PartialEq, Eq)]
pub struct AccessEntry {
    /// `member` or `group`
    pub kind: &'static str,
    /// Email of the member or name of the group
    pub name: String,
    pub write: bool,
    /// The name as [`names::listed`] writes it
    pub printed: String,
}

/// The entries of a project: the id of the membership or group, and whether it allows writing.
struct ProjectAccess {
    members: Vec<(String, bool)>,
    groups: Vec<(String, bool)>,
    version: String,
}

impl ProjectAccess {
    /// All entries, as the server replaces all of them, and only if nobody changed them since they were read. The one of
    /// `id`, which is added or changed, also says which name it was chosen by: the server refuses it if that one has
    /// another name by now. A rename alone does not change the version.
    fn request(&self, id: &str, name: &str) -> Value {
        let named = |entries: &[(String, bool)]| {
            let mut all = grants(&borrowed(entries));
            for entry in all.iter_mut().filter(|entry| entry["grantedId"] == id) {
                entry["expectedName"] = name.into();
            }
            all
        };
        json!({
            "userGrantedPolicyRequests": named(&self.members),
            "groupGrantedPolicyRequests": named(&self.groups),
            "lastKnownAccessVersion": self.version,
        })
    }

    /// An entry which can't be read is an error: leaving it out would take it away at the next change.
    fn from_json(access: &Value) -> Result<Self> {
        let entries = |list: &str, id: &str| -> Result<Vec<(String, bool)>> {
            access[list]
                .as_array()
                .ok_or_else(|| anyhow!("The answer has no {list}"))?
                .iter()
                .map(|entry| {
                    let write = entry["write"].as_bool().ok_or_else(|| anyhow!("The answer has no write"))?;
                    Ok((text(entry, id)?.to_owned(), write))
                })
                .collect()
        };
        Ok(Self {
            members: entries("userGrantedPolicies", "organizationUserId")?,
            groups: entries("groupGrantedPolicies", "groupId")?,
            version: text(access, "accessVersion")?.to_owned(),
        })
    }
}

/// The id of each project of an access, with whether it allows writing. An entry which can't be read is an error:
/// leaving it out would take it away at the next change.
fn policies(access: &Value) -> Result<Vec<(String, bool)>> {
    let list = access["grantedProjectPolicies"].as_array().ok_or_else(|| anyhow!("The answer has no policies"))?;
    list.iter()
        .map(|entry| {
            let policy = &entry["accessPolicy"];
            let write = policy["write"].as_bool().ok_or_else(|| anyhow!("The answer has no write"))?;
            Ok((text(policy, "grantedProjectId")?.to_owned(), write))
        })
        .collect()
}

/// The machine accounts which got access to a new project, those which have the parent but did not get it, and those
/// of which it isn't known whether they have the parent. The last two with the reason.
#[derive(Default)]
pub struct TakenOver {
    pub given: Vec<String>,
    pub failed: Vec<(String, anyhow::Error)>,
    pub unchecked: Vec<(String, anyhow::Error)>,
}

/// The machine accounts of a parent which a project doesn't have, and those which could not be checked.
#[derive(Default)]
pub struct Without {
    pub missing: Vec<String>,
    pub unchecked: Vec<(String, anyhow::Error)>,
}

pub struct TokenInfo {
    pub id: String,
    pub name: String,
    pub expires_at: Option<String>,
}

/// The server leaves out older ones without saying so.
pub const MAX_EVENTS: usize = 200;

/// Who did what and when. The server only knows ids here, no names.
pub struct Event {
    pub date: String,
    pub kind: i64,
    /// The ids of the actor and the object and the IP address, with the name of the field they came in. The machine
    /// account is the actor if there is no `actingUserId`
    pub ids: Vec<(&'static str, String)>,
}

impl Event {
    const ID_FIELDS: [&str; 5] = ["actingUserId", "serviceAccountId", "secretId", "projectId", "ipAddress"];

    fn from_json(json: &Value) -> Self {
        Self {
            date: json["date"].as_str().unwrap_or("unknown date").to_owned(),
            kind: json["type"].as_i64().unwrap_or_default(),
            ids: Self::ID_FIELDS
                .into_iter()
                .filter_map(|field| Some((field, json[field].as_str()?.to_owned())))
                .collect(),
        }
    }

    pub fn description(&self) -> &'static str {
        match self.kind {
            2100 => "secret read",
            2101 => "secret created",
            2102 => "secret edited",
            2103 => "secret deleted",
            2104 => "secret deleted for good",
            2105 => "secret restored",
            2200 => "project read",
            2201 => "project created",
            2202 => "project edited",
            2203 => "project deleted",
            2304 => "machine created",
            2305 => "machine deleted",
            // Only this fork has these
            2490 => "token created",
            2491 => "token revoked",
            2492 => "machine access changed",
            2493 => "machine renamed",
            _ => "other",
        }
    }
}

/// A machine account, logged in with an access token.
pub struct MachineSession {
    pub client: Client,
    pub org: Org,
}

impl MachineSession {
    pub fn login(server: &str, token: &AccessToken) -> Result<Self> {
        Self::resume(server, token, None, |_| {})
    }

    /// With the session saved in `folder` if it can still be used, and otherwise with a login, which is saved there.
    /// Without a folder, it always logs in. `warn` gets the line about a session which can't be saved.
    pub fn resume(server: &str, token: &AccessToken, folder: Option<&Path>, warn: fn(&str)) -> Result<Self> {
        let mut client = Client::new(server)?;
        let (id, client_secret) = (token.id.to_string(), token.client_secret.clone());
        let store = folder.map(|folder| Store::new(folder, token, &client.server, warn));

        let usable = store.as_ref().and_then(|store| {
            let session = store.load()?;
            Some((machine_org(token, &session).ok()?, session.bearer))
        });
        if let Some((org, bearer)) = usable
            && let Some(store) = store
        {
            client.bearer = Some(bearer);
            client.saved = Some(Saved {
                org: org.id.clone(),
                checked: OnceLock::new(),
                id,
                client_secret,
                store,
                renewed: OnceLock::new(),
            });
            return Ok(Self {
                client,
                org,
            });
        }

        let (session, expires_in) = client.machine_login(&id, &client_secret)?;
        let org = machine_org(token, &session)?;
        if let Some(store) = &store
            && let Some(expires_in) = expires_in
        {
            store.save(&session, expires_in);
        }
        client.bearer = Some(session.bearer);
        Ok(Self {
            client,
            org,
        })
    }
}

/// The organization of the machine account: its id is in the bearer token, its key in the payload.
fn machine_org(token: &AccessToken, session: &Session) -> Result<Org> {
    let key = token.unwrap_org_key(&session.encrypted_payload)?;
    let payload = session.bearer.split('.').nth(1).ok_or_else(|| anyhow!("Not a JWT"))?;
    let claims: Value = serde_json::from_slice(&data_encoding::BASE64URL_NOPAD.decode(payload.as_bytes())?)?;
    Ok(Org {
        id: text(&claims, "organization")?.to_owned(),
        name: String::new(),
        key,
    })
}

pub struct Secret {
    pub id: String,
    pub name: String,
    /// Missing in lists. The one of the connected vault entry, if that is newer and the server sent it
    pub value: Option<String>,
    /// The vault entry was changed, and `value` doesn't have that change
    pub outdated: bool,
    pub note: Option<String>,
    pub project: Option<String>,
    /// When it was last changed, as the server wrote it
    pub revision: Option<String>,
    /// When the certificate in the value runs out, as whoever wrote the value saw it
    pub expiry: Option<DateTime<Utc>>,
    /// There is a stored date, but it can't be decrypted or isn't written as it has to be
    pub bad_expiry: bool,
}

impl Secret {
    fn from_json(json: &Value, key: &SymmetricCryptoKey) -> Result<Self> {
        let id = text(json, "id")?;
        Self::decrypt_json(json, key, id).with_context(|| format!("The secret {id} can't be decrypted"))
    }

    fn decrypt_json(json: &Value, key: &SymmetricCryptoKey, id: &str) -> Result<Self> {
        let optional = |name: &str| json[name].as_str().map(|value| decrypt(value, key)).transpose();
        let stored = optional("value")?;
        let entry = &json["vaultEntry"];
        let vault = entry_value(entry, key);
        let outdated = vault.is_none() && (json["outdated"] == true || !entry["value"].is_null());
        let expiry = optional("expiryDate").ok().flatten().and_then(|date| certificate::parse_date(&date));
        Ok(Self {
            id: id.to_owned(),
            name: decrypt(text(json, "key")?, key)?,
            value: vault.or(stored),
            outdated,
            note: optional("note")?,
            project: json["projects"][0]["id"].as_str().map(str::to_owned),
            revision: json["revisionDate"].as_str().map(str::to_owned),
            expiry,
            // It doesn't break the list, but whoever waits for that date has to know
            bad_expiry: expiry.is_none() && !json["expiryDate"].is_null(),
        })
    }
}

pub struct SecretList {
    pub secrets: Vec<Secret>,
    /// The ones which can't be decrypted. Everybody with write access can create one, so it must not break the list for
    /// the others
    pub unreadable: Vec<Unreadable>,
}

/// What is known of a secret which can't be decrypted, and needed to delete it for good.
pub struct Unreadable {
    pub id: String,
    pub revision: Option<String>,
}

impl SecretList {
    /// The ones with a certificate which runs out until then or has run out already, the earliest first.
    pub fn expiring(&self, until: DateTime<Utc>) -> Vec<(DateTime<Utc>, &Secret)> {
        let mut expiring: Vec<_> = self
            .secrets
            .iter()
            .filter_map(|secret| Some((secret.expiry.filter(|date| *date <= until)?, secret)))
            .collect();
        expiring.sort_by_key(|(date, _)| *date);
        expiring
    }

    /// The project is compared before anything is decrypted, so another project can't get in the way.
    fn from_json(list: &Value, key: &SymmetricCryptoKey, project: Option<&Uuid>) -> Result<Self> {
        let project = project.map(Uuid::to_string);
        let all = list["secrets"].as_array().ok_or_else(|| anyhow!("The answer has no secrets"))?;
        let mut result = Self {
            secrets: Vec::new(),
            unreadable: Vec::new(),
        };
        for json in all {
            if project.is_some() && json["projects"][0]["id"].as_str() != project.as_deref() {
                continue;
            }
            match Secret::from_json(json, key) {
                Ok(secret) => result.secrets.push(secret),
                Err(_) => result.unreadable.push(Unreadable {
                    id: text(json, "id")?.to_owned(),
                    revision: json["revisionDate"].as_str().map(str::to_owned),
                }),
            }
        }
        Ok(result)
    }
}

/// Only sends what changes, so it can't undo what somebody else changes at the same time. With `if_revision`, the server
/// refuses it with 409 if the secret was changed since then.
///
/// A new value is also for the connected vault entry, which needs the secret to be read first. The same value again is
/// marked with `valueChanged: false`, so that it doesn't push older values out of the history of the secret and of the
/// entry. The server can't see that itself, since every encryption looks different.
pub fn edit_secret(
    client: &Client,
    org: &Org,
    id: &Uuid,
    name: Option<&str>,
    value: Option<&str>,
    if_revision: Option<DateTime<Utc>>,
) -> Result<Vault> {
    let mut body = json!({});
    let mut is_same = false;
    let mut read_revision = None;
    if let Some(name) = name {
        body["key"] = encrypt(name, &org.key)?.into();
    }
    if let Some(value) = value {
        body["value"] = encrypt(value, &org.key)?.into();
        add_expiry_date(&mut body, value, &org.key)?;
        let secret = client.get(&format!("/api/secrets/{id}"))?;
        if let Some(password) = vault_password(&secret, &org.key, value)? {
            body["vaultPassword"] = password;
        }
        is_same = is_stored(&secret, &org.key, value);
        if is_same {
            body["valueChanged"] = false.into();
            read_revision = secret["revisionDate"].as_str().map(str::to_owned);
        }
    }
    // Without one of the caller: the value which was compared must still be the stored one
    if let Some(revision) = if_revision.map(format_date).or(read_revision) {
        body["lastKnownRevisionDate"] = revision.into();
    }
    let answer = client.put(&format!("/api/secrets/{id}"), &body)?;
    Ok(match value.map(|_| Vault::from_answer(&answer)) {
        Some(Vault::NotChanged) if is_same => Vault::SameValue,
        Some(vault) => vault,
        None => Vault::NotConnected,
    })
}

/// Moves it to the trash.
pub fn delete_secret(client: &Client, id: &Uuid) -> Result<()> {
    let id = id.to_string();
    check_bulk(&client.post("/api/secrets/delete", &json!([id]))?, &id)
}

/// The value a secret had before an edit.
pub struct Version {
    pub id: String,
    /// Missing if it can't be decrypted
    pub value: Option<String>,
    pub date: String,
    /// The id of the user or machine account, if the server knows it
    pub editor: Option<String>,
}

/// Newest first.
pub fn list_versions(client: &Client, org: &Org, id: &Uuid) -> Result<Vec<Version>> {
    let list = client.get(&format!("/api/secrets/{id}/versions"))?;
    data(&list)?
        .iter()
        .map(|version| {
            let editor = version["editorServiceAccountId"].as_str().map(|id| format!("machine {id}"));
            let editor = editor.or(version["editorOrganizationUserId"].as_str().map(|id| format!("member {id}")));
            Ok(Version {
                id: text(version, "id")?.to_owned(),
                value: decrypt(text(version, "value")?, &org.key).ok(),
                date: text(version, "versionDate")?.to_owned(),
                editor,
            })
        })
        .collect()
}

/// Makes the value of that version the current one again, also in the connected vault entry if the server allows that.
/// Nothing is sent if it is the current one already.
pub fn restore_version(client: &Client, org: &Org, id: &Uuid, version: &Uuid) -> Result<Vault> {
    let mut body = json!({ "versionId": version });
    let secret = client.get(&format!("/api/secrets/{id}"))?;
    // A version never changes, so this is the value the server restores
    let wanted = version.to_string();
    let value = list_versions(client, org, id)?.into_iter().find(|v| v.id == wanted).and_then(|v| v.value);
    if let Some(value) = value {
        if is_stored(&secret, &org.key, &value) {
            return Ok(Vault::NothingToRestore);
        }
        if let Some(password) = vault_password(&secret, &org.key, &value)? {
            body["vaultPassword"] = password;
        }
    }
    let answer = client.put(&format!("/api/secrets/{id}/versions/restore"), &body)?;
    Ok(Vault::from_answer(&answer))
}

/// Projects the caller can read: id, name and whether it can write.
pub fn list_projects(client: &Client, org: &Org) -> Result<Vec<(String, String, bool)>> {
    let list = client.get(&format!("/api/organizations/{}/projects", org.id))?;
    data(&list)?
        .iter()
        .map(|p| Ok((text(p, "id")?.to_owned(), decrypt(text(p, "name")?, &org.key)?, p["write"] == true)))
        .collect()
}

pub fn create_secret(client: &Client, org: &Org, project: Option<&str>, name: &str, value: &str) -> Result<String> {
    post_secret(client, org, secret_body(org, project, name, value)?)
}

/// With the connection to a vault entry, which only a person can make.
pub fn create_connected_secret(
    client: &Client,
    org: &Org,
    project: &str,
    name: &str,
    value: &str,
    link: &Value,
) -> Result<String> {
    let mut body = secret_body(org, Some(project), name, value)?;
    body["link"] = link.clone();
    post_secret(client, org, body)
}

fn secret_body(org: &Org, project: Option<&str>, name: &str, value: &str) -> Result<Value> {
    let mut body = json!({
        "key": encrypt(name, &org.key)?,
        "value": encrypt(value, &org.key)?,
        "note": encrypt("", &org.key)?,
        "projectIds": project.into_iter().collect::<Vec<_>>(),
    });
    add_expiry_date(&mut body, value, &org.key)?;
    Ok(body)
}

fn post_secret(client: &Client, org: &Org, body: Value) -> Result<String> {
    let secret = client.post(&format!("/api/organizations/{}/secrets", org.id), &body)?;
    Ok(text(&secret, "id")?.to_owned())
}

pub fn get_secret(client: &Client, org: &Org, id: &Uuid) -> Result<Secret> {
    Secret::from_json(&client.get(&format!("/api/secrets/{id}"))?, &org.key)
}

/// The value, and whether it may be outdated. An empty value is one too, but a missing one is an error.
pub fn get_value(client: &Client, org: &Org, id: &Uuid) -> Result<(String, bool)> {
    let secret = get_secret(client, org, id)?;
    let value = secret.value.ok_or_else(|| anyhow!("The answer for the secret {id} has no value"))?;
    Ok((value, secret.outdated))
}

/// Without the values, and only of one project if it is given.
pub fn list_secrets(client: &Client, org: &Org, project: Option<&Uuid>) -> Result<SecretList> {
    let list = client.get(&format!("/api/organizations/{}/secrets", org.id))?;
    SecretList::from_json(&list, &org.key, project)
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};

    use super::*;

    /// Both protections are the crate's, so these notice if a new version of it drops them.
    #[test]
    fn a_ciphertext_without_or_with_a_wrong_mac_is_refused() {
        let key = SymmetricCryptoKey::make(bitwarden_crypto::SymmetricKeyAlgorithm::Aes256CbcHmac);
        let sealed = encrypt("value", &key).unwrap();
        assert_eq!(decrypt(&sealed, &key).unwrap(), "value");
        let parts: Vec<&str> = sealed.strip_prefix("2.").unwrap().split('|').collect();
        let other = encrypt("other", &key).unwrap();
        let other_mac = other.rsplit('|').next().unwrap();
        assert!(decrypt(&format!("2.{}|{}|{other_mac}", parts[0], parts[1]), &key).is_err());
        // The same without the MAC, as the old type which has none
        assert!(decrypt(&format!("0.{}|{}", parts[0], parts[1]), &key).is_err());
    }

    /// The server names the cost of the key derivation. One which is too low would make the hash, which is sent to it,
    /// cheap to guess.
    #[test]
    fn a_cheap_key_derivation_is_refused() {
        let number = |n| NonZeroU32::new(n).unwrap();
        let derive = |kdf| MasterKey::derive("password", "a@example.com", &kdf);
        assert!(
            derive(Kdf::PBKDF2 {
                iterations: number(4999)
            })
            .is_err()
        );
        assert!(
            derive(Kdf::PBKDF2 {
                iterations: number(1)
            })
            .is_err()
        );
        let argon = |iterations, memory| Kdf::Argon2id {
            iterations: number(iterations),
            memory: number(memory),
            parallelism: number(1),
        };
        assert!(derive(argon(1, 64)).is_err());
        assert!(derive(argon(3, 1)).is_err());
    }

    #[test]
    fn a_bulk_answer_must_name_the_id_without_an_error() {
        let answer = json!({ "data": [{ "id": "a", "error": null }, { "id": "b", "error": "access denied" }] });
        assert!(check_bulk(&answer, "a").is_ok());
        assert_eq!(check_bulk(&answer, "b").unwrap_err().to_string(), "b: access denied");
        assert!(check_bulk(&answer, "c").is_err());
        assert!(check_bulk(&json!({ "data": [] }), "a").is_err());
        assert!(check_bulk(&Value::Null, "a").is_err());
    }

    #[test]
    fn only_the_added_or_changed_entry_is_sent_with_its_name() {
        let access = ProjectAccess {
            members: vec![("m1".into(), false), ("m2".into(), true)],
            groups: vec![("g1".into(), true)],
            version: "v".into(),
        };
        let body = access.request("g1", "Developers");
        assert_eq!(
            body,
            json!({
                "userGrantedPolicyRequests": [
                    { "grantedId": "m1", "read": true, "write": false },
                    { "grantedId": "m2", "read": true, "write": true },
                ],
                "groupGrantedPolicyRequests": [
                    { "grantedId": "g1", "read": true, "write": true, "expectedName": "Developers" },
                ],
                "lastKnownAccessVersion": "v",
            })
        );
        assert_eq!(
            access.request("m2", "b@example.com")["userGrantedPolicyRequests"][1]["expectedName"],
            "b@example.com"
        );
        // After a removal the entry is not there, so no name goes along
        assert!(!access.request("gone", "x").to_string().contains("expectedName"));
    }

    #[test]
    fn events_tolerate_missing_and_unknown_fields() {
        let event = Event::from_json(&json!({
            "type": 2100, "date": "2026-12-31T00:00:00.000000Z", "serviceAccountId": "m", "secretId": "s",
            "projectId": null, "new": 1,
        }));
        assert_eq!(event.description(), "secret read");
        assert_eq!(event.ids, [("serviceAccountId", "m".to_owned()), ("secretId", "s".to_owned())]);
        let empty = Event::from_json(&json!({}));
        assert_eq!((empty.description(), empty.date.as_str(), empty.ids.len()), ("other", "unknown date", 0));
    }

    #[test]
    fn only_https_or_this_computer() {
        for (server, normalized, is_loopback) in [
            ("https://vault.example.com", "https://vault.example.com", false),
            ("https://vault.example.com:8443/base/", "https://vault.example.com:8443/base", false),
            ("https://localhost", "https://localhost", true),
            ("http://localhost:8000/", "http://localhost:8000", true),
            ("http://127.0.0.1:8000", "http://127.0.0.1:8000", true),
            ("http://[::1]:8000", "http://[::1]:8000", true),
        ] {
            assert_eq!(check_server(server).unwrap(), (normalized.to_owned(), is_loopback), "{server}");
        }
        for server in [
            "",
            "vault.example.com",
            "ftp://localhost",
            "http://vault.example.com",
            "http://localhost:x@evil.example",
            "http://localhost:8000@evil.example",
            "http://localhost@evil.example",
            "http://127.0.0.1:x@evil.example",
            "http://localhost.evil.example",
            "http://localhost.",
            "http://127.0.0.1.evil.example",
            "http://127.0.0.2",
            "http://[::2]",
            "http://evil.example\\@localhost",
            "http://evil.example#@localhost",
            "http://evil.example/?localhost",
            "https://user:password@vault.example.com",
            "https://vault.example.com/?x=1",
            "https://vault.example.com/#x",
        ] {
            assert!(check_server(server).is_err(), "{server}");
        }
    }

    /// What a test server got: the first line and the body.
    type Request = (String, Value);

    /// A server which answers one request only, and returns what it got.
    fn answer(status: &str, header: &str, body: &Value) -> (Client, std::thread::JoinHandle<Request>) {
        let (client, server) = answers(vec![http(status, header, body)]);
        (client, std::thread::spawn(move || server.join().unwrap().remove(0)))
    }

    fn http(status: &str, header: &str, body: &Value) -> String {
        let body = body.to_string();
        let length = body.len();
        format!("HTTP/1.1 {status}\r\n{header}Connection: close\r\nContent-Length: {length}\r\n\r\n{body}")
    }

    /// A server which gives these answers to as many requests, in this order.
    fn answers(answers: Vec<String>) -> (Client, std::thread::JoinHandle<Vec<Request>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = Client::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let server = std::thread::spawn(move || {
            let one = |answer: String| {
                let mut stream = BufReader::new(listener.accept().unwrap().0);
                let mut lines = Vec::new();
                loop {
                    let mut line = String::new();
                    stream.read_line(&mut line).unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                    lines.push(line.trim().to_ascii_lowercase());
                }
                let len = lines.iter().find_map(|line| line.strip_prefix("content-length: ")).unwrap_or("0");
                let mut request = vec![0; len.parse().unwrap()];
                stream.read_exact(&mut request).unwrap();
                stream.get_mut().write_all(answer.as_bytes()).unwrap();
                (lines.remove(0), serde_json::from_slice(&request).unwrap_or(Value::Null))
            };
            answers.into_iter().map(one).collect()
        });
        (client, server)
    }

    /// The answers of the server, and then what it got.
    fn ok(bodies: &[Value]) -> (Client, std::thread::JoinHandle<Vec<Request>>) {
        answers(bodies.iter().map(|body| http("200 OK", "", body)).collect())
    }

    fn new_key() -> SymmetricCryptoKey {
        SymmetricCryptoKey::make(bitwarden_crypto::SymmetricKeyAlgorithm::Aes256CbcHmac)
    }

    /// Like the server sends it: the own key of the entry wrapped with the organization key, or null.
    fn entry(org: &Org, own: Option<&SymmetricCryptoKey>, value: Option<&str>, may_change: bool) -> Value {
        let wrapped = own.map(|key| {
            let bytes = data_encoding::BASE64.decode(key.to_base64().to_string().as_bytes()).unwrap();
            (&BitwardenLegacyKeyBytes::from(bytes)).encrypt_with_key(&org.key).unwrap().to_string()
        });
        let value = value.map(|value| encrypt(value, own.unwrap_or(&org.key)).unwrap());
        json!({
            "value": value, "key": wrapped, "mayChange": may_change,
            "revisionDate": "2026-12-31T01:02:03.000004Z",
        })
    }

    fn secret(org: &Org, value: &str, outdated: bool, entry: Value) -> Value {
        json!({
            "id": Uuid::from_u128(1), "key": encrypt("NAME", &org.key).unwrap(),
            "value": encrypt(value, &org.key).unwrap(), "connected": true, "outdated": outdated, "vaultEntry": entry,
        })
    }

    #[test]
    fn the_value_of_the_vault_entry_replaces_the_stored_one() {
        let (org, id, own) = (org(), Uuid::from_u128(1), new_key());
        let read = |answer: Value| {
            let (client, server) = ok(&[answer]);
            let value = get_value(&client, &org, &id).unwrap();
            server.join().unwrap();
            value
        };
        let new = ("new".to_owned(), false);
        let old = |outdated| ("old".to_owned(), outdated);
        for key in [Some(&own), None] {
            assert_eq!(read(secret(&org, "old", true, entry(&org, key, Some("new"), false))), new);
        }
        // Allowed to change, but nothing new to read
        assert_eq!(read(secret(&org, "old", false, entry(&org, Some(&own), None, true))), old(false));
        assert_eq!(read(secret(&org, "old", true, Value::Null)), old(true));
        assert_eq!(read(secret(&org, "old", true, entry(&org, Some(&own), None, false))), old(true));

        // An empty one counts as none, also if the server doesn't call the secret outdated
        for outdated in [true, false] {
            assert_eq!(read(secret(&org, "old", outdated, entry(&org, Some(&own), Some(""), false))), old(true));
        }

        // Neither the value nor the key can be decrypted
        for (field, broken) in [("value", "2.x"), ("key", "2.x"), ("key", &encrypt("short", &org.key).unwrap())] {
            let mut broken_entry = entry(&org, Some(&own), Some("new"), false);
            broken_entry[field] = broken.into();
            assert_eq!(read(secret(&org, "old", true, broken_entry)), old(true), "{field} {broken}");
        }
        let mut not_a_string = entry(&org, None, Some("new"), false);
        not_a_string["key"] = 1.into();
        assert_eq!(read(secret(&org, "old", true, not_a_string)), old(true));
    }

    #[test]
    fn a_value_with_a_certificate_gets_its_date() {
        let (org, id) = (org(), Uuid::from_u128(1));
        let certificate = include_str!("../tests/certs/rsa.pem");
        let date = |body: &Value| body["expiryDate"].as_str().map(|date| decrypt(date, &org.key).unwrap());
        for (value, expected) in [(certificate, Some("2027-03-01T12:00:00Z")), ("password", None)] {
            let (client, server) = ok(&[json!({ "id": "new" })]);
            create_secret(&client, &org, None, "NAME", value).unwrap();
            assert_eq!(date(&server.join().unwrap()[0].1).as_deref(), expected);

            let (client, server) = ok(&[json!({}), json!({})]);
            edit_secret(&client, &org, &id, None, Some(value), None).unwrap();
            assert_eq!(date(&server.join().unwrap()[1].1).as_deref(), expected);
        }
    }

    #[test]
    fn only_certificates_which_run_out_are_expiring_the_earliest_first() {
        let key = org().key;
        let secret =
            |name: &str, date: Value| json!({ "id": name, "key": encrypt(name, &key).unwrap(), "expiryDate": date });
        let date = |date: &str| json!(encrypt(date, &key).unwrap());
        let list = json!({ "secrets": [
            secret("later", date("2027-01-02T00:00:00Z")),
            secret("soon", date("2027-01-01T00:00:00Z")),
            secret("no date", Value::Null),
            secret("run out", date("2000-01-01T00:00:00Z")),
            secret("not a date", date("tomorrow")),
            secret("not encrypted", json!("2000-01-01T00:00:00Z")),
            secret("wrong key", json!(encrypt("2000-01-01T00:00:00Z", &new_key()).unwrap())),
            secret("offset", date("2000-01-01T00:00:00+00:00")),
            secret("lower case", date("2000-01-01t00:00:00z")),
            secret("leap second", date("2000-01-01T00:00:60Z")),
            secret("no such day", date("2001-02-29T00:00:00Z")),
            secret("no text", json!(1)),
        ] });
        let list = SecretList::from_json(&list, &key, None).unwrap();
        // A date which can't be read doesn't break the list
        assert_eq!((list.secrets.len(), list.unreadable.len()), (12, 0));
        let bad: Vec<_> = list.secrets.iter().filter(|secret| secret.bad_expiry).map(|secret| &*secret.name).collect();
        assert_eq!(
            bad,
            [
                "not a date",
                "not encrypted",
                "wrong key",
                "offset",
                "lower case",
                "leap second",
                "no such day",
                "no text"
            ]
        );
        let expiring = list.expiring("2027-01-01T00:00:00Z".parse().unwrap());
        let shown: Vec<_> = expiring.iter().map(|(date, secret)| (&*secret.name, format_expiry(*date))).collect();
        let expected = [("run out", "2000-01-01T00:00:00Z"), ("soon", "2027-01-01T00:00:00Z")];
        assert_eq!(shown, expected.map(|(name, date)| (name, date.to_owned())));
    }

    #[test]
    fn a_new_value_goes_to_the_vault_entry_with_its_key() {
        let (org, id, own) = (org(), Uuid::from_u128(1), new_key());
        for key in [Some(&own), None] {
            let answer = json!({ "vaultEntryChanged": true, "connected": true });
            let (client, server) = ok(&[secret(&org, "old", false, entry(&org, key, None, true)), answer]);
            assert_eq!(edit_secret(&client, &org, &id, None, Some("new"), None).unwrap(), Vault::Changed);
            let requests = server.join().unwrap();
            assert_eq!(requests[0].0, format!("get /api/secrets/{id} http/1.1"));
            assert_eq!(requests[1].0, format!("put /api/secrets/{id} http/1.1"));
            let body = &requests[1].1;
            assert_eq!(body["vaultPassword"]["lastKnownRevisionDate"], "2026-12-31T01:02:03.000004Z");
            let sent = |value: &Value, key| decrypt(value.as_str().unwrap(), key).unwrap();
            assert_eq!(sent(&body["value"], &org.key), "new");
            assert_eq!(sent(&body["vaultPassword"]["password"], key.unwrap_or(&org.key)), "new");
        }
    }

    #[test]
    fn the_vault_entry_is_left_alone_without_permission_or_key() {
        let (org, id, own) = (org(), Uuid::from_u128(1), new_key());
        let mut broken = entry(&org, Some(&own), None, true);
        broken["key"] = encrypt("not a key", &new_key()).unwrap().into();
        for entry in [entry(&org, Some(&own), None, false), Value::Null, broken] {
            let answer = json!({ "vaultEntryChanged": false, "connected": true });
            let (client, server) = ok(&[secret(&org, "old", false, entry), answer]);
            assert_eq!(edit_secret(&client, &org, &id, None, Some("new"), None).unwrap(), Vault::NotChanged);
            assert_eq!(server.join().unwrap()[1].1.get("vaultPassword"), None);
        }
        // Not a password: nothing from an empty pipe, or several lines
        for value in ["", "\n", "one\ntwo", "one\r"] {
            let answer = json!({ "vaultEntryChanged": false, "connected": true });
            let (client, server) = ok(&[secret(&org, "old", false, entry(&org, Some(&own), None, true)), answer]);
            assert_eq!(edit_secret(&client, &org, &id, None, Some(value), None).unwrap(), Vault::NotChanged);
            let body = &server.join().unwrap()[1].1;
            assert_eq!(decrypt(body["value"].as_str().unwrap(), &org.key).unwrap(), value);
            assert_eq!(body.get("vaultPassword"), None, "{value:?}");
        }
    }

    #[test]
    fn a_rollback_sends_the_value_of_that_version_to_the_vault_entry() {
        let (org, id, own) = (org(), Uuid::from_u128(1), new_key());
        let (version, other) = (Uuid::from_u128(2), Uuid::from_u128(3));
        let version_json = |id: Uuid, value: &str| json!({ "id": id, "value": encrypt(value, &org.key).unwrap(), "versionDate": "2026-12-31T00:00:00Z" });
        let versions = json!({ "data": [version_json(other, "other"), version_json(version, "wanted")] });
        let answer = json!({ "vaultEntryChanged": true, "connected": true });
        let (client, server) = ok(&[secret(&org, "old", false, entry(&org, Some(&own), None, true)), versions, answer]);
        assert_eq!(restore_version(&client, &org, &id, &version).unwrap(), Vault::Changed);
        let requests = server.join().unwrap();
        assert_eq!(requests[2].0, format!("put /api/secrets/{id}/versions/restore http/1.1"));
        assert_eq!(requests[2].1["versionId"], version.to_string());
        let password = requests[2].1["vaultPassword"]["password"].as_str().unwrap();
        assert_eq!(decrypt(password, &own).unwrap(), "wanted");

        // Without the switch, nothing goes to the entry
        let versions = json!({ "data": [version_json(version, "wanted")] });
        let (client, server) = ok(&[secret(&org, "old", false, Value::Null), versions, json!({ "connected": true })]);
        assert_eq!(restore_version(&client, &org, &id, &version).unwrap(), Vault::NotChanged);
        assert_eq!(server.join().unwrap()[2].1, json!({ "versionId": version }));
    }

    #[test]
    fn the_same_value_is_not_written_again() {
        let (org, id, own) = (org(), Uuid::from_u128(1), new_key());
        let read = || {
            let mut read = secret(&org, "same", false, entry(&org, Some(&own), None, true));
            read["revisionDate"] = "2026-12-30T00:00:00.000001Z".into();
            read
        };
        let answer = |connected| json!({ "vaultEntryChanged": false, "connected": connected });
        for (connected, expected) in [(true, Vault::SameValue), (false, Vault::NotConnected)] {
            let (client, server) = ok(&[read(), answer(connected)]);
            let vault = edit_secret(&client, &org, &id, Some("NEW_NAME"), Some("same"), None).unwrap();
            assert_eq!(vault, expected);
            let body = &server.join().unwrap()[1].1;
            assert_eq!(body["valueChanged"], false);
            // If somebody else changes the value in between, the server refuses instead of keeping theirs silently
            assert_eq!(body["lastKnownRevisionDate"], "2026-12-30T00:00:00.000001Z");
            assert_eq!(decrypt(body["key"].as_str().unwrap(), &org.key).unwrap(), "NEW_NAME");
            // An older server ignores `valueChanged` and gets everything as before
            assert!(body["value"].is_string() && body["vaultPassword"].is_object(), "{body}");
        }

        // The revision of the caller counts, and an older server which did change the entry is believed
        let (client, server) = ok(&[read(), json!({ "vaultEntryChanged": true, "connected": true })]);
        let seen: DateTime<Utc> = "2026-01-01T00:00:00Z".parse().unwrap();
        assert_eq!(edit_secret(&client, &org, &id, None, Some("same"), Some(seen)).unwrap(), Vault::Changed);
        assert_eq!(server.join().unwrap()[1].1["lastKnownRevisionDate"], format_date(seen));

        // Another value, one which only starts the same, and a stored one which can't be decrypted are written
        let mut broken = read();
        broken["value"] = "2.x".into();
        for (read, value) in [(read(), "other"), (read(), "sam"), (read(), "same "), (broken, "same")] {
            let (client, server) = ok(&[read, answer(true)]);
            assert_eq!(edit_secret(&client, &org, &id, None, Some(value), None).unwrap(), Vault::NotChanged);
            let body = &server.join().unwrap()[1].1;
            assert_eq!(body.get("valueChanged"), None, "{value:?}");
            assert_eq!(body.get("lastKnownRevisionDate"), None, "{value:?}");
        }
    }

    #[test]
    fn a_rollback_to_the_current_value_sends_nothing() {
        let (org, id, version) = (org(), Uuid::from_u128(1), Uuid::from_u128(2));
        let versions = json!({ "data": [{
            "id": version, "value": encrypt("same", &org.key).unwrap(), "versionDate": "2026-12-31T00:00:00Z",
        }] });
        // Only two answers, so a third request would fail
        let (client, server) = ok(&[secret(&org, "same", false, entry(&org, None, None, true)), versions]);
        assert_eq!(restore_version(&client, &org, &id, &version).unwrap(), Vault::NothingToRestore);
        assert_eq!(server.join().unwrap().len(), 2);
    }

    #[test]
    fn emptying_the_trash_sends_the_revision_of_every_secret() {
        let org = org();
        let revision = "2026-12-31T01:02:03.000004Z";
        let list = json!({ "secrets": (0..501).map(|number| {
            let name = if number == 0 { "2.x".to_owned() } else { encrypt("NAME", &org.key).unwrap() };
            json!({ "id": number.to_string(), "key": name, "revisionDate": revision })
        }).collect::<Vec<_>>() });
        let trash = SecretList::from_json(&list, &org.key, None).unwrap();
        assert_eq!(trash.unreadable.len(), 1);

        let changed = http("409 Conflict", "", &json!({ "message": "changed" }));
        for (responses, error) in [
            (vec![http("200 OK", "", &Value::Null), changed.clone()], "500 of 501 secrets are deleted already: "),
            (vec![changed], ""),
        ] {
            let (client, server) = answers(responses);
            let session = UserSession {
                client,
                orgs: Vec::new(),
            };
            let result = session.empty_trash(&org, &trash).unwrap_err();
            assert_eq!(format!("{result:#}"), format!("{error}/api/secrets/org/trash/empty: 409 changed"));
            // The unreadable one is at the end
            let requests = server.join().unwrap();
            let sent: Vec<_> = requests.iter().flat_map(|(_, body)| body.as_array().unwrap()).collect();
            assert!(sent.iter().all(|secret| secret["revisionDate"] == revision));
            if !error.is_empty() {
                assert_eq!(sent[500]["id"], "0");
            }
        }
    }

    #[test]
    fn access_is_added_to_what_is_there_and_a_conflict_is_tried_once_more() {
        let access = |version: &str, policies: &[(&str, bool)]| {
            let policies: Vec<_> = policies
                .iter()
                .map(|(id, write)| json!({ "accessPolicy": { "grantedProjectId": id, "read": true, "write": write } }))
                .collect();
            http("200 OK", "", &json!({ "grantedProjectPolicies": policies, "accessVersion": version }))
        };
        let conflict = http("409 Conflict", "", &json!({ "message": "changed" }));
        let done = http("200 OK", "", &Value::Null);
        let session = |client| UserSession {
            client,
            orgs: Vec::new(),
        };

        // Changed in between: what is there now goes back, with the permission the parent has now
        let (client, server) = answers(vec![
            access("one", &[("parent", false)]),
            conflict.clone(),
            access("two", &[("parent", true), ("other", false)]),
            done,
        ]);
        assert!(session(client).add_access("machine", "parent", "new", &mut false).unwrap());
        let sent = &server.join().unwrap()[3].1;
        assert_eq!(sent["lastKnownAccessVersion"], "two");
        assert_eq!(
            sent["projectGrantedPolicyRequests"],
            json!(grants(&[("parent", true), ("other", false), ("new", true)]))
        );
        assert!(sent.get("mayChangeVault").is_none());

        let read = || access("one", &[("parent", false)]);
        let (client, server) = answers(vec![read(), conflict.clone(), read(), conflict]);
        let mut has_parent = false;
        let error = session(client).add_access("machine", "parent", "new", &mut has_parent).unwrap_err().to_string();
        assert!(error.ends_with(": 409 changed") && has_parent, "{error}");
        assert_eq!(server.join().unwrap().len(), 4);

        // Nothing is sent without access to the parent, or if the project is there already, whatever its permission
        for (policies, has) in [(&[("other", true)][..], false), (&[("parent", true), ("new", false)], true)] {
            let (client, server) = answers(vec![access("one", policies)]);
            assert_eq!(session(client).add_access("machine", "parent", "new", &mut false).unwrap(), has);
            server.join().unwrap();
        }
    }

    #[test]
    fn only_the_status_409_is_a_conflict() {
        let access = json!({
            "grantedProjectPolicies": [{ "accessPolicy": { "grantedProjectId": "parent", "write": false } }],
            "accessVersion": "one",
        });
        let read = || http("200 OK", "", &access);
        let session = |client| UserSession {
            client,
            orgs: Vec::new(),
        };

        let reworded = http("409 Conflict", "", &json!({ "message": "something else entirely" }));
        let (client, server) = answers(vec![read(), reworded, read(), http("200 OK", "", &Value::Null)]);
        assert!(session(client).add_access("machine", "parent", "new", &mut false).unwrap());
        assert_eq!(server.join().unwrap().len(), 4);

        // The server gives only two answers, so a second try would fail in another way
        let other = http("400 Bad Request", "", &json!({ "message": "409 Conflict" }));
        let (client, server) = answers(vec![read(), other]);
        let error = session(client).add_access("machine", "parent", "new", &mut false).unwrap_err();
        assert_eq!(error.to_string(), "/api/service-accounts/machine/granted-policies: 400 409 Conflict");
        server.join().unwrap();
    }

    #[test]
    fn an_account_which_cannot_be_checked_does_not_hide_the_others() {
        let org = org();
        let sealed = |name: &str| encrypt(name, &org.key).unwrap();
        let accounts = json!({ "data": [
            { "id": "1", "name": sealed("a") }, { "id": "2", "name": sealed("b") }, { "id": "3", "name": sealed("c") },
        ] });
        let access = json!({
            "grantedProjectPolicies": [{ "accessPolicy": { "grantedProjectId": "parent", "write": false } }],
        });
        let (client, server) = answers(vec![
            http("200 OK", "", &accounts),
            http("200 OK", "", &access),
            http("500 Internal Server Error", "", &json!({ "message": "broken" })),
            http("200 OK", "", &access),
        ]);
        let session = UserSession {
            client,
            orgs: Vec::new(),
        };
        let without = session.accounts_without(&org, "project", "parent").unwrap();
        server.join().unwrap();
        assert_eq!(without.missing, ["a", "c"]);
        let unchecked: Vec<_> = without.unchecked.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(unchecked, ["b"]);
    }

    #[test]
    fn an_account_which_cannot_be_read_is_not_one_which_has_the_parent() {
        let org = org();
        let sealed = |name: &str| encrypt(name, &org.key).unwrap();
        let projects = json!({ "data": [{ "id": "parent", "name": sealed("P") }] });
        let accounts = json!({ "data": [{ "id": "1", "name": sealed("a") }, { "id": "2", "name": sealed("b") }] });
        let access = json!({
            "grantedProjectPolicies": [{ "accessPolicy": { "grantedProjectId": "parent", "write": false } }],
            "accessVersion": "one",
        });
        let broken = http("500 Internal Server Error", "", &json!({ "message": "broken" }));
        let (client, server) = answers(vec![
            http("200 OK", "", &projects),
            http("200 OK", "", &accounts),
            broken.clone(),
            http("200 OK", "", &access),
            broken.clone(),
        ]);
        let session = UserSession {
            client,
            orgs: Vec::new(),
        };
        let taken = session.take_over_access(&org, "new", "P/new").unwrap();
        server.join().unwrap();
        let names = |list: &[(String, anyhow::Error)]| list.iter().map(|(name, _)| name.clone()).collect::<Vec<_>>();
        assert_eq!((names(&taken.unchecked), names(&taken.failed)), (vec!["a".to_owned()], vec!["b".to_owned()]));
        assert!(taken.given.is_empty());

        // Without the list of projects, nothing is known about a parent
        let (client, server) = answers(vec![broken]);
        let session = UserSession {
            client,
            orgs: Vec::new(),
        };
        let error = format!("{:#}", session.take_over_access(&org, "new", "foo").err().unwrap());
        assert!(error.starts_with("It could not be checked whether the project has a parent: "), "{error}");
        server.join().unwrap();
    }

    #[test]
    fn an_id_of_another_organization_is_refused_before_anything_is_encrypted_for_it() {
        let org = org();
        let other = json!({ "data": [{ "id": "mine" }] });
        type Call = fn(&UserSession, &Org) -> Result<()>;
        let calls: [(&str, Call); 3] = [
            ("projects", |session, org| session.rename_project(org, "theirs", "name")),
            ("service-accounts", |session, org| session.rename_machine(org, "theirs", "name")),
            ("service-accounts", |session, org| session.create_token(org, "theirs", "name", None).map(drop)),
        ];
        for (list, call) in calls {
            // Only the list is asked for: the test server doesn't answer a second request
            let (client, server) = ok(std::slice::from_ref(&other));
            let session = UserSession {
                client,
                orgs: Vec::new(),
            };
            let error = call(&session, &org).unwrap_err().to_string();
            assert!(error.starts_with("There is no ") && error.ends_with(" theirs in the organization org"), "{error}");
            assert_eq!(server.join().unwrap()[0].0, format!("get /api/organizations/org/{list} http/1.1"));
        }
    }

    fn org() -> Org {
        Org {
            id: "org".to_owned(),
            name: String::new(),
            key: SymmetricCryptoKey::make(bitwarden_crypto::SymmetricKeyAlgorithm::Aes256CbcHmac),
        }
    }

    fn user(server: Client) -> UserSession {
        UserSession {
            client: server,
            orgs: Vec::new(),
        }
    }

    fn entries(members: &[(&str, bool)], groups: &[(&str, bool)], version: &str) -> Value {
        let list = |id: &str, all: &[(&str, bool)]| -> Vec<Value> {
            all.iter().map(|(of, write)| json!({ id: of, "read": true, "write": write })).collect()
        };
        json!({
            "userGrantedPolicies": list("organizationUserId", members),
            "groupGrantedPolicies": list("groupId", groups),
            "accessVersion": version,
        })
    }

    #[test]
    fn an_import_which_fails_on_the_way_stops_and_says_what_was_created() {
        let org = org();
        let (client, server) = answers(vec![
            http("200 OK", "", &json!({ "id": "new" })),
            http("200 OK", "", &json!({ "id": "first" })),
            http("400 Bad Request", "", &json!({ "message": "No more room" })),
        ]);
        let file = transfer::check(
            br#"{"projects":[{"id":"1","name":"web"},{"id":"2","name":"old"}],"secrets":[
                {"key":"A","value":"NEVER-SHOWN","projectIds":["2"]},
                {"key":"B","value":"NEVER-SHOWN","projectIds":["1"]},
                {"key":"C","value":"NEVER-SHOWN"}]}"#,
        )
        .unwrap();
        let plan = ImportPlan {
            reused: vec![None, Some("there".to_owned())],
            existing: 0,
        };
        let mut created = Vec::new();
        let error =
            user(client).import(&org, &file, &plan, |id, name| created.push(format!("{id} {name}"))).err().unwrap();
        assert_eq!(
            format!("{error:#}"),
            "The import stopped at secret 2 (B). Projects created: 1. Secrets created: 1. Nothing is taken back: \
             /api/organizations/org/secrets: 400 No more room"
        );
        assert_eq!(created, ["new web"]);
        // Nothing after the failure, and the existing project is not created again
        let sent = server.join().unwrap();
        assert_eq!(sent[1].1["projectIds"], json!(["there"]));
        assert_eq!(sent[2].1["projectIds"], json!(["new"]));
    }

    #[test]
    fn an_entry_is_changed_among_the_others_and_a_conflict_is_tried_once_more() {
        let projects = json!({ "data": [{ "id": "p" }] });
        let members = json!({ "data": [{ "id": "m1", "email": "ben@example.com" }] });
        let conflict = http("409 Conflict", "", &json!({ "message": "changed" }));
        let (client, server) = answers(vec![
            http("200 OK", "", &projects),
            http("200 OK", "", &entries(&[("m2", false)], &[("g", true)], "v1")),
            http("200 OK", "", &members),
            conflict.clone(),
            http("200 OK", "", &entries(&[("m1", false)], &[], "v2")),
            http("200 OK", "", &members),
            http("200 OK", "", &entries(&[], &[], "v3")),
        ]);
        user(client).set_access(&org(), "p", Grantee::Member("Ben@Example.com"), Some(true)).unwrap();
        let requests = server.join().unwrap();
        let entry = |id: &str, write: bool| json!({ "grantedId": id, "read": true, "write": write });
        // The changed entry says its name as the server has it, the others say none
        let named = |id: &str, write: bool| json!({ "grantedId": id, "read": true, "write": write, "expectedName": "ben@example.com" });
        assert_eq!(
            requests[3].1,
            json!({
                "userGrantedPolicyRequests": [entry("m2", false), named("m1", true)],
                "groupGrantedPolicyRequests": [entry("g", true)],
                "lastKnownAccessVersion": "v1",
            })
        );
        assert_eq!(
            requests[6].1,
            json!({
                "userGrantedPolicyRequests": [named("m1", true)],
                "groupGrantedPolicyRequests": [],
                "lastKnownAccessVersion": "v2",
            })
        );

        // A second conflict is the error
        let access = http("200 OK", "", &entries(&[], &[], "v1"));
        let (client, _server) = answers(vec![
            http("200 OK", "", &projects),
            access.clone(),
            http("200 OK", "", &members),
            conflict.clone(),
            access,
            http("200 OK", "", &members),
            conflict,
        ]);
        let error = user(client).set_access(&org(), "p", Grantee::Member("ben@example.com"), Some(false)).unwrap_err();
        assert!(is_conflict(&error), "{error}");
    }

    #[test]
    fn taking_away_what_is_not_there_changes_nothing() {
        let (client, server) = ok(&[
            json!({ "data": [{ "id": "p" }] }),
            entries(&[], &[], "v1"),
            json!({ "data": [{ "id": "g", "name": "Ops" }] }),
        ]);
        user(client).set_access(&org(), "p", Grantee::Group("Ops"), None).unwrap();
        assert_eq!(server.join().unwrap().len(), 3);
    }

    #[test]
    fn what_is_taken_away_is_named_and_a_conflict_about_it_ends_if_the_name_means_another_one() {
        let projects = json!({ "data": [{ "id": "p" }] });
        let given = http("200 OK", "", &entries(&[("m", true)], &[("1", true)], "v1"));
        let groups = http("200 OK", "", &json!({ "data": [{ "id": "1", "name": "Ops" }] }));
        let conflict = http("409 Conflict", "", &json!({ "message": "changed" }));
        let done = http("200 OK", "", &entries(&[], &[], "v2"));
        let members = http("200 OK", "", &json!({ "data": [{ "id": "m", "email": "ben@example.com" }] }));
        for (grantee, list, removed, expected) in [
            (Grantee::Group("Ops"), groups.clone(), "groupRemovedPolicyRequests", ("1", "Ops")),
            (Grantee::Member("BEN@example.com"), members, "userRemovedPolicyRequests", ("m", "ben@example.com")),
        ] {
            let (client, server) = answers(vec![http("200 OK", "", &projects), given.clone(), list, done.clone()]);
            user(client).set_access(&org(), "p", grantee, None).unwrap();
            let body = server.join().unwrap().remove(3).1;
            assert_eq!(body[removed], json!([{ "grantedId": expected.0, "expectedName": expected.1 }]));
            assert!(!body["userGrantedPolicyRequests"].to_string().contains("expectedName"));
            assert!(!body["groupGrantedPolicyRequests"].to_string().contains("expectedName"));
        }

        // Renamed, and another one has the name now
        let renamed = json!({ "data": [{ "id": "1", "name": "Contractors" }, { "id": "2", "name": "Ops" }] });
        let (client, server) = answers(vec![
            http("200 OK", "", &projects),
            given.clone(),
            groups,
            conflict,
            given,
            http("200 OK", "", &renamed),
        ]);
        let error = user(client).set_access(&org(), "p", Grantee::Group("Ops"), None).unwrap_err().to_string();
        assert!(error.starts_with("The members or groups changed"), "{error}");
        assert_eq!(server.join().unwrap().len(), 6);
    }

    #[test]
    fn a_member_or_group_which_is_not_there_or_not_alone_is_an_error() {
        let groups = json!({ "data": [{ "id": "1", "name": "Ops" }, { "id": "2", "name": "Ops" }] });
        for (name, wanted) in [("Ops", "More than one group"), ("ops", "There is no group ops")] {
            let (client, _server) = ok(std::slice::from_ref(&groups));
            let error = user(client).grantee_entry(&org(), Grantee::Group(name)).unwrap_err().to_string();
            assert!(error.starts_with(wanted), "{error}");
        }
        let (client, _server) = ok(&[json!({ "data": [] })]);
        let error = user(client).grantee_entry(&org(), Grantee::Member("a@example.com")).unwrap_err().to_string();
        assert!(error.starts_with("There is no member a@example.com"), "{error}");
        // Emails are compared without case, so these two are one too many
        let members =
            json!({ "data": [{ "id": "1", "email": "Ben@example.com" }, { "id": "2", "email": "ben@example.com" }] });
        let (client, _server) = ok(&[members]);
        let error = user(client).grantee_entry(&org(), Grantee::Member("ben@example.com")).unwrap_err().to_string();
        assert!(error.starts_with("More than one member"), "{error}");
    }

    #[test]
    fn a_name_which_is_another_one_after_a_conflict_gets_nothing() {
        let projects = json!({ "data": [{ "id": "p" }] });
        let access = http("200 OK", "", &entries(&[], &[], "v1"));
        let conflict = http("409 Conflict", "", &json!({ "message": "changed" }));
        // Renamed, with or without a new group which has the name now
        for (after, cause) in [
            (json!({ "data": [{ "id": "1", "name": "Contractors" }] }), "There is no group Ops"),
            (json!({ "data": [{ "id": "1", "name": "Contractors" }, { "id": "2", "name": "Ops" }] }), ""),
        ] {
            let (client, server) = answers(vec![
                http("200 OK", "", &projects),
                access.clone(),
                http("200 OK", "", &json!({ "data": [{ "id": "1", "name": "Ops" }] })),
                conflict.clone(),
                access.clone(),
                http("200 OK", "", &after),
            ]);
            let error = user(client).set_access(&org(), "p", Grantee::Group("Ops"), Some(true)).unwrap_err();
            let error = format!("{error:#}");
            assert!(error.starts_with("The members or groups changed") && error.contains(cause), "{error}");
            // No second change was sent
            assert_eq!(server.join().unwrap().len(), 6);
        }
    }

    #[test]
    fn an_entry_without_a_name_is_read_again_and_never_listed_by_its_id() {
        let projects = json!({ "data": [{ "id": "p" }] });
        let both = entries(&[("m1", false), ("gone", true)], &[], "v1");
        let members = json!({ "data": [{ "id": "m1", "email": "a@example.com" }] });
        let (client, _server) = ok(&[
            projects.clone(),
            both.clone(),
            members.clone(),
            entries(&[("m1", false)], &[], "v2"),
            members.clone(),
        ]);
        let listed = user(client).list_access(&org(), "p").unwrap();
        assert_eq!(listed.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), ["a@example.com"]);

        let (client, _server) = ok(&[projects, both.clone(), members.clone(), both, members]);
        let error = user(client).list_access(&org(), "p").unwrap_err().to_string();
        assert!(error.starts_with("The members or groups changed"), "{error}");
    }

    #[test]
    fn access_is_listed_with_members_first_and_each_part_by_name() {
        let (client, _server) = ok(&[
            json!({ "data": [{ "id": "p" }] }),
            entries(&[("m1", false), ("m2", true)], &[("g", true)], "v1"),
            json!({ "data": [{ "id": "m1", "email": "z@example.com" }, { "id": "m2", "email": "b@example.com" }] }),
            json!({ "data": [{ "id": "g", "name": "Admins" }] }),
        ]);
        let listed = user(client).list_access(&org(), "p").unwrap();
        let listed: Vec<_> = listed.iter().map(|e| (e.kind, e.name.as_str(), e.write)).collect();
        assert_eq!(
            listed,
            [("member", "b@example.com", true), ("member", "z@example.com", false), ("group", "Admins", true)]
        );
    }

    #[test]
    fn redirects_are_not_followed() {
        // Following it would fail in another way, since the server doesn't answer again
        let (client, server) = answer("302 Found", "Location: /other\r\n", &Value::Null);
        assert_eq!(client.get("/x").unwrap_err().to_string(), "/x: 302 no message");
        assert_eq!(server.join().unwrap().0, "get /x http/1.1");
    }

    #[test]
    fn only_a_two_factor_challenge_asks_for_a_code() {
        let mut answer = json!({
            "error": "invalid_grant",
            "error_description": "Two factor required.",
            "TwoFactorProviders": ["1", "0"],
            "TwoFactorProviders2": { "1": { "Email": "a***@example.com" }, "0": null },
        });
        let status = StatusCode::BAD_REQUEST;
        assert_eq!(two_factor_providers(status, &answer).unwrap(), [json!("1"), json!("0")]);
        assert!(two_factor_providers(StatusCode::OK, &answer).is_none());
        assert!(two_factor_providers(status, &json!({ "error": "invalid_grant" })).is_none());
        for invalid in [Value::Null, json!([]), json!([0]), json!("0")] {
            answer["TwoFactorProviders"] = invalid;
            assert!(two_factor_providers(status, &answer).is_none());
        }
    }

    #[test]
    fn the_authenticator_app_comes_before_email() {
        assert_eq!(choose_provider(&[json!("1"), json!("7"), json!("0")]).unwrap(), AUTHENTICATOR);
        assert_eq!(choose_provider(&[json!("3"), json!("1")]).unwrap(), EMAIL);
        let error = choose_provider(&[json!("7"), json!("2"), json!("3"), json!("unexpected")]).unwrap_err();
        let expected = "not supported yet: security key (WebAuthn), Duo, YubiKey, unknown method";
        assert!(error.to_string().ends_with(expected), "{error}");
    }

    #[test]
    fn a_rate_limit_is_not_a_wrong_password() {
        // Also from a proxy, which doesn't answer with JSON
        for body in [json!({ "message": "Too many login requests" }), json!("not an object")] {
            let (mut client, server) = answer("429 Too Many Requests", "", &body);
            let error = client.login(&[("password", "hash")]).unwrap_err().to_string();
            server.join().unwrap();
            assert_eq!(error, "/identity/connect/token: 429 Too many logins, wait a minute and try again");
            assert!(client.bearer.is_none());
        }
    }

    #[test]
    fn a_login_error_has_the_reason_but_no_secret() {
        let form = [("username", "a@example.com"), ("password", "hash="), ("two_factor_token", "123456")];
        let error = |message: &str| login_error(StatusCode::BAD_REQUEST, &json!({ "message": message }), &form);
        assert_eq!(error("Invalid TOTP code! Server time: 2026-12-31"), "Invalid TOTP code! Server time: 2026-12-31");
        assert_eq!(error("No account a@example.com"), "No account a@example.com");
        for echo in ["Wrong: hash=", "Wrong code 123456"] {
            assert_eq!(error(echo), "The login was refused");
        }
    }

    #[test]
    fn a_missing_value_is_an_error_but_an_empty_one_is_not() {
        let (org, id) = (org(), Uuid::from_u128(1));
        let mut secret = json!({ "id": id, "key": encrypt("NAME", &org.key).unwrap() });
        for missing in [None, Some(Value::Null)] {
            if let Some(null) = missing {
                secret["value"] = null;
            }
            let (client, server) = answer("200 OK", "", &secret);
            assert!(get_value(&client, &org, &id).unwrap_err().to_string().ends_with("has no value"));
            server.join().unwrap();
        }
        secret["value"] = encrypt("", &org.key).unwrap().into();
        let (client, server) = answer("200 OK", "", &secret);
        assert_eq!(get_value(&client, &org, &id).unwrap(), (String::new(), false));
        server.join().unwrap();
    }

    #[test]
    fn an_edit_only_sends_what_changes() {
        let (org, id) = (org(), Uuid::from_u128(1));
        let revision = "2026-12-31T01:02:03.000004Z";
        // An old server has none of the fields about vault entries
        let sent = |name: Option<&str>, value: Option<&str>, revision: Option<&str>| {
            // Only a new value needs the secret first. The test server fails with any other number of requests
            let (client, server) = ok(&vec![
                json!({});
                if value.is_some() {
                    2
                } else {
                    1
                }
            ]);
            let revision = revision.map(|date| date.parse().unwrap());
            assert_eq!(edit_secret(&client, &org, &id, name, value, revision).unwrap(), Vault::NotConnected);
            let (line, body) = server.join().unwrap().pop().unwrap();
            assert_eq!(line, format!("put /api/secrets/{id} http/1.1"));
            body
        };
        let decrypted = |value: &Value| decrypt(value.as_str().unwrap(), &org.key).unwrap();

        let body = sent(Some("NEW"), None, None);
        assert_eq!(decrypted(&body["key"]), "NEW");
        assert_eq!(body, json!({ "key": body["key"] }));
        let body = sent(None, Some("new"), Some(revision));
        assert_eq!(decrypted(&body["value"]), "new");
        let expected = json!({ "value": body["value"], "lastKnownRevisionDate": revision });
        assert_eq!(body, expected);
    }

    #[test]
    fn an_unreadable_secret_does_not_break_the_list() {
        let (key, other) = (org().key, org().key);
        let (mine, theirs) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let secret = |id: &str, project: &Uuid, key: &SymmetricCryptoKey| json!({ "id": id, "key": encrypt(id, key).unwrap(), "projects": [{ "id": project }] });
        let list = json!({ "secrets": [
            secret("good", &mine, &key),
            secret("wrong key", &mine, &other),
            json!({ "id": "garbage", "key": "2.x", "projects": [{ "id": mine }] }),
            secret("elsewhere", &theirs, &other),
        ] });
        let names = |list: &SecretList| list.secrets.iter().map(|secret| secret.name.clone()).collect::<Vec<_>>();

        let all = SecretList::from_json(&list, &key, None).unwrap();
        assert_eq!(names(&all), ["good"]);
        let unreadable = |list: &SecretList| list.unreadable.iter().map(|s| s.id.clone()).collect::<Vec<_>>();
        assert_eq!(unreadable(&all), ["wrong key", "garbage", "elsewhere"]);
        let filtered = SecretList::from_json(&list, &key, Some(&mine)).unwrap();
        assert_eq!(names(&filtered), ["good"]);
        assert_eq!(unreadable(&filtered), ["wrong key", "garbage"]);
    }
}
