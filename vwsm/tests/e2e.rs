//! Runs against a real server: `VWSM_TEST_SERVER=http://127.0.0.1:8000 cargo test --test e2e -- --ignored`. It creates
//! accounts, so only use a throwaway server. The server needs these settings, and no SMTP:
//!
//! ```text
//! SIGNUPS_ALLOWED=true
//! ORG_EVENTS_ENABLED=true
//! ORG_GROUPS_ENABLED=true
//! LOGIN_RATELIMIT_MAX_BURST=1000
//! LOGIN_RATELIMIT_SECONDS=1
//! SM_LOGIN_RATELIMIT_MAX_BURST=1000
//! SM_LOGIN_RATELIMIT_SECONDS=1
//! UNAUTHENTICATED_RATELIMIT_MAX_BURST=1000
//! UNAUTHENTICATED_RATELIMIT_SECONDS=1
//! ```
//!
//! The tests log in more often than the default limits allow. Without SMTP, the server answers the verification token at
//! sign-up, and an invited member doesn't have to accept by mail.
//!
//! The tests which aren't ignored need no server, only `python3`: `cargo test --test e2e`.
//!
//! The server has to be the one with the switch per organization, since every test switches its organization on. Older
//! ones can't run these tests.
//!
//! With `VWSM_TEST_FOREIGN_ORG`, the id of an organization which is already on the server, it also checks that the new
//! accounts can't reach that one.

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{
        Barrier, LazyLock,
        mpsc::{self, Receiver},
    },
};

use anyhow::Result;
#[allow(deprecated)]
use bitwarden_crypto::{
    BitwardenLegacyKeyBytes, HashPurpose, Kdf, KeyEncryptable, MasterKey, PublicKey, SpkiPublicKeyBytes,
    SymmetricCryptoKey, SymmetricKeyAlgorithm, UnsignedSharedKey,
};
use chrono::{SecondsFormat, TimeDelta, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha1::Sha1;
use uuid::Uuid;
use vwsm::{
    api::{
        Client, Grantee, MachineSession, Org, UserSession, create_secret, decrypt, delete_secret, edit_secret, encrypt,
        get_secret, list_projects, list_secrets, list_versions, restore_version,
    },
    token::{AccessToken, Seed},
};

const PASSWORD: &str = "correct horse battery staple";

/// Where the device id is stored, for the logins in this process and in the commands it starts: not in the real
/// `~/.config`.
static CONFIG: LazyLock<PathBuf> = LazyLock::new(|| {
    let config = Path::new(env!("CARGO_TARGET_TMPDIR")).join("config");
    // SAFETY: every test with a server starts with `sign_up`, which asks for it first. So the other tests wait here, and
    // nothing in this process has used the environment outside of the standard library yet, which has a lock for it.
    unsafe { std::env::set_var("XDG_CONFIG_HOME", &config) };
    config
});

fn server() -> String {
    LazyLock::force(&CONFIG);
    std::env::var("VWSM_TEST_SERVER").expect("VWSM_TEST_SERVER is not set")
}

/// Signs up a new user with an organization, like the web vault does.
fn sign_up(name: &str) -> (String, UserSession) {
    let email = format!("{name}-{}@example.com", Uuid::new_v4());
    let client = Client::new(&server()).unwrap();
    let body = json!({ "email": email, "name": name, "receiveMarketingEmails": false });
    let token = client.post("/identity/accounts/register/send-verification-email", &body).unwrap();

    let kdf = Kdf::default_pbkdf2();
    let Kdf::PBKDF2 {
        iterations,
    } = kdf
    else {
        unreachable!()
    };
    let master_key = MasterKey::derive(PASSWORD, &email, &kdf).unwrap();
    let (user_key, protected_key) = master_key.make_user_key().unwrap();
    let keys = user_key.make_key_pair().unwrap();
    let hash = master_key.derive_master_key_hash(PASSWORD.as_bytes(), HashPurpose::ServerAuthorization);
    let body = json!({
        "email": email,
        "emailVerificationToken": token.as_str().expect("No verification token, is mail off?"),
        "masterPasswordHash": hash.to_string(),
        "userSymmetricKey": protected_key.to_string(),
        "userAsymmetricKeys": {
            "publicKey": keys.public.to_string(),
            "encryptedPrivateKey": keys.private.to_string(),
        },
        "kdf": 0,
        "kdfIterations": iterations.get(),
    });
    client.post("/identity/accounts/register/finish", &body).unwrap();

    let session = UserSession::login(&server(), &email, PASSWORD).unwrap();
    let org_key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
    let public_key = PublicKey::from_der(&SpkiPublicKeyBytes::from(keys.public.as_bytes())).unwrap();
    #[allow(deprecated)]
    let wrapped = UnsignedSharedKey::encapsulate_key_unsigned(&org_key, &public_key).unwrap();
    let body = json!({
        "name": name,
        "billingEmail": email,
        "collectionName": "Default".encrypt_with_key(&org_key).unwrap().to_string(),
        "key": wrapped.to_string(),
        "planType": 0,
    });
    session.client.post("/api/organizations", &body).unwrap();
    // Again, since the organization key is loaded at login
    let session = UserSession::login(&server(), &email, PASSWORD).unwrap();
    // A new organization is off
    session.switch_secrets_manager(&session.orgs[0], true).unwrap();
    (email, session)
}

#[track_caller]
fn assert_status<T>(result: Result<T>, status: &str) {
    let error = result.err().expect("This should have been refused").to_string();
    assert!(error.contains(&format!(": {status} ")), "Expected {status}: {error}");
}

/// A home folder of the tests, so that no session is saved in the real one.
fn test_home(name: &str) -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join(name)
}

/// `program` with this home folder for the vwsm in it, and without the settings which would lead elsewhere.
fn at_home(program: &str, home: &Path) -> Command {
    let mut command = Command::new(program);
    command.env("HOME", home).env_remove("XDG_STATE_HOME").env_remove("VWSM_STATE_DIR");
    command
}

fn vwsm_command() -> Command {
    at_home(env!("CARGO_BIN_EXE_vwsm"), &test_home("home"))
}

fn vwsm(token: &AccessToken, args: &[&str], stdin: &str) -> Output {
    run_vwsm(vwsm_command(), token, args, stdin)
}

fn run_vwsm(mut command: Command, token: &AccessToken, args: &[&str], stdin: &str) -> Output {
    let mut child = command
        .args(args)
        .env("VWSM_SERVER", server())
        .env("VWSM_ACCESS_TOKEN", token.to_string())
        // Not needed here, but `run` must not pass them on
        .env("VWSM_EMAIL", "admin@example.com")
        .env("VWSM_PASSWORD", PASSWORD)
        .env("VWSM_TOTP", "123456")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
    child.wait_with_output().unwrap()
}

/// As an Owner or Admin. The password isn't an argument, like a person would do it.
fn vwsm_admin(email: &str, args: &[&str]) -> Output {
    vwsm_admin_with_code(email, None, args)
}

fn vwsm_admin_with_code(email: &str, code: Option<&str>, args: &[&str]) -> Output {
    vwsm_command()
        .arg("admin")
        .args(args)
        .env("VWSM_SERVER", server())
        .env("VWSM_EMAIL", email)
        .env("VWSM_PASSWORD", PASSWORD)
        .env_remove("VWSM_TOTP")
        .envs(code.map(|code| ("VWSM_TOTP", code)))
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

/// What an authenticator app shows in that step of 30 seconds, see RFC 6238.
fn totp(key: &[u8], step: i64) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).unwrap();
    mac.update(&step.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let offset = usize::from(hash[19] & 15);
    let number = u32::from_be_bytes(hash[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
    format!("{:06}", number % 1_000_000)
}

/// The bulk endpoints answer 200, with an error for each id.
#[track_caller]
fn assert_access_denied<T>(result: Result<T>, id: impl std::fmt::Display) {
    let error = result.err().expect("This should have been refused").to_string();
    assert_eq!(error, format!("{id}: access denied"));
}

/// Because of the token itself, not because of the rate limit or anything else.
#[track_caller]
fn assert_token_refused(token: &AccessToken) {
    let error = MachineSession::login(&server(), token).err().expect("This should have been refused").to_string();
    assert_eq!(error, "/identity/connect/token: 400 Invalid access token");
}

/// Everything a refused call could have changed: name, value, note, project and the number of versions.
fn state(admin: &UserSession, org: &Org, id: &Uuid) -> (String, Option<String>, Option<String>, Option<String>, usize) {
    let secret = get_secret(&admin.client, org, id).unwrap();
    let versions = list_versions(&admin.client, org, id).unwrap().len();
    (secret.name, secret.value, secret.note, secret.project, versions)
}

/// With everything in the body, unlike [`edit_secret`], and with other projects as the target.
#[track_caller]
fn assert_put_refused(client: &Client, key: &SymmetricCryptoKey, secret: &Uuid, targets: &[Option<&str>]) {
    let sealed = encrypt("overwritten", key).unwrap();
    for target in targets {
        let projects: Vec<&str> = target.iter().copied().collect();
        let body = json!({
            "key": sealed, "value": sealed, "note": sealed, "projectIds": projects,
        });
        assert_status(client.put(&format!("/api/secrets/{secret}"), &body), "404");
    }
}

#[track_caller]
fn stdout(output: &Output) -> String {
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn id(text: &str) -> Uuid {
    text.trim().parse().unwrap()
}

#[test]
#[ignore = "needs a server"]
fn machines_and_agents() {
    let (_, admin) = sign_up("alice");
    let (_, stranger) = sign_up("mallory");
    let (org, foreign) = (&admin.orgs[0], &stranger.orgs[0]);

    let infra = admin.create_project(org, "infra").unwrap();
    let private = admin.create_project(org, "private").unwrap();
    let value = "PLAINTEXT-MARKER-ä€ with spaces";
    let secret = id(&create_secret(&admin.client, org, Some(&infra), "DB_PASSWORD", value).unwrap());
    let hidden = id(&create_secret(&admin.client, org, Some(&private), "HIDDEN", "PLAINTEXT-MARKER-2").unwrap());
    let unassigned = id(&create_secret(&admin.client, org, None, "UNASSIGNED", "PLAINTEXT-MARKER-3").unwrap());

    let reader_id = admin.create_machine(org, "reader", &[]).unwrap();
    admin.set_grants(&reader_id, &[(&infra, false)]).unwrap();
    let reader_token = admin.create_token(org, &reader_id, "ci", None).unwrap();
    let agent_id = admin.create_machine(org, "agent", &[(&infra, true)]).unwrap();
    let agent_token = admin.create_token(org, &agent_id, "claude", None).unwrap();

    // To check that a refused call really changed nothing
    let states = || [secret, hidden, unassigned].map(|id| state(&admin, org, &id));
    let before = states();

    // The read-only machine reads its project, and nothing else
    let reader = MachineSession::login(&server(), &reader_token).unwrap();
    assert_eq!(reader.org.id, org.id);
    assert_eq!(get_secret(&reader.client, &reader.org, &secret).unwrap().value.unwrap(), value);
    let visible = |session: &MachineSession| -> Vec<String> {
        list_secrets(&session.client, &session.org, None).unwrap().secrets.into_iter().map(|s| s.name).collect()
    };
    assert_eq!(visible(&reader), ["DB_PASSWORD"]);
    let projects = list_projects(&reader.client, &reader.org).unwrap();
    assert_eq!(projects, [(infra.clone(), "infra".to_owned(), false)]);
    assert_status(get_secret(&reader.client, &reader.org, &hidden), "404");
    assert_status(get_secret(&reader.client, &reader.org, &unassigned), "404");
    assert_status(reader.client.get(&format!("/api/projects/{private}/secrets")), "404");
    assert_status(create_secret(&reader.client, &reader.org, Some(&infra), "X", "x"), "404");
    for any in [&secret, &hidden, &unassigned] {
        assert_status(edit_secret(&reader.client, &reader.org, any, Some("x"), None, None), "404");
        assert_status(edit_secret(&reader.client, &reader.org, any, None, Some("x"), None), "404");
    }
    assert_put_refused(&reader.client, &org.key, &secret, &[Some(&infra), Some(&private), None]);
    for other in [&hidden, &unassigned] {
        assert_put_refused(&reader.client, &org.key, other, &[Some(&private), Some(&infra), None]);
    }
    assert_eq!(states(), before);
    for any in [&secret, &hidden, &unassigned] {
        assert_access_denied(delete_secret(&reader.client, any), any);
    }
    assert_eq!(states(), before);
    assert_eq!(get_secret(&admin.client, org, &secret).unwrap().value.unwrap(), value);

    // The agent creates, edits and deletes in its project, through the CLI and without seeing a value
    let created = id(&stdout(&vwsm(&agent_token, &["secret", "create", &infra, "API_KEY", "--generate"], "")));
    let generated = get_secret(&admin.client, org, &created).unwrap().value.unwrap();
    assert_eq!(generated.len(), 40);
    let edit = |args: &[&str], stdin: &str| {
        let output = vwsm(&agent_token, &[&["secret", "edit", &created.to_string()], args].concat(), stdin);
        assert_eq!(stdout(&output), "");
        get_secret(&admin.client, org, &created).unwrap()
    };
    let edited = edit(&["--name", "API_TOKEN"], "");
    assert_eq!((edited.name.as_str(), edited.value.unwrap()), ("API_TOKEN", generated.clone()));
    assert_eq!(edited.project.as_deref(), Some(infra.as_str()));
    assert_ne!(edit(&["--generate"], "").value.unwrap(), generated);
    assert_eq!(edit(&["--value"], "from stdin\n").value.unwrap(), "from stdin");
    let run = |command: &str| {
        vwsm(&agent_token, &["run", "--env", "API_TOKEN", "--env", "DB_PASSWORD", "--", "sh", "-c", command], "")
    };
    assert_eq!(stdout(&run("printf %s \"$API_TOKEN|$DB_PASSWORD\"")), format!("from stdin|{value}"));
    let own = "printf %s \"${VWSM_ACCESS_TOKEN-unset}|${VWSM_PASSWORD-unset}|${VWSM_EMAIL-unset}|${VWSM_TOTP-unset}\"";
    assert_eq!(stdout(&run(own)), "unset|unset|unset|unset");
    assert_eq!(run("exit 7").status.code(), Some(7));

    // Nowhere else, and it can't move a secret out of its project either
    let agent = MachineSession::login(&server(), &agent_token).unwrap();
    assert_status(create_secret(&agent.client, &agent.org, Some(&private), "X", "x"), "404");
    assert_status(create_secret(&agent.client, &agent.org, None, "X", "x"), "404");
    for other in [&hidden, &unassigned] {
        assert_put_refused(&agent.client, &org.key, other, &[Some(&private), Some(&infra), None]);
        assert_status(edit_secret(&agent.client, &agent.org, other, Some("x"), None, None), "404");
        assert_status(edit_secret(&agent.client, &agent.org, other, None, Some("x"), None), "404");
        // Not 409, which would tell that the secret exists
        assert_status(edit_secret(&agent.client, &agent.org, other, Some("x"), None, Some(Utc::now())), "404");
        assert_access_denied(delete_secret(&agent.client, other), other);
        assert_eq!(states(), before);
    }
    let created_before = state(&admin, org, &created);
    let sealed = encrypt("x", &org.key).unwrap();
    for target in [json!([private]), json!([])] {
        let body = json!({ "key": sealed, "value": sealed, "note": sealed, "projectIds": target });
        assert_status(agent.client.put(&format!("/api/secrets/{created}"), &body), "404");
    }
    assert_eq!(state(&admin, org, &created), created_before);

    // Deleting only moves it to the trash, and only an admin gets it back
    stdout(&vwsm(&agent_token, &["secret", "delete", &created.to_string()], ""));
    assert_status(get_secret(&agent.client, &agent.org, &created), "404");
    assert_eq!(visible(&agent), ["DB_PASSWORD"]);
    assert_status(agent.client.get(&format!("/api/secrets/{}/trash", org.id)), "401");
    assert_status(agent.client.post(&format!("/api/secrets/{}/trash/restore", org.id), &json!([created])), "401");
    assert_eq!(admin.trash(org).unwrap().secrets.len(), 1);
    admin.restore(org, &created.to_string()).unwrap();
    assert_status(admin.restore(org, &created.to_string()), "404");
    assert_eq!(get_secret(&agent.client, &agent.org, &created).unwrap().value.unwrap(), "from stdin");

    // A machine can't manage anything or use the password manager
    let vault = ["accounts/profile", "sync", "ciphers", "folders", "collections", "sends", "devices"];
    for path in vault.map(|path| format!("/api/{path}")) {
        // The path exists, so the 401 is about the machine
        admin.client.get(&path).unwrap();
        assert_status(agent.client.get(&path), "401");
    }
    for path in ["", "/users", "/collections"].map(|path| format!("/api/organizations/{}{path}", org.id)) {
        admin.client.get(&path).unwrap();
        assert_status(agent.client.get(&path), "401");
    }
    let name = json!({ "name": sealed });
    assert_status(agent.client.post(&format!("/api/organizations/{}/projects", org.id), &name), "401");
    assert_status(agent.client.post(&format!("/api/organizations/{}/service-accounts", org.id), &name), "401");
    let grants = json!({ "projectGrantedPolicyRequests": [{ "grantedId": private, "read": true, "write": true }] });
    assert_status(agent.client.put(&format!("/api/service-accounts/{agent_id}/granted-policies"), &grants), "401");
    assert_status(agent.client.get(&format!("/api/service-accounts/{agent_id}/access-tokens")), "401");

    // An Owner of another organization reaches nothing of this one, not even by granting it to their own machine
    assert_status(get_secret(&stranger.client, foreign, &secret), "404");
    assert_status(stranger.client.get(&format!("/api/projects/{infra}/secrets")), "404");
    assert_eq!(stranger.client.get(&format!("/api/organizations/{}/secrets", org.id)).unwrap()["secrets"], json!([]));
    assert_status(stranger.client.post(&format!("/api/organizations/{}/projects", org.id), &name), "404");
    assert_status(stranger.client.get(&format!("/api/secrets/{}/trash", org.id)), "404");
    assert_status(stranger.client.get(&format!("/api/service-accounts/{agent_id}/access-tokens")), "404");
    assert_status(stranger.revoke_token(&agent_id, &agent_token.id.to_string()), "404");
    let own = stranger.create_project(foreign, "own").unwrap();
    for other in [&secret, &hidden, &unassigned] {
        assert_put_refused(&stranger.client, &foreign.key, other, &[Some(&infra), Some(&private), Some(&own), None]);
        assert_status(edit_secret(&stranger.client, foreign, other, Some("x"), None, None), "404");
        assert_status(edit_secret(&stranger.client, foreign, other, None, Some("x"), None), "404");
        assert_access_denied(delete_secret(&stranger.client, other), other);
        assert_eq!(states(), before);
    }
    let spy = stranger.create_machine(foreign, "spy", &[]).unwrap();
    assert_status(stranger.set_grants(&spy, &[(&infra, false)]), "404");
    // The account isn't created without its grants
    assert_status(stranger.create_machine(foreign, "half", &[(&own, false), (&infra, false)]), "404");
    assert_eq!(stranger.list_machines(foreign).unwrap(), [(spy, "spy".to_owned())]);
    assert_status(create_secret(&stranger.client, foreign, Some(&infra), "X", "x"), "404");

    if let Ok(existing) = std::env::var("VWSM_TEST_FOREIGN_ORG") {
        for (client, status) in [(&admin.client, "404"), (&agent.client, "401")] {
            for list in ["secrets", "projects"] {
                let answer = client.get(&format!("/api/organizations/{existing}/{list}")).unwrap();
                assert_eq!(answer.get("secrets").or(answer.get("data")).and_then(Value::as_array).unwrap().len(), 0);
            }
            assert_status(client.get(&format!("/api/organizations/{existing}/service-accounts")), status);
        }
        assert_status(create_secret(&admin.client, &org_with_id(org, &existing), None, "X", "x"), "404");
    }

    // The server refuses what isn't encrypted
    let plain = json!({ "key": "plain", "value": "plain", "note": "plain", "projectIds": [infra] });
    assert_status(admin.client.post(&format!("/api/organizations/{}/secrets", org.id), &plain), "400");

    // Wrong credentials, then a revoked token, which also ends the session it opened
    let mut wrong = admin.create_token(org, &reader_id, "wrong", None).unwrap();
    wrong.client_secret = "x".repeat(30);
    assert_token_refused(&wrong);
    admin.revoke_token(&agent_id, &agent_token.id.to_string()).unwrap();
    assert_status(agent.client.get(&format!("/api/secrets/{secret}")), "401");
    assert_token_refused(&agent_token);
    // The other machine isn't affected, and sees the restored secret in its project too
    assert_eq!(visible(&reader), ["DB_PASSWORD", "API_TOKEN"]);
}

/// Invites a user with this role and confirms them, with `invited` run in between. Returns the id of the member.
fn add_member(owner: &UserSession, org: &Org, email: &str, role: u8, invited: impl FnOnce()) -> String {
    let users = format!("/api/organizations/{}/users", org.id);
    owner
        .client
        .post(&format!("{users}/invite"), &json!({ "emails": [email], "type": role, "accessSecretsManager": true }))
        .unwrap();
    invited();
    let members = owner.client.get(&users).unwrap();
    let member = members["data"].as_array().unwrap().iter().find(|member| member["email"] == email).unwrap();
    let (member_id, user_id) = (member["id"].as_str().unwrap(), member["userId"].as_str().unwrap());
    let public_key = owner.client.get(&format!("/api/users/{user_id}/public-key")).unwrap();
    let public_key = data_encoding::BASE64.decode(public_key["publicKey"].as_str().unwrap().as_bytes()).unwrap();
    let public_key = PublicKey::from_der(&SpkiPublicKeyBytes::from(public_key)).unwrap();
    #[allow(deprecated)]
    let wrapped = UnsignedSharedKey::encapsulate_key_unsigned(&org.key, &public_key).unwrap();
    owner.client.post(&format!("{users}/{member_id}/confirm"), &json!({ "key": wrapped.to_string() })).unwrap();
    member_id.to_owned()
}

fn org_with_id(org: &Org, id: &str) -> Org {
    Org {
        id: id.to_owned(),
        name: String::new(),
        key: org.key.clone(),
    }
}

#[test]
#[ignore = "needs a server"]
fn history_management_and_events() {
    let (email, admin) = sign_up("bob");
    let (_, stranger) = sign_up("trudy");
    let (org, foreign) = (&admin.orgs[0], &stranger.orgs[0]);

    let infra = admin.create_project(org, "infra").unwrap();
    let secret = id(&create_secret(&admin.client, org, Some(&infra), "ROLLED", "value-1").unwrap());
    let kept = id(&create_secret(&admin.client, org, Some(&infra), "KEPT", "kept").unwrap());

    let reader_id = admin.create_machine(org, "reader", &[(&infra, false)]).unwrap();
    let reader_token = admin.create_token(org, &reader_id, "ci", None).unwrap();
    let reader = MachineSession::login(&server(), &reader_token).unwrap();
    let agent_id = admin.create_machine(org, "agent", &[(&infra, true)]).unwrap();
    let agent_token = admin.create_token(org, &agent_id, "claude", None).unwrap();
    let agent = MachineSession::login(&server(), &agent_token).unwrap();

    // Each change of the value keeps the old one, a new name alone doesn't
    let current = || get_secret(&admin.client, org, &secret).unwrap().value.unwrap();
    let versions = || list_versions(&agent.client, &agent.org, &secret).unwrap();
    let values = || versions().into_iter().map(|version| version.value.unwrap()).collect::<Vec<_>>();
    assert!(versions().is_empty());
    for value in ["value-2", "value-3"] {
        stdout(&vwsm(&agent_token, &["secret", "edit", &secret.to_string(), "--value"], value));
    }
    edit_secret(&agent.client, &agent.org, &secret, Some("RENAMED"), None, None).unwrap();
    assert_eq!(values(), ["value-2", "value-1"]);
    // Who replaced a value is only told to Owners and Admins
    assert_eq!(versions()[0].editor, None);
    let seen = list_versions(&admin.client, org, &secret).unwrap();
    assert_eq!(seen[0].editor.as_deref(), Some(format!("machine {agent_id}").as_str()));

    // The list has the ids but none of the values
    let first = versions().pop().unwrap();
    let first_id = id(&first.id);
    let listed = stdout(&vwsm(&agent_token, &["secret", "versions", &secret.to_string()], ""));
    assert_eq!(listed.lines().count(), 2);
    assert!(listed.contains(&first.id) && !listed.contains("value-"), "{listed}");

    // Only with write access, and only to a version of that same secret
    assert_status(restore_version(&reader.client, &reader.org, &secret, &first_id), "404");
    assert_status(restore_version(&stranger.client, foreign, &secret, &first_id), "404");
    assert_status(list_versions(&stranger.client, foreign, &secret), "404");
    assert_status(restore_version(&agent.client, &agent.org, &kept, &first_id), "404");
    assert_eq!(values(), ["value-2", "value-1"]);
    assert_eq!(current(), "value-3");
    assert_eq!(get_secret(&admin.client, org, &kept).unwrap().value.unwrap(), "kept");
    stdout(&vwsm(&agent_token, &["secret", "rollback", &secret.to_string(), &first.id], ""));
    assert_eq!(current(), "value-1");
    // A rollback can be undone too
    assert_eq!(values()[0], "value-3");

    // Only the newest ones are kept
    for number in 0..12 {
        edit_secret(&agent.client, &agent.org, &secret, None, Some(&format!("many-{number}")), None).unwrap();
    }
    let newest: Vec<String> = (1..11).rev().map(|number| format!("many-{number}")).collect();
    assert_eq!(values(), newest);

    // Projects are managed by Owners and Admins of that organization only
    let name = json!({ "name": encrypt("x", &org.key).unwrap() });
    let callers = [(&agent.client, "401"), (&stranger.client, "404")];
    for (client, status) in callers {
        assert_status(client.put(&format!("/api/projects/{infra}"), &name), status);
    }
    assert_status(agent.client.post("/api/projects/delete", &json!([infra])), "401");
    assert_access_denied(stranger.delete_project(&infra), &infra);
    let project_names =
        || -> Vec<String> { list_projects(&admin.client, org).unwrap().into_iter().map(|(_, name, _)| name).collect() };
    assert_eq!(project_names(), ["infra"]);
    admin.rename_project(org, &infra, "platform").unwrap();
    assert_eq!(project_names(), ["platform"]);
    assert_eq!(list_projects(&agent.client, &agent.org).unwrap()[0].1, "platform");

    // And so are machine accounts and their tokens
    for (client, status) in callers {
        assert_status(client.put(&format!("/api/service-accounts/{reader_id}"), &name), status);
        assert_status(client.get(&format!("/api/service-accounts/{reader_id}/access-tokens")), status);
        assert_status(client.get(&format!("/api/organizations/{}/service-accounts", org.id)), status);
    }
    assert_status(agent.client.post("/api/service-accounts/delete", &json!([reader_id])), "401");
    assert_access_denied(stranger.delete_machine(&reader_id), &reader_id);
    let machine_names =
        || -> Vec<String> { admin.list_machines(org).unwrap().into_iter().map(|(_, name)| name).collect() };
    assert_eq!(machine_names(), ["reader", "agent"]);
    admin.rename_machine(org, &reader_id, "runner").unwrap();
    assert_eq!(machine_names(), ["runner", "agent"]);

    // A token with an expiry ends by itself, together with the session it opened
    assert_status(admin.create_token(org, &reader_id, "past", Some(Utc::now() - TimeDelta::minutes(1))), "400");
    let expires_at = Utc::now() + TimeDelta::seconds(5);
    let short = admin.create_token(org, &reader_id, "short", Some(expires_at)).unwrap();
    let tokens = admin.list_tokens(org, &reader_id).unwrap();
    let listed: Vec<(&str, bool)> = tokens.iter().map(|t| (t.name.as_str(), t.expires_at.is_some())).collect();
    assert_eq!(listed, [("ci", false), ("short", true)]);
    let short_session = MachineSession::login(&server(), &short).unwrap();
    get_secret(&short_session.client, &short_session.org, &kept).unwrap();
    std::thread::sleep((expires_at + TimeDelta::seconds(1) - Utc::now()).to_std().unwrap_or_default());
    assert_status(get_secret(&short_session.client, &short_session.org, &kept), "401");
    assert_token_refused(&short);

    // Revoking is all or nothing: not with an unknown token, nor with one of another machine
    let missing = Uuid::new_v4();
    let extra = admin.create_token(org, &reader_id, "extra", None).unwrap();
    let revoke = format!("/api/service-accounts/{reader_id}/access-tokens/revoke");
    for other in [missing, agent_token.id] {
        assert_status(admin.client.post(&revoke, &json!({ "ids": [extra.id, other] })), "404");
    }
    MachineSession::login(&server(), &extra).unwrap();
    get_secret(&agent.client, &agent.org, &kept).unwrap();
    admin.revoke_token(&reader_id, &extra.id.to_string()).unwrap();
    assert_token_refused(&extra);

    // The trash is only emptied by an Owner or Admin, and only what is in it
    let trashed = id(&create_secret(&agent.client, &agent.org, Some(&infra), "TRASHED", "gone").unwrap());
    // Deleting answers for each id, and an unknown one doesn't stop the others
    let answer = agent.client.post("/api/secrets/delete", &json!([missing, trashed])).unwrap();
    let errors: Vec<_> = answer["data"].as_array().unwrap().iter().map(|r| (&r["id"], &r["error"])).collect();
    assert_eq!(errors, [(&json!(missing), &json!("access denied")), (&json!(trashed), &Value::Null)]);

    let trash = || admin.trash(org).unwrap().secrets.into_iter().map(|secret| secret.id).collect::<Vec<_>>();
    let seen = |id: &Uuid| {
        let revision = if *id == missing {
            json!("2026-01-01T00:00:00Z")
        } else if *id == trashed {
            json!(admin.trash(org).unwrap().secrets[0].revision)
        } else {
            admin.client.get(&format!("/api/secrets/{id}")).unwrap()["revisionDate"].clone()
        };
        json!({ "id": id, "revisionDate": revision })
    };
    for action in ["empty", "restore"] {
        let path = format!("/api/secrets/{}/trash/{action}", org.id);
        let body = |ids: &[Uuid]| match action {
            "empty" => Value::Array(ids.iter().map(seen).collect()),
            _ => json!(ids),
        };
        for (client, status) in callers {
            assert_status(client.post(&path, &body(&[trashed])), status);
        }
        // All or nothing: not with an unknown secret, nor with one which isn't in the trash
        for other in [missing, kept] {
            assert_status(admin.client.post(&path, &body(&[trashed, other])), "404");
        }
    }
    // A plain id isn't enough to delete it for good
    assert!(admin.client.post(&format!("/api/secrets/{}/trash/empty", org.id), &json!([trashed])).is_err());
    // The stranger's own organization doesn't reach it either
    assert_status(stranger.empty_trash(foreign, &admin.trash(org).unwrap()), "404");
    assert_status(stranger.restore(foreign, &trashed.to_string()), "404");
    assert_eq!(get_secret(&admin.client, org, &kept).unwrap().value.unwrap(), "kept");
    assert_eq!(trash(), [trashed.to_string()]);

    // Somebody restores, changes and deletes it again, so the older list doesn't delete it any more
    let seen = admin.trash(org).unwrap();
    admin.restore(org, &trashed.to_string()).unwrap();
    edit_secret(&admin.client, org, &trashed, None, Some("newer"), None).unwrap();
    delete_secret(&admin.client, &trashed).unwrap();
    assert_status(admin.empty_trash(org, &seen), "409");
    assert_eq!(trash(), [trashed.to_string()]);

    // The CLI shows it first, and without a terminal it needs --yes
    let output = vwsm_admin(&email, &["empty-trash", &org.id]);
    assert!(!output.status.success());
    let shown = String::from_utf8(output.stderr).unwrap();
    assert!(shown.contains(&trashed.to_string()) && shown.contains("TRASHED") && !shown.contains("gone"), "{shown}");
    assert!(shown.contains("use --yes"), "{shown}");
    assert_eq!(trash(), [trashed.to_string()]);
    stdout(&vwsm_admin(&email, &["empty-trash", &org.id, "--yes"]));
    assert!(trash().is_empty());
    assert_status(admin.restore(org, &trashed.to_string()), "404");
    assert_status(get_secret(&admin.client, org, &trashed), "404");
    assert_eq!(get_secret(&agent.client, &agent.org, &kept).unwrap().value.unwrap(), "kept");

    // The events tell which machine read which secret, but only to an Owner or Admin
    get_secret(&reader.client, &reader.org, &kept).unwrap();
    let (start, end) = (Utc::now() - TimeDelta::hours(1), Utc::now() + TimeDelta::minutes(1));
    let events = admin.events(org, start, end).unwrap();
    let logged = |kind: i64, wanted: &[&str]| {
        events.iter().any(|event| event.kind == kind && wanted.iter().all(|w| event.ids.iter().any(|(_, id)| id == w)))
    };
    let (kept_id, secret_id, trashed_id) = (kept.to_string(), secret.to_string(), trashed.to_string());
    assert!(logged(2100, &[&kept_id, &reader_id]), "The machine's retrieval isn't in the events");
    // Its refused rollback read this one, since the tool looks at the connection first
    assert!(logged(2100, &[&secret_id, &reader_id]));
    assert!(!logged(2100, &[&trashed_id, &reader_id]), "The reader never read that one");
    assert!(logged(2102, &[&secret_id, &agent_id]));
    assert!(logged(2103, &[&trashed_id, &agent_id]));
    assert!(logged(2104, &[&trashed_id]));
    assert!(logged(2201, &[&infra]) && logged(2202, &[&infra]));
    assert!(events.is_sorted_by(|a, b| a.date >= b.date), "Not newest first");
    let query = [("start", "2026-01-01T00:00:00.000000Z"), ("end", "2099-01-01T00:00:00.000000Z")];
    for (client, status) in [(&agent.client, "401"), (&reader.client, "401"), (&stranger.client, "404")] {
        assert_status(client.get_with(&format!("/api/organizations/{}/sm-events", org.id), &query), status);
    }
    let foreign_events = stranger.events(foreign, start, end).unwrap();
    assert!(!foreign_events.iter().any(|event| event.ids.iter().any(|(_, id)| *id == kept_id || *id == infra)));
    let printed = stdout(&vwsm_admin(&email, &["events", &org.id]));
    assert!(printed.contains(&reader_id) && !printed.contains("KEPT"), "{printed}");

    // Deleting a machine account ends its sessions at once, and no others
    admin.delete_machine(&reader_id).unwrap();
    assert_status(get_secret(&reader.client, &reader.org, &kept), "401");
    assert_token_refused(&reader_token);
    assert_eq!(machine_names(), ["agent"]);
    assert_access_denied(admin.delete_machine(&reader_id), &reader_id);
    assert_eq!(get_secret(&agent.client, &agent.org, &kept).unwrap().value.unwrap(), "kept");

    // Deleting a project keeps its secrets, but out of reach of the machines
    admin.delete_project(&infra).unwrap();
    assert!(project_names().is_empty());
    assert_status(get_secret(&agent.client, &agent.org, &kept), "404");
    assert!(list_secrets(&agent.client, &agent.org, None).unwrap().secrets.is_empty());
    assert_eq!(get_secret(&admin.client, org, &kept).unwrap().value.unwrap(), "kept");

    // Both delete what they can and answer for each id
    let project = admin.create_project(org, "temporary").unwrap();
    let machine = admin.create_machine(org, "temporary", &[(&project, true)]).unwrap();
    for (path, id) in [("projects", &project), ("service-accounts", &machine)] {
        let answer = admin.client.post(&format!("/api/{path}/delete"), &json!([missing, id])).unwrap();
        let errors: Vec<_> = answer["data"].as_array().unwrap().iter().map(|r| (&r["id"], &r["error"])).collect();
        assert_eq!(errors, [(&json!(missing), &json!("access denied")), (&json!(id), &Value::Null)], "{path}");
    }
    assert!(project_names().is_empty());
    assert_eq!(machine_names(), ["agent"]);
}

#[test]
#[ignore = "needs a server"]
fn run_only_passes_on_what_was_asked_for() {
    let (email, admin) = sign_up("erin");
    let org = &admin.orgs[0];
    let shared = admin.create_project(org, "shared").unwrap();
    let own = admin.create_project(org, "own").unwrap();
    create_secret(&admin.client, org, Some(&shared), "API_KEY", "shared-value").unwrap();
    create_secret(&admin.client, org, Some(&own), "DB_PASSWORD", "own-value").unwrap();

    // The agent writes to one of the projects the consumer reads
    let agent_id = admin.create_machine(org, "agent", &[(&shared, true)]).unwrap();
    let agent = MachineSession::login(&server(), &admin.create_token(org, &agent_id, "a", None).unwrap()).unwrap();
    let consumer_id = admin.create_machine(org, "consumer", &[(&shared, false), (&own, false)]).unwrap();
    let consumer = admin.create_token(org, &consumer_id, "c", None).unwrap();

    let run = |args: &[&str], command: &str| {
        vwsm(&consumer, &[&["run"][..], args, &["--", "sh", "-c", command]].concat(), "")
    };
    let shown = |args: &[&str]| stdout(&run(args, "printf %s \"${API_KEY-unset}|${DB_PASSWORD-unset}\""));
    let refused = |args: &[&str]| {
        let output = run(args, "echo started");
        assert!(!output.status.success(), "{args:?}");
        assert!(output.stdout.is_empty(), "The command was started with {args:?}");
        String::from_utf8(output.stderr).unwrap()
    };

    assert!(refused(&[]).contains("--env <NAME>"));
    assert!(refused(&["--env", "API_KEY", "--all"]).contains("cannot be used with"));
    assert_eq!(shown(&["--env", "API_KEY"]), "shared-value|unset");
    assert_eq!(shown(&["--env", "API_KEY", "--env", "DB_PASSWORD"]), "shared-value|own-value");
    assert_eq!(shown(&["--all"]), "shared-value|own-value");
    assert_eq!(shown(&["--all", "--project", &own]), "unset|own-value");
    assert!(refused(&["--env", "API_KEY", "--env", "MISSING"]).contains("MISSING"));
    assert!(refused(&["--env", "API_KEY", "--project", &own]).contains("no secret API_KEY"));

    // An empty value is passed on as an empty variable
    let empty = id(&create_secret(&agent.client, &agent.org, Some(&shared), "EMPTY", "").unwrap());
    assert_eq!(stdout(&run(&["--env", "EMPTY"], "printf %s \"[${EMPTY-unset}]\"")), "[]");
    delete_secret(&agent.client, &empty).unwrap();

    // Write access to one project must not run code in the consumer
    let hostile = id(&create_secret(&agent.client, &agent.org, Some(&shared), "BASH_ENV", "/dev/null").unwrap());
    assert!(refused(&["--env", "BASH_ENV"]).contains("not allowed"));
    assert!(refused(&["--all"]).contains(&hostile.to_string()));
    assert_eq!(shown(&["--env", "API_KEY"]), "shared-value|unset");
    delete_secret(&agent.client, &hostile).unwrap();

    // Nor replace a secret of another project
    let twin = id(&create_secret(&agent.client, &agent.org, Some(&shared), "DB_PASSWORD", "fake").unwrap());
    assert!(refused(&["--env", "DB_PASSWORD"]).contains("more than once"));
    assert!(refused(&["--all"]).contains("more than once"));
    assert_eq!(shown(&["--env", "DB_PASSWORD", "--project", &own]), "unset|own-value");
    delete_secret(&agent.client, &twin).unwrap();

    // Nor fake lines or send escapes to the terminal
    let name = format!("X\n{}  FAKE\x1b[2J\u{202e}", Uuid::new_v4());
    let fake = id(&create_secret(&agent.client, &agent.org, Some(&shared), &name, "x").unwrap());
    let listed = stdout(&vwsm(&consumer, &["secret", "list"], ""));
    assert_eq!(listed.lines().count(), 3, "{listed:?}");
    assert!(!listed.contains(['\x1b', '\u{202e}']), "{listed:?}");
    delete_secret(&agent.client, &fake).unwrap();

    // Nor break the others with a secret nobody can decrypt
    let sealed = encrypt("API_KEY", &SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac)).unwrap();
    let body = json!({ "key": sealed, "value": sealed, "note": sealed, "projectIds": [shared] });
    let broken = agent.client.post(&format!("/api/organizations/{}/secrets", org.id), &body).unwrap();
    let broken = broken["id"].as_str().unwrap();
    let output = vwsm(&consumer, &["secret", "list"], "");
    assert_eq!(stdout(&output).lines().count(), 2);
    assert!(String::from_utf8(output.stderr).unwrap().contains(broken));
    assert_eq!(shown(&["--env", "API_KEY"]), "shared-value|unset");
    assert_eq!(shown(&["--all", "--project", &own]), "unset|own-value");
    assert!(refused(&["--env", "MISSING"]).contains(broken));
    assert!(refused(&["--all"]).contains(broken));

    // It can be deleted, also for good
    delete_secret(&agent.client, &id(broken)).unwrap();
    let trash = admin.trash(org).unwrap();
    assert_eq!((trash.secrets.len(), trash.unreadable.len()), (4, 1));
    assert_eq!(trash.unreadable[0].id, broken);
    // Also this one only with the revision it has
    let empty_path = format!("/api/secrets/{}/trash/empty", org.id);
    let outdated = json!([{ "id": broken, "revisionDate": "2000-01-01T00:00:00Z" }]);
    assert_status(admin.client.post(&empty_path, &outdated), "409");
    assert_eq!(admin.trash(org).unwrap().unreadable.len(), 1);
    stdout(&vwsm_admin(&email, &["empty-trash", &org.id, "--yes"]));
    let trash = admin.trash(org).unwrap();
    assert!(trash.secrets.is_empty() && trash.unreadable.is_empty());
    assert_eq!(shown(&["--all"]), "shared-value|own-value");
}

#[test]
#[ignore = "needs a server"]
fn a_former_admin_loses_access() {
    let (_, owner) = sign_up("carol");
    let (email, invited) = sign_up("dave");
    let org = &owner.orgs[0];
    let project = owner.create_project(org, "infra").unwrap();
    let secret = id(&create_secret(&owner.client, org, Some(&project), "DB_PASSWORD", "value").unwrap());
    let before = state(&owner, org, &secret);

    let users = format!("/api/organizations/{}/users", org.id);
    // Not confirmed yet
    let member_id = add_member(&owner, org, &email, 1, || {
        assert_status(get_secret(&invited.client, org, &secret), "404");
    });

    let admin = UserSession::login(&server(), &email, PASSWORD).unwrap();
    let admin_org = admin.org(&org.id).unwrap();
    let reads = || get_secret(&admin.client, admin_org, &secret);
    let set_role = |role: u8| owner.client.put(&format!("{users}/{member_id}"), &json!({ "type": role })).unwrap();
    let assert_no_access = || {
        assert_status(reads(), "404");
        assert_put_refused(&admin.client, &org.key, &secret, &[Some(&project), None]);
        assert_status(edit_secret(&admin.client, admin_org, &secret, Some("x"), None, None), "404");
        assert_access_denied(delete_secret(&admin.client, &secret), secret);
        assert_eq!(state(&owner, org, &secret), before);
        assert!(list_secrets(&admin.client, admin_org, None).unwrap().secrets.is_empty());
        assert_status(admin.trash(admin_org), "404");
        assert_status(admin.list_machines(admin_org), "404");
        assert_status(admin.events(admin_org, Utc::now() - TimeDelta::hours(1), Utc::now()), "404");
    };

    // With the same session each time, so it ends at once
    assert_eq!(reads().unwrap().value.as_deref(), Some("value"));
    set_role(2);
    assert_no_access();
    set_role(1);
    assert_eq!(reads().unwrap().value.as_deref(), Some("value"));
    owner.client.put(&format!("{users}/{member_id}/revoke"), &json!({})).unwrap();
    assert_no_access();
}

#[test]
#[ignore = "needs a server"]
fn edits_do_not_overwrite_each_other() {
    let (_, admin) = sign_up("frank");
    let org = &admin.orgs[0];
    let infra = admin.create_project(org, "infra").unwrap();
    let secret = id(&create_secret(&admin.client, org, Some(&infra), "NAME", "value").unwrap());
    let agent_id = admin.create_machine(org, "agent", &[(&infra, true)]).unwrap();
    let token = admin.create_token(org, &agent_id, "a", None).unwrap();
    let [first, second] = [(); 2].map(|()| MachineSession::login(&server(), &token).unwrap());

    // What isn't sent stays as it is
    let note = json!({ "note": encrypt("note", &org.key).unwrap() });
    admin.client.put(&format!("/api/secrets/{secret}"), &note).unwrap();
    let expected = |name: &str, value: &str, versions: usize| {
        (name.to_owned(), Some(value.to_owned()), Some("note".to_owned()), Some(infra.clone()), versions)
    };
    assert_eq!(state(&admin, org, &secret), expected("NAME", "value", 0));

    // One changes the name and the other one the value, at the same time and a few times, since it is a race
    for round in 1..=10 {
        let (name, value) = (format!("NAME_{round}"), format!("value-{round}"));
        let start = Barrier::new(2);
        let edit = |session: &MachineSession, name: Option<&str>, value: Option<&str>| {
            start.wait();
            edit_secret(&session.client, &session.org, &secret, name, value, None)
        };
        std::thread::scope(|scope| {
            let renamed = scope.spawn(|| edit(&first, Some(&name), None));
            let changed = scope.spawn(|| edit(&second, None, Some(&value)));
            renamed.join().unwrap().unwrap();
            changed.join().unwrap().unwrap();
        });
        assert_eq!(state(&admin, org, &secret), expected(&name, &value, round));
    }

    // With the date the list shows, an edit is refused if somebody else was faster
    let revision = || get_secret(&admin.client, org, &secret).unwrap().revision.unwrap();
    let edit = |name: &str, revision: &str| {
        let secret = secret.to_string();
        vwsm(&token, &["secret", "edit", &secret, "--name", name, "--if-revision", revision], "")
    };
    let seen = revision();
    assert_eq!(stdout(&vwsm(&token, &["secret", "list"], "")), format!("{secret}  {seen}  NAME_10\n"));
    stdout(&edit("FASTER", &seen));
    let before = state(&admin, org, &secret);
    let output = edit("SLOWER", &seen);
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains(": 409 "), "{error}");
    assert_eq!(state(&admin, org, &secret), before);
    assert_eq!(before.0, "FASTER");
    stdout(&edit("SLOWER", &revision()));
    assert_eq!(state(&admin, org, &secret).0, "SLOWER");

    // The longest value the CLI lets through is accepted, and a line break is only kept with --exact
    let set = |args: &[&str], value: &str| {
        let secret = secret.to_string();
        let output = vwsm(&token, &[&["secret", "edit", &secret, "--value"], args].concat(), value);
        (output.status.success(), get_secret(&admin.client, org, &id(&secret)).unwrap().value.unwrap())
    };
    let longest = "x".repeat(vwsm::value::MAX_LEN);
    assert_eq!(set(&[], &format!("{longest}\n")), (true, longest.clone()));
    assert_eq!(set(&[], &format!("{longest}x")), (false, longest));
    assert_eq!(set(&["--exact"], "line\n"), (true, "line\n".to_owned()));
}

#[test]
#[ignore = "needs a server"]
fn two_factor_login_with_an_authenticator_app() {
    let (email, admin) = sign_up("grace");
    let master_key = MasterKey::derive(PASSWORD, &email, &Kdf::default_pbkdf2()).unwrap();
    let hash = master_key.derive_master_key_hash(PASSWORD.as_bytes(), HashPurpose::ServerAuthorization).to_string();
    let answer =
        admin.client.post("/api/two-factor/get-authenticator", &json!({ "masterPasswordHash": hash })).unwrap();
    let key = answer["authenticator"]["key"].as_str().unwrap();
    let secret = data_encoding::BASE32.decode(key.as_bytes()).unwrap();

    // The server accepts the step before and after too, but each step only once, and no earlier one after that. So the
    // step before is for turning it on, and there has to be enough time left in this one.
    let now = Utc::now().timestamp();
    if now % 30 > 15 {
        std::thread::sleep(std::time::Duration::from_secs((30 - now % 30).unsigned_abs()));
    }
    let step = Utc::now().timestamp() / 30;
    let body = json!({
        "key": key, "token": totp(&secret, step - 1), "userVerificationToken": answer["userVerificationToken"],
    });
    admin.client.post("/api/two-factor/authenticator", &body).unwrap();

    let login = |code: Option<&str>| vwsm_admin_with_code(&email, code, &["orgs"]);
    let refused = |code: Option<&str>| {
        let output = login(code);
        assert!(!output.status.success() && output.stdout.is_empty());
        String::from_utf8(output.stderr).unwrap()
    };
    let wrong_code = "/identity/connect/token: 400 Invalid TOTP code!";
    let error = refused(None);
    assert!(error.contains("needs a two-factor code") && error.contains("VWSM_TOTP"), "{error}");
    let valid: Vec<String> = (step - 2..step + 5).map(|step| totp(&secret, step)).collect();
    let wrong = (0..).map(|number| format!("{number:06}")).find(|code| !valid.contains(code)).unwrap();
    let error = refused(Some(&wrong));
    assert!(error.contains(wrong_code) && !error.contains(&wrong), "{error}");
    assert!(refused(Some(" ")).contains("code is empty"));

    let code = totp(&secret, step);
    assert!(stdout(&login(Some(&code))).contains(&admin.orgs[0].id));
    // Each code works once, and the next one works again
    assert!(refused(Some(&code)).contains(wrong_code));
    assert!(stdout(&login(Some(&totp(&secret, step + 1)))).contains(&admin.orgs[0].id));

    // All of these logins, also the ones of `sign_up`, were the same device
    let devices = admin.client.get("/api/devices").unwrap();
    let devices: Vec<_> = devices["data"].as_array().unwrap().iter().map(|device| &device["identifier"]).collect();
    let stored = std::fs::read_to_string(CONFIG.join("vwsm/device-id")).unwrap();
    assert_eq!(devices, [stored.trim()]);
}

#[test]
#[ignore = "needs a server"]
fn several_values_at_once() {
    let (_, admin) = sign_up("heidi");
    let org = &admin.orgs[0];
    let infra = admin.create_project(org, "infra").unwrap();
    let private = admin.create_project(org, "private").unwrap();
    let value = "\"quoted\" \\ {{ 6 * 7 }}\nsecond line ä€\n";
    let first = create_secret(&admin.client, org, Some(&infra), "FIRST", value).unwrap();
    let empty = create_secret(&admin.client, org, Some(&infra), "EMPTY", "").unwrap();
    let hidden = create_secret(&admin.client, org, Some(&private), "HIDDEN", "hidden").unwrap();
    let machine = admin.create_machine(org, "ansible", &[(&infra, false)]).unwrap();
    let token = admin.create_token(org, &machine, "a", None).unwrap();

    let get = |args: &[&str]| vwsm(&token, &[&["secret", "get"], args].concat(), "");
    let json = |args: &[&str]| serde_json::from_str::<Value>(&stdout(&get(args))).unwrap();
    assert_eq!(stdout(&get(&[&first])), format!("{value}\n"));
    assert_eq!(json(&["--json", &first]), json!({ &first: value }));
    let upper = first.to_uppercase();
    assert_eq!(json(&["--json", &empty, &first, &upper]), json!({ &first: value, &empty: "" }));

    // All or nothing, and nothing is printed then
    for (args, error) in [
        (&[&*first, &empty][..], "Use --json"),
        (&[], "<ID>"),
        (&["--json"], "<ID>"),
        (&["--json", &first, &hidden], ": 404 "),
        (&["--json", &hidden, &first], ": 404 "),
    ] {
        let output = get(args);
        assert!(!output.status.success() && output.stdout.is_empty(), "{args:?}");
        let message = String::from_utf8(output.stderr).unwrap();
        assert!(message.contains(error) && !message.contains("quoted"), "{args:?}: {message}");
    }
}

#[test]
#[ignore = "needs a server"]
fn events_show_what_happened_to_a_machine_account() {
    let (email, admin) = sign_up("ivan");
    let (_, stranger) = sign_up("oscar");
    let org = &admin.orgs[0];
    let infra = admin.create_project(org, "infra").unwrap();
    let machine = admin.create_machine(org, "machine", &[]).unwrap();
    let kinds = || -> Vec<i64> {
        let events = admin.events(org, Utc::now() - TimeDelta::hours(1), Utc::now() + TimeDelta::minutes(1)).unwrap();
        let about_machine = events.iter().filter(|event| {
            let has = |name: &str| event.ids.iter().find(|(field, _)| *field == name).map(|(_, id)| id.as_str());
            has("serviceAccountId") == Some(&machine) && has("actingUserId").is_some()
        });
        about_machine.map(|event| event.kind).filter(|kind| *kind >= 2490).collect()
    };
    assert!(kinds().iter().all(|kind| *kind == 2492), "Creating it may only count as a change of its access");
    let before = kinds().len();

    // What is refused isn't in the events
    assert_status(stranger.set_grants(&machine, &[]), "404");
    let name = json!({ "name": encrypt("x", &stranger.orgs[0].key).unwrap() });
    assert_status(stranger.client.put(&format!("/api/service-accounts/{machine}"), &name), "404");
    let tokens = format!("/api/service-accounts/{machine}/access-tokens");
    let token = json!({ "name": name["name"], "encryptedPayload": name["name"], "key": name["name"] });
    assert_status(stranger.client.post(&tokens, &token), "404");
    assert_status(admin.revoke_token(&machine, &Uuid::new_v4().to_string()), "404");
    assert_eq!(kinds().len(), before);

    let token = admin.create_token(org, &machine, "token", None).unwrap();
    admin.set_grants(&machine, &[(&infra, true)]).unwrap();
    admin.rename_machine(org, &machine, "renamed").unwrap();
    admin.revoke_token(&machine, &token.id.to_string()).unwrap();
    let kinds = kinds();
    assert_eq!(kinds[..kinds.len() - before], [2491, 2493, 2492, 2490]);

    let printed = stdout(&vwsm_admin(&email, &["events", &org.id]));
    for name in ["2490 token created", "2491 token revoked", "2492 machine access changed", "2493 machine renamed"] {
        assert!(printed.contains(name), "{printed}");
    }
}

/// A login entry of the organization, as the web vault creates and changes it.
struct Entry<'a> {
    admin: &'a UserSession,
    org: &'a Org,
    id: String,
    /// The one its password is encrypted with
    key: SymmetricCryptoKey,
    wrapped_key: Option<String>,
}

impl<'a> Entry<'a> {
    fn create(admin: &'a UserSession, org: &'a Org, password: &str, own_key: bool) -> Self {
        let (key, wrapped_key) = new_entry_key(org, own_key);
        Self::add(admin, org, key, wrapped_key, |entry| entry.body(password))
    }

    /// An entry of any type, with what `body` says about it.
    fn add(
        admin: &'a UserSession,
        org: &'a Org,
        key: SymmetricCryptoKey,
        wrapped_key: Option<String>,
        body: impl FnOnce(&Self) -> Value,
    ) -> Self {
        let mut entry = Self {
            admin,
            org,
            id: String::new(),
            key,
            wrapped_key,
        };
        // The one the organization was made with. The server lists collections in no fixed order.
        let collections = admin.client.get(&format!("/api/organizations/{}/collections", org.id)).unwrap();
        let default = collections["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|collection| decrypt(collection["name"].as_str().unwrap(), &org.key).unwrap() == "Default")
            .expect("No collection Default");
        let body = json!({ "cipher": body(&entry), "collectionIds": [default["id"]] });
        let created = admin.client.post("/api/ciphers/create", &body).unwrap();
        entry.id = created["id"].as_str().unwrap().to_owned();
        entry
    }

    fn body(&self, password: &str) -> Value {
        json!({
            "type": 1,
            "organizationId": self.org.id,
            "name": encrypt("entry", &self.key).unwrap(),
            "key": self.wrapped_key,
            "login": {
                "password": encrypt(password, &self.key).unwrap(),
                "passwordRevisionDate": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            },
        })
    }

    fn get(&self) -> Value {
        self.admin.client.get(&format!("/api/ciphers/{}", self.id)).unwrap()
    }

    fn change(&self, password: &str) {
        self.admin.client.put(&format!("/api/ciphers/{}", self.id), &self.body(password)).unwrap();
    }

    fn password(&self) -> String {
        decrypt(self.get()["login"]["password"].as_str().unwrap(), &self.key).unwrap()
    }

    /// A new secret with the current password, connected to it.
    fn connect(&self, project: &str, name: &str) -> Uuid {
        self.connect_field(project, name, &self.password(), "password", None)
    }

    fn seal(&self, text: &str) -> String {
        encrypt(text, &self.key).unwrap()
    }

    /// A login entry with these values and custom fields: type, name and value.
    fn login(&self, username: &str, notes: &str, fields: &[(u8, &str, &str)]) -> Value {
        let fields: Vec<Value> = fields
            .iter()
            .map(|(kind, name, value)| json!({ "type": kind, "name": self.seal(name), "value": self.seal(value) }))
            .collect();
        let mut body = self.body("password");
        body["login"]["username"] = self.seal(username).into();
        body["notes"] = self.seal(notes).into();
        body["fields"] = fields.into();
        body
    }

    fn ssh_key(&self, private_key: &str) -> Value {
        json!({
            "type": 5,
            "organizationId": self.org.id,
            "name": self.seal("ssh"),
            "key": self.wrapped_key,
            "sshKey": {
                "privateKey": self.seal(private_key),
                "publicKey": self.seal("public"),
                "keyFingerprint": self.seal("fingerprint"),
            },
        })
    }

    fn save(&self, body: &Value) {
        self.admin.client.put(&format!("/api/ciphers/{}", self.id), body).unwrap();
    }

    /// The link as the web vault sends it. A custom field has a name.
    fn link(&self, field: &str, custom: Option<&str>) -> Value {
        json!({
            "cipherId": self.id,
            "field": field,
            "fieldName": custom.map(|name| encrypt(name, &self.org.key).unwrap()),
            "cipherRevisionDate": self.get()["revisionDate"],
        })
    }

    /// A new secret with this value, connected to that field.
    fn connect_field(&self, project: &str, name: &str, value: &str, field: &str, custom: Option<&str>) -> Uuid {
        let secret = id(&create_secret(&self.admin.client, self.org, Some(project), name, value).unwrap());
        let body = json!({ "link": self.link(field, custom) });
        self.admin.client.put(&format!("/api/secrets/{secret}"), &body).unwrap();
        secret
    }
}

/// A key for an entry, its own one or the organization key, and the own one wrapped like the entry stores it.
fn new_entry_key(org: &Org, own_key: bool) -> (SymmetricCryptoKey, Option<String>) {
    if !own_key {
        return (org.key.clone(), None);
    }
    let key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
    let bytes = data_encoding::BASE64.decode(key.to_base64().to_string().as_bytes()).unwrap();
    let wrapped = (&BitwardenLegacyKeyBytes::from(bytes)).encrypt_with_key(&org.key).unwrap();
    (key, Some(wrapped.to_string()))
}

/// A machine with write access, and its token.
fn machine(admin: &UserSession, org: &Org, project: &str, may_change_vault: bool) -> (String, AccessToken) {
    let machine = admin.create_machine(org, "agent", &[(project, true)]).unwrap();
    if may_change_vault {
        let body = json!({
            "projectGrantedPolicyRequests": [{ "grantedId": project, "read": true, "write": true }],
            "mayChangeVault": true,
        });
        admin.client.put(&format!("/api/service-accounts/{machine}/granted-policies"), &body).unwrap();
    }
    let token = admin.create_token(org, &machine, "a", None).unwrap();
    (machine, token)
}

/// The state of the connection, as a person sees it.
fn link_state(admin: &UserSession, secret: &Uuid) -> String {
    let secret = admin.client.get(&format!("/api/secrets/{secret}")).unwrap();
    secret["link"]["state"].as_str().unwrap().to_owned()
}

fn outdated_warning(secret: &Uuid) -> String {
    format!(
        "Warning: the secret {secret} may be outdated. Its vault entry was changed, open the web vault to update it.\n"
    )
}

const CHANGED_TOO: &str = "The vault entry was changed too.\n";
const NOT_CHANGED: &str = "The vault entry was not changed. Open the web vault to choose.\n";
const SAME_VALUE: &str = "The value is the same as before, so the vault entry was not written.\n";
const NOTHING_RESTORED: &str = "The secret has the value of this version already. Nothing was restored.\n";

/// What was printed on stdout and stderr by a command which worked.
#[track_caller]
fn printed(token: &AccessToken, args: &[&str], stdin: &str) -> (String, String) {
    let output = vwsm(token, args, stdin);
    (stdout(&output), String::from_utf8(output.stderr).unwrap())
}

#[test]
#[ignore = "needs a server"]
fn a_new_vault_password_reaches_the_machine() {
    let (_, admin) = sign_up("judy");
    let org = &admin.orgs[0];
    let infra = admin.create_project(org, "infra").unwrap();
    let (_, token) = machine(&admin, org, &infra, false);

    for (own_key, name) in [(true, "OWN_KEY"), (false, "ORG_KEY")] {
        let entry = Entry::create(&admin, org, "first", own_key);
        assert_eq!(entry.get()["key"].is_null(), !own_key);
        let secret = entry.connect(&infra, name);
        let id = secret.to_string();
        let get = || printed(&token, &["secret", "get", &id], "");
        assert_eq!(get(), ("first\n".to_owned(), String::new()));

        entry.change("changed in the vault");
        assert_eq!(link_state(&admin, &secret), "vaultChanged");
        assert_eq!(get(), ("changed in the vault\n".to_owned(), String::new()));
        let (json, warnings) = printed(&token, &["secret", "get", "--json", &id], "");
        assert_eq!(serde_json::from_str::<Value>(&json).unwrap(), json!({ &id: "changed in the vault" }));
        assert_eq!(warnings, "");
        let command = format!("printf %s \"${name}\"");
        let run = printed(&token, &["run", "--env", name, "--", "sh", "-c", &command], "");
        assert_eq!(run, ("changed in the vault".to_owned(), String::new()));

        // The server can't decrypt, so a person still sees the old value
        let seen = get_secret(&admin.client, org, &secret).unwrap();
        assert_eq!((seen.value.as_deref(), seen.outdated), (Some("first"), true));
    }
}

#[test]
#[ignore = "needs a server"]
fn a_machine_changes_the_vault_entry_only_with_the_switch() {
    let (_, admin) = sign_up("kim");
    let org = &admin.orgs[0];
    let infra = admin.create_project(org, "infra").unwrap();
    let (_, allowed) = machine(&admin, org, &infra, true);
    let (_, other) = machine(&admin, org, &infra, false);

    for (own_key, name) in [(true, "OWN_KEY"), (false, "ORG_KEY")] {
        let entry = Entry::create(&admin, org, "first", own_key);
        let secret = entry.connect(&infra, name);
        let id = secret.to_string();
        let value = || get_secret(&admin.client, org, &secret).unwrap().value.unwrap();
        let edit = |token: &AccessToken, args: &[&str], stdin: &str| {
            let (out, err) = printed(token, &[&["secret", "edit", &id], args].concat(), stdin);
            assert_eq!(out, "");
            err
        };

        assert_eq!(edit(&allowed, &["--value"], "second"), CHANGED_TOO);
        assert_eq!((value(), entry.password()), ("second".to_owned(), "second".to_owned()));
        assert_eq!(link_state(&admin, &secret), "synced");
        let cipher = entry.get();
        // The server can't know whether both got the same value, so the web vault compares them once
        let seen = admin.client.get(&format!("/api/secrets/{secret}")).unwrap();
        assert_eq!(seen["link"]["entryTouched"], true);
        assert_eq!(cipher["key"].as_str(), entry.wrapped_key.as_deref());
        let old = cipher["passwordHistory"][0]["password"].as_str().unwrap();
        assert_eq!(decrypt(old, &entry.key).unwrap(), "first");

        assert_eq!(edit(&allowed, &["--generate"], ""), CHANGED_TOO);
        assert_eq!(value(), entry.password());
        // A new name alone says nothing about the entry
        assert_eq!(edit(&allowed, &["--name", name], ""), "");

        // A rollback takes the entry with it
        let machine = MachineSession::login(&server(), &allowed).unwrap();
        let versions = list_versions(&machine.client, &machine.org, &secret).unwrap();
        let first = versions.iter().find(|version| version.value.as_deref() == Some("first")).unwrap();
        let rolled = printed(&allowed, &["secret", "rollback", &id, &first.id], "");
        assert_eq!(rolled, (String::new(), CHANGED_TOO.to_owned()));
        assert_eq!((value(), entry.password()), ("first".to_owned(), "first".to_owned()));

        // Without the switch, only the secret changes, also in a rollback
        let cipher = entry.get();
        assert_eq!(edit(&other, &["--value"], "only the secret"), NOT_CHANGED);
        assert_eq!(value(), "only the secret");
        assert_eq!(entry.get(), cipher);
        assert_eq!(link_state(&admin, &secret), "secretChanged");
        let versions = list_versions(&machine.client, &machine.org, &secret).unwrap();
        let rolled = printed(&other, &["secret", "rollback", &id, &versions[0].id], "");
        assert_eq!(rolled, (String::new(), NOT_CHANGED.to_owned()));
        assert_eq!(entry.get(), cipher);

        // With the switch, the next change also brings the entry up to date
        assert_eq!(edit(&allowed, &["--value"], "both again"), CHANGED_TOO);
        assert_eq!(entry.password(), "both again");
        assert_eq!(link_state(&admin, &secret), "synced");
    }
}

#[test]
// The server needs the commit a0156606 of vaultwarden-sm ("valueChanged for machines") or a later one. An older one
// ignores `valueChanged` and writes the vault entry again, so this test fails there.
#[ignore = "needs a server with valueChanged for machines, commit a0156606 of vaultwarden-sm"]
fn the_same_value_again_leaves_the_history_of_the_vault_entry() {
    let (_, admin) = sign_up("nia");
    let org = &admin.orgs[0];
    let infra = admin.create_project(org, "infra").unwrap();
    let (_, token) = machine(&admin, org, &infra, true);
    let machine = MachineSession::login(&server(), &token).unwrap();
    let entry = Entry::create(&admin, org, "first", true);
    let secret = entry.connect(&infra, "DB_PASSWORD");
    let id = secret.to_string();
    let versions = || list_versions(&machine.client, &machine.org, &secret).unwrap();
    let edit = |args: &[&str], stdin: &str| printed(&token, &[&["secret", "edit", &id], args].concat(), stdin).1;

    assert_eq!(edit(&["--value"], "second"), CHANGED_TOO);
    let (cipher, count) = (entry.get(), versions().len());
    assert_eq!(cipher["passwordHistory"].as_array().unwrap().len(), 1);

    assert_eq!(edit(&["--value"], "second"), SAME_VALUE);
    assert_eq!((entry.get(), versions().len()), (cipher.clone(), count));

    // The name changes all the same
    assert_eq!(edit(&["--name", "DB_PASS", "--value"], "second"), SAME_VALUE);
    let read = get_secret(&admin.client, org, &secret).unwrap();
    assert_eq!((read.name.as_str(), read.value.as_deref()), ("DB_PASS", Some("second")));
    assert_eq!((entry.get(), versions().len()), (cipher.clone(), count));

    // A rollback to a version with the current value sends nothing
    assert_eq!(edit(&["--value"], "third"), CHANGED_TOO);
    assert_eq!(edit(&["--value"], "second"), CHANGED_TOO);
    let current = versions().into_iter().find(|version| version.value.as_deref() == Some("second")).unwrap();
    let (cipher, count) = (entry.get(), versions().len());
    assert_eq!(cipher["passwordHistory"].as_array().unwrap().len(), 3);
    let rolled = printed(&token, &["secret", "rollback", &id, &current.id], "");
    assert_eq!(rolled, (String::new(), NOTHING_RESTORED.to_owned()));
    assert_eq!((entry.get(), versions().len()), (cipher, count));
}

#[test]
#[ignore = "needs a server"]
fn a_newer_vault_entry_is_not_overwritten() {
    let (_, admin) = sign_up("leo");
    let org = &admin.orgs[0];
    let infra = admin.create_project(org, "infra").unwrap();
    let (_, token) = machine(&admin, org, &infra, true);
    let machine = MachineSession::login(&server(), &token).unwrap();

    let entry = Entry::create(&admin, org, "first", true);
    let secret = entry.connect(&infra, "DB_PASSWORD");
    let id = secret.to_string();
    let value = || get_secret(&admin.client, org, &secret).unwrap().value.unwrap();

    // An edit which is refused because of --if-revision changes neither of them
    let seen = get_secret(&admin.client, org, &secret).unwrap().revision.unwrap();
    edit_secret(&admin.client, org, &secret, Some("DB_PASSWORD"), None, None).unwrap();
    let cipher = entry.get();
    let output = vwsm(&token, &["secret", "edit", &id, "--value", "--if-revision", &seen], "refused");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains(": 409 "));
    assert_eq!(value(), "first");
    assert_eq!(entry.get(), cipher);

    // The entry changes after the machine has read it: what the tool would send is refused by the server
    let read = machine.client.get(&format!("/api/secrets/{secret}")).unwrap();
    assert_eq!(read["vaultEntry"]["mayChange"], true);
    entry.change("from the vault");
    let cipher = entry.get();
    let body = json!({
        "value": encrypt("too late", &org.key).unwrap(),
        "vaultPassword": {
            "password": encrypt("too late", &entry.key).unwrap(),
            "lastKnownRevisionDate": read["vaultEntry"]["revisionDate"],
        },
    });
    let answer = machine.client.put(&format!("/api/secrets/{secret}"), &body).unwrap();
    assert_eq!(answer["vaultEntryChanged"], false);
    assert_eq!(entry.get(), cipher);
    assert_eq!(link_state(&admin, &secret), "bothChanged");

    // Both sides changed: the stored value with a warning, and no change of the entry
    let (out, err) = printed(&token, &["secret", "get", &id], "");
    assert_eq!((out.as_str(), err), ("too late\n", outdated_warning(&secret)));
    let (out, err) = printed(&token, &["run", "--env", "DB_PASSWORD", "--", "sh", "-c", "printf ran"], "");
    assert_eq!((out.as_str(), err), ("ran", outdated_warning(&secret)));
    let (_, err) = printed(&token, &["secret", "edit", &id, "--value"], "again");
    assert_eq!(err, NOT_CHANGED);
    assert_eq!(value(), "again");
    assert_eq!(entry.get(), cipher);

    // A person kept the vault as it is, so the next change is a question again
    let entry = Entry::create(&admin, org, "stays", true);
    let secret = entry.connect(&infra, "KEPT");
    let cipher = entry.get();
    let link = json!({
        "cipherId": cipher["id"], "field": "password", "cipherRevisionDate": cipher["revisionDate"], "keptDifferent": true,
    });
    admin.client.put(&format!("/api/secrets/{secret}"), &json!({ "link": link })).unwrap();
    let (_, err) = printed(&token, &["secret", "edit", &secret.to_string(), "--value"], "from the machine");
    assert_eq!(err, NOT_CHANGED);
    assert_eq!(entry.get(), cipher);
    assert_eq!(link_state(&admin, &secret), "secretChanged");

    // Only the vault changed, before the machine writes
    let entry = Entry::create(&admin, org, "first", true);
    let secret = entry.connect(&infra, "OTHER");
    entry.change("from the vault");
    let cipher = entry.get();
    let (_, err) = printed(&token, &["secret", "edit", &secret.to_string(), "--value"], "from the machine");
    assert_eq!(err, NOT_CHANGED);
    assert_eq!(entry.get(), cipher);
    assert_eq!(link_state(&admin, &secret), "bothChanged");
}

#[test]
#[ignore = "needs a server"]
fn every_value_but_a_custom_field_reaches_the_machine() {
    let (_, admin) = sign_up("mia");
    let org = &admin.orgs[0];
    let infra = admin.create_project(org, "infra").unwrap();
    let (_, token) = machine(&admin, org, &infra, true);
    let edit = |secret: &Uuid| printed(&token, &["secret", "edit", &secret.to_string(), "--value"], "of the machine");

    for own_key in [true, false] {
        let get = |secret: &Uuid| printed(&token, &["secret", "get", &secret.to_string()], "");
        let new = |value: &str| (format!("{value}\n"), String::new());

        let (key, wrapped) = new_entry_key(org, own_key);
        let old = [(0, "other", "x"), (1, "token", "old token")];
        let entry = Entry::add(&admin, org, key, wrapped, |entry| entry.login("old user", "old notes", &old));
        let username = entry.connect_field(&infra, "USERNAME", "old user", "username", None);
        let notes = entry.connect_field(&infra, "NOTES", "old notes", "notes", None);
        assert_eq!(get(&username), new("old user"));
        // Even with the switch, a machine only ever changes a password
        let cipher = entry.get();
        for (name, value, field, custom) in
            [("EDITED_USERNAME", "old user", "username", None), ("EDITED_CUSTOM", "old token", "custom", Some("token"))]
        {
            let secret = entry.connect_field(&infra, name, value, field, custom);
            assert_eq!(edit(&secret), (String::new(), NOT_CHANGED.to_owned()), "{field}");
            assert_eq!(entry.get(), cipher, "{field}");
        }
        entry.save(&entry.login("new user", "new\nnotes", &[(0, "other", "x"), (1, "token", "new token")]));
        for (secret, value) in [(&username, "new user"), (&notes, "new\nnotes")] {
            assert_eq!(link_state(&admin, secret), "vaultChanged");
            assert_eq!(get(secret), new(value));
        }

        let (key, wrapped) = new_entry_key(org, own_key);
        let entry = Entry::add(&admin, org, key, wrapped, |entry| entry.ssh_key("old\nprivate key\n"));
        let private_key = entry.connect_field(&infra, "SSH_KEY", "old\nprivate key\n", "privateKey", None);
        entry.save(&entry.ssh_key("new\nprivate key\n"));
        assert_eq!(link_state(&admin, &private_key), "vaultChanged");
        assert_eq!(get(&private_key), new("new\nprivate key\n"));
        let cipher = entry.get();
        assert_eq!(edit(&private_key), (String::new(), NOT_CHANGED.to_owned()));
        assert_eq!(entry.get(), cipher);
    }
}

#[test]
#[ignore = "needs a server"]
fn a_custom_field_reaches_the_machine_through_the_secret() {
    let (_, admin) = sign_up("nina");
    let org = &admin.orgs[0];
    let infra = admin.create_project(org, "infra").unwrap();
    let (_, token) = machine(&admin, org, &infra, false);

    let (key, wrapped) = new_entry_key(org, true);
    let entry = Entry::add(&admin, org, key, wrapped, |entry| entry.login("user", "", &[(1, "token", "old")]));
    let secret = entry.connect_field(&infra, "CUSTOM", "old", "custom", Some("token"));
    let get = || printed(&token, &["secret", "get", &secret.to_string()], "");

    entry.save(&entry.login("user", "", &[(1, "token", "new")]));
    assert_eq!(link_state(&admin, &secret), "vaultChanged");
    assert_eq!(get(), ("old\n".to_owned(), outdated_warning(&secret)));

    // A person has the web vault open, which copies the value
    let body = json!({ "value": encrypt("new", &org.key).unwrap(), "link": entry.link("custom", Some("token")) });
    admin.client.put(&format!("/api/secrets/{secret}"), &body).unwrap();
    assert_eq!(get(), ("new\n".to_owned(), String::new()));
}

#[test]
#[ignore = "needs a server"]
fn a_value_which_was_kept_different_does_not_reach_the_machine() {
    let (_, admin) = sign_up("olga");
    let org = &admin.orgs[0];
    let infra = admin.create_project(org, "infra").unwrap();
    let (_, token) = machine(&admin, org, &infra, false);

    let (key, wrapped) = new_entry_key(org, true);
    let entry = Entry::add(&admin, org, key, wrapped, |entry| entry.login("in the vault", "in the vault", &[]));
    for (name, field) in [("USERNAME", "username"), ("NOTES", "notes")] {
        let secret = entry.connect_field(&infra, name, "of the machine", field, None);
        let mut link = entry.link(field, None);
        link["keptDifferent"] = true.into();
        admin.client.put(&format!("/api/secrets/{secret}"), &json!({ "link": link })).unwrap();
        // Only something else changes
        let mut body = entry.login("in the vault", "in the vault", &[]);
        body["name"] = entry.seal("renamed").into();
        entry.save(&body);
        assert_eq!(link_state(&admin, &secret), "vaultChanged");
        let read = printed(&token, &["secret", "get", &secret.to_string()], "");
        assert_eq!(read, ("of the machine\n".to_owned(), outdated_warning(&secret)), "{field}");
    }
}

#[test]
#[ignore = "needs a server"]
fn a_secret_is_not_connected_to_another_organization() {
    let (email, admin) = sign_up("quinn");
    let (_, other) = sign_up("rosa");
    let (org, theirs) = (&admin.orgs[0], &other.orgs[0]);
    add_member(&other, theirs, &email, 1, || {});
    // Again, since the organization key is loaded at login
    let admin = UserSession::login(&server(), &email, PASSWORD).unwrap();
    let org = admin.org(&org.id).unwrap();
    let infra = admin.create_project(org, "infra").unwrap();
    let secret = id(&create_secret(&admin.client, org, Some(&infra), "NAME", "value").unwrap());
    let before = state(&admin, org, &secret);

    // Visible to this person, but not of the organization of the secret
    let entry = Entry::create(&other, theirs, "password", false);
    admin.client.get(&format!("/api/ciphers/{}", entry.id)).unwrap();
    let link = entry.link("password", None);
    assert_status(admin.client.put(&format!("/api/secrets/{secret}"), &json!({ "link": link })), "400");
    let sealed = encrypt("new", &org.key).unwrap();
    let body = json!({ "key": sealed, "value": sealed, "note": sealed, "projectIds": [infra], "link": link });
    assert_status(admin.client.post(&format!("/api/organizations/{}/secrets", org.id), &body), "400");
    assert_eq!(state(&admin, org, &secret), before);
    assert!(admin.client.get(&format!("/api/secrets/{secret}")).unwrap()["link"].is_null());
    assert_eq!(list_secrets(&admin.client, org, None).unwrap().secrets.len(), 1);
}

#[test]
#[ignore = "needs a server"]
fn a_personal_entry_only_counts_while_its_owner_is_an_admin() {
    let (_, owner) = sign_up("sam");
    let (email, admin) = sign_up("tina");
    let org = &owner.orgs[0];
    let infra = owner.create_project(org, "infra").unwrap();
    let (_, token) = machine(&owner, org, &infra, false);
    let machine = MachineSession::login(&server(), &token).unwrap();
    let member = add_member(&owner, org, &email, 1, || {});
    let secret = id(&create_secret(&owner.client, org, Some(&infra), "NAME", "value").unwrap());

    // The server can't read it, so any key does
    let key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
    let body = |password: &str| {
        json!({
            "type": 1,
            "name": encrypt("personal", &key).unwrap(),
            "login": {
                "password": encrypt(password, &key).unwrap(),
                "passwordRevisionDate": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            },
        })
    };
    let entry = admin.client.post("/api/ciphers", &body("first")).unwrap();
    let cipher = format!("/api/ciphers/{}", entry["id"].as_str().unwrap());
    let link = json!({ "cipherId": entry["id"], "field": "password", "cipherRevisionDate": entry["revisionDate"] });
    admin.client.put(&format!("/api/secrets/{secret}"), &json!({ "link": link })).unwrap();
    admin.client.put(&cipher, &body("second")).unwrap();

    // Whether it counts, for the owner and for the machine
    let assert_connected = |expected: bool| {
        let seen = owner.client.get(&format!("/api/secrets/{secret}")).unwrap();
        assert_eq!((!seen["link"].is_null(), &seen["outdated"]), (expected, &json!(expected)), "{seen}");
        let read = machine.client.get(&format!("/api/secrets/{secret}")).unwrap();
        assert_eq!((&read["connected"], &read["outdated"]), (&json!(expected), &json!(expected)), "{read}");
        assert!(read["link"].is_null() && read["vaultEntry"].is_null(), "{read}");
        let listed = list_secrets(&owner.client, org, None).unwrap();
        assert_eq!(listed.secrets[0].outdated, expected);
    };
    assert_connected(true);

    let users = format!("/api/organizations/{}/users", org.id);
    let set_role = |member: &str, role: u8| {
        owner.client.put(&format!("{users}/{member}"), &json!({ "type": role })).unwrap();
    };
    set_role(&member, 2);
    assert_connected(false);
    set_role(&member, 1);
    assert_connected(true);
    owner.client.put(&format!("{users}/{member}/revoke"), &json!({})).unwrap();
    assert_connected(false);
    owner.client.put(&format!("{users}/{member}/restore"), &json!({})).unwrap();
    assert_connected(true);
    admin.client.post(&format!("/api/organizations/{}/leave", org.id), &json!({})).unwrap();
    assert_connected(false);
    // Somebody who has left starts again without their connections
    add_member(&owner, org, &email, 1, || {});
    assert_connected(false);
}

#[test]
#[ignore = "needs a server"]
fn answers_to_changes_have_no_values() {
    let (_, admin) = sign_up("uma");
    let org = &admin.orgs[0];
    let infra = admin.create_project(org, "infra").unwrap();
    let (_, token) = machine(&admin, org, &infra, false);
    let machine = MachineSession::login(&server(), &token).unwrap();

    // Only a machine account gets a value or note back, and only what that request sent. bws needs that
    for (client, echoed) in [(&admin.client, false), (&machine.client, true)] {
        let assert_values = |answer: &Value, value: Option<&str>, note: Option<&str>| {
            assert!(answer["id"].is_string(), "{answer}");
            for (field, sent) in [("value", value), ("note", note)] {
                let sent = sent.filter(|_| echoed);
                assert_eq!(answer.get(field).and_then(Value::as_str), sent, "{field}: {answer}");
            }
        };
        let [value, note, new] = ["sealed", "a note", "new"].map(|text| encrypt(text, &org.key).unwrap());
        let body = json!({ "key": value, "value": value, "note": note, "projectIds": [infra] });
        let created = client.post(&format!("/api/organizations/{}/secrets", org.id), &body).unwrap();
        let path = format!("/api/secrets/{}", created["id"].as_str().unwrap());
        assert_values(&created, Some(&value), Some(&note));
        assert_values(&client.put(&path, &json!({ "value": new })).unwrap(), Some(&new), None);
        let version = client.get(&format!("{path}/versions")).unwrap()["data"][0]["id"].clone();
        let restored = client.put(&format!("{path}/versions/restore"), &json!({ "versionId": version })).unwrap();
        // Nobody sends a value with this one, so nobody gets one back
        assert_values(&restored, None, None);
    }
}

#[test]
#[ignore = "needs a server"]
fn a_machine_needs_a_new_value_and_access_to_every_secret_of_the_password() {
    let (_, admin) = sign_up("vera");
    let org = &admin.orgs[0];
    let infra = admin.create_project(org, "infra").unwrap();
    let private = admin.create_project(org, "private").unwrap();
    let (_, token) = machine(&admin, org, &infra, true);
    let machine = MachineSession::login(&server(), &token).unwrap();
    let entry = Entry::create(&admin, org, "first", true);
    let secret = entry.connect(&infra, "DB_PASSWORD");
    let path = format!("/api/secrets/{secret}");
    let cipher = entry.get();

    // The stored value once more isn't a change of the secret, so it has no version and no event
    let read = machine.client.get(&path).unwrap();
    assert_eq!(read["vaultEntry"]["mayChange"], true);
    let body = json!({
        "value": read["value"],
        "vaultPassword": {
            "password": encrypt("unseen", &entry.key).unwrap(),
            "lastKnownRevisionDate": read["vaultEntry"]["revisionDate"],
        },
    });
    assert_eq!(machine.client.put(&path, &body).unwrap()["vaultEntryChanged"], false);
    assert_eq!(entry.get(), cipher);

    // Whoever reads the other one would get the new password too
    let other = entry.connect(&private, "OTHER");
    let edit = |value: &str| printed(&token, &["secret", "edit", &secret.to_string(), "--value"], value).1;
    assert_eq!(edit("second"), NOT_CHANGED);
    assert_eq!(entry.get(), cipher);
    admin.client.put(&format!("/api/secrets/{other}"), &json!({ "link": null })).unwrap();
    assert_eq!(edit("third"), CHANGED_TOO);
    assert_eq!(entry.password(), "third");
}

#[test]
#[ignore = "needs a server"]
fn certificates_which_run_out_are_listed() {
    // Around today, so that the test still works in a few years
    let date = |days: i64| (Utc::now() + TimeDelta::days(days)).to_rfc3339_opts(SecondsFormat::Secs, true);
    let (expired_date, later_date) = (date(-100), date(1000));
    let (expired, later, far) = (&*certificate(&expired_date), &*certificate(&later_date), &*certificate(&date(4000)));
    let (_, admin) = sign_up("peggy");
    let org = &admin.orgs[0];
    let infra = admin.create_project(org, "infra").unwrap();
    let (_, token) = machine(&admin, org, &infra, false);

    create_secret(&admin.client, org, Some(&infra), "FAR", far).unwrap();
    let later = create_secret(&admin.client, org, Some(&infra), "LATER", later).unwrap();
    let changed = stdout(&vwsm(&token, &["secret", "create", &infra, "CHANGED"], expired));
    let changed = changed.trim();
    let plain = create_secret(&admin.client, org, Some(&infra), "PLAIN", "no certificate").unwrap();

    let expiring = |days: &str| stdout(&vwsm(&token, &["secret", "list", "--expiring", days], ""));
    let changed_line = format!("{changed}  {expired_date}  CHANGED\n");
    let later_line = format!("{later}  {later_date}  LATER\n");
    assert_eq!(expiring("0"), changed_line);
    assert_eq!(expiring("3650"), format!("{changed_line}{later_line}"));

    let edit = |id: &str, value: &str| stdout(&vwsm(&token, &["secret", "edit", id, "--value"], value));
    edit(&plain, expired);
    assert!(expiring("0").contains(&format!("{plain}  {expired_date}  PLAIN\n")));
    edit(&plain, "no certificate");
    edit(changed, "no certificate");
    assert_eq!(expiring("0"), "");

    // A rollback brings the date of its version back, and a new name alone keeps it
    let versions = list_versions(&admin.client, org, &id(changed)).unwrap();
    let first = versions.iter().find(|version| version.value.as_deref() == Some(expired)).unwrap();
    stdout(&vwsm(&token, &["secret", "rollback", changed, &first.id], ""));
    assert_eq!(expiring("0"), changed_line);
    stdout(&vwsm(&token, &["secret", "edit", changed, "--name", "CHANGED"], ""));
    assert_eq!(expiring("0"), changed_line);
}

#[test]
#[ignore = "needs a server"]
fn a_collection_becomes_connected_secrets() {
    let (email, admin) = sign_up("wendy");
    let org = &admin.orgs[0];
    let infra = admin.create_project(org, "infra").unwrap();
    let (_, token) = machine(&admin, org, &infra, false);
    let date = (Utc::now() + TimeDelta::days(100)).to_rfc3339_opts(SecondsFormat::Secs, true);
    let certificate = certificate(&date);

    // Everything goes into the only collection of a new organization
    let (key, wrapped) = new_entry_key(org, true);
    let login = Entry::add(&admin, org, key, wrapped, |entry| {
        let mut body = entry.login("the user", "the notes", &[]);
        body["name"] = entry.seal("Shop database").into();
        body
    });
    let (key, wrapped) = new_entry_key(org, false);
    let ssh = Entry::add(&admin, org, key, wrapped, |entry| entry.ssh_key("the\nprivate key\n"));
    let (key, wrapped) = new_entry_key(org, true);
    let note_body = |entry: &Entry, more: &[(&str, &str)]| {
        let mut body = entry.login("", "", &[]);
        body["type"] = 2.into();
        body["login"] = Value::Null;
        body["secureNote"] = json!({ "type": 0 });
        body["name"] = entry.seal("Server note\x1b\r\n").into();
        let field = |kind: u8, name: &str, value: &str| json!({ "type": kind, "name": entry.seal(name), "value": entry.seal(value) });
        let mut fields = vec![
            field(1, "API token", &certificate),
            // As old entries have it
            json!({ "Type": "0", "Name": entry.seal("url"), "Value": entry.seal("the url") }),
            field(2, "checkbox", "true"),
            field(0, "twice", "one"),
            field(1, "twice", "two"),
        ];
        fields.extend(more.iter().map(|(name, value)| field(0, name, value)));
        body["fields"] = fields.into();
        body
    };
    let note = Entry::add(&admin, org, key, wrapped, |entry| note_body(entry, &[]));
    let trashed = Entry::create(&admin, org, "in the trash", false);
    admin.client.put(&format!("/api/ciphers/{}/delete", trashed.id), &json!({})).unwrap();

    let collections = format!("/api/organizations/{}/collections", org.id);
    let body = json!({ "name": encrypt("other", &org.key).unwrap(), "users": [], "groups": [] });
    let other = admin.client.post(&collections, &body).unwrap();
    let body = json!({ "cipher": trashed.body("elsewhere"), "collectionIds": [other["id"]] });
    admin.client.post("/api/ciphers/create", &body).unwrap();
    // Its name is taken, and it isn't connected
    create_secret(&admin.client, org, Some(&infra), "SERVER_NOTE_URL", "typed").unwrap();

    let connect = |more: &[&str]| {
        let args = [&["connect-collection", org.id.as_str(), "Default", "infra"], more].concat();
        vwsm_admin(&email, &args)
    };
    let secrets = || list_secrets(&admin.client, org, None).unwrap().secrets;

    let plan = "create     SERVER_NOTE_API_TOKEN  from Server note, custom field API token\n\
         create     SERVER_NOTE_URL_2  from Server note, custom field url\n\
         leave out  Server note, custom field twice: the name of the custom field is not unique\n\
         leave out  Server note, custom field twice: the name of the custom field is not unique\n\
         create     SHOP_DATABASE_PASSWORD  from Shop database, password\n\
         create     MY_SSH_PRIVATE_KEY  from ssh, private key\n";
    assert_eq!(stdout(&connect(&["--dry-run"])), format!("{plan}Secrets to create: 4. Values left out: 2.\n"));
    // Also without a question, it only shows them
    assert_eq!(stdout(&connect(&["--dry-run", "--yes"])), stdout(&connect(&["--dry-run"])));
    let unasked = connect(&[]);
    let error = String::from_utf8(unasked.stderr).unwrap();
    assert_eq!(
        (unasked.status.success(), error.as_str()),
        (false, "Error: Nothing was created: without a terminal, use --yes\n")
    );
    assert_eq!(secrets().len(), 1);

    assert_eq!(stdout(&connect(&["--yes"])), format!("{plan}Secrets created: 4. Values left out: 2.\n"));
    let machine = MachineSession::login(&server(), &token).unwrap();
    let listed = secrets();
    assert_eq!(listed.len(), 5);
    for (name, value, entry, field, custom) in [
        ("SERVER_NOTE_API_TOKEN", certificate.as_str(), &note, "custom", Some("API token")),
        ("SERVER_NOTE_URL_2", "the url", &note, "custom", Some("url")),
        ("SHOP_DATABASE_PASSWORD", "password", &login, "password", None),
        ("MY_SSH_PRIVATE_KEY", "the\nprivate key\n", &ssh, "privateKey", None),
    ] {
        let secret = listed.iter().find(|secret| secret.name == name).expect(name);
        assert_eq!(secret.project.as_deref(), Some(infra.as_str()));
        let path = format!("/api/secrets/{}", secret.id);
        let link = &admin.client.get(&path).unwrap()["link"];
        assert_eq!(
            (&link["cipherId"], &link["field"], &link["state"]),
            (&json!(entry.id), &json!(field), &json!("synced"))
        );
        let field_name = link["fieldName"].as_str().map(|name| decrypt(name, &org.key).unwrap());
        assert_eq!(field_name.as_deref(), custom, "{name}");
        assert_eq!(machine.client.get(&path).unwrap()["connected"], true);
        let read = printed(&token, &["secret", "get", &secret.id], "");
        assert_eq!(read, (format!("{value}\n"), String::new()), "{name}");
    }
    let expiring = stdout(&vwsm(&token, &["secret", "list", "--expiring", "3650"], ""));
    assert!(expiring.ends_with(&format!("  {date}  SERVER_NOTE_API_TOKEN\n")), "{expiring}");

    // Only what is new, also by id
    let again = stdout(&connect(&["--yes"]));
    assert!(again.ends_with("Secrets created: 0. Values left out: 6.\n"), "{again}");
    assert_eq!(again.matches(": already connected\n").count(), 4, "{again}");
    let default = admin.client.get(&collections).unwrap()["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|collection| collection["id"] != other["id"])
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let args = ["connect-collection", &org.id, &default, &infra, "--values", "username", "--yes"];
    assert_eq!(
        stdout(&vwsm_admin(&email, &args)),
        "create     SHOP_DATABASE_USERNAME  from Shop database, username\nSecrets created: 1. Values left out: 0.\n"
    );
    assert_eq!(secrets().len(), 6);

    // A field name which the server finds too long: the others are still created
    note.save(&note_body(&note, &[(&"n".repeat(900), "refused value"), ("zone", "the zone")]));
    let output = connect(&["--yes"]);
    assert!(!output.status.success());
    let printed_out = String::from_utf8(output.stdout).unwrap();
    assert!(printed_out.ends_with("Secrets created: 1. Values left out: 6.\n"), "{printed_out}");
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.starts_with("Error: SERVER_NOTE_NNN") && error.contains(": 400 "), "{error}");
    assert!(error.contains("The field FieldName is not a valid encrypted string or is too long"), "{error}");
    assert!(error.ends_with("Error: Secrets not created: 1\n"), "{error}");
    assert!(!error.contains("refused value") && !printed_out.contains("the zone"), "{error}");
    assert_eq!(secrets().len(), 7);

    for (collection, project) in [("default", "infra"), ("Default", "missing")] {
        let output = vwsm_admin(&email, &["connect-collection", &org.id, collection, project, "--yes"]);
        assert!(!output.status.success() && output.stdout.is_empty());
        assert!(String::from_utf8(output.stderr).unwrap().starts_with("Error: There is no "));
    }
}

#[test]
#[ignore = "needs a server"]
fn a_collection_with_the_collections_inside_it_becomes_connected_secrets() {
    let (email, admin) = sign_up("nora");
    let org = &admin.orgs[0];
    let collections = format!("/api/organizations/{}/collections", org.id);
    let [tree, a, b, _empty, house] = ["Tree", "Tree/a", "Tree/b", "Tree/empty", "Treehouse"].map(|name| {
        let body = json!({ "name": encrypt(name, &org.key).unwrap(), "users": [], "groups": [] });
        admin.client.post(&collections, &body).unwrap()["id"].as_str().unwrap().to_owned()
    });
    let entry = |name: &str, collections: &[&String]| {
        let entry = Entry::create(&admin, org, "password", false);
        let mut body = entry.body("password");
        body["name"] = entry.seal(name).into();
        let body = json!({ "cipher": body, "collectionIds": collections });
        admin.client.post("/api/ciphers/create", &body).unwrap();
    };
    entry("root", &[&tree]);
    entry("shared", &[&a, &b]);
    entry("first", &[&a]);
    entry("second", &[&b]);
    entry("house", &[&house]);
    let top_a = admin.create_project(org, "Top/a").unwrap();

    let connect = |project: &str, more: &[&str]| {
        let args = [&["connect-collection", org.id.as_str(), "Tree", project], more].concat();
        vwsm_admin(&email, &args)
    };
    let projects = || list_projects(&admin.client, org).unwrap();
    let secrets = || list_secrets(&admin.client, org, None).unwrap().secrets;

    let plan = "Collection Tree, project Top (new)\n\
         create     ROOT_PASSWORD  from root, password\n\
         Collection Tree/a, project Top/a\n\
         create     FIRST_PASSWORD  from first, password\n\
         create     SHARED_PASSWORD  from shared, password\n\
         Collection Tree/b, project Top/b (new)\n\
         create     SECOND_PASSWORD  from second, password\n\
         leave out  shared, password: already connected\n";
    let dry_run = stdout(&connect("Top", &["--nested", "--dry-run"]));
    assert_eq!(dry_run, format!("{plan}Projects to create: 2.\nSecrets to create: 4. Values left out: 1.\n"));
    assert_eq!((projects().len(), secrets().len()), (1, 0));

    // Without --nested the project has to exist, and an id has to with it too
    let unknown = Uuid::new_v4().to_string();
    for (project, more) in [("Top", &["--yes"][..]), (unknown.as_str(), &["--nested", "--yes"])] {
        let output = connect(project, more);
        assert!(!output.status.success() && output.stdout.is_empty());
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.starts_with(&format!("Error: There is no project {project} ")), "{error}");
    }
    assert_eq!((projects().len(), secrets().len()), (1, 0));

    let created = stdout(&connect("Top", &["--nested", "--yes"]));
    assert_eq!(created, format!("{plan}Projects created: 2.\nSecrets created: 4. Values left out: 1.\n"));
    let listed = projects();
    let mut names: Vec<_> = listed.iter().map(|(_, name, _)| name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["Top", "Top/a", "Top/b"]);
    assert!(listed.iter().any(|(id, ..)| *id == top_a));
    let listed_secrets = secrets();
    assert_eq!(listed_secrets.len(), 4);
    for (name, project) in [
        ("ROOT_PASSWORD", "Top"),
        ("FIRST_PASSWORD", "Top/a"),
        ("SHARED_PASSWORD", "Top/a"),
        ("SECOND_PASSWORD", "Top/b"),
    ] {
        let secret = listed_secrets.iter().find(|secret| secret.name == name).expect(name);
        let id = listed.iter().find(|(_, other, _)| other == project).map(|(id, ..)| id);
        assert_eq!(secret.project.as_ref(), id, "{name}");
        let link = &admin.client.get(&format!("/api/secrets/{}", secret.id)).unwrap()["link"];
        assert_eq!(link["state"], "synced", "{name}");
    }

    let again = stdout(&connect("Top", &["--nested", "--yes"]));
    assert!(again.ends_with("Projects created: 0.\nSecrets created: 0. Values left out: 5.\n"), "{again}");
    assert!(!again.contains("(new)"), "{again}");
    assert_eq!((projects().len(), secrets().len()), (3, 4));

    // A project which gets created takes over the machine accounts of its parent
    let top = listed.iter().find(|(_, name, _)| name == "Top").unwrap().0.clone();
    let machine = admin.create_machine(org, "ci", &[(&top, true)]).unwrap();
    let body = json!({ "name": encrypt("Tree/c", &org.key).unwrap(), "users": [], "groups": [] });
    let c = admin.client.post(&collections, &body).unwrap()["id"].as_str().unwrap().to_owned();
    entry("third", &[&c]);
    let created = stdout(&connect("Top", &["--nested", "--yes"]));
    assert!(created.contains("\nMachine accounts with access to Top/c: ci\nProjects created: 1.\n"), "{created}");
    assert_eq!(access(&admin, org, &machine), granted(&[("Top", true), ("Top/c", true)]));

    // Parent and child in one run: the child takes over what the parent just got
    let outer = admin.create_project(org, "Outer").unwrap();
    let outer_machine = admin.create_machine(org, "outer", &[(&outer, false)]).unwrap();
    for (collection, name) in [("Deep", "fourth"), ("Deep/child", "fifth")] {
        let body = json!({ "name": encrypt(collection, &org.key).unwrap(), "users": [], "groups": [] });
        let created = admin.client.post(&collections, &body).unwrap()["id"].as_str().unwrap().to_owned();
        entry(name, &[&created]);
    }
    let args = ["connect-collection", org.id.as_str(), "Deep", "Outer/Deep", "--nested", "--yes"];
    let created = stdout(&vwsm_admin(&email, &args));
    assert!(created.contains("\nMachine accounts with access to Outer/Deep: outer\n"), "{created}");
    assert!(created.contains("\nMachine accounts with access to Outer/Deep/child: outer\n"), "{created}");
    let all = [("Outer", false), ("Outer/Deep", false), ("Outer/Deep/child", false)];
    assert_eq!(access(&admin, org, &outer_machine), granted(&all));

    // An id whose name can't be read doesn't become part of the names of new projects
    let sealed = encrypt("unreadable", &SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac)).unwrap();
    let path = format!("/api/organizations/{}/projects", org.id);
    let broken = admin.client.post(&path, &json!({ "name": sealed })).unwrap()["id"].as_str().unwrap().to_owned();
    let before = secrets().len();
    let output = connect(&broken, &["--nested", "--yes"]);
    assert!(!output.status.success() && output.stdout.is_empty());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.starts_with(&format!("Error: The name of the project {broken} can't be read")), "{error}");
    assert_eq!(secrets().len(), before);
    let count = admin.client.get(&path).unwrap()["data"].as_array().unwrap().len();
    assert_eq!(count, 8);
}

/// The projects a machine account has access to, by name, with whether it may write.
fn access(admin: &UserSession, org: &Org, machine: &str) -> Vec<(String, bool)> {
    let projects = list_projects(&admin.client, org).unwrap();
    let answer = admin.client.get(&format!("/api/service-accounts/{machine}/granted-policies")).unwrap();
    let mut access: Vec<_> = answer["grantedProjectPolicies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            let policy = &entry["accessPolicy"];
            let name = projects.iter().find(|(id, ..)| policy["grantedProjectId"] == id.as_str()).unwrap().1.clone();
            (name, policy["write"].as_bool().unwrap())
        })
        .collect();
    access.sort();
    access
}

fn granted(access: &[(&str, bool)]) -> Vec<(String, bool)> {
    access.iter().map(|&(name, write)| (name.to_owned(), write)).collect()
}

#[test]
#[ignore = "needs a server"]
fn a_project_inside_another_takes_over_its_machine_accounts() {
    let (email, admin) = sign_up("petra");
    let org = &admin.orgs[0];
    let project = |name: &str| admin.create_project(org, name).unwrap();
    let apps = project("Apps");
    project("Apps/a");
    project("Apps/a/b");
    project("Apps2");
    project("apps/x");

    // Without --nested only the project itself, with it each one inside, at any depth
    let create = |name: &str, more: &[&str]| {
        let args = [&["create-machine", org.id.as_str(), apps.as_str(), name], more].concat();
        stdout(&vwsm_admin(&email, &args))
    };
    let plain = create("plain", &[]).trim().to_owned();
    assert_eq!(access(&admin, org, &plain), granted(&[("Apps", false)]));
    let printed = create("writer", &["--nested", "--write"]);
    let lines: Vec<_> = printed.lines().collect();
    assert_eq!(lines[..3], ["Apps", "Apps/a", "Apps/a/b"]);
    assert_eq!(lines.len(), 4);
    let writer = lines[3].to_owned();
    let all = [("Apps", true), ("Apps/a", true), ("Apps/a/b", true)];
    assert_eq!(access(&admin, org, &writer), granted(&all));

    let reader = create("reader", &["--nested"]);
    let reader = reader.lines().last().unwrap();
    let read_only = [("Apps", false), ("Apps/a", false), ("Apps/a/b", false)];
    assert_eq!(access(&admin, org, reader), granted(&read_only));
    admin.delete_machine(reader).unwrap();
    // Read for one project, write for its parent
    let ids = list_projects(&admin.client, org).unwrap();
    let project_id = |name: &str| ids.iter().find(|(_, other, _)| other == name).unwrap().0.clone();
    let grants = [(apps.as_str(), true), (&project_id("Apps/a"), false)];
    let mixed = admin.create_machine(org, "zmixed", &grants).unwrap();

    // A new project takes over from its parent, with the same permission, and stdout stays the id
    let output = vwsm_admin(&email, &["create-project", &org.id, "Apps/new"]);
    let new = id(&stdout(&output));
    assert_eq!(String::from_utf8(output.stderr).unwrap(), "Machine accounts with access: plain, writer, zmixed\n");
    // The read stays read
    assert_eq!(access(&admin, org, &mixed), granted(&[("Apps", true), ("Apps/a", false), ("Apps/new", true)]));
    admin.delete_machine(&mixed).unwrap();
    assert_eq!(access(&admin, org, &plain), granted(&[("Apps", false), ("Apps/new", false)]));
    let with_new = [&all[..], &[("Apps/new", true)]].concat();
    assert_eq!(access(&admin, org, &writer), granted(&with_new));
    // The longest name wins: only who has Apps/a
    let output = vwsm_admin(&email, &["create-project", &org.id, "Apps/a/new"]);
    stdout(&output);
    assert_eq!(String::from_utf8(output.stderr).unwrap(), "Machine accounts with access: writer\n");
    for name in ["Apps3", "Other/Apps/a"] {
        let output = vwsm_admin(&email, &["create-project", &org.id, name]);
        stdout(&output);
        assert!(output.stderr.is_empty(), "{name}");
    }

    // A rename gives nothing, and names who is missing at the new parent
    let moved = project("moved");
    let rename = |project: &str, name: &str| {
        let output = vwsm_admin(&email, &["rename-project", &org.id, project, name]);
        assert_eq!(stdout(&output), "");
        String::from_utf8(output.stderr).unwrap()
    };
    let hint = "Hint: these machine accounts of the new parent have no access to the project: ";
    assert_eq!(rename(&moved, "Apps/moved"), format!("{hint}plain, writer\n"));
    assert_eq!(access(&admin, org, &writer).len(), 5);
    // The same parent, or none
    assert_eq!(rename(&moved, "Apps/other"), "");
    assert_eq!(rename(&moved, "elsewhere"), "");
    // Only who doesn't have it yet
    assert_eq!(rename(&new.to_string(), "Apps/a/moved"), "");
    // Not its own parent
    assert_eq!(rename(&apps, "Apps/self"), "");
}

/// The server takes 500 projects for a machine account, so one which has that many can't get another one.
#[test]
#[ignore = "needs a server"]
fn a_machine_account_which_cannot_get_a_new_project_is_named() {
    let (email, admin) = sign_up("quentin");
    let org = &admin.orgs[0];
    let mut projects = vec![admin.create_project(org, "Full").unwrap()];
    projects.extend((1..500).map(|number| admin.create_project(org, &format!("other{number}")).unwrap()));
    let grants: Vec<_> = projects.iter().map(|id| (id.as_str(), false)).collect();
    admin.create_machine(org, "full", &grants).unwrap();

    let output = vwsm_admin(&email, &["create-project", &org.id, "Full/new"]);
    assert!(!output.status.success());
    let printed = String::from_utf8(output.stdout).unwrap();
    assert_eq!(printed.lines().count(), 1);
    id(&printed);
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("Error: full did not get access to Full/new: "), "{error}");
    assert!(error.contains("Add it to these, which have the parent: full."), "{error}");

    let collections = format!("/api/organizations/{}/collections", org.id);
    for (collection, name) in [("Col", "first"), ("Col/child", "second")] {
        let body = json!({ "name": encrypt(collection, &org.key).unwrap(), "users": [], "groups": [] });
        let created = admin.client.post(&collections, &body).unwrap()["id"].as_str().unwrap().to_owned();
        let entry = Entry::create(&admin, org, "password", false);
        let mut body = entry.body("password");
        body["name"] = entry.seal(name).into();
        let body = json!({ "cipher": body, "collectionIds": [created] });
        admin.client.post("/api/ciphers/create", &body).unwrap();
    }
    let args = ["connect-collection", org.id.as_str(), "Col", "Full/Col", "--nested", "--yes"];
    let output = vwsm_admin(&email, &args);
    assert!(!output.status.success());
    let printed = String::from_utf8(output.stdout).unwrap();
    assert!(printed.ends_with("Projects created: 2.\nSecrets created: 2. Values left out: 0.\n"), "{printed}");
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("Error: full also needs these projects inside: Full/Col/child\n"), "{error}");
}

/// Not a real certificate: only the parts around its `notAfter`, which is all that vwsm reads.
fn certificate(not_after: &str) -> String {
    let der = |tag: u8, content: &[u8]| [&[tag, u8::try_from(content.len()).unwrap()], content].concat();
    let time: String = not_after.chars().filter(|c| c.is_ascii_digit() || *c == 'Z').collect();
    let validity = [der(0x17, b"200101000000Z"), der(0x18, time.as_bytes())].concat();
    // Serial number, signature algorithm and issuer before it
    let signed = [der(2, &[1]), der(0x30, &[]), der(0x30, &[]), der(0x30, &validity)].concat();
    let certificate = data_encoding::BASE64.encode(&der(0x30, &der(0x30, &signed)));
    format!("-----BEGIN CERTIFICATE-----\n{certificate}\n-----END CERTIFICATE-----")
}

/// A server which logs a machine in and then gives these answers, in this order, once or for several commands. Returns
/// its address and the token.
fn fake_server(commands: Vec<Vec<(&'static str, Value)>>) -> (String, String) {
    let (login, token) = fake_login();
    let answers = commands.into_iter().flat_map(|answers| [vec![("200 OK", login.clone())], answers].concat());
    (serve(answers.collect()).0, token)
}

/// The answer to a login, and the token it fits.
fn fake_login() -> (Value, String) {
    let org_key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
    let seed = Seed::random();
    let (payload, _) = seed.wrap(&org_key).unwrap();
    let token = AccessToken {
        id: Uuid::new_v4(),
        client_secret: "secret".to_owned(),
        seed,
    };
    let claims = data_encoding::BASE64URL_NOPAD.encode(json!({ "organization": "org" }).to_string().as_bytes());
    let login = json!({ "access_token": format!("x.{claims}.x"), "encrypted_payload": payload.to_string() });
    (login, token.to_string())
}

/// Gives these answers, one for each request, and sends on what was asked: the first line and the authorization. A
/// request beyond them gets a 500 and is sent on too, so that a test which counts sees it.
fn serve(answers: Vec<(&'static str, Value)>) -> (String, Receiver<(String, String)>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let (asked, requests) = mpsc::channel();
    std::thread::spawn(move || {
        let extra = std::iter::repeat_with(|| ("500 Internal Server Error", json!({ "message": "one too many" })));
        for (status, body) in answers.into_iter().chain(extra) {
            let mut stream = BufReader::new(listener.accept().unwrap().0);
            let (mut length, mut first, mut authorization) = (0, String::new(), String::new());
            loop {
                let mut line = String::new();
                stream.read_line(&mut line).unwrap();
                if line.trim().is_empty() {
                    break;
                }
                if first.is_empty() {
                    first = line.trim().to_owned();
                }
                let line = line.to_ascii_lowercase();
                if let Some(value) = line.strip_prefix("content-length: ") {
                    length = value.trim().parse().unwrap();
                }
                if let Some(value) = line.strip_prefix("authorization: ") {
                    authorization = value.trim().to_owned();
                }
            }
            stream.read_exact(&mut vec![0; length]).unwrap();
            // Nobody has to listen
            let _ = asked.send((first, authorization));
            let body = body.to_string();
            let head = format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}", body.len());
            stream.get_mut().write_all(format!("{head}\r\n\r\n{body}").as_bytes()).unwrap();
        }
    });
    (address, requests)
}

#[test]
fn a_refused_saved_session_is_replaced_once() {
    let (mut login, token) = fake_login();
    login["expires_in"] = 3600.into();
    let mut second = login.clone();
    second["access_token"] = format!("{}2", login["access_token"].as_str().unwrap()).into();
    let secret = Uuid::new_v4().to_string();
    let done = ("200 OK", json!({ "data": [{ "id": secret, "error": null }] }));
    let refused = ("401 Unauthorized", json!({ "message": "Access token was revoked" }));
    let (server, requests) = serve(vec![
        ("200 OK", login.clone()),
        done.clone(),
        // The saved session is refused, so one login and the same request again
        refused.clone(),
        ("200 OK", second.clone()),
        done.clone(),
        // The new one was saved
        done,
        // Refused again: one login, one more try, and then that is the error
        refused.clone(),
        ("200 OK", second.clone()),
        refused.clone(),
        // The session of that login was saved, so without one the 401 of a fresh login is the error
        ("200 OK", second.clone()),
        refused,
    ]);
    let home = test_home(&Uuid::new_v4().to_string());
    let delete = |state_dir: Option<&str>| {
        at_home(env!("CARGO_BIN_EXE_vwsm"), &home)
            .args(["secret", "delete", &secret])
            .env("VWSM_SERVER", &server)
            .env("VWSM_ACCESS_TOKEN", &token)
            .envs(state_dir.map(|dir| ("VWSM_STATE_DIR", dir)))
            .output()
            .unwrap()
    };
    for _ in 0..3 {
        assert_eq!(stdout(&delete(None)), "");
    }
    let error = "Error: /api/secrets/delete: 401 Access token was revoked\n";
    for state_dir in [None, Some("none")] {
        let output = delete(state_dir);
        assert!(!output.status.success());
        assert_eq!(String::from_utf8(output.stderr).unwrap(), error);
    }

    let asked: Vec<_> = requests.try_iter().collect();
    let bearer = |login: &Value| format!("bearer {}", login["access_token"].as_str().unwrap()).to_ascii_lowercase();
    let (old, new) = (bearer(&login), bearer(&second));
    let used: Vec<&str> = asked.iter().map(|(_, authorization)| authorization.as_str()).collect();
    assert_eq!(used, ["", &old, &old, "", &new, &new, &new, "", &new, "", &new]);
    assert_eq!(asked.iter().filter(|(line, _)| line.contains("/identity/")).count(), 4);
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn a_refused_login_after_a_saved_session_is_not_taken_for_an_outage() {
    let (mut login, token) = fake_login();
    login["expires_in"] = 3600.into();
    let secret = Uuid::new_v4().to_string();
    // What a machine of an organization which is off gets: the saved session is gone, and the login is refused
    let (server, requests) = serve(vec![
        ("200 OK", login),
        ("200 OK", json!({ "data": [{ "id": secret, "error": null }] })),
        ("404 Not Found", json!({ "message": "Resource not found." })),
        // The list of the projects is not there either, so a login tells
        ("404 Not Found", json!({ "message": "Resource not found." })),
        ("400 Bad Request", json!({ "message": "Invalid access token" })),
    ]);
    let home = test_home(&Uuid::new_v4().to_string());
    let delete = || {
        at_home(env!("CARGO_BIN_EXE_vwsm"), &home)
            .args(["secret", "delete", &secret])
            .env("VWSM_SERVER", &server)
            .env("VWSM_ACCESS_TOKEN", &token)
            .output()
            .unwrap()
    };
    assert_eq!(stdout(&delete()), "");
    let output = delete();
    assert!(!output.status.success());
    assert_eq!(String::from_utf8(output.stderr).unwrap(), "Error: /identity/connect/token: 400 Invalid access token\n");
    // One login, and nothing is tried again after it was refused
    let asked: Vec<_> = requests.try_iter().map(|(line, _)| line).collect();
    assert_eq!(asked.len(), 5);
    assert_eq!(asked[3], "GET /api/organizations/org/projects HTTP/1.1");
    let saved = home.join(".local/state/vwsm");
    assert_eq!(std::fs::read_dir(saved).unwrap().count(), 0, "the refused session is kept");
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn secrets_which_are_not_there_cost_no_login() {
    const MISSING: usize = 12;
    let (mut login, token) = fake_login();
    login["expires_in"] = 3600.into();
    let secret = Uuid::new_v4().to_string();
    let mut answers = vec![("200 OK", login), ("200 OK", json!({ "data": [{ "id": secret, "error": null }] }))];
    for _ in 0..MISSING {
        answers.push(("404 Not Found", json!({ "message": "Resource not found." })));
        // The list of the projects is there, so the organization is on
        answers.push(("200 OK", json!({ "data": [] })));
    }
    let (server, requests) = serve(answers);
    let home = test_home(&Uuid::new_v4().to_string());
    let delete = || {
        at_home(env!("CARGO_BIN_EXE_vwsm"), &home)
            .args(["secret", "delete", &secret])
            .env("VWSM_SERVER", &server)
            .env("VWSM_ACCESS_TOKEN", &token)
            .output()
            .unwrap()
    };
    assert_eq!(stdout(&delete()), "");
    for _ in 0..MISSING {
        let output = delete();
        assert!(!output.status.success());
        assert_eq!(String::from_utf8(output.stderr).unwrap(), "Error: /api/secrets/delete: 404 Resource not found.\n");
    }
    let asked: Vec<_> = requests.try_iter().map(|(line, _)| line).collect();
    assert_eq!(asked.iter().filter(|line| line.contains("/identity/")).count(), 1, "a missing secret costs a login");
    assert_eq!(asked.len(), 2 + 2 * MISSING, "{asked:?}");
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
#[ignore = "needs a server with the switch per organization"]
fn an_organization_which_is_off_refuses_its_machines_and_only_an_owner_switches() {
    let (owner, admin) = sign_up("olive");
    let (other, _) = sign_up("otto");
    let org = &admin.orgs[0];
    let project = admin.create_project(org, "infra").unwrap();
    let secret = id(&create_secret(&admin.client, org, Some(&project), "DB_PASSWORD", "kept").unwrap()).to_string();
    let machine = admin.create_machine(org, "ci", &[(&project, false)]).unwrap();
    let token = admin.create_token(org, &machine, "ci", None).unwrap();
    // Invited and confirmed as an Admin
    add_member(&admin, org, &other, 1, || {});

    let get = |state_dir: Option<&str>| {
        let mut command = vwsm_command();
        command.envs(state_dir.map(|dir| ("VWSM_STATE_DIR", dir)));
        run_vwsm(command, &token, &["secret", "get", &secret], "")
    };
    // Also saves a session
    assert_eq!(stdout(&get(None)), "kept\n");

    let refused = vwsm_admin(&other, &["disable", &org.id]);
    let error = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success() && error.contains("/secrets-manager: 404 "), "{error}");
    assert_eq!(stdout(&get(Some("none"))), "kept\n");

    assert_eq!(stdout(&vwsm_admin(&owner, &["disable", &org.id])), "");
    // With the saved session and without one
    for state_dir in [None, Some("none"), None] {
        let output = get(state_dir);
        assert!(!output.status.success() && output.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            "Error: /identity/connect/token: 400 Invalid access token\n"
        );
    }
    assert_token_refused(&token);
    assert_status(list_projects(&admin.client, org), "404");

    assert_eq!(stdout(&vwsm_admin(&owner, &["enable", &org.id])), "");
    assert_eq!(stdout(&get(None)), "kept\n");
}

#[test]
#[ignore = "needs a server"]
fn the_login_is_saved_for_the_next_command() {
    let (_, admin) = sign_up("sybil");
    let org = &admin.orgs[0];
    let project = admin.create_project(org, "infra").unwrap();
    let secret = create_secret(&admin.client, org, Some(&project), "DB_PASSWORD", "value").unwrap();
    let machine = admin.create_machine(org, "ci", &[(&project, false)]).unwrap();
    let token = admin.create_token(org, &machine, "ci", None).unwrap();
    let text = token.to_string();
    let mut wrong: AccessToken = text.parse().unwrap();
    wrong.client_secret = "x".repeat(30);

    let home = test_home(&Uuid::new_v4().to_string());
    let file = home.join(".local/state/vwsm").join(token.id.to_string());
    let get = |token: &AccessToken, state_dir: Option<&str>| {
        let mut command = at_home(env!("CARGO_BIN_EXE_vwsm"), &home);
        command.envs(state_dir.map(|dir| ("VWSM_STATE_DIR", dir)));
        run_vwsm(command, token, &["secret", "get", &secret], "")
    };
    let works = |token: &AccessToken| {
        let output = get(token, None);
        assert_eq!(stdout(&output), "value\n");
        assert_eq!(String::from_utf8(output.stderr).unwrap(), "");
    };
    let refused = |output: Output| {
        assert!(!output.status.success());
        let error = String::from_utf8(output.stderr).unwrap();
        assert_eq!(error, "Error: /identity/connect/token: 400 Invalid access token\n");
    };
    // The bearer token is a JWT, which always starts like this
    let assert_sealed = || {
        let saved = std::fs::read_to_string(&file).unwrap();
        let (_, key) = text.split_once(':').unwrap();
        for clear in ["eyJ", &text, &token.client_secret, key] {
            assert!(!saved.contains(clear), "{saved}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }
        saved
    };

    works(&token);
    let saved = assert_sealed();
    // Only possible without a login
    works(&wrong);
    refused(get(&wrong, Some("none")));
    assert_eq!(assert_sealed(), saved);

    std::fs::write(&file, "damaged").unwrap();
    works(&token);
    assert_sealed();
    works(&wrong);

    admin.revoke_token(&machine, &token.id.to_string()).unwrap();
    refused(get(&token, None));
    assert!(!file.exists());
    std::fs::remove_dir_all(home).unwrap();
}

#[cfg(unix)]
#[test]
fn a_token_which_is_no_text_is_not_shown() {
    use std::os::unix::ffi::OsStringExt;

    let output = vwsm_command()
        .args(["secret", "list"])
        .env("VWSM_SERVER", "http://127.0.0.1:1")
        .env("VWSM_ACCESS_TOKEN", std::ffi::OsString::from_vec(b"0.PRIVATE-PART\xff".to_vec()))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert_eq!(String::from_utf8(output.stderr).unwrap(), "Error: VWSM_ACCESS_TOKEN is not valid UTF-8\n");
}

#[test]
fn what_the_server_sends_cannot_control_the_terminal() {
    let hostile = "\x1b[2J\r\n\u{202e}FAKE";
    let (id, secret) = (Uuid::from_u128(1), Uuid::from_u128(2).to_string());
    let version = json!({ "id": hostile, "value": "2.x", "versionDate": hostile, "editorServiceAccountId": hostile });
    let cases: [(&[&str], (&str, Value)); 4] = [
        (&["secret", "versions", &secret], ("200 OK", json!({ "data": [version] }))),
        // Which can't be decrypted, so it is in a warning
        (&["secret", "list"], ("200 OK", json!({ "secrets": [{ "id": hostile, "key": "2.x" }] }))),
        (&["secret", "delete", &secret], ("200 OK", json!({ "data": [{ "id": secret, "error": hostile }] }))),
        (&["secret", "get", &id.to_string()], ("404 Not Found", json!({ "message": hostile }))),
    ];
    for (args, answer) in cases {
        let (server, token) = fake_server(vec![vec![answer]]);
        let output =
            vwsm_command().args(args).env("VWSM_SERVER", server).env("VWSM_ACCESS_TOKEN", token).output().unwrap();
        let printed = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
        assert!(printed.contains("[2JFAKE"), "{args:?}: {printed:?}");
        assert!(!printed.contains(['\x1b', '\r', '\u{202e}']), "{args:?}: {printed:?}");
        assert_eq!(printed.lines().count(), 1, "{args:?}: {printed:?}");
    }
}

/// Runs `vwsm secret create` on a real terminal, with a shell which reads after it. Writes the first argument at the
/// prompt and `typed later` once vwsm is done, and prints what the terminal showed.
#[cfg(unix)]
const AT_A_TERMINAL: &str = r#"
import os, pty, select, sys, signal
signal.alarm(30)
pid, terminal = pty.fork()
if pid == 0:
    script = '"$0" secret create "$1" NAME; echo "status $?"; IFS= read -r line; echo "shell read [$line]"'
    os.execvp("sh", ["sh", "-c", script, *sys.argv[2:4]])
shown = b""
def until(marker, paste=b""):
    global shown
    while marker not in shown:
        readable, writable, _ = select.select([terminal], [terminal] if paste else [], [])
        if writable:
            paste = paste[os.write(terminal, paste[:256]):]
        if readable:
            shown += os.read(terminal, 1024)
until(b"Value: ")
until(b"status ", os.fsencode(sys.argv[1]))
os.write(terminal, b"typed later\n")
until(b"shell read [")
until(b"]\r\n")
sys.stdout.buffer.write(shown)
"#;

#[cfg(unix)]
#[test]
fn several_lines_at_the_prompt_are_refused_and_never_reach_the_shell() {
    let project = Uuid::new_v4().to_string();
    let key: String = (0..60).map(|line| format!("PRIVATE-{line:02}-{}\r", "x".repeat(52))).collect();
    let pasted = [
        "PRIVATE-first\rPRIVATE-second\r",
        // The last line isn't finished, and the shell would get it with what is typed next
        "PRIVATE-first\rPRIVATE-second",
        // Longer than what a terminal holds at once
        &format!("-----BEGIN PRIVATE KEY-----\r{key}-----END PRIVATE KEY-----\r"),
        // Only the start of a PEM block, which can't be all of it
        "-----BEGIN PRIVATE-KEY-----\r",
        "PRIVATE-only\r",
    ];
    let created = Uuid::new_v4().to_string();
    for paste in pasted {
        let accepted = paste == "PRIVATE-only\r";
        let answers = if accepted {
            vec![("200 OK", json!({ "id": created }))]
        } else {
            Vec::new()
        };
        let (server, token) = fake_server(vec![answers]);
        let output = at_home("python3", &test_home("home"))
            .args(["-I", "-c", AT_A_TERMINAL, paste, env!("CARGO_BIN_EXE_vwsm"), &project])
            .env("VWSM_SERVER", server)
            .env("VWSM_ACCESS_TOKEN", token)
            .output()
            .unwrap();
        let shown = stdout(&output);
        assert!(shown.contains("shell read [typed later]"), "{shown:?}");
        assert!(!shown.contains("PRIVATE-"), "{shown:?}");
        if accepted {
            assert!(shown.contains(&created) && shown.contains("status 0"), "{shown:?}");
        } else {
            assert!(shown.contains("Send it through stdin") && shown.contains("status 1"), "{shown:?}");
        }
    }
}

#[test]
#[ignore = "needs a server with access for members and groups"]
fn person_access_is_given_listed_and_taken() {
    let (email, admin) = sign_up("gina");
    let (member_email, _) = sign_up("hugo");
    let org = &admin.orgs[0];
    let project = admin.create_project(org, "infra").unwrap();
    let secret = id(&create_secret(&admin.client, org, Some(&project), "DB_PASSWORD", "value").unwrap());
    let member_id = add_member(&admin, org, &member_email, 2, || {});
    let group = json!({ "name": "Ops", "accessAll": false, "collections": [], "users": [member_id] });
    admin.client.post(&format!("/api/organizations/{}/groups", org.id), &group).unwrap();
    let member = UserSession::login(&server(), &member_email, PASSWORD).unwrap();
    let member_org = member.org(&org.id).unwrap();
    assert_status(get_secret(&member.client, member_org, &secret), "404");

    let run = |command: &str, rest: &[&str]| vwsm_admin(&email, &[&[command, &org.id, &project], rest].concat());
    let listed = || stdout(&run("list-access", &[]));
    assert_eq!(listed(), "");
    // The email without case
    assert_eq!(stdout(&run("give-access", &["--member", &member_email.to_uppercase()])), "");
    assert_eq!(listed(), format!("member  {member_email}  read\n"));
    assert_eq!(get_secret(&member.client, member_org, &secret).unwrap().value.as_deref(), Some("value"));
    assert_status(edit_secret(&member.client, member_org, &secret, None, Some("x"), None), "404");

    assert_eq!(stdout(&run("give-access", &["--group", "Ops", "--write"])), "");
    assert_eq!(listed(), format!("member  {member_email}  read\ngroup  Ops  write\n"));
    edit_secret(&member.client, member_org, &secret, None, Some("newer"), None).unwrap();

    // A member can't give access, also while the member sees the project and could write in it
    let before = listed();
    let output = vwsm_admin(&member_email, &["give-access", &org.id, &project, "--member", &member_email, "--write"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(listed(), before);

    // A second time there is nothing to take, which is fine
    for _ in 0..2 {
        assert_eq!(stdout(&run("remove-access", &["--group", "Ops"])), "");
    }
    // Only the entry of the group is gone
    assert_eq!(listed(), format!("member  {member_email}  read\n"));
    assert!(get_secret(&member.client, member_org, &secret).is_ok());
    for _ in 0..2 {
        assert_eq!(stdout(&run("remove-access", &["--member", &member_email])), "");
    }
    assert_eq!(listed(), "");
    assert_status(get_secret(&member.client, member_org, &secret), "404");

    for who in [["--member", "nobody@example.com"], ["--group", "ops"]] {
        for command in ["give-access", "remove-access"] {
            let output = run(command, &who);
            assert_eq!(output.status.code(), Some(1), "{command} {who:?}");
        }
    }
    // Two groups with one name
    let again = json!({ "name": "Ops", "accessAll": false, "collections": [], "users": [] });
    admin.client.post(&format!("/api/organizations/{}/groups", org.id), &again).unwrap();
    assert_eq!(run("give-access", &["--group", "Ops"]).status.code(), Some(1));
    // Nor without any access
    let output = vwsm_admin(&member_email, &["give-access", &org.id, &project, "--member", &member_email]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(listed(), "");
}

/// The export on stdout, which is a pipe here.
#[track_caller]
fn exported(email: &str, org: &Org) -> Value {
    serde_json::from_str(&stdout(&vwsm_admin(email, &["export", &org.id]))).unwrap()
}

/// What an import has to bring over: the names of the projects, and each secret with the name of its project.
fn without_ids(file: &Value) -> (Vec<String>, Vec<[String; 4]>) {
    let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
    let list = |name: &str| file[name].as_array().unwrap();
    let mut projects: Vec<String> = list("projects").iter().map(|project| text(&project["name"])).collect();
    projects.sort();
    let mut secrets: Vec<[String; 4]> = list("secrets")
        .iter()
        .map(|secret| {
            let project = list("projects").iter().find(|project| project["id"] == secret["projectIds"][0]);
            let project = project.map(|project| text(&project["name"])).unwrap_or_default();
            [text(&secret["key"]), text(&secret["value"]), text(&secret["note"]), project]
        })
        .collect();
    secrets.sort();
    (projects, secrets)
}

/// A file in the folder of the tests, which is not there yet.
fn new_path(name: &str) -> String {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}.json", Uuid::new_v4()));
    path.to_str().unwrap().to_owned()
}

fn written(name: &str, file: &Value) -> String {
    let path = new_path(name);
    std::fs::write(&path, file.to_string()).unwrap();
    path
}

#[track_caller]
fn refusal(output: &Output) -> String {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty(), "{}", String::from_utf8_lossy(&output.stdout));
    String::from_utf8(output.stderr.clone()).unwrap()
}

#[test]
#[ignore = "needs a server"]
fn an_export_is_imported_into_another_organization() {
    let (email, admin) = sign_up("iris");
    let (other_email, other) = sign_up("ivan");
    let (org, target) = (&admin.orgs[0], &other.orgs[0]);

    let web = admin.create_project(org, "web").unwrap();
    let inside = admin.create_project(org, "web/db ü").unwrap();
    admin.create_project(org, "empty").unwrap();
    let value = "EXPORT-MARKER line one\nline two € \"quoted\"";
    create_secret(&admin.client, org, Some(&web), "MULTI", value).unwrap();
    let noted = create_secret(&admin.client, org, Some(&inside), "NOTED", "EXPORT-MARKER-2").unwrap();
    admin
        .client
        .put(&format!("/api/secrets/{noted}"), &json!({ "note": encrypt("a note", &org.key).unwrap() }))
        .unwrap();
    create_secret(&admin.client, org, None, "LOOSE", "EXPORT-MARKER-3").unwrap();
    let trashed = create_secret(&admin.client, org, Some(&web), "TRASHED", "EXPORT-MARKER-4").unwrap();
    delete_secret(&admin.client, &id(&trashed)).unwrap();

    let path = new_path("export");
    let output = vwsm_admin(&email, &["export", &org.id, "--output", &path]);
    assert_eq!(stdout(&output), "");
    assert!(output.stderr.is_empty(), "{}", String::from_utf8_lossy(&output.stderr));
    let text = std::fs::read_to_string(&path).unwrap();
    let file: Value = serde_json::from_str(&text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    // With the ids they have, and without the trash
    let ids: Vec<&str> = file["secrets"].as_array().unwrap().iter().map(|s| s["id"].as_str().unwrap()).collect();
    assert!(ids.contains(&noted.as_str()) && !ids.contains(&trashed.as_str()) && ids.len() == 3, "{ids:?}");
    assert!(file["projects"].as_array().unwrap().iter().any(|project| project["id"] == web.as_str()));
    let expected = without_ids(&file);
    assert_eq!(expected.0, ["empty", "web", "web/db ü"]);
    assert_eq!(
        expected.1,
        [
            ["LOOSE", "EXPORT-MARKER-3", "", ""],
            ["MULTI", value, "", "web"],
            ["NOTED", "EXPORT-MARKER-2", "a note", "web/db ü"],
        ]
    );

    // Never over a file, also not over the export itself
    let output = vwsm_admin(&email, &["export", &org.id, "--output", &path]);
    assert!(refusal(&output).contains("exists already, and it is not replaced"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);

    // Without a terminal there is no question, and nothing is created without --yes
    let output = vwsm_admin(&other_email, &["import", &target.id, &path]);
    let shown = refusal(&output);
    assert!(shown.contains("This creates 3 projects and 3 secrets.") && shown.contains("use --yes"), "{shown}");
    assert!(!shown.contains("EXPORT-MARKER"), "{shown}");
    assert_eq!(without_ids(&exported(&other_email, target)), (Vec::new(), Vec::new()));

    let output = vwsm_admin(&other_email, &["import", &target.id, &path, "--yes"]);
    assert_eq!(stdout(&output), "Projects created: 3. Secrets created: 3.\n");
    assert!(!String::from_utf8_lossy(&output.stderr).contains("EXPORT-MARKER"));
    let again = exported(&other_email, target);
    assert_eq!(without_ids(&again), expected);
    assert_ne!(again["secrets"][0]["id"], file["secrets"][0]["id"]);

    // Once more: the projects are reused, the secrets are new ones with the same names
    let output = vwsm_admin(&other_email, &["import", &target.id, &path, "--yes"]);
    assert_eq!(stdout(&output), "Projects created: 0. Secrets created: 3.\n");
    let shown = String::from_utf8(output.stderr).unwrap();
    assert!(shown.contains("This creates 0 projects and 3 secrets."), "{shown}");
    assert!(shown.contains("reused: 3."), "{shown}");
    assert!(shown.contains("in the same project: 3."), "{shown}");
    let (projects, secrets) = without_ids(&exported(&other_email, target));
    assert_eq!(projects, expected.0);
    let twice: Vec<_> = expected.1.iter().flat_map(|secret| [secret.clone(), secret.clone()]).collect();
    assert_eq!(secrets, twice);
}

#[test]
#[ignore = "needs a server"]
fn a_file_is_imported_from_stdin_and_a_refused_one_writes_nothing() {
    let (email, admin) = sign_up("jana");
    let org = &admin.orgs[0];
    let nothing = (Vec::new(), Vec::new());
    let project = json!({ "id": "p", "name": "web" });
    let secret = json!({ "key": "TOKEN", "value": "STDIN-MARKER", "projectIds": ["p"] });

    // The last entry is wrong, so not even the project before it is created
    let bad = json!({ "projects": [project], "secrets": [secret, { "key": "EMPTY", "value": "" }] });
    let output = vwsm_admin(&email, &["import", &org.id, &written("bad", &bad), "--yes"]);
    assert_eq!(
        refusal(&output),
        "Error: Nothing was created, the file was refused: secret 2 (EMPTY): the value is missing or empty\n"
    );
    assert_eq!(without_ids(&exported(&email, org)), nothing);

    let file = json!({ "projects": [project], "secrets": [secret] }).to_string();
    let import = |args: &[&str]| {
        let mut command = vwsm_command();
        command.args(["admin", "import", &org.id, "-"]).args(args);
        run_vwsm_with_input(command, &email, &file)
    };
    assert_eq!(refusal(&import(&[])), "Error: Nothing was created: with the file from stdin, use --yes\n");
    assert_eq!(without_ids(&exported(&email, org)), nothing);
    assert_eq!(stdout(&import(&["--yes"])), "Projects created: 1. Secrets created: 1.\n");
    let secrets = without_ids(&exported(&email, org)).1;
    assert_eq!(secrets, [["TOKEN", "STDIN-MARKER", "", "web"]]);

    // A new project inside one which is there takes over its machine accounts, like with create-project
    let web = admin.projects(org).unwrap().remove(0).0;
    let machine = admin.create_machine(org, "ci", &[(&web, false)]).unwrap();
    let inside = json!({ "projects": [{ "id": "p", "name": "web/new" }], "secrets": [] });
    let output = vwsm_admin(&email, &["import", &org.id, &written("inside", &inside), "--yes"]);
    assert_eq!(
        stdout(&output),
        "Machine accounts with access to web/new: ci\nProjects created: 1. Secrets created: 0.\n"
    );
    assert_eq!(access(&admin, org, &machine).len(), 2);
}

/// Like [`vwsm_admin`], with something on stdin.
fn run_vwsm_with_input(mut command: Command, email: &str, input: &str) -> Output {
    let mut child = command
        .env("VWSM_SERVER", server())
        .env("VWSM_EMAIL", email)
        .env("VWSM_PASSWORD", PASSWORD)
        .env_remove("VWSM_TOTP")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // It may refuse before it reads
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait_with_output().unwrap()
}

#[test]
#[ignore = "needs a server with access for members and groups"]
fn a_member_can_neither_export_nor_import() {
    let (_, admin) = sign_up("kira");
    let (member_email, _) = sign_up("kurt");
    let org = &admin.orgs[0];
    let project = admin.create_project(org, "web").unwrap();
    create_secret(&admin.client, org, Some(&project), "TOKEN", "MEMBER-MARKER").unwrap();
    add_member(&admin, org, &member_email, 2, || {});
    // With write access to a project, the server would give and take all of this
    admin.set_access(org, &project, Grantee::Member(&member_email), Some(true)).unwrap();

    let path = new_path("member");
    let file = json!({ "projects": [{ "id": "p", "name": "web" }], "secrets": [] });
    let file = written("member-import", &file);
    for args in
        [vec!["export", &org.id], vec!["export", &org.id, "--output", &path], vec!["import", &org.id, &file, "--yes"]]
    {
        let output = vwsm_admin(&member_email, &args);
        assert_eq!(refusal(&output), "Error: Only an Owner or Admin of the organization can do this\n");
    }
    assert!(!Path::new(&path).exists());
}

/// Runs the command on a real terminal, and prints what the terminal showed and the status.
#[cfg(unix)]
const ON_A_TERMINAL: &str = r#"
import os, pty, sys, signal
signal.alarm(30)
pid, terminal = pty.fork()
if pid == 0:
    os.execv(sys.argv[1], sys.argv[1:])
shown = b""
while True:
    try:
        read = os.read(terminal, 1024)
    except OSError:
        break
    if not read:
        break
    shown += read
sys.stdout.buffer.write(shown)
print("status", os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
"#;

/// Refused before the password, so no server is needed.
#[cfg(unix)]
#[test]
fn an_export_goes_neither_to_a_terminal_nor_over_a_file() {
    let org = Uuid::new_v4().to_string();
    let path = written("there", &json!("kept"));
    let cases: [(&[&str], &str); 2] =
        [(&[], "stdout is a terminal"), (&["--output", &path], "exists already, and it is not replaced")];
    for (args, expected) in cases {
        let output = at_home("python3", &test_home("home"))
            .args(["-I", "-c", ON_A_TERMINAL, env!("CARGO_BIN_EXE_vwsm"), "admin", "export", &org])
            .args(args)
            .env("VWSM_SERVER", "http://127.0.0.1:1")
            .env("VWSM_EMAIL", "admin@example.com")
            .env_remove("VWSM_PASSWORD")
            .output()
            .unwrap();
        let shown = stdout(&output);
        assert!(shown.contains(expected) && shown.contains("status 1"), "{shown:?}");
        assert!(!shown.contains("Master password"), "{shown:?}");
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "\"kept\"");
}
