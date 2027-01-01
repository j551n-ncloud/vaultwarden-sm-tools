//! The binary itself, without a server: what it says about wrong arguments, and that it never hangs.

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use bitwarden_crypto::{SymmetricCryptoKey, SymmetricKeyAlgorithm};
use serde_json::json;
use vwsm::{api::encrypt, token::AccessToken};

const TOKEN: &str = "0.ec2c1d46-6a4b-4751-a310-af9601317f2d.C2IgxjjLF7qSshsbwe8JGcbM075YXw:X8vbvA0bduihIDe/qrzIQQ==";
const ID: &str = "ec2c1d46-6a4b-4751-a310-af9601317f2d";

fn vwsm() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vwsm"));
    command.env_clear().env("VWSM_STATE_DIR", "none").env("VWSM_ACCESS_TOKEN", TOKEN);
    command
}

fn text(output: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr))
}

/// A wait which fails the test instead of hanging it.
fn finish(mut child: Child) -> Output {
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > Duration::from_secs(30) {
            child.kill().unwrap();
            panic!("vwsm hangs");
        }
        thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

fn start(command: &mut Command) -> Output {
    finish(command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap())
}

#[test]
fn no_wrong_argument_is_repeated() {
    let secret = "hunter2-Zq9";
    let joined = format!("--value={secret}");
    let flag = format!("--json={secret}");
    let unknown = format!("--{secret}");
    let cases: &[&[&str]] = &[
        &[secret],
        &["secret", secret],
        &["help", secret],
        &["secret", "get", secret],
        &["secret", "get", TOKEN],
        &["secret", "get", ID, &flag],
        &["secret", "edit", ID, "--value", secret],
        &["secret", "edit", ID, &joined],
        &["secret", "edit", secret, "--value"],
        &["secret", "edit", ID, "--if-revision", secret],
        &["secret", "create", ID, "name", secret],
        &["secret", "create", secret, "name"],
        &["secret", "list", "--expiring", secret],
        &["secret", "list", "--expiring", "99999"],
        &["secret", "list", &unknown],
        &["secret", "versions", secret],
        &["secret", "rollback", ID, secret],
        &["secret", "delete", secret],
        &["projects", secret],
        &["run", "--env", "A", secret],
        &["run", "--all", "--project", secret, "--", "true"],
        &["admin", "--email", "a@b", secret],
        &["admin", "--email", "a@b", "orgs", secret],
        &["admin", "--email", "a@b", "enable", secret],
        &["admin", "--email", "a@b", "events", ID, "--days", secret],
        &["admin", "--email", "a@b", "connect-collection", ID, "c", "p", "--values", secret],
        &["admin", "--email", "a@b", "create-secret", ID, ID, "name", secret],
        &["--password", secret, "projects"],
        &["--token", secret, "projects"],
    ];
    for case in cases {
        let output = start(vwsm().args(["--server", "http://127.0.0.1:1"]).args(*case));
        let text = text(&output);
        assert_eq!(output.status.code(), Some(2), "{case:?}: {text}");
        assert!(!text.contains(secret) && !text.contains("99999") && !text.contains("C2Igx"), "{case:?}: {text}");
        assert!(text.contains("--help"), "{case:?}: {text}");
    }
}

#[test]
fn a_wrong_argument_is_still_explained() {
    let output = start(vwsm().args(["--server", "x", "secret", "get", "nope"]));
    assert!(text(&output).contains("Invalid value for <ID>"), "{}", text(&output));
    let output = start(vwsm().args(["--server", "x", "secret", "create"]));
    assert!(text(&output).contains("<PROJECT>") && text(&output).contains("Usage:"), "{}", text(&output));
    let output = start(vwsm().args(["--server", "x", "run", "--env", "A", "--all", "--", "true"]));
    assert!(text(&output).contains("cannot be used with"), "{}", text(&output));
    let output = start(vwsm().args(["--help"]));
    assert!(output.status.success() && text(&output).contains("Usage:"), "{}", text(&output));
}

#[test]
fn help_shows_no_value_from_the_environment() {
    let output = start(vwsm().env("VWSM_SERVER", "hunter2").env("VWSM_EMAIL", "hunter3").args(["admin", "--help"]));
    assert!(output.status.success() && !text(&output).contains("hunter"), "{}", text(&output));
}

/// Accepts connections and never answers them.
fn silent_server() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, format!("127.0.0.1:{port}"))
}

#[test]
fn a_server_which_never_answers_does_not_hang_it() {
    let (_listener, address) = silent_server();
    for scheme in ["http", "https"] {
        let server = format!("{scheme}://{address}");
        let output = start(vwsm().env("VWSM_REQUEST_TIMEOUT", "1").args(["--server", &server, "secret", "list"]));
        let text = text(&output);
        assert_eq!(output.status.code(), Some(1), "{text}");
        assert!(text.starts_with("Error: timeout"), "{text}");
    }
}

/// Nothing must be sent if a setting can't be used.
fn refused_before_any_request(variable: &str, value: &str) -> String {
    let (listener, address) = silent_server();
    listener.set_nonblocking(true).unwrap();
    let server = format!("http://{address}");
    let output = start(vwsm().env(variable, value).args(["--server", &server, "secret", "list"]));
    assert_eq!(output.status.code(), Some(1), "{}", text(&output));
    assert!(listener.accept().is_err(), "{variable}={value}: a request was made");
    text(&output)
}

#[test]
fn a_timeout_which_is_no_number_of_seconds_is_refused() {
    for value in ["0", "-1", "3601", "10s", "1.5"] {
        let error = refused_before_any_request("VWSM_REQUEST_TIMEOUT", value);
        assert!(error.contains("VWSM_REQUEST_TIMEOUT"), "{error}");
    }
}

fn folder(name: &str) -> PathBuf {
    let folder = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    folder
}

#[test]
fn an_unusable_ca_file_is_refused() {
    let folder = folder("bad-ca");
    let path = |name: &str, content: &str| {
        let path = folder.join(name);
        std::fs::write(&path, content).unwrap();
        path.to_str().unwrap().to_owned()
    };
    let begin = "-----BEGIN CERTIFICATE-----\n";
    let end = "-----END CERTIFICATE-----\n";
    for file in [
        folder.join("missing").to_str().unwrap().to_owned(),
        folder.to_str().unwrap().to_owned(),
        path("empty", ""),
        path("text", "not a certificate"),
        path("base64", &format!("{begin}!!!!\n{end}")),
        path("der", &format!("{begin}aHVudGVyMg==\n{end}")),
        path("open", &format!("{begin}aHVudGVyMg==\n")),
    ] {
        let error = refused_before_any_request("VWSM_CA_FILE", &file);
        assert!(error.contains("VWSM_CA_FILE"), "{file}: {error}");
    }
}

fn openssl(folder: &Path, arguments: &str) {
    let output = Command::new("openssl").current_dir(folder).args(arguments.split(' ')).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
}

/// A certificate authority of its own, and a certificate of it for 127.0.0.1.
fn certificate_authority(folder: &Path, name: &str) {
    let ca = "[req]\ndistinguished_name=dn\nx509_extensions=v3\n[dn]\n[v3]\n\
              basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n";
    std::fs::write(folder.join("ca.cnf"), ca).unwrap();
    let leaf = "basicConstraints=CA:FALSE\nsubjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n";
    std::fs::write(folder.join("leaf.cnf"), leaf).unwrap();
    openssl(
        folder,
        &format!(
            "req -x509 -newkey rsa:2048 -nodes -days 2 -config ca.cnf -subj /CN={name} -keyout {name}.key -out {name}.pem"
        ),
    );
    openssl(
        folder,
        &format!("req -new -newkey rsa:2048 -nodes -subj /CN=leaf -keyout {name}-leaf.key -out {name}.csr"),
    );
    openssl(
        folder,
        &format!(
            "x509 -req -in {name}.csr -CA {name}.pem -CAkey {name}.key -set_serial 2 -days 2 -extfile leaf.cnf \
         -out {name}-leaf.pem"
        ),
    );
}

/// An https server which answers 404 to everything, and its port. It ends with its stdin.
const HTTPS: &str = r"
import http.server, ssl, sys, threading, os
class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers['Content-Length'] or 0))
        self.send_error(404)
    def log_message(self, *args):
        pass
server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(sys.argv[1], sys.argv[2])
server.socket = context.wrap_socket(server.socket, server_side=True)
server.handle_error = lambda *args: None
print(server.server_address[1], flush=True)
threading.Thread(target=server.serve_forever, daemon=True).start()
sys.stdin.read()
";

#[test]
fn a_ca_of_ones_own_is_trusted_only_when_named() {
    let folder = folder("ca");
    certificate_authority(&folder, "own");
    certificate_authority(&folder, "other");
    let mut server = Command::new("python3")
        .args(["-I", "-c", HTTPS, "own-leaf.pem", "own-leaf.key"])
        .current_dir(&folder)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut port = String::new();
    BufReader::new(server.stdout.take().unwrap()).read_line(&mut port).unwrap();
    let url = format!("https://127.0.0.1:{}", port.trim());
    let list = |ca: Option<&str>| {
        let mut command = vwsm();
        if let Some(ca) = ca {
            command.env("VWSM_CA_FILE", folder.join(ca));
        }
        text(&start(command.args(["--server", &url, "secret", "list"])))
    };
    let own = list(Some("own.pem"));
    assert!(own.contains("/identity/connect/token: 404"), "{own}");
    for ca in [None, Some("other.pem")] {
        let error = list(ca);
        assert!(error.contains("UnknownIssuer") || error.contains("invalid peer certificate"), "{ca:?}: {error}");
    }
    // A file with more than one certificate
    let both = [std::fs::read(folder.join("other.pem")).unwrap(), std::fs::read(folder.join("own.pem")).unwrap()];
    std::fs::File::create(folder.join("both.pem")).unwrap().write_all(&both.concat()).unwrap();
    let both = list(Some("both.pem"));
    assert!(both.contains("404"), "{both}");
    drop(server.stdin.take());
    server.wait().unwrap();
}

#[cfg(unix)]
#[test]
fn a_certificate_file_which_is_a_pipe_does_not_hang_it() {
    let folder = folder("pipe");
    assert!(Command::new("mkfifo").arg(folder.join("pipe")).status().unwrap().success());
    let error = refused_before_any_request("VWSM_CA_FILE", folder.join("pipe").to_str().unwrap());
    assert!(error.contains("VWSM_CA_FILE"), "{error}");
}

/// A server with one secret named `API_KEY`, as far as the tests need one. It sends the request lines to the receiver.
fn fake_server() -> (String, mpsc::Receiver<String>) {
    let org_key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
    let token: AccessToken = TOKEN.parse().unwrap();
    // The payload is wrapped with the seed of the token
    let (payload, _) = token.seed.wrap(&org_key).unwrap();
    let claims = data_encoding::BASE64URL_NOPAD.encode(json!({ "organization": ID }).to_string().as_bytes());
    let login = json!({ "access_token": format!("a.{claims}.c"), "encrypted_payload": payload.to_string() });
    let name = encrypt("API_KEY", &org_key).unwrap();
    let value = encrypt("the-value", &org_key).unwrap();
    let list = json!({ "secrets": [{ "id": ID, "key": name }], "projects": [] });
    let secret = json!({ "id": ID, "key": name, "value": value });

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let (mut request, mut header, mut length) = (String::new(), String::new(), 0);
            reader.read_line(&mut request).unwrap();
            while reader.read_line(&mut header).unwrap() > 2 {
                if let Some(value) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
                header.clear();
            }
            reader.read_exact(&mut vec![0; length]).unwrap();
            let body = if request.contains("/identity/connect/token") {
                &login
            } else if request.contains(&format!("/api/organizations/{ID}/secrets ")) {
                &list
            } else {
                &secret
            };
            sender.send(request.trim().to_owned()).unwrap();
            let body = body.to_string();
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            stream.write_all(format!("{head}{body}").as_bytes()).unwrap();
        }
    });
    (url, receiver)
}

#[test]
fn an_empty_value_does_not_replace_one_unless_asked_for() {
    let (url, requests) = fake_server();
    let edit = |more: &[&str]| {
        let output = start(vwsm().args(["--server", &url, "secret", "edit", ID, "--value"]).args(more));
        (output.status.code(), text(&output), requests.try_iter().collect::<Vec<_>>())
    };
    let (code, error, sent) = edit(&[]);
    assert_eq!(code, Some(1), "{error}");
    assert!(error.contains("The new value is empty"), "{error}");
    assert!(sent.iter().all(|request| request.contains("/identity/connect/token")), "{sent:?}");
    let (_, output, sent) = edit(&["--allow-empty"]);
    assert!(sent.iter().any(|request| request.starts_with("PUT ")), "{output} {sent:?}");
}

#[cfg(unix)]
#[test]
fn run_puts_the_command_in_the_place_of_vwsm() {
    let (url, _requests) = fake_server();
    let command = "printf '%s %s %s' $$ \"$API_KEY\" \"${VWSM_ACCESS_TOKEN-unset}\"; exit 7";
    let child = vwsm()
        .args(["--server", &url, "run", "--env", "API_KEY", "--", "/bin/sh", "-c", command])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let output = finish(child);
    assert_eq!(output.status.code(), Some(7), "{}", text(&output));
    assert_eq!(text(&output), format!("{pid} the-value unset"));
}
