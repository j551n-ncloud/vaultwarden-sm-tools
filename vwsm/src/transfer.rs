//! The file of `admin export` and `admin import`, in the format which Bitwarden documents for its Secrets Manager. The
//! values in it are in clear text, so no message shows one.

use std::collections::{HashMap, HashSet};

use anyhow::{Result, anyhow, bail};
use serde_json::Value;

use crate::{names::printable, value};

/// In bytes, like [`value::MAX_LEN`]: the server counts the characters of the encrypted text, by default 1,000 for a name
/// and 10,000 for a note.
pub const MAX_NAME_LEN: usize = 687;
pub const MAX_NOTE_LEN: usize = 7_439;

/// A file which passed all checks.
pub struct File {
    pub projects: Vec<Project>,
    pub secrets: Vec<Secret>,
}

pub struct Project {
    pub name: String,
}

pub struct Secret {
    pub name: String,
    pub value: String,
    pub note: String,
    /// The position in [`File::projects`]
    pub project: Option<usize>,
}

/// The whole file, before anything is written. The error names the entry by its position and name.
pub fn check(file: &[u8]) -> Result<File> {
    let text = std::str::from_utf8(file).map_err(|_| anyhow!("The file is not UTF-8 text"))?;
    // Not the error itself, only where it is
    let json: Value = serde_json::from_str(text)
        .map_err(|error| anyhow!("The file is not JSON (line {}, column {})", error.line(), error.column()))?;
    let list = |name: &str| json[name].as_array().ok_or_else(|| anyhow!("`{name}` is missing or not a list"));
    let (projects, secrets) = (list("projects")?, list("secrets")?);

    // By the id, the position of the project
    let mut ids = HashMap::new();
    let mut checked = File {
        projects: Vec::new(),
        secrets: Vec::new(),
    };
    for (at, project) in projects.iter().enumerate() {
        let name = project["name"].as_str().filter(|name| !name.is_empty());
        let entry = described("project", at, name);
        let Some(id) = project["id"].as_str().filter(|id| !id.is_empty()) else {
            bail!("{entry}: the id is missing")
        };
        let Some(name) = name else {
            bail!("{entry}: the name is missing or empty")
        };
        check_len(&entry, "name", name, MAX_NAME_LEN)?;
        if ids.insert(id, at).is_some() {
            bail!("{entry}: a project before it has the same id")
        }
        checked.projects.push(Project {
            name: name.to_owned(),
        });
    }

    let mut secret_ids = HashSet::new();
    for (at, secret) in secrets.iter().enumerate() {
        let name = secret["key"].as_str().filter(|name| !name.is_empty());
        let entry = described("secret", at, name);
        let Some(name) = name else {
            bail!("{entry}: the key is missing or empty")
        };
        check_len(&entry, "key", name, MAX_NAME_LEN)?;
        let Some(value) = secret["value"].as_str().filter(|value| !value.is_empty()) else {
            bail!("{entry}: the value is missing or empty")
        };
        check_len(&entry, "value", value, value::MAX_LEN)?;
        let note = match &secret["note"] {
            Value::Null => "",
            Value::String(note) => note,
            _ => bail!("{entry}: the note is not text"),
        };
        check_len(&entry, "note", note, MAX_NOTE_LEN)?;
        match &secret["id"] {
            Value::Null => {}
            Value::String(id) if secret_ids.insert(id.as_str()) => {}
            Value::String(_) => bail!("{entry}: a secret before it has the same id"),
            _ => bail!("{entry}: the id is not text"),
        }
        let project = match &secret["projectIds"] {
            Value::Null => None,
            Value::Array(projects) => match projects.as_slice() {
                [] => None,
                [id] => Some(
                    id.as_str()
                        .and_then(|id| ids.get(id).copied())
                        .ok_or_else(|| anyhow!("{entry}: projectIds names no project of the file"))?,
                ),
                _ => bail!("{entry}: projectIds has more than one project"),
            },
            _ => bail!("{entry}: projectIds is not a list"),
        };
        checked.secrets.push(Secret {
            name: name.to_owned(),
            value: value.to_owned(),
            note: note.to_owned(),
            project,
        });
    }
    Ok(checked)
}

/// Like `secret 2 (DB_PASSWORD)`, counted from 1. A long name is cut.
pub fn described(what: &str, at: usize, name: Option<&str>) -> String {
    const SHOWN: usize = 60;
    let Some(name) = name else {
        return format!("{what} {}", at + 1);
    };
    let mut shown: String = name.chars().take(SHOWN).collect();
    if shown.len() < name.len() {
        shown.push_str("...");
    }
    format!("{what} {} ({})", at + 1, printable(&shown))
}

fn check_len(entry: &str, field: &str, text: &str, max: usize) -> Result<()> {
    if text.len() > max {
        bail!("{entry}: the {field} is too long, at most {max} bytes are allowed")
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use bitwarden_crypto::{SymmetricCryptoKey, SymmetricKeyAlgorithm};
    use serde_json::json;

    use super::*;
    use crate::api::encrypt;

    const VALUE: &str = "NEVER-SHOWN";

    fn refused(file: Value) -> String {
        let error = check(file.to_string().as_bytes()).err().expect("This should have been refused").to_string();
        assert!(!error.contains(VALUE), "{error}");
        error
    }

    /// One project and two secrets, and the second secret changed.
    fn with(field: &str, value: Value) -> Value {
        let mut second = json!({ "key": "SECOND", "value": VALUE, "note": VALUE, "id": "s2", "projectIds": ["p1"] });
        second[field] = value;
        json!({
            "projects": [{ "id": "p1", "name": "web" }],
            "secrets": [{ "key": "FIRST", "value": VALUE, "id": "s1" }, second],
        })
    }

    #[test]
    fn a_good_file_is_read() {
        let file = check(with("note", json!("a note")).to_string().as_bytes()).unwrap();
        assert_eq!(file.projects.len(), 1);
        assert_eq!(file.projects[0].name, "web");
        let read: Vec<_> = file.secrets.iter().map(|s| (&*s.name, &*s.value, &*s.note, s.project)).collect();
        assert_eq!(read, [("FIRST", VALUE, "", None), ("SECOND", VALUE, "a note", Some(0))]);
        // Nothing at all is fine too
        let empty = check(br#"{"projects":[],"secrets":[]}"#).unwrap();
        assert!(empty.projects.is_empty() && empty.secrets.is_empty());
        for (field, value) in [("note", Value::Null), ("projectIds", json!([])), ("id", Value::Null)] {
            assert!(check(with(field, value).to_string().as_bytes()).is_ok(), "{field}");
        }
    }

    /// The sample of the format, as the contract has it from the help pages.
    #[test]
    fn the_documented_format_is_read() {
        let sample = br#"{
          "projects": [{ "id": "00000000-0000-0000-0000-000000000001", "name": "web" }],
          "secrets": [{ "key": "DB_PASSWORD", "value": "...", "note": "", "id": "00000000-0000-0000-0000-000000000002",
                        "projectIds": ["00000000-0000-0000-0000-000000000001"] }]
        }"#;
        let file = check(sample).unwrap();
        assert_eq!((file.projects.len(), file.secrets.len(), file.secrets[0].project), (1, 1, Some(0)));
    }

    #[test]
    fn what_is_no_such_file_is_refused() {
        let error = check(b"{\"value\": NEVER-SHOWN").err().unwrap().to_string();
        assert_eq!(error, "The file is not JSON (line 1, column 11)");
        assert_eq!(check(b"\xff").err().unwrap().to_string(), "The file is not UTF-8 text");
        for file in [json!({ "secrets": [] }), json!({ "projects": {}, "secrets": [] }), json!(VALUE)] {
            assert_eq!(refused(file), "`projects` is missing or not a list");
        }
        assert_eq!(refused(json!({ "projects": [] })), "`secrets` is missing or not a list");
    }

    #[test]
    fn a_bad_project_is_refused() {
        let file = |second: Value| json!({ "projects": [{ "id": "p1", "name": "web" }, second], "secrets": [] });
        for (second, error) in [
            (json!({ "name": "db" }), "project 2 (db): the id is missing"),
            (json!({ "id": "p2" }), "project 2: the name is missing or empty"),
            (json!({ "id": "p2", "name": "" }), "project 2: the name is missing or empty"),
            (json!({ "id": "p1", "name": "db" }), "project 2 (db): a project before it has the same id"),
            (json!(VALUE), "project 2: the id is missing"),
        ] {
            assert_eq!(refused(file(second)), error);
        }
    }

    #[test]
    fn a_bad_secret_is_refused() {
        for (field, value, error) in [
            ("key", json!(""), "secret 2: the key is missing or empty"),
            ("key", Value::Null, "secret 2: the key is missing or empty"),
            ("value", json!(""), "secret 2 (SECOND): the value is missing or empty"),
            ("value", json!(5), "secret 2 (SECOND): the value is missing or empty"),
            ("note", json!([VALUE]), "secret 2 (SECOND): the note is not text"),
            ("id", json!("s1"), "secret 2 (SECOND): a secret before it has the same id"),
            ("id", json!(2), "secret 2 (SECOND): the id is not text"),
            ("projectIds", json!(["p1", "p1"]), "secret 2 (SECOND): projectIds has more than one project"),
            ("projectIds", json!(["other"]), "secret 2 (SECOND): projectIds names no project of the file"),
            ("projectIds", json!("p1"), "secret 2 (SECOND): projectIds is not a list"),
        ] {
            assert_eq!(refused(with(field, value)), error);
        }
    }

    #[test]
    fn what_is_too_long_is_refused() {
        for (field, max, entry) in [
            ("key", MAX_NAME_LEN, format!("secret 2 ({}...)", "x".repeat(60))),
            ("value", value::MAX_LEN, "secret 2 (SECOND)".to_owned()),
            ("note", MAX_NOTE_LEN, "secret 2 (SECOND)".to_owned()),
        ] {
            assert!(check(with(field, json!("x".repeat(max))).to_string().as_bytes()).is_ok(), "{field}");
            let error = refused(with(field, json!("x".repeat(max + 1))));
            assert_eq!(error, format!("{entry}: the {field} is too long, at most {max} bytes are allowed"));
        }
        let project = json!({ "projects": [{ "id": "p", "name": "x".repeat(MAX_NAME_LEN + 1) }], "secrets": [] });
        assert!(refused(project).ends_with("the name is too long, at most 687 bytes are allowed"));
    }

    /// The longest which passes here is the longest which the server takes with its default settings.
    #[test]
    fn the_limits_are_those_of_the_server() {
        let key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
        for (max, server) in [(MAX_NAME_LEN, 1_000), (MAX_NOTE_LEN, 10_000), (value::MAX_LEN, 35_000)] {
            assert!(encrypt(&"x".repeat(max), &key).unwrap().len() <= server);
            assert!(encrypt(&"x".repeat(max + 1), &key).unwrap().len() > server);
        }
    }
}
