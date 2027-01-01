//! Which values of the vault entries in a collection become connected secrets. Whoever can write an entry chooses what
//! is in it, so nothing there is trusted.

use std::collections::{HashMap, HashSet};

use anyhow::{Result, anyhow, bail};
use bitwarden_crypto::SymmetricCryptoKey;
use serde_json::{Value, json};

use crate::{
    api::{Org, decrypt, encrypt, entry_key},
    names, value,
};

const LOGIN: u64 = 1;
const SSH_KEY: u64 = 5;
/// Types of custom fields. The others have no text of their own
const TEXT: u64 = 0;
const HIDDEN: u64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Field {
    Password,
    Username,
    Notes,
    PrivateKey,
    Custom,
}

/// One value of an entry.
pub struct Item {
    /// Entry and field, for the person who reads the plan
    pub source: String,
    /// The secret it becomes, or why it is left out
    pub outcome: Result<NewSecret, &'static str>,
}

pub struct NewSecret {
    pub name: String,
    pub value: String,
    /// As the server takes it
    pub link: Value,
}

/// The id of the one with this exact name, or `None` if there is none.
pub fn named(what: &str, name: &str, all: &[(String, Option<String>)]) -> Result<Option<String>> {
    let mut named = all.iter().filter(|(_, other)| other.as_deref() == Some(name));
    match (named.next(), named.next()) {
        (Some((id, _)), None) => Ok(Some(id.clone())),
        (Some(_), Some(_)) => bail!("More than one {what} has the name {name}, use the id"),
        (None, _) => Ok(None),
    }
}

/// The id of what was given as its id or exact name.
pub fn find(what: &str, given: &str, all: &[(String, Option<String>)]) -> Result<String> {
    if let Some((id, _)) = all.iter().find(|(id, _)| id == given) {
        return Ok(id.clone());
    }
    named(what, given, all)?.ok_or_else(|| anyhow!("There is no {what} {given} which you can see in this organization"))
}

/// The collections inside the one with this name: the id and the rest of the name after the `/`, ordered by name. One
/// whose name can't be decrypted is inside nothing.
pub fn inside<'a>(name: &str, all: &'a [(String, Option<String>)]) -> Vec<(&'a str, &'a str)> {
    let mut inside: Vec<_> = all
        .iter()
        .filter_map(|(id, other)| Some((id.as_str(), other.as_deref()?.strip_prefix(name)?.strip_prefix('/')?)))
        .collect();
    inside.sort_by_key(|&(id, rest)| (rest, id));
    inside
}

/// Whether the project with the name `name` is inside the one with the name `parent`. Like for collections, the name
/// goes on with a `/`, but here something has to follow it, and a `/` at the ends doesn't count, as in the project tree
/// of the web vault.
pub fn project_inside(name: &str, parent: &str) -> bool {
    let rest = name.trim_matches('/').strip_prefix(parent.trim_matches('/')).and_then(|rest| rest.strip_prefix('/'));
    rest.is_some_and(|rest| !rest.is_empty())
}

/// The projects inside the one with this name, at any depth: id and name, ordered by name.
pub fn projects_inside<'a>(parent: &str, all: &'a [(String, Option<String>)]) -> Vec<(&'a str, &'a str)> {
    let mut inside: Vec<_> = all
        .iter()
        .filter_map(|(id, name)| Some((id.as_str(), name.as_deref()?)))
        .filter(|(_, name)| project_inside(name, parent))
        .collect();
    inside.sort_by_key(|&(id, name)| (name, id));
    inside
}

/// The parent of a project with this name: the one with the longest name which it is inside. None if several projects
/// have that name, and then not one with a shorter name either: giving too little is the safe side.
pub fn parent<'a>(name: &str, all: &'a [(String, Option<String>)]) -> Option<&'a str> {
    let around: Vec<_> = all
        .iter()
        .filter_map(|(id, other)| Some((id.as_str(), other.as_deref()?)))
        .filter(|(_, other)| project_inside(name, other))
        .map(|(id, other)| (id, other.trim_matches('/').len()))
        .collect();
    let longest = around.iter().map(|&(_, len)| len).max();
    let mut longest = around.into_iter().filter(|&(_, len)| Some(len) == longest);
    match (longest.next(), longest.next()) {
        (Some((id, _)), None) => Some(id),
        _ => None,
    }
}

/// What is connected already, and which names are taken.
struct Existing {
    /// Entry, field and the name of a custom field
    connected: HashSet<(String, String, Option<String>)>,
    names: HashSet<String>,
}

impl Existing {
    fn new(secrets: &[Value], key: &SymmetricCryptoKey) -> Self {
        let open = |value: &Value| value.as_str().and_then(|value| decrypt(value, key).ok());
        let connected = secrets
            .iter()
            .filter_map(|secret| {
                let link = &secret["link"];
                let id = link["cipherId"].as_str()?.to_owned();
                Some((id, link["field"].as_str()?.to_owned(), open(&link["fieldName"])))
            })
            .collect();
        Self {
            connected,
            names: secrets.iter().filter_map(|secret| open(&secret["key"])).collect(),
        }
    }
}

/// The values of the entries in each of the collections, without those in the trash. `secrets` are all of the
/// organization. One collection after the other, so that a value is connected once and a name is given once in all.
pub fn plan(ciphers: &[Value], secrets: &[Value], org: &Org, collections: &[&str], fields: &[Field]) -> Vec<Vec<Item>> {
    let mut existing = Existing::new(secrets, &org.key);
    collections.iter().map(|collection| plan_one(ciphers, &mut existing, org, collection, fields)).collect()
}

fn plan_one(ciphers: &[Value], existing: &mut Existing, org: &Org, collection: &str, fields: &[Field]) -> Vec<Item> {
    let mut entries: Vec<_> = ciphers
        .iter()
        .filter(|cipher| {
            cipher["organizationId"] == org.id.as_str()
                && cipher["deletedDate"].is_null()
                && cipher["collectionIds"].as_array().is_some_and(|ids| ids.iter().any(|id| id == collection))
        })
        .map(|cipher| {
            let key = entry_key(cipher, &org.key);
            let name = key.as_ref().and_then(|key| decrypt(cipher["name"].as_str()?, key).ok());
            (name, cipher["id"].as_str().unwrap_or_default(), key, cipher)
        })
        .collect();
    // The server has no fixed order, and the numbers at the end of names depend on it
    entries.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));

    let mut items = Vec::new();
    for (name, id, key, cipher) in entries {
        let entry = match (&name, key) {
            (Some(name), Some(key)) if !id.is_empty() => Ok((name, key)),
            _ => Err("it can't be decrypted"),
        };
        let entry = entry.and_then(|entry| match cipher["revisionDate"].as_str() {
            _ if cipher["viewPassword"] == false => Err("you may not see its passwords"),
            Some(revision) => Ok((entry, revision)),
            None => Err("it has no revision date"),
        });
        match entry {
            Ok(((name, key), revision)) => {
                let entry = Entry {
                    id,
                    name,
                    key,
                    revision,
                    cipher,
                };
                entry.plan(org, fields, existing, &mut items);
            }
            Err(reason) => {
                let source = name.unwrap_or_else(|| format!("the entry {id}"));
                items.push(Item {
                    source,
                    outcome: Err(reason),
                });
            }
        }
    }
    items
}

struct Entry<'a> {
    id: &'a str,
    name: &'a str,
    key: SymmetricCryptoKey,
    revision: &'a str,
    cipher: &'a Value,
}

impl Entry<'_> {
    /// `None` if it is missing, which is the same as empty.
    fn open(&self, value: &Value) -> Result<Option<String>, &'static str> {
        if value.is_null() {
            return Ok(None);
        }
        let value = value.as_str().and_then(|value| decrypt(value, &self.key).ok());
        value.map(Some).ok_or("it can't be decrypted")
    }

    /// In the order of the picker of the web vault.
    fn plan(&self, org: &Org, fields: &[Field], existing: &mut Existing, items: &mut Vec<Item>) {
        let kind = self.cipher["type"].as_u64();
        let (login, ssh_key) = (&self.cipher["login"], &self.cipher["sshKey"]);
        for (field, applies, label, server_name, value) in [
            (Field::Password, kind == Some(LOGIN), "password", "password", &login["password"]),
            (Field::Username, kind == Some(LOGIN), "username", "username", &login["username"]),
            (Field::PrivateKey, kind == Some(SSH_KEY), "private key", "privateKey", &ssh_key["privateKey"]),
            (Field::Notes, true, "notes", "notes", &self.cipher["notes"]),
        ] {
            if applies && fields.contains(&field) {
                let source = format!("{}, {label}", self.name);
                let outcome = self.secret(org, existing, server_name, None, self.open(value));
                items.push(Item {
                    source,
                    outcome,
                });
            }
        }
        if !fields.contains(&Field::Custom) {
            return;
        }
        let custom: Vec<_> = self.cipher["fields"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|field| matches!(field["type"].as_u64(), Some(TEXT | HIDDEN)))
            .map(|field| (self.open(&field["name"]), &field["value"]))
            .collect();
        let mut count = HashMap::new();
        for (name, _) in &custom {
            if let Ok(Some(name)) = name {
                *count.entry(name.as_str()).or_insert(0) += 1;
            }
        }
        for (name, value) in &custom {
            let (label, outcome) = match name {
                Ok(Some(name)) if !name.is_empty() => {
                    let unique = count.get(name.as_str()) == Some(&1);
                    let value = if unique {
                        self.open(value)
                    } else {
                        Err("the name of the custom field is not unique")
                    };
                    (name.as_str(), self.secret(org, existing, "custom", Some(name), value))
                }
                Ok(_) => ("without a name", Err("the custom field has no name")),
                Err(reason) => ("with an unreadable name", Err(*reason)),
            };
            items.push(Item {
                source: format!("{}, custom field {label}", self.name),
                outcome,
            });
        }
    }

    fn secret(
        &self,
        org: &Org,
        existing: &mut Existing,
        field: &str,
        custom: Option<&str>,
        value: Result<Option<String>, &'static str>,
    ) -> Result<NewSecret, &'static str> {
        let connection = (self.id.to_owned(), field.to_owned(), custom.map(str::to_owned));
        if existing.connected.contains(&connection) {
            return Err("already connected");
        }
        let value = value?.filter(|value| !value.is_empty()).ok_or("empty")?;
        value::check_len(value.len()).map_err(|_| "too long")?;
        let field_name = custom.map(|name| encrypt(name, &org.key)).transpose().map_err(|_| "it can't be encrypted")?;
        let part = match custom {
            Some(name) => name,
            None if field == "privateKey" => "private_key",
            None => field,
        };
        // Also for the collections which come after this one
        existing.connected.insert(connection);
        Ok(NewSecret {
            name: names::suggest(self.name, part, &mut existing.names),
            value,
            link: json!({
                "cipherId": self.id,
                "field": field,
                "fieldName": field_name,
                "cipherRevisionDate": self.revision,
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_crypto::SymmetricKeyAlgorithm;

    use super::*;

    const DEFAULT: [Field; 3] = [Field::Password, Field::PrivateKey, Field::Custom];
    const ALL: [Field; 5] = [Field::Password, Field::Username, Field::Notes, Field::PrivateKey, Field::Custom];

    /// The plan of one collection.
    fn plan(ciphers: &[Value], secrets: &[Value], org: &Org, collection: &str, fields: &[Field]) -> Vec<Item> {
        super::plan(ciphers, secrets, org, &[collection], fields).remove(0)
    }

    fn org() -> Org {
        Org {
            id: "org".to_owned(),
            name: String::new(),
            key: SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac),
        }
    }

    fn seal(org: &Org, text: &str) -> Value {
        encrypt(text, &org.key).unwrap().into()
    }

    /// An entry of the collection, with the parts of `more`.
    fn cipher(org: &Org, id: &str, kind: u64, name: &str, more: Value) -> Value {
        let mut cipher = json!({
            "id": id, "type": kind, "organizationId": "org", "collectionIds": ["col"], "name": seal(org, name),
            "revisionDate": "2026-12-31T00:00:00.000000Z", "deletedDate": null, "viewPassword": true,
        });
        for (key, value) in more.as_object().unwrap() {
            cipher[key] = value.clone();
        }
        cipher
    }

    fn field(org: &Org, kind: u64, name: &str, value: &str) -> Value {
        json!({ "type": kind, "name": seal(org, name), "value": seal(org, value) })
    }

    /// One line per item, like the plan.
    fn lines(items: &[Item]) -> Vec<String> {
        let line = |item: &Item| match &item.outcome {
            Ok(secret) => format!("{}: {} = {}", item.source, secret.name, secret.value),
            Err(reason) => format!("{}: {reason}", item.source),
        };
        items.iter().map(line).collect()
    }

    #[test]
    fn each_type_of_entry_has_its_own_values() {
        let org = org();
        let fields = [
            field(&org, 1, "hidden", "h"),
            field(&org, 0, "text", "t"),
            field(&org, 2, "checkbox", "true"),
            field(&org, 3, "linked", "l"),
            field(&org, 0, "twice", "1"),
            field(&org, 1, "twice", "2"),
            // A checkbox with the same name doesn't count
            field(&org, 2, "text", "false"),
            field(&org, 0, "", "unnamed"),
            json!({ "type": 0, "name": null, "value": null }),
            json!({ "type": 0, "name": seal(&org, "nothing"), "value": null }),
        ];
        let login = json!({ "password": seal(&org, "pw"), "username": seal(&org, "user") });
        let ssh = json!({ "privateKey": seal(&org, "key") });
        let ciphers = [
            cipher(&org, "1", 1, "a login", json!({ "login": login, "notes": seal(&org, "n"), "fields": fields })),
            // Parts which don't belong to the type are ignored
            cipher(&org, "2", 5, "b ssh", json!({ "sshKey": ssh, "login": login })),
            cipher(&org, "3", 2, "c note", json!({ "login": login, "sshKey": ssh })),
            cipher(&org, "4", 1, "d bare", json!({})),
        ];
        let items = plan(&ciphers, &[], &org, "col", &DEFAULT);
        assert_eq!(
            lines(&items),
            [
                "a login, password: A_LOGIN_PASSWORD = pw",
                "a login, custom field hidden: A_LOGIN_HIDDEN = h",
                "a login, custom field text: A_LOGIN_TEXT = t",
                "a login, custom field twice: the name of the custom field is not unique",
                "a login, custom field twice: the name of the custom field is not unique",
                "a login, custom field without a name: the custom field has no name",
                "a login, custom field without a name: the custom field has no name",
                "a login, custom field nothing: empty",
                "b ssh, private key: B_SSH_PRIVATE_KEY = key",
                "d bare, password: empty",
            ]
        );
        let usernames = plan(&ciphers, &[], &org, "col", &[Field::Username, Field::Username]);
        assert_eq!(lines(&usernames), ["a login, username: A_LOGIN_USERNAME = user", "d bare, username: empty"]);
        let notes = plan(&ciphers, &[], &org, "col", &[Field::Notes]);
        assert_eq!(
            lines(&notes),
            [
                "a login, notes: A_LOGIN_NOTES = n",
                "b ssh, notes: empty",
                "c note, notes: empty",
                "d bare, notes: empty"
            ]
        );

        let link = &items[1].outcome.as_ref().ok().unwrap().link;
        assert_eq!((&link["cipherId"], &link["field"]), (&json!("1"), &json!("custom")));
        assert_eq!(decrypt(link["fieldName"].as_str().unwrap(), &org.key).unwrap(), "hidden");
        assert_eq!(link["cipherRevisionDate"], "2026-12-31T00:00:00.000000Z");
        assert!(items[0].outcome.as_ref().ok().unwrap().link["fieldName"].is_null());
    }

    #[test]
    fn only_entries_of_the_collection_which_are_not_in_the_trash() {
        let org = org();
        let login = || json!({ "login": { "password": seal(&org, "pw") } });
        let with = |id: &str, part: &str, value: Value| {
            let mut entry = cipher(&org, id, 1, id, login());
            entry[part] = value;
            entry
        };
        let ciphers = [
            with("trash", "deletedDate", json!("2026-12-31T00:00:00Z")),
            with("personal", "organizationId", Value::Null),
            with("another organization", "organizationId", json!("other")),
            with("another collection", "collectionIds", json!(["other"])),
            with("no collection", "collectionIds", Value::Null),
            with("hidden", "viewPassword", json!(false)),
            with("no revision", "revisionDate", json!(1)),
            with("broken name", "name", json!("2.x")),
            with("broken key", "key", json!(1)),
            with("good", "collectionIds", json!(["other", "col"])),
            json!(null),
            json!("text"),
        ];
        assert_eq!(
            lines(&plan(&ciphers, &[], &org, "col", &DEFAULT)),
            [
                "the entry broken key: it can't be decrypted",
                "the entry broken name: it can't be decrypted",
                "good, password: GOOD_PASSWORD = pw",
                "hidden: you may not see its passwords",
                "no revision: it has no revision date",
            ]
        );
    }

    #[test]
    fn values_which_cannot_be_a_secret_are_left_out() {
        let org = org();
        let long = "x".repeat(value::MAX_LEN + 1);
        let longest = "x".repeat(value::MAX_LEN);
        let password = |id: &str, value: Value| cipher(&org, id, 1, id, json!({ "login": { "password": value } }));
        let ciphers = [
            password("a", seal(&org, &long)),
            password("b", seal(&org, "")),
            password("c", json!(5)),
            password("d", json!({ "nested": true })),
            password("e", json!("2.x")),
            password("f", Value::Null),
            cipher(&org, "g", 1, "g", json!({ "login": "text", "fields": "text" })),
            cipher(&org, "h", 1, "h", json!({ "fields": [1, null, { "type": "0" }, { "type": 0, "name": 1 }] })),
        ];
        assert_eq!(
            lines(&plan(&ciphers, &[], &org, "col", &DEFAULT)),
            [
                "a, password: too long",
                "b, password: empty",
                "c, password: it can't be decrypted",
                "d, password: it can't be decrypted",
                "e, password: it can't be decrypted",
                "f, password: empty",
                "g, password: empty",
                "h, password: empty",
                "h, custom field with an unreadable name: it can't be decrypted",
            ]
        );
        let fits = plan(&[password("i", seal(&org, &longest))], &[], &org, "col", &DEFAULT);
        assert!(fits[0].outcome.is_ok());
    }

    #[test]
    fn connected_values_are_left_out_and_taken_names_are_not_used() {
        let org = org();
        let login = json!({ "password": seal(&org, "pw"), "username": seal(&org, "user") });
        let fields = [field(&org, 0, "token", "t"), field(&org, 0, "other", "o")];
        let entry = cipher(&org, "1", 1, "nas", json!({ "login": login, "fields": fields }));
        // Same name, another entry
        let twin = cipher(&org, "2", 1, "nas", json!({ "login": login }));
        let link = |field: &str, name: Value| json!({ "cipherId": "1", "field": field, "fieldName": name });
        let secrets = [
            json!({ "key": seal(&org, "A"), "link": link("password", Value::Null) }),
            json!({ "key": seal(&org, "NAS_OTHER"), "link": link("custom", seal(&org, "token")) }),
            json!({ "key": "2.x", "link": null }),
            json!({}),
        ];
        assert_eq!(
            lines(&plan(&[twin, entry], &secrets, &org, "col", &[Field::Password, Field::Username, Field::Custom])),
            [
                "nas, password: already connected",
                "nas, username: NAS_USERNAME = user",
                "nas, custom field token: already connected",
                "nas, custom field other: NAS_OTHER_2 = o",
                "nas, password: NAS_PASSWORD = pw",
                "nas, username: NAS_USERNAME_2 = user",
            ]
        );
    }

    #[test]
    fn a_value_is_planned_once_and_a_name_given_once_across_collections() {
        let org = org();
        let login = |id: &str, collections: Value| {
            let login = json!({ "password": seal(&org, "pw") });
            cipher(&org, id, 1, "nas", json!({ "login": login, "collectionIds": collections }))
        };
        let ciphers = [login("1", json!(["a", "b"])), login("2", json!(["b"]))];
        let plans = super::plan(&ciphers, &[], &org, &["a", "b"], &DEFAULT);
        assert_eq!(lines(&plans[0]), ["nas, password: NAS_PASSWORD = pw"]);
        assert_eq!(lines(&plans[1]), ["nas, password: already connected", "nas, password: NAS_PASSWORD_2 = pw"]);
    }

    #[test]
    fn inside_a_collection_are_those_whose_name_starts_with_its_name_and_a_slash() {
        let named = |id: &str, name: Option<&str>| (id.to_owned(), name.map(str::to_owned));
        let all = [
            named("1", Some("Tree")),
            named("2", Some("Tree/b")),
            named("3", Some("Treehouse")),
            named("4", None),
            named("5", Some("Tree/a/deep")),
            named("6", Some("Tree/a")),
            named("7", Some("tree/a")),
            named("8", Some("Other/Tree/a")),
        ];
        assert_eq!(inside("Tree", &all), [("6", "a"), ("5", "a/deep"), ("2", "b")]);
    }

    #[test]
    fn a_project_is_inside_another_if_its_name_goes_on_with_a_slash() {
        for (name, parent) in [("Apps/a", "Apps"), ("Apps/a/b", "Apps"), ("/Apps/a/", "Apps"), ("Apps/a", "//Apps//")] {
            assert!(project_inside(name, parent), "{name:?} in {parent:?}");
        }
        for (name, parent) in [
            ("Apps", "Apps"),
            ("Apps/", "Apps"),
            ("Apps2", "Apps"),
            ("Apps2/a", "Apps"),
            ("Apps/a", "Apps2"),
            ("apps/a", "Apps"),
            ("Other/Apps/a", "Apps"),
            ("Apps", "Apps/a"),
            ("Apps/a", ""),
            ("/a", ""),
            ("a", "/"),
            ("", ""),
            ("", "Apps"),
        ] {
            assert!(!project_inside(name, parent), "{name:?} in {parent:?}");
        }
    }

    #[test]
    fn the_parent_of_a_project_has_the_longest_name_around_it() {
        let named = |id: &str, name: Option<&str>| (id.to_owned(), name.map(str::to_owned));
        let all = [
            named("1", Some("Apps")),
            named("2", Some("Apps/a")),
            named("3", Some("Apps/a/b")),
            named("4", Some("Apps2")),
            named("5", None),
            named("6", Some("twice")),
            named("7", Some("/twice/")),
            named("8", Some("Apps/double")),
            named("9", Some("Apps/double")),
        ];
        assert_eq!(parent("Apps/a/b/c", &all), Some("3"));
        assert_eq!(parent("Apps/a/new", &all), Some("2"));
        // The level in between doesn't have to exist
        assert_eq!(parent("Apps/x/y", &all), Some("1"));
        // Two with one name are no parent, and Apps doesn't stand in for them
        for name in ["twice/a", "Apps/double/a", "Apps", "Apps3/a", "apps/a", ""] {
            assert_eq!(parent(name, &all), None, "{name:?}");
        }
        assert_eq!(
            projects_inside("Apps", &all),
            [("2", "Apps/a"), ("3", "Apps/a/b"), ("8", "Apps/double"), ("9", "Apps/double")]
        );
        assert!(projects_inside("Apps2", &all).is_empty());
    }

    #[test]
    fn an_entry_can_have_a_key_of_its_own() {
        let org = org();
        let own = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let bytes = data_encoding::BASE64.decode(own.to_base64().to_string().as_bytes()).unwrap();
        let wrapped = bitwarden_crypto::KeyEncryptable::encrypt_with_key(
            &bitwarden_crypto::BitwardenLegacyKeyBytes::from(bytes),
            &org.key,
        )
        .unwrap();
        let login = json!({ "password": encrypt("pw", &own).unwrap() });
        let mut entry = cipher(&org, "1", 1, "", json!({ "key": wrapped.to_string(), "login": login }));
        entry["name"] = encrypt("own", &own).unwrap().into();
        assert_eq!(lines(&plan(&[entry], &[], &org, "col", &ALL[..1])), ["own, password: OWN_PASSWORD = pw"]);
    }

    #[test]
    fn a_collection_or_project_is_found_by_id_or_exact_name() {
        let named = |id: &str, name: Option<&str>| (id.to_owned(), name.map(str::to_owned));
        let all = [
            named("1", Some("infra")),
            named("2", Some("twice")),
            named("3", Some("twice")),
            named("4", None),
            // Named like the id of another one, which comes first
            named("5", Some("1")),
        ];
        for (given, id) in [("infra", "1"), ("1", "1"), ("2", "2"), ("4", "4")] {
            assert_eq!(find("project", given, &all).unwrap(), id);
        }
        for given in ["twice", "Infra", "infra ", ""] {
            assert!(find("project", given, &all).is_err(), "{given:?}");
        }
    }
}
