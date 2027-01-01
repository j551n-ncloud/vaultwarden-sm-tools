//! Names come from whoever can write a secret, so they aren't trusted: not on the terminal, and not as environment
//! variables.

use std::collections::HashSet;

use anyhow::{Result, bail};
use icu_normalizer::{ComposingNormalizerBorrowed, DecomposingNormalizerBorrowed};
use icu_properties::{
    CodePointMapData, CodePointSetData,
    props::{DefaultIgnorableCodePoint, GeneralCategory, VariationSelector},
};

use crate::api::{Secret, SecretList};

/// Control characters, and the invisible ones which start a new line, change the direction or carry hidden text.
fn is_hidden(c: char) -> bool {
    let category = CodePointMapData::<GeneralCategory>::new();
    let variation_selectors = CodePointSetData::new::<VariationSelector>();
    matches!(
        category.get(c),
        GeneralCategory::Control
            | GeneralCategory::Format
            | GeneralCategory::LineSeparator
            | GeneralCategory::ParagraphSeparator
    ) || variation_selectors.contains(c)
        // They look empty although they are letters or marks. The last range also has unassigned tag characters
        || matches!(c,
            '\u{34f}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}' | '\u{3164}' | '\u{ffa0}'
                | '\u{e0000}'..='\u{e007f}')
}

/// Without control characters, and without the invisible ones. They could fake or hide output for the person or AI
/// agent who reads it, or make two names look the same. The web vault marks the same ones.
pub fn printable(name: &str) -> String {
    name.chars().filter(|c| !is_hidden(*c)).collect()
}

/// Characters which look like a space or like nothing, though they are not spaces: the hidden ones, the other ignorable
/// ones, some blank symbols and fillers, and those without a picture of their own.
fn is_blank(c: char) -> bool {
    let category = CodePointMapData::<GeneralCategory>::new();
    is_hidden(c)
        || CodePointSetData::new::<DefaultIgnorableCodePoint>().contains(c)
        || matches!(category.get(c), GeneralCategory::Unassigned | GeneralCategory::PrivateUse)
        || matches!(c, '\u{2800}' | '\u{16fe4}' | '\u{1d159}')
}

/// For names which decide who gets access, where two of them must never look the same: what can't be seen is written
/// out, like `\u{200b}`, instead of being left out. Also other spaces than the plain one, and one of those at an end.
/// In a name which isn't composed (NFC), every character beyond ASCII is written out, since `ë` and `e` with two dots
/// look the same. [`unescaped`] reads it back.
pub fn visible(name: &str) -> String {
    let composed = ComposingNormalizerBorrowed::new_nfc().normalize(name) == name;
    let category = CodePointMapData::<GeneralCategory>::new();
    let last = name.chars().count().saturating_sub(1);
    name.chars()
        .enumerate()
        .map(|(i, c)| {
            let odd_space = c.is_whitespace() && (c != ' ' || i == 0 || i == last);
            // A mark at the start would sit on whatever is in front of the name
            let loose_mark = i == 0
                && matches!(
                    category.get(c),
                    GeneralCategory::NonspacingMark | GeneralCategory::SpacingMark | GeneralCategory::EnclosingMark
                );
            if c == '\\' {
                // A backslash as well, so that a name can't pass for the written out form of another one
                "\\\\".to_owned()
            } else if odd_space || loose_mark || is_blank(c) || (!composed && !c.is_ascii()) {
                c.escape_unicode().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// The name which [`visible`] wrote out. `None` for a text which isn't written like that.
fn unescaped(text: &str) -> Option<String> {
    let mut name = String::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('\\') {
        name.push_str(before);
        rest = if let Some(after) = after.strip_prefix('\\') {
            name.push('\\');
            after
        } else {
            let (code, after) = after.strip_prefix("u{")?.split_once('}')?;
            if !code.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            name.push(char::from_u32(u32::from_str_radix(code, 16).ok()?)?);
            after
        };
    }
    name.push_str(rest);
    Some(name)
}

/// What is the same for two names which can look the same: composed and decomposed letters, other forms of a character
/// like wide letters, invisible characters, and any kind and number of spaces.
fn look(name: &str) -> String {
    let spaced: String = name
        .chars()
        .filter_map(|c| match c {
            // The fillers are as wide as a letter
            '\u{115f}' | '\u{1160}' | '\u{2800}' | '\u{3164}' | '\u{ffa0}' => Some(' '),
            c if c.is_whitespace() => Some(' '),
            c if is_blank(c) => None,
            c => Some(c),
        })
        .collect();
    let normalized = ComposingNormalizerBorrowed::new_nfkc().normalize(&spaced);
    normalized.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Which of the stored names is meant.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Chosen {
    /// The index of the only one
    One(usize),
    /// No stored name is it. How to name those which only look like it
    Missing(Vec<String>),
    /// More than one is or looks like it. How to name each of them
    Several(Vec<String>),
}

/// Finds the name given on the command line. Only a name which is stored like that counts, never one which only looks
/// the same. If there is such a look-alike too, the plain text isn't enough: the name has to be given with codes, like
/// [`visible`] writes it. With `any_case` upper and lower case don't matter, as for emails.
pub(crate) fn choose(stored: &[&str], wanted: &str, any_case: bool) -> Chosen {
    let fold = |name: &str| {
        if any_case {
            name.to_lowercase()
        } else {
            name.to_owned()
        }
    };
    let decoded = unescaped(wanted).filter(|name| name != wanted);
    let is_it = |name: &str| {
        let name = fold(name);
        name == fold(wanted) || decoded.as_deref().is_some_and(|decoded| name == fold(decoded))
    };
    let exact: Vec<usize> = (0..stored.len()).filter(|&i| is_it(stored[i])).collect();
    let looks = fold(&look(decoded.as_deref().unwrap_or(wanted)));
    // With codes the name is said exactly, so its look-alikes don't matter
    let alike: Vec<usize> = (0..stored.len())
        .filter(|&i| exact.contains(&i) || (decoded.is_none() || exact.is_empty()) && fold(&look(stored[i])) == looks)
        .collect();
    let spelled = || alike.iter().map(|&i| exactly(stored, stored[i], any_case)).collect();
    match (exact.as_slice(), alike.len()) {
        ([], _) => Chosen::Missing(spelled()),
        (&[one], 1) => Chosen::One(one),
        _ => Chosen::Several(spelled()),
    }
}

/// [`visible`], with at least one code, so that it says exactly this name.
fn spelled(name: &str) -> String {
    let shown = visible(name);
    let mut chars = shown.chars();
    match chars.next() {
        Some(first) if shown == name => format!("{}{}", first.escape_unicode(), chars.as_str()),
        _ => shown,
    }
}

/// How the name at `at` is listed: what is printed can be given to [`choose`] and names exactly that one. It is written
/// with codes if another name looks the same. Only two names which are stored exactly alike can't be told apart.
pub(crate) fn listed(stored: &[&str], at: usize, any_case: bool) -> String {
    let shown = visible(stored[at]);
    if choose(stored, &shown, any_case) == Chosen::One(at) {
        shown
    } else {
        exactly(stored, stored[at], any_case)
    }
}

/// A form of `name` with codes which is not itself a stored name, so that it says nothing but this one. A stored name
/// can be the text `\u{41}`, which is also how `A` is written with a code. Then more zeros go in front of the codes.
fn exactly(stored: &[&str], name: &str, any_case: bool) -> String {
    let fold = |text: &str| {
        if any_case {
            text.to_lowercase()
        } else {
            text.to_owned()
        }
    };
    let free = |form: &String| stored.iter().all(|other| fold(other) != fold(form));
    let padded = |width: usize| name.chars().map(|c| format!("\\u{{{:0width$x}}}", u32::from(c))).collect::<String>();
    let short = spelled(name);
    if free(&short) {
        return short;
    }
    // One more width than there are stored names, and each of them can be only one of these
    (2..=stored.len() + 2).map(padded).find(free).unwrap_or(short)
}

/// Variables which make a shell, an interpreter or a common tool run other code, or send its traffic elsewhere.
///
/// The list is small on purpose. It stops the well-known names which make a program run code, as GitHub Actions does for
/// `NODE_OPTIONS` and as Doppler's guide warns for `LD_PRELOAD`, `PROMPT_COMMAND` and `DYLD_INSERT_LIBRARIES`. It is not
/// complete and can not be: whoever may write a secret which a job runs with must be trusted to that extent.
const DENIED: [&str; 63] = [
    "BASH_ENV",
    "ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "PS0",
    "PS1",
    "PS2",
    "PS4",
    "PROMPT_COMMAND",
    "IFS",
    "PATH",
    "HOME",
    "SHELL",
    "ZDOTDIR",
    "NODE_OPTIONS",
    "NODE_PATH",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE",
    "OPENSSL_CONF",
    "OPENSSL_MODULES",
    "EDITOR",
    "VISUAL",
    "SUDO_EDITOR",
    "PAGER",
    "MANPAGER",
    "SYSTEMD_PAGER",
    "LESSOPEN",
    "LESSCLOSE",
    "BROWSER",
    "SUDO_ASKPASS",
    "RSYNC_RSH",
    "CVS_RSH",
    "MAKEFLAGS",
    "MAKEFILES",
    "MFLAGS",
    "GNUMAKEFLAGS",
    "GOFLAGS",
    "TAR_OPTIONS",
    "GCONV_PATH",
    "GLIBC_TUNABLES",
    // Code which a shell, an interpreter, a compiler or a TLS library loads
    "FPATH",
    "MODULE_PATH",
    "BASH_LOADABLES_PATH",
    "LUA_INIT",
    "CLASSPATH",
    "PHPRC",
    "PHP_INI_SCAN_DIR",
    "R_PROFILE",
    "R_PROFILE_USER",
    "DOTNET_STARTUP_HOOKS",
    "RUSTC_WRAPPER",
    "OPENSSL_ENGINES",
    // Commands which an editor runs at its start
    "VIMINIT",
    "GVIMINIT",
    "EXINIT",
    // Where every later command reads its configuration, or whom it trusts
    "ANSIBLE_CONFIG",
    "XDG_CONFIG_HOME",
    "CURL_HOME",
    "NODE_EXTRA_CA_CERTS",
    "NODE_TLS_REJECT_UNAUTHORIZED",
];
const DENIED_PREFIXES: [&str; 11] =
    ["LD_", "DYLD_", "PYTHON", "PERL", "RUBY", "GEM_", "GIT_", "SSH_", "SSL_CERT_", "VWSM_", "NPM_CONFIG_"];
const DENIED_SUFFIX: &str = "_PROXY";

pub fn check_variable_name(name: &str) -> Result<()> {
    let is_valid = !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !is_valid {
        bail!("{name:?} is not a valid name for an environment variable")
    }
    // In any case, since some tools look for the lower case ones too
    let upper = name.to_ascii_uppercase();
    if DENIED.contains(&upper.as_str())
        || DENIED_PREFIXES.iter().any(|prefix| upper.starts_with(prefix))
        || upper.ends_with(DENIED_SUFFIX)
    {
        bail!("{name:?} is not allowed: this environment variable can change what a command does")
    }
    Ok(())
}

/// Of the entry and of the value. Longer names are hard to use, and the server refuses very long ones.
const MAX_PART: usize = 60;

/// "Büro-NAS 2" becomes "BURO_NAS_2". Empty when nothing of it can be in the name of an environment variable.
fn to_variable(text: &str) -> String {
    let category = CodePointMapData::<GeneralCategory>::new();
    let decomposed = DecomposingNormalizerBorrowed::new_nfkd().normalize(text);
    let is_mark = |c: char| {
        matches!(
            category.get(c),
            GeneralCategory::NonspacingMark | GeneralCategory::SpacingMark | GeneralCategory::EnclosingMark
        )
    };
    let mut name = String::new();
    for c in decomposed.chars().filter(|c| !is_mark(*c)).flat_map(char::to_uppercase) {
        if c.is_ascii_uppercase() || c.is_ascii_digit() {
            name.push(c);
        } else if !name.ends_with('_') {
            name.push('_');
        }
        // One more, for the `_` at the start which goes away
        if name.len() > MAX_PART {
            break;
        }
    }
    name.truncate(MAX_PART);
    let name = name.strip_prefix('_').unwrap_or(&name);
    name.strip_suffix('_').unwrap_or(name).to_owned()
}

/// Changes a name which `vwsm run` would refuse.
fn allowed(name: &str) -> String {
    let refused = DENIED.contains(&name) || DENIED_PREFIXES.iter().any(|prefix| name.starts_with(prefix));
    let mut name = if refused {
        format!("MY_{name}")
    } else {
        name.to_owned()
    };
    if name.ends_with(DENIED_SUFFIX) {
        name.push_str("_VALUE");
    }
    name
}

/// A name for a value of a vault entry, which programs can use for an environment variable. The web vault suggests the
/// same ones, see its `suggested-names.ts`. It isn't one of the `used` ones, and is added to them.
pub fn suggest(entry: &str, value: &str, used: &mut HashSet<String>) -> String {
    let parts = [to_variable(entry), to_variable(value)];
    let mut base = parts.into_iter().filter(|part| !part.is_empty()).collect::<Vec<_>>().join("_");
    if base.is_empty() {
        base = "SECRET".to_owned();
    }
    if base.starts_with(|c: char| c.is_ascii_digit()) {
        base.insert(0, '_');
    }
    let mut name = allowed(&base);
    // With a number at the end it can be a refused one again, like `GEM_2`
    let mut count = 1;
    while used.contains(&name) {
        count += 1;
        name = allowed(&format!("{base}_{count}"));
    }
    used.insert(name.clone());
    name
}

/// The secrets for `vwsm run`: the ones with these names, or all of them for `None`.
///
/// A secret which can't be decrypted never stands in the way of a name that was found, or everybody with write access
/// could stop the others. It is an error if a name wasn't found, since it may be that one, and if all were asked for.
pub fn select<'a>(list: &'a SecretList, names: Option<&[String]>) -> Result<Vec<&'a Secret>> {
    let unreadable = list.unreadable.iter().map(|secret| secret.id.as_str()).collect::<Vec<_>>().join(", ");
    let Some(names) = names else {
        if !unreadable.is_empty() {
            bail!("These secrets can't be decrypted: {unreadable}. Name the ones you need with --env")
        }
        let mut seen = HashSet::new();
        for secret in &list.secrets {
            if let Err(error) = check_variable_name(&secret.name) {
                bail!("{}: {error}", secret.id)
            }
            if !seen.insert(&secret.name) {
                bail!("The name {} exists more than once, use --project", secret.name)
            }
        }
        return Ok(list.secrets.iter().collect());
    };

    let mut selected = Vec::new();
    let mut seen = HashSet::new();
    for name in names {
        check_variable_name(name)?;
        if !seen.insert(name) {
            continue;
        }
        let mut matches = list.secrets.iter().filter(|secret| secret.name == *name);
        match (matches.next(), matches.next()) {
            (Some(secret), None) => selected.push(secret),
            (Some(_), Some(_)) => bail!("The name {name} exists more than once, use --project"),
            (None, _) if unreadable.is_empty() => bail!("There is no secret {name} you can read"),
            (None, _) => bail!("There is no secret {name}, or it is one that can't be decrypted: {unreadable}"),
        }
    }
    Ok(selected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::Unreadable;

    #[test]
    fn single_names_which_load_code_are_refused() {
        for name in [
            "FPATH",
            "MODULE_PATH",
            "BASH_LOADABLES_PATH",
            "LUA_INIT",
            "CLASSPATH",
            "PHPRC",
            "PHP_INI_SCAN_DIR",
            "R_PROFILE",
            "R_PROFILE_USER",
            "DOTNET_STARTUP_HOOKS",
            "RUSTC_WRAPPER",
            "OPENSSL_ENGINES",
            "VIMINIT",
            "GVIMINIT",
            "EXINIT",
            "ANSIBLE_CONFIG",
            "XDG_CONFIG_HOME",
            "CURL_HOME",
            "NODE_EXTRA_CA_CERTS",
            "NODE_TLS_REJECT_UNAUTHORIZED",
        ] {
            assert!(check_variable_name(name).is_err(), "{name}");
            assert!(check_variable_name(&name.to_ascii_lowercase()).is_err(), "{name}");
        }
    }

    /// The list is small on purpose, so that jobs with ordinary secrets keep working.
    #[test]
    fn common_names_of_credentials_are_accepted() {
        for name in [
            "DOCKER_PASSWORD",
            "DOCKER_USERNAME",
            "DOCKER_HOST",
            "NODE_AUTH_TOKEN",
            "NPM_TOKEN",
            "CARGO_REGISTRY_TOKEN",
            "YARN_NPM_AUTH_TOKEN",
            "POETRY_PYPI_TOKEN_PYPI",
            "UV_PUBLISH_TOKEN",
            "PIP_INDEX_URL",
            "BUNDLE_GEMS__EXAMPLE__COM",
            "HELM_REGISTRY_PASSWORD",
            "ANSIBLE_VAULT_PASSWORD",
            "KUBECONFIG",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "GITHUB_TOKEN",
            "GH_TOKEN",
            "DB_PASSWORD",
            "DATABASE_URL",
            "PGPASSWORD",
        ] {
            assert!(check_variable_name(name).is_ok(), "{name}");
        }
    }

    #[test]
    fn names_which_decide_about_access_never_look_the_same() {
        assert_eq!(visible("O\u{200b}ps"), "O\\u{200b}ps");
        assert_eq!(visible(r"O\u{200b}ps"), r"O\\u{200b}ps");
        assert_eq!(visible(" Ops Team "), r"\u{20}Ops Team\u{20}");
        assert_eq!(visible("Ops\u{a0}Team\u{1b}"), r"Ops\u{a0}Team\u{1b}");
        assert_eq!(visible("Zoë@example.com"), "Zoë@example.com");
    }

    /// Composed and decomposed letters, spaces at the end, and blank or invisible characters.
    const ALIKE: [(&str, &str); 9] = [
        ("Zo\u{eb}", "Zoe\u{308}"),
        ("Ops", "Ops "),
        ("Ops", "Ops\u{2800}"),
        ("Ops", "Ops\u{200b}"),
        ("Ops", "Ops\u{3164}"),
        ("Ops", "O\u{34f}ps"),
        ("Ops Team", "Ops\u{a0}Team"),
        ("Ops Team", "Ops\u{2800}Team"),
        ("\u{c5}ke", "\u{212b}ke"),
    ];

    #[test]
    fn names_which_look_the_same_are_printed_differently_and_read_back() {
        for (a, b) in ALIKE {
            assert_ne!(visible(a), visible(b), "{a:?} {b:?}");
            assert_eq!(look(a), look(b), "{a:?} {b:?}");
        }
        assert_eq!(visible("Zoe\u{308}"), r"Zoe\u{308}");
        assert_eq!(visible("Ops\u{2800}"), r"Ops\u{2800}");
        assert_eq!(visible("\u{301}a"), r"\u{301}a");
        for name in ALIKE.iter().flat_map(|&(a, b)| [a, b]).chain([r"A\B", r"A\u{41}", "", " "]) {
            assert_eq!(unescaped(&visible(name)).as_deref(), Some(name), "{name:?}");
            assert_eq!(unescaped(&spelled(name)).as_deref(), Some(name), "{name:?}");
        }
        for not_written_so in [r"A\B", r"\u{}", r"\u{110000}", r"\u{+41}", r"\u41", "\\"] {
            assert_eq!(unescaped(not_written_so), None, "{not_written_so}");
        }
    }

    #[test]
    fn a_name_which_only_looks_the_same_is_never_chosen() {
        for (a, b) in ALIKE {
            for (wanted, other) in [(a, b), (b, a)] {
                // Alone, the other one is not it
                assert!(matches!(choose(&[other], wanted, false), Chosen::Missing(found) if found.len() == 1));
                // With both, the plain name is refused, and each printed form says exactly one
                let stored = [wanted, other, "Else"];
                if unescaped(wanted).as_deref() == Some(wanted) {
                    assert!(matches!(choose(&stored, wanted, false), Chosen::Several(found) if found.len() == 2));
                }
                assert_eq!(choose(&stored, &spelled(wanted), false), Chosen::One(0), "{wanted:?}");
                assert_eq!(choose(&stored, &spelled(other), false), Chosen::One(1), "{other:?}");
            }
        }
    }

    #[test]
    fn a_listed_name_says_exactly_one() {
        let look_alikes: [&[&str]; 4] = [
            &["Developers", "Developers\u{2800}", "Else"],
            &["finance", "\u{fb01}nance"],
            &[r"A\B", r"A\B ", r"A\\B"],
            &["", " "],
        ];
        for stored in look_alikes {
            for (at, name) in stored.iter().enumerate().filter(|(_, name)| !name.is_empty()) {
                let listed = listed(stored, at, false);
                assert_eq!(choose(stored, &listed, false), Chosen::One(at), "{name:?} as {listed}");
            }
        }
        // Both of two which look the same have codes, one without a look-alike is printed as it is
        // Stored names which are the codes of another one
        let stored = ["A", "A\u{2800}", r"\u{41}", r"\u{041}", "a"];
        for any_case in [false, true] {
            for (at, name) in stored.iter().enumerate().filter(|(_, name)| !any_case || **name != "a" && **name != "A")
            {
                let printed = listed(&stored, at, any_case);
                assert_eq!(choose(&stored, &printed, any_case), Chosen::One(at), "{name:?} as {printed}");
            }
        }
        // And so is what an error message offers
        let Chosen::Several(offered) = choose(&stored[..3], "A", false) else {
            panic!("A and its look-alike");
        };
        assert_eq!(offered.len(), 2);
        for (at, form) in offered.iter().enumerate() {
            assert_eq!(choose(&stored[..3], form, false), Chosen::One(at), "{form}");
        }
        let stored = ["Developers", "Developers\u{2800}", "Else"];
        assert!(listed(&stored, 0, false).contains(r"\u{"));
        assert!(listed(&stored, 1, false).contains(r"\u{"));
        assert_eq!(listed(&stored, 2, false), "Else");
    }

    #[test]
    fn a_name_is_chosen_as_it_is_stored() {
        assert_eq!(choose(&["Ops", "ops"], "Ops", false), Chosen::One(0));
        assert_eq!(choose(&["Ops"], "ops", false), Chosen::Missing(Vec::new()));
        assert_eq!(choose(&["Ben@example.com"], "ben@EXAMPLE.com", true), Chosen::One(0));
        assert!(matches!(choose(&["a@x.de", "A@x.de"], "a@x.de", true), Chosen::Several(_)));
        // A backslash which is part of the name, as typed and as printed
        assert_eq!(choose(&[r"A\B"], r"A\B", false), Chosen::One(0));
        assert_eq!(choose(&[r"A\B"], r"A\\B", false), Chosen::One(0));
        // Both readings are there
        assert!(matches!(choose(&[r"A\\B", r"A\B"], r"A\\B", false), Chosen::Several(_)));
        assert_eq!(choose(&[r"A\\B", r"A\B"], r"A\\\\B", false), Chosen::One(0));
    }

    #[test]
    fn names_that_can_run_code_are_refused() {
        let denied = "LD_PRELOAD LD_LIBRARY_PATH DYLD_INSERT_LIBRARIES BASH_ENV ENV SHELLOPTS BASHOPTS PS4 IFS PATH HOME \
             ZDOTDIR NODE_OPTIONS NODE_PATH PYTHONPATH PYTHONSTARTUP PERL5OPT PERL5LIB RUBYOPT RUBYLIB GEM_HOME \
             JAVA_TOOL_OPTIONS _JAVA_OPTIONS JDK_JAVA_OPTIONS GIT_SSH_COMMAND GIT_CONFIG_COUNT SSH_ASKPASS \
             HTTPS_PROXY https_proxy All_Proxy SSL_CERT_FILE SSL_CERT_DIR CURL_CA_BUNDLE REQUESTS_CA_BUNDLE EDITOR \
             VISUAL PAGER VWSM_SERVER VWSM_ACCESS_TOKEN path ld_preload PS0 PS1 PS2 PROMPT_COMMAND SHELL OPENSSL_CONF \
             OPENSSL_MODULES SUDO_EDITOR MANPAGER SYSTEMD_PAGER LESSOPEN LESSCLOSE BROWSER SUDO_ASKPASS RSYNC_RSH CVS_RSH \
             MAKEFLAGS MAKEFILES MFLAGS GNUMAKEFLAGS GOFLAGS TAR_OPTIONS GCONV_PATH GLIBC_TUNABLES NPM_CONFIG_PREFIX \
             npm_config_script_shell prompt_command";
        for name in denied.split_whitespace() {
            assert!(check_variable_name(name).is_err(), "{name}");
        }
        for name in ["", "1PASSWORD", "WITH SPACE", "WITH-DASH", "A=B", "NEW\nLINE", "ÜMLAUT", "NUL\0"] {
            assert!(check_variable_name(name).is_err(), "{name:?}");
        }
        for name in "DB_PASSWORD API_KEY GITHUB_TOKEN GITLAB_TOKEN _X HOMEPAGE_KEY ENVIRONMENT x".split_whitespace() {
            check_variable_name(name).unwrap();
        }
    }

    #[test]
    fn printable_names_have_no_hidden_characters() {
        assert_eq!(printable("a\x1b[2J\x1b]0;x\x07b"), "a[2J]0;xb");
        assert_eq!(printable("one\r\nid  two\t"), "oneid  two");
        assert_eq!(printable("\u{202e}rtl\u{2066}\u{2028}\u{85}\u{9b}31m\u{7f}\u{e0041}"), "rtl31m");
        // A zero width space, a soft hyphen, a word joiner, the Arabic letter mark, variation selectors and fillers
        let invisible = "\u{200b}\u{200c}\u{200d}\u{ad}\u{2060}\u{61c}\u{feff}\u{180e}\u{180b}\u{fe00}\u{fe0f}\
             \u{e0100}\u{34f}\u{115f}\u{1160}\u{17b4}\u{17b5}\u{3164}\u{ffa0}\u{fff9}\u{1d173}\u{e0000}";
        assert_eq!(printable(&format!("a{invisible}b")), "ab");
        assert_eq!(printable("Zugang für Übung ✓ 日本 ❤\u{fe0f} e\u{301}"), "Zugang für Übung ✓ 日本 ❤ e\u{301}");
    }

    /// The names for these values of one entry, like `suggestNames` of the web vault.
    fn suggested(entry: &str, values: &[&str]) -> Vec<String> {
        let mut used = HashSet::new();
        values.iter().map(|value| suggest(entry, value, &mut used)).collect()
    }

    /// The cases of `suggested-names.spec.ts` of the web vault.
    #[test]
    fn suggested_names_are_those_of_the_web_vault() {
        let joined = suggested("Shop database", &["username", "password", "API token"]);
        assert_eq!(joined, ["SHOP_DATABASE_USERNAME", "SHOP_DATABASE_PASSWORD", "SHOP_DATABASE_API_TOKEN"]);
        let long = format!("{} {}", "a".repeat(59), "b".repeat(1000));
        let shortened = format!("{}_PASSWORD", "A".repeat(59));
        for (entry, value, name) in [
            ("  Fritz!Box (Büro) ", "password", "FRITZ_BOX_BURO_PASSWORD"),
            ("Straße", "password", "STRASSE_PASSWORD"),
            ("3D printer", "password", "_3D_PRINTER_PASSWORD"),
            ("密码", "password", "PASSWORD"),
            ("", "password", "PASSWORD"),
            ("Git", "password", "MY_GIT_PASSWORD"),
            ("ssh nas", "password", "MY_SSH_NAS_PASSWORD"),
            ("Python", "password", "MY_PYTHON_PASSWORD"),
            ("GitLab", "password", "GITLAB_PASSWORD"),
            ("NAS", "private_key", "NAS_PRIVATE_KEY"),
            ("SSH", "private_key", "MY_SSH_PRIVATE_KEY"),
            ("Node", "options", "MY_NODE_OPTIONS"),
            ("", "Path", "MY_PATH"),
            ("npm config", "token", "MY_NPM_CONFIG_TOKEN"),
            ("NAS", "proxy", "NAS_PROXY_VALUE"),
            ("ssh", "proxy", "MY_SSH_PROXY_VALUE"),
            (&long, "password", &shortened),
        ] {
            assert_eq!(suggested(entry, &[value]), [name], "{entry:?} {value:?}");
            check_variable_name(name).unwrap();
        }
        assert_eq!(suggested("密码", &["gem", "Gem"]), ["GEM", "MY_GEM_2"]);
        let twice = suggested("NAS", &["password", "Password", "pass-word"]);
        assert_eq!(twice, ["NAS_PASSWORD", "NAS_PASSWORD_2", "NAS_PASS_WORD"]);
        assert_eq!(suggested("密码", &["密码", ""]), ["SECRET", "SECRET_2"]);
    }

    #[test]
    fn a_name_which_is_taken_gets_a_number() {
        let mut used = HashSet::from(["NAS_PASSWORD".to_owned(), "NAS_PASSWORD_2".to_owned()]);
        assert_eq!(suggest("NAS", "password", &mut used), "NAS_PASSWORD_3");
        assert_eq!(suggest("NAS", "password", &mut used), "NAS_PASSWORD_4");
    }

    fn list(names: &[&str], unreadable: &[&str]) -> SecretList {
        let secret = |(id, name): (usize, &&str)| Secret {
            id: id.to_string(),
            name: (*name).to_owned(),
            value: None,
            outdated: false,
            note: None,
            project: None,
            revision: None,
            expiry: None,
            bad_expiry: false,
        };
        SecretList {
            secrets: names.iter().enumerate().map(secret).collect(),
            unreadable: unreadable
                .iter()
                .map(|id| Unreadable {
                    id: (*id).to_owned(),
                    revision: None,
                })
                .collect(),
        }
    }

    fn selected(list: &SecretList, names: Option<&[&str]>) -> Result<Vec<String>> {
        let names: Option<Vec<String>> = names.map(|names| names.iter().map(|n| (*n).to_owned()).collect());
        Ok(select(list, names.as_deref())?.into_iter().map(|secret| secret.name.clone()).collect())
    }

    #[test]
    fn only_the_named_secrets_are_selected() {
        let secrets = list(&["A", "B", "TWICE", "TWICE", "BASH_ENV"], &[]);
        assert_eq!(selected(&secrets, Some(&["B", "A", "B"])).unwrap(), ["B", "A"]);
        for refused in ["MISSING", "TWICE", "BASH_ENV", "a"] {
            assert!(selected(&secrets, Some(&["A", refused])).is_err(), "{refused}");
        }
    }

    #[test]
    fn all_secrets_need_safe_and_unique_names() {
        assert_eq!(selected(&list(&["A", "B"], &[]), None).unwrap(), ["A", "B"]);
        for refused in ["BASH_ENV", "A", "not a name"] {
            assert!(selected(&list(&["A", refused], &[]), None).is_err(), "{refused}");
        }
    }

    #[test]
    fn an_unreadable_secret_only_matters_if_it_may_be_the_wanted_one() {
        let secrets = list(&["A"], &["broken"]);
        assert_eq!(selected(&secrets, Some(&["A"])).unwrap(), ["A"]);
        assert!(selected(&secrets, Some(&["B"])).unwrap_err().to_string().contains("broken"));
        assert!(selected(&secrets, None).unwrap_err().to_string().contains("broken"));
    }
}
