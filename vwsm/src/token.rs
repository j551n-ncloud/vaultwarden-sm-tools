//! The access token of a machine account: `0.<token id>.<client secret>:<base64 of a 16-byte seed>`.
//!
//! The server only ever gets the id and the client secret. The seed stays with the holder: the key derived from it
//! unwraps the organization key.

use std::str::FromStr;

use anyhow::{Context, Result, anyhow, bail};
use bitwarden_crypto::{EncString, KeyDecryptable, KeyEncryptable, SymmetricCryptoKey, derive_shareable_key};
use bitwarden_encoding::B64;
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

const VERSION: &str = "0";

pub struct Seed(Zeroizing<[u8; 16]>);

impl Seed {
    pub fn random() -> Self {
        Self(bitwarden_crypto::generate_random_bytes())
    }

    fn key(&self) -> SymmetricCryptoKey {
        SymmetricCryptoKey::Aes256CbcHmacKey(derive_shareable_key(
            self.0.clone(),
            "accesstoken",
            Some("sm-access-token"),
        ))
    }

    /// The organization key wrapped for the holder of the token, and the wrapping key wrapped for the organization.
    pub fn wrap(&self, org_key: &SymmetricCryptoKey) -> Result<(EncString, EncString)> {
        let key = self.key();
        let payload = json!({ "encryptionKey": org_key.to_base64().to_string() }).to_string();
        Ok((payload.encrypt_with_key(&key)?, key.to_base64().to_string().encrypt_with_key(org_key)?))
    }
}

pub struct AccessToken {
    pub id: Uuid,
    pub client_secret: String,
    pub seed: Seed,
}

impl AccessToken {
    /// Only the holder of the token can make this one.
    pub(crate) fn key(&self) -> SymmetricCryptoKey {
        self.seed.key()
    }

    pub fn unwrap_org_key(&self, encrypted_payload: &str) -> Result<SymmetricCryptoKey> {
        let payload: EncString = encrypted_payload.parse()?;
        let payload: String = payload.decrypt_with_key(&self.key()).context("The token doesn't fit the payload")?;
        let payload: Value = serde_json::from_str(&payload)?;
        let key = payload["encryptionKey"].as_str().ok_or_else(|| anyhow!("No key in the payload"))?;
        Ok(SymmetricCryptoKey::try_from(key.to_owned())?)
    }
}

impl std::fmt::Display for AccessToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{VERSION}.{}.{}:{}", self.id, self.client_secret, B64::from(self.seed.0.as_slice()))
    }
}

impl FromStr for AccessToken {
    type Err = anyhow::Error;

    // No part of the token in the errors, they may end up in a log
    fn from_str(token: &str) -> Result<Self> {
        let (login, seed) = token.trim().split_once(':').ok_or_else(|| anyhow!("The token has no key"))?;
        let [version, id, client_secret] = login.split('.').collect::<Vec<_>>()[..] else {
            bail!("The token has the wrong number of parts")
        };
        if version != VERSION {
            bail!("The token has an unknown version")
        }
        let seed: B64 = seed.parse().map_err(|_| anyhow!("The key of the token is not base64"))?;
        let seed =
            <[u8; 16]>::try_from(seed.as_bytes()).map_err(|_| anyhow!("The key of the token has a wrong length"))?;
        Ok(Self {
            id: id.parse().map_err(|_| anyhow!("The id of the token is invalid"))?,
            client_secret: client_secret.to_owned(),
            seed: Seed(Zeroizing::new(seed)),
        })
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_crypto::SymmetricKeyAlgorithm;

    use super::*;

    /// The test vector of the GPL crate `bitwarden-core`, so the format and the derived key are Bitwarden's
    #[test]
    fn matches_bitwardens_test_vector() {
        let text = "0.ec2c1d46-6a4b-4751-a310-af9601317f2d.C2IgxjjLF7qSshsbwe8JGcbM075YXw:X8vbvA0bduihIDe/qrzIQQ==";
        let token: AccessToken = text.parse().unwrap();
        assert_eq!(token.id.to_string(), "ec2c1d46-6a4b-4751-a310-af9601317f2d");
        assert_eq!(token.client_secret, "C2IgxjjLF7qSshsbwe8JGcbM075YXw");
        assert_eq!(
            token.seed.key().to_base64().to_string(),
            "H9/oIRLtL9nGCQOVDjSMoEbJsjWXSOCb3qeyDt6ckzS3FhyboEDWyTP/CQfbIszNmAVg2ExFganG1FVFGXO/Jg=="
        );
        assert_eq!(token.to_string(), text);
    }

    #[test]
    fn only_the_right_seed_unwraps_the_organization_key() {
        let org_key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let token = |seed| AccessToken {
            id: Uuid::nil(),
            client_secret: String::new(),
            seed,
        };
        let seed = Seed::random();
        let (payload, _) = seed.wrap(&org_key).unwrap();
        let unwrapped = token(seed).unwrap_org_key(&payload.to_string()).unwrap();
        assert_eq!(unwrapped.to_base64().to_string(), org_key.to_base64().to_string());
        assert!(token(Seed::random()).unwrap_org_key(&payload.to_string()).is_err());
    }

    #[test]
    fn malformed_tokens_are_refused() {
        for text in [
            "",
            "0.ec2c1d46-6a4b-4751-a310-af9601317f2d.secret",
            "1.ec2c1d46-6a4b-4751-a310-af9601317f2d.secret:X8vbvA0bduihIDe/qrzIQQ==",
            "ec2c1d46-6a4b-4751-a310-af9601317f2d.secret:X8vbvA0bduihIDe/qrzIQQ==",
            "0.not-a-uuid.secret:X8vbvA0bduihIDe/qrzIQQ==",
            "0.ec2c1d46-6a4b-4751-a310-af9601317f2d.secret:X8vb",
        ] {
            assert!(text.parse::<AccessToken>().is_err(), "{text}");
        }
    }
}
