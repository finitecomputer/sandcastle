//! The secrets a home makes itself (docs/nitro-home.md, "Secrets"): none
//! of them is made on the operator's machine, so none was ever outside the
//! home.
//!
//! - **Lasting**, derived from the home's own key: the cell's host secret
//!   (what the cell seals its stored values with) and the fleet bucket's
//!   seal key (celld's `CELLD_BUCKET_SEAL`). The home's key is a data key
//!   KMS made at the home's first boot, released only to its image, its
//!   wrapped form kept beside its bucket's counter (entry.sh). Each secret
//!   is HKDF-SHA256 of that key under a label of its own, so knowing one
//!   tells nothing of the other.
//! - **Fresh at each boot**, since nothing they sign outlives a restart:
//!   the door's own secret (its sign-in flows and states, ten minutes at
//!   most), the cell's secret at the door (its WorkOS key: the cell and the
//!   door start together), and the code store's key (the cell's tokens for
//!   macrofiche, fifteen minutes at most).
//!
//! The store's names are fragment's own (`store::Bound::conventional`),
//! which the release's cell config binds.

use std::collections::BTreeMap;

use base64::Engine as _;
use ring::rand::SecureRandom;
use ring::signature::KeyPair as _;

/// The cell's host secret, lasting.
pub const HOST_SECRET: &str = "store/fragment-host-secret";
/// The fleet bucket's seal key (base64, unpadded, as celld reads it),
/// lasting.
pub const BUCKET_SEAL_KEY: &str = "bucket-seal.key";
/// The code store's private key (PKCS#8 P-256 PEM), the cell's.
pub const CODESTORE_KEY: &str = "store/fragment-codestorage-private-key";
/// Its public half (SPKI PEM), macrofiche's `pem_file`.
pub const CODESTORE_PUBLIC: &str = "codestorage.pub.pem";
/// The cell's secret at the door (its `WORKOS_KEY`).
pub const DOOR_CLIENT_SECRET: &str = "store/fragment-workos-api-key";
/// Its SHA-256 (hex), the door's `clients[0].client_secret_sha256`.
pub const DOOR_CLIENT_SHA256: &str = "door-client.sha256";
/// The door's own secret (its `secret_file`).
pub const DOOR_SECRET: &str = "door/secret";

/// Every file `made` writes: what a bundle may not hold.
pub const NAMES: [&str; 7] = [HOST_SECRET, BUCKET_SEAL_KEY, CODESTORE_KEY, CODESTORE_PUBLIC, DOOR_CLIENT_SECRET, DOOR_CLIENT_SHA256, DOOR_SECRET];

/// The home's key: what `nitro-key new` makes and `wake` releases.
pub const KEY_BYTES: usize = 32;

const SALT: &[u8] = b"fragment home secrets";
const HOST_SECRET_LABEL: &[u8] = b"the cell's host secret v1";
const BUCKET_SEAL_LABEL: &[u8] = b"the fleet bucket's seal key v1";

/// A P-256 SubjectPublicKeyInfo's DER before its uncompressed point
/// (macrofiche's `SPKI_P256_PREFIX`).
const SPKI_P256_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MadeError {
    #[error("the home's key is {KEY_BYTES} bytes, not {0}")]
    KeyLength(usize),
    #[error("the system's random source failed")]
    Random,
}

fn derived(key: &[u8], label: &[u8]) -> [u8; 32] {
    struct Len;
    impl ring::hkdf::KeyType for Len {
        fn len(&self) -> usize {
            32
        }
    }
    let prk = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, SALT).extract(key);
    let info = [label];
    let mut out = [0u8; 32];
    prk.expand(&info, Len).and_then(|okm| okm.fill(&mut out)).expect("32 bytes is within HKDF-SHA256's output");
    out
}

fn random<const N: usize>(rng: &dyn SecureRandom) -> Result<[u8; N], MadeError> {
    let mut b = [0u8; N];
    rng.fill(&mut b).map_err(|_| MadeError::Random)?;
    Ok(b)
}

fn pem(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).expect("base64 is ASCII")).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}

/// The home's secrets, by their files' names (`NAMES`): the lasting two
/// derived from `key`, the rest new from `rng`.
pub fn made(key: &[u8], rng: &dyn SecureRandom) -> Result<BTreeMap<String, String>, MadeError> {
    if key.len() != KEY_BYTES {
        return Err(MadeError::KeyLength(key.len()));
    }
    let alg = &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING;
    let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(alg, rng).map_err(|_| MadeError::Random)?;
    let pair = ring::signature::EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), rng).expect("ring reads the PKCS#8 it made");
    let mut spki = SPKI_P256_PREFIX.to_vec();
    spki.extend_from_slice(pair.public_key().as_ref());
    let client = format!("sk_home_{}", hex::encode(random::<24>(rng)?));
    let client_sha = hex::encode(ring::digest::digest(&ring::digest::SHA256, client.as_bytes()));
    let files = [
        (HOST_SECRET, hex::encode(derived(key, HOST_SECRET_LABEL))),
        (BUCKET_SEAL_KEY, base64::engine::general_purpose::STANDARD_NO_PAD.encode(derived(key, BUCKET_SEAL_LABEL))),
        (CODESTORE_KEY, pem("PRIVATE KEY", pkcs8.as_ref())),
        (CODESTORE_PUBLIC, pem("PUBLIC KEY", &spki)),
        (DOOR_CLIENT_SECRET, client),
        (DOOR_CLIENT_SHA256, client_sha),
        (DOOR_SECRET, hex::encode(random::<32>(rng)?)),
    ];
    Ok(files.into_iter().map(|(n, v)| (n.to_string(), v)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];

    #[test]
    fn the_lasting_two_follow_the_key_and_differ() {
        let rng = ring::rand::SystemRandom::new();
        let a = made(&KEY, &rng).unwrap();
        let b = made(&KEY, &rng).unwrap();
        assert_eq!(a.keys().map(String::as_str).collect::<Vec<_>>(), { let mut n = NAMES.to_vec(); n.sort(); n });
        assert_eq!(a[HOST_SECRET], b[HOST_SECRET], "the same key, the same host secret: what the cell sealed opens after a restart");
        assert_eq!(a[BUCKET_SEAL_KEY], b[BUCKET_SEAL_KEY], "and the same seal key: the bucket opens after a restart");
        let other = made(&[8; 32], &rng).unwrap();
        assert_ne!(a[HOST_SECRET], other[HOST_SECRET]);
        assert_ne!(a[BUCKET_SEAL_KEY], other[BUCKET_SEAL_KEY]);
        let host = hex::decode(&a[HOST_SECRET]).unwrap();
        let seal = base64::engine::general_purpose::STANDARD_NO_PAD.decode(&a[BUCKET_SEAL_KEY]).unwrap();
        assert_eq!((host.len(), seal.len()), (32, 32));
        assert_ne!(host, seal, "each its own label");
        assert_ne!(host, KEY.to_vec());
        assert_ne!(seal, KEY.to_vec());
        // their values, pinned (RFC 5869's HKDF-SHA256, computed apart): a
        // change to the derivation changes every home's host secret and
        // seal key, and nothing it sealed would open again
        assert_eq!(a[HOST_SECRET], "a06914e9ab076eb63d1b4324c4050fcda002da99fa609bb0d7c1e98b95b99bdf");
        assert_eq!(a[BUCKET_SEAL_KEY], "IAcWqDgGoGQw/mcvNOKLcw8wVAp73S1A6xFL9WoYito");
    }

    #[test]
    fn the_boots_own_are_new_each_boot() {
        let rng = ring::rand::SystemRandom::new();
        let a = made(&KEY, &rng).unwrap();
        let b = made(&KEY, &rng).unwrap();
        for n in [CODESTORE_KEY, CODESTORE_PUBLIC, DOOR_CLIENT_SECRET, DOOR_CLIENT_SHA256, DOOR_SECRET] {
            assert_ne!(a[n], b[n], "{n}");
        }
    }

    #[test]
    fn each_is_in_the_form_its_reader_takes() {
        let rng = ring::rand::SystemRandom::new();
        let a = made(&KEY, &rng).unwrap();
        // the door: a secret of at least 32 bytes, and the client's hash
        assert_eq!(a[DOOR_SECRET].len(), 64);
        assert!(a[DOOR_CLIENT_SECRET].starts_with("sk_home_") && a[DOOR_CLIENT_SECRET].len() == 8 + 48);
        assert_eq!(a[DOOR_CLIENT_SHA256], hex::encode(ring::digest::digest(&ring::digest::SHA256, a[DOOR_CLIENT_SECRET].as_bytes())));
        // the code store: a PKCS#8 P-256 key, and its point as SPKI
        let der = |pem: &str, label: &str| {
            let body: String = pem.strip_prefix(&format!("-----BEGIN {label}-----\n")).unwrap().strip_suffix(&format!("-----END {label}-----\n")).unwrap().chars().filter(|c| !c.is_whitespace()).collect();
            base64::engine::general_purpose::STANDARD.decode(body).unwrap()
        };
        let pkcs8 = der(&a[CODESTORE_KEY], "PRIVATE KEY");
        let pair = ring::signature::EcdsaKeyPair::from_pkcs8(&ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8, &rng).unwrap();
        let spki = der(&a[CODESTORE_PUBLIC], "PUBLIC KEY");
        assert_eq!(&spki[..26], &SPKI_P256_PREFIX);
        assert_eq!(&spki[26..], pair.public_key().as_ref());
        assert_eq!(spki[26], 0x04, "uncompressed");
        // a signature by the private half checks under the public one
        let sig = pair.sign(&rng, b"a token").unwrap();
        ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, &spki[26..]).verify(b"a token", sig.as_ref()).unwrap();
    }

    #[test]
    fn a_key_of_another_length_is_refused() {
        let rng = ring::rand::SystemRandom::new();
        assert_eq!(made(&[1; 31], &rng).unwrap_err(), MadeError::KeyLength(31));
        assert_eq!(made(&[], &rng).unwrap_err(), MadeError::KeyLength(0));
    }
}
