//! A box's release images: the images whose root disk the engine builds on
//! its own host, from a staging tree (`mke2fs -d`), not in a build VM. On a
//! Mac the engine runs in a Linux VM, so a build VM is a VM nested in it:
//! the Hermes image's 3.9 GB took 29 minutes there, against minutes here.
//!
//! The trust is this list alone: a file the box's release writes, owned by
//! root and writable by no one else, in a directory the same, naming each
//! image by its id (its config's digest, as `docker image inspect` names
//! it). The engine reads it when a build starts, so an upgrade's new list
//! needs no restart. An image not on it builds in a VM, as every image did;
//! so does every image when the file is unset, missing or malformed. The id
//! the engine checks is the one it computed from the image's own config
//! bytes, never a name, a reference or anything a caller says; the config
//! commits to the layers through `rootfs.diff_ids`, which the host build
//! checks every layer against before it unpacks any of it.

use std::collections::BTreeSet;

use sandcastle_rootfs::Digest;
use serde::Deserialize;
use thiserror::Error;

/// The file's limits: its bytes and its images.
pub const FILE_BYTES_MAX: u64 = 64 << 10;
pub const IMAGES_MAX: usize = 256;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TrustError {
    #[error("{0}")]
    Io(String),
    #[error("{what} is owned by uid {uid} with mode {mode:o}: it must be root's, writable by root alone")]
    Owner { what: &'static str, uid: u32, mode: u32 },
    #[error("not a regular file")]
    NotAFile,
    #[error("larger than {FILE_BYTES_MAX} bytes")]
    TooLarge,
    #[error("malformed: {0}")]
    Malformed(String),
    #[error("{0} images pass the limit of {IMAGES_MAX}")]
    TooMany(usize),
}

/// Where a build runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Build {
    /// On the engine's host, from a staging tree: a release image.
    Host,
    /// In a build VM, as every other image.
    Vm,
}

/// The file: `{"images": ["sha256:<64 hex>", ...]}`.
pub fn parse(bytes: &[u8]) -> Result<BTreeSet<Digest>, TrustError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct File {
        images: Vec<Digest>,
    }
    if bytes.len() as u64 > FILE_BYTES_MAX {
        return Err(TrustError::TooLarge);
    }
    let f: File = serde_json::from_slice(bytes).map_err(|e| TrustError::Malformed(e.to_string()))?;
    if f.images.len() > IMAGES_MAX {
        return Err(TrustError::TooMany(f.images.len()));
    }
    Ok(f.images.into_iter().collect())
}

/// Root's, and writable by root alone: the file and its directory.
pub fn check_owner(what: &'static str, uid: u32, mode: u32) -> Result<(), TrustError> {
    if uid != 0 || mode & 0o022 != 0 {
        return Err(TrustError::Owner { what, uid, mode: mode & 0o7777 });
    }
    Ok(())
}

/// Where `image` (its id, the engine's own computation) builds, given the
/// list as read: on the host only when the list was read whole and names
/// it.
pub fn build_for(list: &Result<Option<BTreeSet<Digest>>, TrustError>, image: &Digest) -> Build {
    match list {
        Ok(Some(images)) if images.contains(image) => Build::Host,
        _ => Build::Vm,
    }
}

/// The list at `path`, if the engine names one: read without following a
/// link, its owner and its directory's checked first.
#[cfg(target_os = "linux")]
pub fn read(path: Option<&std::path::Path>) -> Result<Option<BTreeSet<Digest>>, TrustError> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let Some(path) = path else { return Ok(None) };
    let dir = path.parent().ok_or_else(|| TrustError::Io("a file with no directory".into()))?;
    let d = std::fs::metadata(dir).map_err(|e| TrustError::Io(format!("{}: {e}", dir.display())))?;
    check_owner("its directory", d.uid(), d.mode())?;
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| TrustError::Io(format!("{}: {e}", path.display())))?;
    let m = f.metadata().map_err(|e| TrustError::Io(e.to_string()))?;
    if !m.is_file() {
        return Err(TrustError::NotAFile);
    }
    check_owner("the file", m.uid(), m.mode())?;
    let mut bytes = Vec::new();
    (&mut f).take(FILE_BYTES_MAX + 1).read_to_end(&mut bytes).map_err(|e| TrustError::Io(e.to_string()))?;
    parse(&bytes).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(c: char) -> Digest {
        Digest::parse(&format!("sha256:{}", c.to_string().repeat(64))).unwrap()
    }

    /// Goal: a release image (its id on the list) builds on the host; any
    /// other image, or every image when the list is unset or unreadable,
    /// builds in a VM. Method: the decision over each kind of list.
    #[test]
    fn only_a_listed_image_builds_on_the_host() {
        let listed: Result<Option<BTreeSet<Digest>>, TrustError> = Ok(Some([d('a'), d('b')].into()));
        assert_eq!(build_for(&listed, &d('a')), Build::Host);
        assert_eq!(build_for(&listed, &d('b')), Build::Host);
        // another image, its id one the release never named
        assert_eq!(build_for(&listed, &d('c')), Build::Vm);
        // no list: the engine names none
        assert_eq!(build_for(&Ok(None), &d('a')), Build::Vm);
        // a list that could not be read whole trusts nothing
        assert_eq!(build_for(&Err(TrustError::TooLarge), &d('a')), Build::Vm);
        assert_eq!(build_for(&Err(TrustError::Owner { what: "the file", uid: 1000, mode: 0o644 }), &d('a')), Build::Vm);
    }

    /// Goal: the file says images by id, and nothing else. Valid: a list,
    /// an empty one. Invalid: a name instead of a digest, another field
    /// (a flag would be one), too many, too large, not JSON.
    #[test]
    fn the_file_names_ids_alone() {
        let a = format!("sha256:{}", "a".repeat(64));
        assert_eq!(parse(format!(r#"{{"images": ["{a}"]}}"#).as_bytes()).unwrap(), [d('a')].into());
        assert_eq!(parse(br#"{"images": []}"#).unwrap(), BTreeSet::new());
        assert!(matches!(parse(br#"{"images": ["fragment-hermes:latest"]}"#), Err(TrustError::Malformed(_))));
        assert!(matches!(parse(format!(r#"{{"images": ["{a}"], "all": true}}"#).as_bytes()), Err(TrustError::Malformed(_))));
        assert!(matches!(parse(b"images: all"), Err(TrustError::Malformed(_))));
        let many = (0..=IMAGES_MAX).map(|i| format!("\"sha256:{i:064x}\"")).collect::<Vec<_>>().join(",");
        assert_eq!(parse(format!(r#"{{"images": [{many}]}}"#).as_bytes()), Err(TrustError::TooMany(IMAGES_MAX + 1)));
        assert_eq!(parse(&vec![b' '; FILE_BYTES_MAX as usize + 1]), Err(TrustError::TooLarge));
    }

    /// Goal: a list root does not own is not read. Method: the file as
    /// this (unprivileged) test's own, in a directory it owns.
    #[test]
    fn a_list_a_user_owns_is_refused() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let dir = std::env::temp_dir().join(format!("sandcastle-trust-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("images.json");
        std::fs::write(&f, format!(r#"{{"images": ["sha256:{}"]}}"#, "a".repeat(64))).unwrap();
        let read = read(Some(&f));
        assert!(matches!(read, Err(TrustError::Owner { .. })), "{read:?}");
        assert_eq!(build_for(&read, &d('a')), Build::Vm);
        assert_eq!(super::read(None), Ok(None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Goal: only root can name a release image. Valid: root's, 0644 or
    /// 0755. Invalid: another owner, or writable by its group or others.
    #[test]
    fn the_file_and_its_directory_are_roots_alone() {
        assert!(check_owner("the file", 0, 0o100644).is_ok());
        assert!(check_owner("its directory", 0, 0o40755).is_ok());
        assert!(check_owner("the file", 0, 0o100600).is_ok());
        assert!(check_owner("the file", 501, 0o100644).is_err());
        assert!(check_owner("the file", 0, 0o100664).is_err());
        assert!(check_owner("its directory", 0, 0o40777).is_err());
        assert!(check_owner("the file", 0, 0o100646).is_err());
    }
}
