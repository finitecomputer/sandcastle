//! A release image's root disk, built on the engine's host (trust.rs):
//! every layer checked against its config's `rootfs.diff_ids` before any
//! of it is unpacked, then each applied to a staging tree in order by the
//! same code a build VM's guest runs (`sandcastle_guest::linux::unpack`),
//! then the disk made from the tree (`mke2fs -d`), and the tree removed.

use std::io::Read;
use std::path::{Path, PathBuf};

use sandcastle_guest::layer::{compression, Compression};
use sandcastle_guest::linux::unpack::{apply, decoded, Applied};
use sandcastle_rootfs::{Descriptor, Digest};
use sha2::Digest as _;

/// The layers' digests, uncompressed, against the config's `diff_ids`, in
/// order: every one, before anything is unpacked. A layer stored
/// uncompressed (a `docker save` tar's) whose blob digest is its diff id
/// was hashed when it was stored, and is not read again.
pub fn check(layers: &[Descriptor], blobs: &[PathBuf], diff_ids: &[Digest]) -> Result<Vec<Compression>, String> {
    if layers.len() != diff_ids.len() || layers.len() != blobs.len() {
        return Err(format!("{} layers, {} blobs and {} diff ids: the image's config names other layers", layers.len(), blobs.len(), diff_ids.len()));
    }
    let mut kinds = Vec::with_capacity(layers.len());
    for ((l, blob), id) in layers.iter().zip(blobs).zip(diff_ids) {
        let c = compression(&l.media_type).ok_or_else(|| format!("layer {}: media type {}", l.digest, l.media_type))?;
        if !(c == Compression::None && l.digest == *id) {
            let f = std::fs::File::open(blob).map_err(|e| format!("layer {}: {e}", l.digest))?;
            let mut r = decoded(f, c);
            let mut h = sha2::Sha256::default();
            let mut buf = vec![0u8; 1 << 20];
            // Bounded by the layer's decompressed length.
            loop {
                let n = r.read(&mut buf).map_err(|e| format!("layer {}: {e}", l.digest))?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            let got = Digest::parse(&format!("sha256:{}", hex::encode(h.finalize()))).expect("a sha256");
            if got != *id {
                return Err(format!("layer {} unpacks to {got}, not {id}, its config's diff id", l.digest));
            }
        }
        kinds.push(c);
    }
    Ok(kinds)
}

/// `target`, an ext4 of `bytes`, made from the layers: checked (`check`),
/// applied to `staging` in order, the disk made from it, the tree removed.
pub fn build(staging: &Path, target: &Path, bytes: u64, layers: &[Descriptor], blobs: &[PathBuf], diff_ids: &[Digest]) -> Result<Applied, String> {
    let kinds = check(layers, blobs, diff_ids)?;
    let result = (|| {
        if staging.exists() {
            std::fs::remove_dir_all(staging).map_err(|e| format!("clearing the staging tree: {e}"))?;
        }
        std::fs::create_dir_all(staging).map_err(|e| format!("the staging tree: {e}"))?;
        let mut total = Applied::default();
        for ((l, blob), c) in layers.iter().zip(blobs).zip(kinds) {
            let f = std::fs::File::open(blob).map_err(|e| format!("layer {}: {e}", l.digest))?;
            let a = apply(f, c, staging).map_err(|e| format!("layer {}: unpacking: {e}", l.digest))?;
            total.entries += a.entries;
            total.whiteouts += a.whiteouts;
            total.skipped += a.skipped;
            total.specials += a.specials;
            total.xattrs += a.xattrs;
        }
        sandcastle_rootfs::ext4::make(target, bytes, false, Some(staging)).map_err(|e| e.to_string())?;
        Ok(total)
    })();
    let _ = std::fs::remove_dir_all(staging);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A layer: `entries` as (path, contents), a link as `-> target`, a
    /// directory as a path ending in `/`, gzip'd if `gzip`.
    fn layer(dir: &Path, name: &str, entries: &[(&str, &str)], gzip: bool) -> (Descriptor, PathBuf, Digest) {
        let mut tar = tar::Builder::new(Vec::new());
        // SAFETY: getuid and getgid have no preconditions.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        for (path, body) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_uid(uid as u64);
            h.set_gid(gid as u64);
            h.set_mtime(1_700_000_000);
            if let Some(to) = body.strip_prefix("-> ") {
                h.set_entry_type(tar::EntryType::Symlink);
                h.set_mode(0o777);
                h.set_size(0);
                tar.append_link(&mut h, path, to).unwrap();
            } else if path.ends_with('/') {
                h.set_entry_type(tar::EntryType::Directory);
                h.set_mode(0o755);
                h.set_size(0);
                tar.append_data(&mut h, path, std::io::empty()).unwrap();
            } else {
                h.set_entry_type(tar::EntryType::Regular);
                h.set_mode(0o644);
                h.set_size(body.len() as u64);
                tar.append_data(&mut h, path, body.as_bytes()).unwrap();
            }
        }
        let plain = tar.into_inner().unwrap();
        let diff_id = Digest::of(&plain);
        let (bytes, media) = if gzip {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            std::io::Write::write_all(&mut e, &plain).unwrap();
            (e.finish().unwrap(), "application/vnd.oci.image.layer.v1.tar+gzip")
        } else {
            (plain, "application/vnd.oci.image.layer.v1.tar")
        };
        let path = dir.join(name);
        std::fs::write(&path, &bytes).unwrap();
        (Descriptor { media_type: media.into(), digest: Digest::of(&bytes), size: bytes.len() as u64, platform: None }, path, diff_id)
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("sandcastle-direct-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// What `debugfs` says of `path` in the ext4 at `disk`, read without
    /// mounting it: a file's contents, or a directory's names.
    fn debugfs(disk: &Path, request: &str) -> String {
        let out = std::process::Command::new("/usr/sbin/debugfs").args(["-R", request]).arg(disk).output().expect("debugfs runs");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// Goal: a release image's root, built on the host, holds what its
    /// layers say, whiteouts applied, as a build VM's would: a file a lower
    /// layer put and a higher one whited out is gone; an opaque directory
    /// keeps only the higher layer's; a file a higher layer replaced is the
    /// higher one's; links stay links. Method: two layers (gzip'd, and
    /// plain as `docker save` stores them), the disk read back with
    /// debugfs, unmounted.
    #[test]
    fn a_release_images_layers_apply_to_its_disk() {
        let d = scratch("apply");
        let lower = layer(&d, "lower", &[("etc/", ""), ("etc/keep", "kept"), ("etc/gone", "whited out"), ("etc/changed", "old"), ("opt/", ""), ("opt/old", "opaque took it"), ("bin/", ""), ("bin/sh", "a shell")], true);
        let upper = layer(&d, "upper", &[("etc/.wh.gone", ""), ("etc/changed", "new"), ("opt/", ""), ("opt/.wh..wh..opq", ""), ("opt/new", "after the opaque"), ("etc/sh", "-> /bin/sh")], false);
        let (layers, blobs, ids): (Vec<_>, Vec<_>, Vec<_>) = [lower, upper].into_iter().fold((vec![], vec![], vec![]), |mut v, (l, b, i)| {
            v.0.push(l);
            v.1.push(b);
            v.2.push(i);
            v
        });
        let disk = d.join("root.ext4");
        let applied = build(&d.join("staging"), &disk, 64 << 20, &layers, &blobs, &ids).expect("the disk builds");
        assert_eq!(applied.whiteouts, 2, "{applied:?}");
        assert!(!d.join("staging").exists(), "the staging tree is removed");
        assert_eq!(debugfs(&disk, "cat /etc/keep"), "kept");
        assert_eq!(debugfs(&disk, "cat /etc/changed"), "new");
        assert_eq!(debugfs(&disk, "cat /opt/new"), "after the opaque");
        let etc = debugfs(&disk, "ls -l /etc");
        assert!(!etc.contains("gone"), "{etc}");
        assert!(!debugfs(&disk, "ls -l /opt").contains("old"));
        assert!(debugfs(&disk, "stat /etc/sh").contains("Fast link dest: \"/bin/sh\""), "{}", debugfs(&disk, "stat /etc/sh"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Goal: a layer that is not what its config says is refused before
    /// anything is unpacked, compressed or not: the host trusts the config
    /// (by its id) and reaches the layers only through its diff ids.
    /// Invalid: a gzip'd layer whose tar differs; a plain layer whose blob
    /// differs; a config naming fewer layers than the image has.
    #[test]
    fn a_layer_its_config_does_not_name_is_refused_before_unpacking() {
        let d = scratch("check");
        let (l, b, _) = layer(&d, "a", &[("evil", "x")], true);
        let (_, _, other) = layer(&d, "b", &[("good", "y")], true);
        let staging = d.join("staging");
        let err = build(&staging, &d.join("root.ext4"), 64 << 20, std::slice::from_ref(&l), std::slice::from_ref(&b), std::slice::from_ref(&other)).unwrap_err();
        assert!(err.contains("not sha256:"), "{err}");
        assert!(!staging.exists() && !d.join("root.ext4").exists(), "nothing unpacked, no disk");
        let (pl, pb, _) = layer(&d, "plain", &[("evil", "x")], false);
        assert!(check(std::slice::from_ref(&pl), std::slice::from_ref(&pb), std::slice::from_ref(&other)).is_err());
        assert!(check(&[l.clone(), pl], &[b.clone(), pb], std::slice::from_ref(&other)).unwrap_err().contains("diff ids"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
