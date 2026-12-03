//! A release image's root disk, built on the engine's host (trust.rs):
//! every layer checked against its config's `rootfs.diff_ids` before any
//! of it is unpacked, then each applied in order to a staging tree by the
//! same code a build VM's guest runs (`sandcastle_guest::linux::unpack`),
//! then the disk made from the tree (`mke2fs -d`).
//!
//! - **Confined, whatever a layer says.** The unpacking runs in a process
//!   of its own (the engine's `unpack` command), handed the checked layers
//!   as open files, which chroots into the tree first: an absolute path, a
//!   `..`, a link followed (by a write, a whiteout or an extended
//!   attribute) and a hard link's target all resolve inside it. The engine
//!   is root; a listed image's hostile layer would otherwise reach the host
//!   as root.
//! - **What is unpacked is what was checked.** Each layer's file is opened
//!   once, its decoded bytes hashed (no more than the largest disk the
//!   engine makes, `DECODED_BYTES_MAX`), and that same open file, rewound,
//!   is what the unpacker reads.
//! - **Private.** Each build works in a directory of its own that only
//!   root may enter (the engine's clients traverse its state directory),
//!   so no client adds to a tree being built, and a build abandoned by a
//!   dropped request never shares paths with the next.

use std::fs::File;
use std::io::{Read, Seek};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use sandcastle_guest::layer::{compression, Compression};
use sandcastle_guest::linux::unpack::{apply, decoded, Applied};
use sandcastle_rootfs::{Descriptor, Digest};
use sha2::Digest as _;

/// All the layers' decoded bytes together: no more than the largest disk
/// the engine makes, which they must fit.
pub const DECODED_BYTES_MAX: u64 = sandcastle_rootfs::ext4::DISK_BYTES_MAX;

/// Why a host build did not happen.
#[derive(Debug)]
pub enum HostBuildError {
    /// The image is not what its config says (or says too little to tell):
    /// it builds in a VM, as an image not on the list does.
    Ineligible(String),
    /// The host build of a checked image failed.
    Failed(String),
}

/// The layers checked against the config's `diff_ids`, in order, before
/// any is unpacked: each blob opened once, its decoded bytes hashed, the
/// same file handed back rewound, with how it is compressed.
pub fn check(layers: &[Descriptor], blobs: &[PathBuf], diff_ids: &[Digest]) -> Result<Vec<(File, Compression)>, String> {
    if layers.is_empty() {
        return Err("an image with no layers".into());
    }
    if layers.len() != diff_ids.len() || layers.len() != blobs.len() || layers.len() > sandcastle_rootfs::LAYERS_MAX {
        return Err(format!("{} layers, {} blobs and {} diff ids: the image's config names other layers", layers.len(), blobs.len(), diff_ids.len()));
    }
    let mut decoded_total = 0u64;
    let mut checked = Vec::with_capacity(layers.len());
    for ((l, blob), id) in layers.iter().zip(blobs).zip(diff_ids) {
        let c = compression(&l.media_type).ok_or_else(|| format!("layer {}: media type {}", l.digest, l.media_type))?;
        let mut f = File::open(blob).map_err(|e| format!("layer {}: {e}", l.digest))?;
        let mut h = sha2::Sha256::default();
        {
            let mut r = decoded(&f, c);
            let mut buf = vec![0u8; 1 << 20];
            // Bounded by DECODED_BYTES_MAX across the layers.
            loop {
                let n = r.read(&mut buf).map_err(|e| format!("layer {}: {e}", l.digest))?;
                if n == 0 {
                    break;
                }
                decoded_total += n as u64;
                if decoded_total > DECODED_BYTES_MAX {
                    return Err(format!("the layers decode past {DECODED_BYTES_MAX} bytes"));
                }
                h.update(&buf[..n]);
            }
        }
        let got = Digest::parse(&format!("sha256:{}", hex::encode(h.finalize()))).expect("a sha256");
        if got != *id {
            return Err(format!("layer {} unpacks to {got}, not {id}, its config's diff id", l.digest));
        }
        f.rewind().map_err(|e| format!("layer {}: {e}", l.digest))?;
        checked.push((f, c));
    }
    Ok(checked)
}

fn kind_name(c: Compression) -> &'static str {
    match c {
        Compression::None => "none",
        Compression::Gzip => "gzip",
        Compression::Zstd => "zstd",
    }
}

/// `kind_name`'s inverse: the `unpack` command's arguments.
pub fn kind(name: &str) -> Option<Compression> {
    [Compression::None, Compression::Gzip, Compression::Zstd].into_iter().find(|c| kind_name(*c) == name)
}

/// The descriptor the `unpack` command reads layer `i` from.
pub const fn layer_fd(i: usize) -> i32 {
    3 + i as i32
}

/// The `unpack` command's work, in its own process: `layers` (its open
/// files) applied in order to the tree at `staging`, after this process
/// chroots into it. Root's alone (chroot), and the process ends after: it
/// never leaves the tree.
pub fn unpack_confined(staging: &Path, layers: Vec<(File, Compression)>) -> Result<Applied, String> {
    let root = std::ffi::CString::new(staging.as_os_str().as_bytes()).map_err(|_| "a NUL in the staging path".to_string())?;
    // SAFETY: chroot and prctl with a NUL-terminated path and constant
    // arguments; this process does nothing after but unpack and exit.
    unsafe {
        if libc::chroot(root.as_ptr()) != 0 {
            return Err(format!("chroot into the staging tree: {}", std::io::Error::last_os_error()));
        }
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(format!("no_new_privs: {}", std::io::Error::last_os_error()));
        }
    }
    std::env::set_current_dir("/").map_err(|e| format!("the tree's root: {e}"))?;
    let mut total = Applied::default();
    for (i, (f, c)) in layers.into_iter().enumerate() {
        let a = apply(f, c, Path::new("/")).map_err(|e| format!("layer {i}: unpacking: {e}"))?;
        total.entries += a.entries;
        total.whiteouts += a.whiteouts;
        total.skipped += a.skipped;
        total.specials += a.specials;
        total.xattrs += a.xattrs;
    }
    Ok(total)
}

/// An ext4 of `bytes` at `work/root.ext4`, made from the layers: checked
/// (`check`; a layer not its config's makes the image `Ineligible`), each
/// applied in order to `work/root` by `unpacker`'s `unpack` command (the
/// engine's own binary, `/proc/self/exe`) confined to it, then the disk
/// made from the tree and the tree removed. `work` is a directory of this
/// build's alone, root's (`private_dir`).
pub fn build(unpacker: &Path, work: &Path, bytes: u64, layers: &[Descriptor], blobs: &[PathBuf], diff_ids: &[Digest]) -> Result<(PathBuf, Applied), HostBuildError> {
    use std::os::unix::process::CommandExt;
    let checked = check(layers, blobs, diff_ids).map_err(HostBuildError::Ineligible)?;
    let failed = HostBuildError::Failed;
    let staging = work.join("root");
    std::fs::create_dir(&staging).map_err(|e| failed(format!("the staging tree: {e}")))?;
    // Each layer's file, moved above the descriptors the command reads
    // from (3, 4, ...), so placing one never closes another not yet placed.
    let high = layer_fd(checked.len()) + 16;
    let mut held = Vec::with_capacity(checked.len());
    for (f, _) in &checked {
        // SAFETY: fcntl F_DUPFD_CLOEXEC on an open descriptor this holds.
        let fd = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_DUPFD_CLOEXEC, high) };
        if fd < 0 {
            return Err(failed(format!("a layer's descriptor: {}", std::io::Error::last_os_error())));
        }
        // SAFETY: fd was just made, and is owned here alone.
        held.push(unsafe { <File as std::os::fd::FromRawFd>::from_raw_fd(fd) });
    }
    let fds: Vec<i32> = held.iter().map(|f| f.as_raw_fd()).collect();
    let mut cmd = std::process::Command::new(unpacker);
    cmd.arg("unpack").arg(&staging).stdin(std::process::Stdio::null());
    for (_, c) in &checked {
        cmd.arg(kind_name(*c));
    }
    // SAFETY: dup2 between descriptors this process holds, between fork and
    // exec; dup2 clears close-on-exec on the copy alone.
    unsafe {
        cmd.pre_exec(move || {
            for (i, fd) in fds.iter().enumerate() {
                if libc::dup2(*fd, layer_fd(i)) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let out = cmd.output().map_err(|e| failed(format!("running the unpacker: {e}")))?;
    drop(held);
    if !out.status.success() {
        return Err(failed(format!("unpacking ({}): {}", out.status, String::from_utf8_lossy(&out.stderr).trim().chars().take(2000).collect::<String>())));
    }
    let said = String::from_utf8_lossy(&out.stdout);
    let n: Vec<u64> = said.split_whitespace().filter_map(|w| w.parse().ok()).collect();
    let [entries, whiteouts, skipped, specials, xattrs] = n[..] else { return Err(failed(format!("the unpacker said {said:?}"))) };
    let disk = work.join("root.ext4");
    sandcastle_rootfs::ext4::make(&disk, bytes, false, Some(&staging)).map_err(|e| failed(e.to_string()))?;
    let _ = std::fs::remove_dir_all(&staging);
    Ok((disk, Applied { entries, whiteouts, skipped, specials, xattrs }))
}

/// A new directory under `parent`, named `<prefix>-<random>`, made 0700
/// from the start: one build's, root's alone.
pub fn private_dir(parent: &Path, prefix: &str, random: &str) -> std::io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let d = parent.join(format!("{prefix}-{random}"));
    std::fs::DirBuilder::new().mode(0o700).create(&d)?;
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A layer of regular files, gzip'd if `gzip`: its descriptor, blob and
    /// diff id. (The disk itself is built by tests/host_build.rs, as root.)
    fn layer(dir: &Path, name: &str, entries: &[(&str, &str)], gzip: bool) -> (Descriptor, PathBuf, Digest) {
        let mut tar = tar::Builder::new(Vec::new());
        for (path, body) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Regular);
            h.set_mode(0o644);
            h.set_size(body.len() as u64);
            tar.append_data(&mut h, path, body.as_bytes()).unwrap();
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

    /// Goal: a layer that is not what its config says is refused before
    /// anything is unpacked, compressed or not, and the image is
    /// `Ineligible` (it builds in a VM), not failed. Invalid: a gzip'd
    /// layer whose tar differs; a plain layer whose bytes differ though
    /// its file is named for the diff id (a cached blob gone bad); a config
    /// naming fewer layers than the image has.
    #[test]
    fn a_layer_its_config_does_not_name_is_refused_before_unpacking() {
        let d = scratch("check");
        let (l, b, _) = layer(&d, "a", &[("evil", "x")], true);
        let (_, _, other) = layer(&d, "b", &[("good", "y")], true);
        let work = d.join("work");
        std::fs::create_dir(&work).unwrap();
        let err = build(Path::new("/nonexistent"), &work, 64 << 20, std::slice::from_ref(&l), std::slice::from_ref(&b), std::slice::from_ref(&other)).unwrap_err();
        assert!(matches!(&err, HostBuildError::Ineligible(e) if e.contains("not sha256:")), "{err:?}");
        assert_eq!(std::fs::read_dir(&work).unwrap().count(), 0, "nothing unpacked, no disk");
        // a plain layer named for its diff id whose bytes are not that
        let (mut pl, pb, pid) = layer(&d, "plain", &[("good", "y")], false);
        std::fs::write(&pb, b"not the layer it was").unwrap();
        pl.digest = pid.clone();
        assert!(check(std::slice::from_ref(&pl), std::slice::from_ref(&pb), std::slice::from_ref(&pid)).unwrap_err().contains("unpacks to"));
        assert!(check(&[l.clone(), pl], &[b.clone(), pb], std::slice::from_ref(&other)).unwrap_err().contains("diff ids"));
        // an image of no layers (a pull may say so): the VM builds it
        let none = build(Path::new("/nonexistent"), &work, 64 << 20, &[], &[], &[]).unwrap_err();
        assert!(matches!(&none, HostBuildError::Ineligible(e) if e.contains("no layers")), "{none:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Goal: what the unpacker is handed is the bytes that were checked:
    /// the same open file, rewound. Method: a checked layer's file read
    /// back whole, after its blob on disk is replaced.
    #[test]
    fn the_checked_file_is_the_one_handed_on() {
        let d = scratch("same");
        let (l, b, id) = layer(&d, "a", &[("good", "y")], true);
        let mut checked = check(std::slice::from_ref(&l), std::slice::from_ref(&b), std::slice::from_ref(&id)).unwrap();
        let want = std::fs::read(&b).unwrap();
        std::fs::remove_file(&b).unwrap();
        std::fs::write(&b, b"swapped after the check").unwrap();
        let mut got = Vec::new();
        checked[0].0.read_to_end(&mut got).unwrap();
        assert_eq!(got, want);
        assert_eq!(checked[0].1, Compression::Gzip);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Goal: a build's directory is root's alone from the moment it exists:
    /// made 0700, never made then narrowed.
    #[test]
    fn a_builds_directory_is_private_from_the_start() {
        use std::os::unix::fs::PermissionsExt;
        let d = scratch("private");
        let w = private_dir(&d, "host-build", "0123").unwrap();
        assert_eq!(std::fs::metadata(&w).unwrap().permissions().mode() & 0o777, 0o700);
        assert!(private_dir(&d, "host-build", "0123").is_err(), "never reused");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn kinds_name_themselves() {
        for c in [Compression::None, Compression::Gzip, Compression::Zstd] {
            assert_eq!(kind(kind_name(c)), Some(c));
        }
        assert_eq!(kind("bzip2"), None);
    }
}
