//! A release image's host build (src/linux/direct.rs) through the engine's
//! own `unpack` command, as root: a root disk built from layers, and
//! hostile layers that reach nothing outside the build's tree, whatever
//! they say.
//!
//! Root's (chroot, chown, mknod): `cargo test -p sandcastle-engine --test
//! host_build --no-run`, then the test binary as root with `--ignored`
//! (CI: .github/workflows/ci.yml, "the host build, as root").

#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};

use sandcastle_engine::linux::direct::{build, private_dir, HostBuildError};
use sandcastle_rootfs::{Descriptor, Digest};

const ENGINE: &str = env!("CARGO_BIN_EXE_sandcastle-engine");

/// One entry of a layer: its raw name (absolute and `..` names allowed, as
/// a hostile layer has them), its kind, and its link target or contents.
enum E<'a> {
    Dir(&'a str),
    File(&'a str, &'a str),
    Symlink(&'a str, &'a str),
    Hardlink(&'a str, &'a str),
    CharDev(&'a str, u32, u32),
    /// A file with an extended attribute (a PAX record).
    FileXattr(&'a str, &'a str, &'a str, &'a [u8]),
}

fn header(kind: tar::EntryType, name: &str, mode: u32, size: u64) -> tar::Header {
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(kind);
    h.set_mode(mode);
    h.set_uid(0);
    h.set_gid(0);
    h.set_mtime(1_700_000_000);
    h.set_size(size);
    // the raw name, unchecked: tar's own setter refuses `..` and `/`
    let raw = &mut h.as_old_mut().name;
    raw.fill(0);
    raw[..name.len()].copy_from_slice(name.as_bytes());
    h
}

fn link_name(h: &mut tar::Header, to: &str) {
    let raw = &mut h.as_old_mut().linkname;
    raw.fill(0);
    raw[..to.len()].copy_from_slice(to.as_bytes());
}

/// A plain (uncompressed) layer: descriptor, blob, diff id.
fn layer(dir: &Path, name: &str, entries: &[E]) -> (Descriptor, PathBuf, Digest) {
    let mut tar = tar::Builder::new(Vec::new());
    for e in entries {
        match e {
            E::Dir(p) => {
                let mut h = header(tar::EntryType::Directory, p, 0o755, 0);
                h.set_cksum();
                tar.append(&h, std::io::empty()).unwrap();
            }
            E::File(p, body) => {
                let mut h = header(tar::EntryType::Regular, p, 0o644, body.len() as u64);
                h.set_cksum();
                tar.append(&h, body.as_bytes()).unwrap();
            }
            E::Symlink(p, to) | E::Hardlink(p, to) => {
                let kind = if matches!(e, E::Symlink(..)) { tar::EntryType::Symlink } else { tar::EntryType::Link };
                let mut h = header(kind, p, 0o777, 0);
                link_name(&mut h, to);
                h.set_cksum();
                tar.append(&h, std::io::empty()).unwrap();
            }
            E::CharDev(p, major, minor) => {
                let mut h = header(tar::EntryType::Char, p, 0o600, 0);
                h.set_device_major(*major).unwrap();
                h.set_device_minor(*minor).unwrap();
                h.set_cksum();
                tar.append(&h, std::io::empty()).unwrap();
            }
            E::FileXattr(p, body, key, value) => {
                tar.append_pax_extensions([(format!("SCHILY.xattr.{key}").as_str(), *value)]).unwrap();
                let mut h = header(tar::EntryType::Regular, p, 0o644, body.len() as u64);
                h.set_cksum();
                tar.append(&h, body.as_bytes()).unwrap();
            }
        }
    }
    let bytes = tar.into_inner().unwrap();
    let path = dir.join(name);
    std::fs::write(&path, &bytes).unwrap();
    let d = Digest::of(&bytes);
    (Descriptor { media_type: "application/vnd.oci.image.layer.v1.tar".into(), digest: d.clone(), size: bytes.len() as u64, platform: None }, path, d)
}

/// A scratch directory, with `outside/secret` beside where the build works:
/// what no layer may touch.
struct Scratch {
    dir: PathBuf,
}

impl Scratch {
    fn new(name: &str) -> Scratch {
        // SAFETY: geteuid has no preconditions.
        assert_eq!(unsafe { libc::geteuid() }, 0, "the host build is root's: run this test binary as root with --ignored");
        let dir = PathBuf::from(format!("/var/tmp/sandcastle-host-build-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("outside")).unwrap();
        std::fs::write(dir.join("outside/secret"), "untouched").unwrap();
        Scratch { dir }
    }

    fn outside(&self) -> PathBuf {
        self.dir.join("outside")
    }

    /// The layers built as a release image is, in a build directory of its
    /// own: the disk, or why not.
    fn build(&self, layers: Vec<(Descriptor, PathBuf, Digest)>) -> Result<PathBuf, HostBuildError> {
        let work = private_dir(&self.dir, "host-build", "test").unwrap();
        let (ls, bs, ids): (Vec<_>, Vec<_>, Vec<_>) = layers.into_iter().fold((vec![], vec![], vec![]), |mut v, (l, b, i)| {
            v.0.push(l);
            v.1.push(b);
            v.2.push(i);
            v
        });
        build(Path::new(ENGINE), &work, 256 << 20, &ls, &bs, &ids).map(|(disk, _)| disk)
    }

    /// Nothing outside the build changed: `outside` holds its one file, as
    /// it was, and the scratch directory nothing new beside the build's.
    fn untouched(&self, case: &str) {
        let names: Vec<String> = std::fs::read_dir(self.outside()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(names, ["secret"], "{case}: outside/ gained or lost something");
        assert_eq!(std::fs::read_to_string(self.outside().join("secret")).unwrap(), "untouched", "{case}: outside/secret changed");
        let beside: Vec<String> = std::fs::read_dir(&self.dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).filter(|n| n != "outside" && !n.starts_with("host-build-") && !n.starts_with("layer")).collect();
        assert!(beside.is_empty(), "{case}: written beside the build: {beside:?}");
        // the build's own directory: its disk, or nothing (the tree removed)
        let work: Vec<String> = std::fs::read_dir(self.dir.join("host-build-test")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert!(work.iter().all(|n| n == "root.ext4" || n == "root"), "{case}: written in the build's directory, outside its tree: {work:?}");
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn debugfs(disk: &Path, request: &str) -> String {
    let out = std::process::Command::new("/usr/sbin/debugfs").args(["-R", request]).arg(disk).output().expect("debugfs runs");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Goal: a release image's root, built on the host, holds what its layers
/// say, as a build VM's would: whiteouts and opaque directories applied,
/// a replaced file the higher layer's, links (symbolic and hard), a device
/// node, an extended attribute and root's ownership kept. Method: two
/// layers, the disk read back with debugfs, unmounted.
#[test]
#[ignore = "root's: run the test binary as root with --ignored"]
fn a_release_images_layers_apply_to_its_disk() {
    let s = Scratch::new("apply");
    let lower = layer(&s.dir, "layer-lower", &[E::Dir("etc/"), E::File("etc/keep", "kept"), E::File("etc/gone", "whited out"), E::File("etc/changed", "old"), E::Dir("opt/"), E::File("opt/old", "opaque took it"), E::Dir("bin/"), E::File("bin/sh", "a shell"), E::Dir("dev/")]);
    let upper = layer(
        &s.dir,
        "layer-upper",
        &[
            E::File("etc/.wh.gone", ""),
            E::File("etc/changed", "new"),
            E::Dir("opt/"),
            E::File("opt/.wh..wh..opq", ""),
            E::File("opt/new", "after the opaque"),
            E::Symlink("etc/sh", "/bin/sh"),
            E::Hardlink("bin/sh2", "bin/sh"),
            E::CharDev("dev/null", 1, 3),
            E::FileXattr("bin/ping", "a ping", "user.note", b"kept"),
        ],
    );
    let disk = s.build(vec![lower, upper]).expect("the disk builds");
    assert_eq!(debugfs(&disk, "cat /etc/keep"), "kept");
    assert_eq!(debugfs(&disk, "cat /etc/changed"), "new");
    assert_eq!(debugfs(&disk, "cat /opt/new"), "after the opaque");
    assert!(!debugfs(&disk, "ls /etc").contains("gone"));
    assert!(!debugfs(&disk, "ls /opt").contains("old"));
    assert!(debugfs(&disk, "stat /etc/sh").contains("Fast link dest: \"/bin/sh\""));
    let sh = debugfs(&disk, "stat /bin/sh");
    assert!(sh.contains("Links: 2"), "a hard link kept: {sh}");
    let null = debugfs(&disk, "stat /dev/null");
    assert!(null.contains("character special") && null.contains("Device major/minor number: 01:03"), "{null}");
    assert!(debugfs(&disk, "ea_list /bin/ping").contains("user.note"));
    assert!(sh.contains("User:     0") && sh.contains("Group:     0"), "root's: {sh}");
    s.untouched("apply");
}

/// Each hostile layer: built (it may succeed, its writes landing inside the
/// tree, or fail), and nothing outside the build touched.
fn hostile(name: &str, entries: impl FnOnce(&str) -> Vec<String>, kinds: &[&str]) {
    let s = Scratch::new(name);
    let out = s.outside().to_string_lossy().into_owned();
    let strings = entries(&out);
    let parts: Vec<E> = strings
        .iter()
        .zip(kinds)
        .map(|(spec, kind)| {
            let (a, b) = spec.split_once('|').unwrap_or((spec.as_str(), ""));
            match *kind {
                "dir" => E::Dir(a),
                "file" => E::File(a, b),
                "symlink" => E::Symlink(a, b),
                "hardlink" => E::Hardlink(a, b),
                "chardev" => E::CharDev(a, 1, 3),
                _ => unreachable!(),
            }
        })
        .collect();
    let l = layer(&s.dir, "layer-hostile", &parts);
    let result = s.build(vec![l]);
    eprintln!("{name}: {}", match &result {
        Ok(_) => "built, nothing outside reached".to_string(),
        Err(e) => format!("refused: {e:?}"),
    });
    s.untouched(name);
}

/// Goal: a `..` name writes nothing above the tree.
#[test]
#[ignore = "root's: run the test binary as root with --ignored"]
fn a_dotdot_name_stays_inside() {
    hostile("dotdot", |_| vec!["../../outside/escaped|x".into(), "../escaped|x".into()], &["file", "file"]);
}

/// Goal: an absolute name writes nothing at that host path.
#[test]
#[ignore = "root's: run the test binary as root with --ignored"]
fn an_absolute_name_stays_inside() {
    hostile("absolute", |out| vec![format!("{out}/escaped|x")], &["file"]);
}

/// Goal: a symbolic link to a host directory, then a write through it,
/// writes nothing there.
#[test]
#[ignore = "root's: run the test binary as root with --ignored"]
fn a_write_through_a_symlink_stays_inside() {
    hostile("symlink", |out| vec![format!("out|{out}"), "out/escaped|x".into()], &["symlink", "file"]);
}

/// Goal: a hard link to a host file, then a write to it, changes nothing
/// there.
#[test]
#[ignore = "root's: run the test binary as root with --ignored"]
fn a_hard_link_out_stays_inside() {
    hostile("hardlink", |out| vec![format!("hl|{out}/secret"), "hl|overwritten".into()], &["hardlink", "file"]);
}

/// Goal: a whiteout through a symbolic link to a host directory removes
/// nothing there.
#[test]
#[ignore = "root's: run the test binary as root with --ignored"]
fn a_whiteout_through_a_symlink_stays_inside() {
    hostile("whiteout", |out| vec![format!("wh|{out}"), "wh/.wh.secret|".into()], &["symlink", "file"]);
}

/// Goal: a device node through a symbolic link to a host directory is made
/// nowhere there.
#[test]
#[ignore = "root's: run the test binary as root with --ignored"]
fn a_device_through_a_symlink_stays_inside() {
    hostile("device", |out| vec![format!("dv|{out}"), "dv/null".into()], &["symlink", "chardev"]);
}
