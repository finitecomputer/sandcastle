//! Where a computer's egress sessions go when several homes share a parent:
//! the socket its start names (`egressTo`, `unix:/<path>`), and the
//! directories a node lets a start name one below
//! (`nitro.session_egress_allow`; docs/nitro.md, "Several homes on one
//! parent"). Sockets on the parent only: a home's computers run on its own
//! parent, placed by the one placer.

use std::path::{Component, Path, PathBuf};

/// The socket a start names for its computer's egress sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressEnd(PathBuf);

impl std::str::FromStr for EgressEnd {
    type Err = String;
    fn from_str(s: &str) -> Result<EgressEnd, String> {
        match s.strip_prefix("unix:") {
            Some(p) if normal(Path::new(p)) => Ok(EgressEnd(p.into())),
            _ => Err(format!("{s}: unix:/<path>, a socket on this parent")),
        }
    }
}

impl EgressEnd {
    pub fn path(&self) -> &Path {
        &self.0
    }
}

/// One entry of a node's `nitro.session_egress_allow`: the sockets below a
/// directory (`unix:/<dir>/`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allowed(PathBuf);

impl std::str::FromStr for Allowed {
    type Err = String;
    fn from_str(s: &str) -> Result<Allowed, String> {
        match s.strip_prefix("unix:") {
            Some(d) if d.ends_with('/') && normal(Path::new(d)) => Ok(Allowed(d.into())),
            _ => Err(format!("{s}: unix:/<a directory>/")),
        }
    }
}

/// An absolute path of plain names: no `.`, no `..`.
fn normal(p: &Path) -> bool {
    p.is_absolute() && p.components().all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

/// Whether `end` is a socket below one of `allow`'s directories.
pub fn allowed(allow: &[Allowed], end: &EgressEnd) -> bool {
    allow.iter().any(|Allowed(dir)| end.0.starts_with(dir) && end.0 != *dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Goal: a start's egress end is taken only where the node allows it: a
    // socket below an allowed directory, never by `..`, never the directory
    // itself, never another network's; and the allow list reads as written,
    // and nothing else.
    #[test]
    fn an_egress_end_is_allowed_only_where_the_node_says() {
        let allow: Vec<Allowed> = ["unix:/run/nitro-home/"].iter().map(|a| a.parse().unwrap()).collect();
        let end = |s: &str| s.parse::<EgressEnd>().unwrap();
        assert!(allowed(&allow, &end("unix:/run/nitro-home/t1/egress.sock")));
        for no in ["unix:/run/other/egress.sock", "unix:/run/nitro-home-x/e.sock", "unix:/run/nitro-home/", "unix:/run/nitro-home"] {
            assert!(!allowed(&allow, &end(no)), "{no}");
        }
        assert!(!allowed(&[], &end("unix:/run/nitro-home/t1/egress.sock")), "an empty list takes none");
        for bad in ["unix:/run/nitro-home/../lane-a/x.sock", "unix:run/x.sock", "/run/x.sock", "tcp:10.0.1.5:5104", "unix:", ""] {
            assert!(bad.parse::<EgressEnd>().is_err(), "{bad}");
        }
        for bad in ["unix:/run/nitro-home", "unix:run/", "unix:/run/../x/", "tcp:10.0.0.0/16", "/run/"] {
            assert!(bad.parse::<Allowed>().is_err(), "{bad}");
        }
    }
}
