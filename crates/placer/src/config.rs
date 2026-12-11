//! The placer's configuration (docs/placer.md): where it serves the
//! platform, where it keeps its book, where nodes hand it intercepts, and
//! the engines it places on. Read once at start and checked.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Engines one placer fronts, at most: one per machine of a box.
pub const ENGINES_MAX: usize = 16;
/// How long an engine may not answer before its containers count as gone,
/// by default: past a network's blip and a node's restart, short of the
/// time a person waits on a computer that will not answer.
pub const GONE_AFTER_S_DEFAULT: u64 = 120;
/// The bounds a configuration may set it within.
pub const GONE_AFTER_S_MIN: u64 = 10;
pub const GONE_AFTER_S_MAX: u64 = 3600;
/// A unix socket's path, at most: `sun_path` holds 108 bytes, the last a NUL.
const SOCKET_PATH_BYTES_MAX: usize = 107;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct PlacerConfig {
    /// The directory the placer serves the engine's API in for the
    /// platform: `engine.sock` and `ports.sock`, side by side as an
    /// engine's are (celld's `CELLD_CONTAINER_ENGINE=krun:<listen>/engine.sock`).
    pub listen: PathBuf,
    /// Where the placer keeps its book (`state.json`): where each container
    /// runs, and the containers of a machine that went away.
    pub state_dir: PathBuf,
    /// Where nodes hand this placer their intercepts: each node's
    /// `platform` is `http://<this address, as the node reaches it>`.
    pub egress_listen: SocketAddr,
    /// How long an engine may not answer before its containers count as
    /// gone (`GONE_AFTER_S_DEFAULT`).
    #[serde(default = "gone_after_default")]
    pub gone_after_s: u64,
    /// The engines, this machine's own first: exactly one is local (its
    /// `socket`), each other a node (`node`, `secret_file`).
    pub engines: Vec<EngineEntry>,
}

fn gone_after_default() -> u64 {
    GONE_AFTER_S_DEFAULT
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct EngineEntry {
    /// Its name in the placer's log and book: 1 to 64 of `a-z`, `0-9`, `-`.
    pub id: String,
    /// This machine's engine: its `engine.sock` (`ports.sock` beside it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<PathBuf>,
    /// Another machine's engine: its node's origin (`http://<address>:<port>`),
    /// on the network the machines share (a tailnet).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// That node's secret, shared with it (sandcastle-node's `secret_file`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_file: Option<PathBuf>,
}

impl PlacerConfig {
    pub fn check(&self) -> Result<(), String> {
        for (what, p) in [("listen", &self.listen), ("state_dir", &self.state_dir)] {
            if !p.is_absolute() {
                return Err(format!("{what} is an absolute path"));
            }
        }
        for sock in ["engine.sock", "ports.sock"] {
            if self.listen.join(sock).as_os_str().len() > SOCKET_PATH_BYTES_MAX {
                return Err(format!("listen: {} is past a unix socket's {SOCKET_PATH_BYTES_MAX} bytes", self.listen.join(sock).display()));
            }
        }
        if !(GONE_AFTER_S_MIN..=GONE_AFTER_S_MAX).contains(&self.gone_after_s) {
            return Err(format!("gone_after_s is {GONE_AFTER_S_MIN} to {GONE_AFTER_S_MAX}"));
        }
        if self.engines.is_empty() || self.engines.len() > ENGINES_MAX {
            return Err(format!("engines: 1 to {ENGINES_MAX}"));
        }
        let mut ids = std::collections::BTreeSet::new();
        let mut local = 0;
        for e in &self.engines {
            if !sandcastle_node::auth::valid_node_id(&e.id) {
                return Err(format!("engines: an id is 1 to {} of a-z, 0-9 and -, not {:?}", sandcastle_node::auth::NODE_ID_BYTES_MAX, e.id));
            }
            if !ids.insert(e.id.as_str()) {
                return Err(format!("engines: {} is named twice", e.id));
            }
            match (&e.socket, &e.node, &e.secret_file) {
                (Some(socket), None, None) => {
                    if !socket.is_absolute() {
                        return Err(format!("engines: {}'s socket is an absolute path", e.id));
                    }
                    local += 1;
                }
                (None, Some(node), Some(secret)) => {
                    let u = url::Url::parse(node).map_err(|err| format!("engines: {}'s node: {err}", e.id))?;
                    // plain HTTP: the tailnet between the machines encrypts it,
                    // and every call is signed (docs/node.md, Reachability)
                    if u.scheme() != "http" || u.host_str().is_none() || u.path() != "/" || u.query().is_some() || !u.username().is_empty() {
                        return Err(format!("engines: {}'s node is an http origin (http://<address>:<port>), with no path", e.id));
                    }
                    if !secret.is_absolute() {
                        return Err(format!("engines: {}'s secret_file is an absolute path", e.id));
                    }
                }
                _ => return Err(format!("engines: {} names its socket (this machine's), or its node and secret_file (another's)", e.id)),
            }
        }
        if local != 1 {
            return Err("engines: exactly one is this machine's own (its socket)".into());
        }
        Ok(())
    }

    pub fn gone_after(&self) -> Duration {
        Duration::from_secs(self.gone_after_s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> PlacerConfig {
        serde_json::from_str(
            r#"{"listen":"/run/sandcastle-placer","state_dir":"/var/lib/sandcastle-placer","egress_listen":"0.0.0.0:7301",
                "engines":[{"id":"studio-a","socket":"/var/lib/sandcastle/engine.sock"},
                           {"id":"studio-b","node":"http://100.64.0.2:7300","secret_file":"/etc/sandcastle-placer/studio-b.secret"}]}"#,
        )
        .unwrap()
    }

    // Goal: a box's config checks, valid; each shape the placer can't run
    // on is refused with what to fix, invalid.
    #[test]
    fn checks() {
        let c = config();
        assert_eq!(c.check(), Ok(()));
        assert_eq!(c.gone_after(), Duration::from_secs(GONE_AFTER_S_DEFAULT));
        let refused = |c: PlacerConfig, says: &str| {
            let e = c.check().unwrap_err();
            assert!(e.contains(says), "{e}");
        };
        refused(PlacerConfig { listen: "run".into(), ..config() }, "listen");
        refused(PlacerConfig { listen: PathBuf::from(format!("/{}", "x".repeat(100))), ..config() }, "unix socket");
        refused(PlacerConfig { gone_after_s: 5, ..config() }, "gone_after_s");
        refused(PlacerConfig { gone_after_s: 7200, ..config() }, "gone_after_s");
        refused(PlacerConfig { engines: vec![], ..config() }, "engines");
        let mut twice = config();
        twice.engines[1].id = "studio-a".into();
        refused(twice, "named twice");
        let mut bad_id = config();
        bad_id.engines[1].id = "Studio B".into();
        refused(bad_id, "an id");
        let mut no_local = config();
        no_local.engines.remove(0);
        refused(no_local, "exactly one");
        let mut two_local = config();
        two_local.engines[1] = EngineEntry { id: "other".into(), socket: Some("/x/engine.sock".into()), node: None, secret_file: None };
        refused(two_local, "exactly one");
        let mut both = config();
        both.engines[1].socket = Some("/x/engine.sock".into());
        refused(both, "names its socket");
        let mut no_secret = config();
        no_secret.engines[1].secret_file = None;
        refused(no_secret, "names its socket");
        let mut path = config();
        path.engines[1].node = Some("http://100.64.0.2:7300/api".into());
        refused(path, "origin");
        let mut ftp = config();
        ftp.engines[1].node = Some("ftp://100.64.0.2".into());
        refused(ftp, "origin");
        let mut tls = config();
        tls.engines[1].node = Some("https://100.64.0.2:7300".into());
        refused(tls, "origin");
        assert!(serde_json::from_str::<PlacerConfig>(r#"{"listen":"/r","state_dir":"/s","egress_listen":"0.0.0.0:1","engines":[],"surprise":1}"#).is_err());
    }
}
