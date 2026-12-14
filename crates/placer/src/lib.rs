//! A placer (docs/placer.md): several engines, on several machines, as one
//! engine to the platform on this machine (celld). celld speaks the
//! engine's API to the placer's `engine.sock` and `ports.sock`, as it
//! would to an engine's; the placer starts each container on the engine
//! with the most room, this machine's own or another's through its
//! sandcastle-node, and sends every later call for it to that engine.
//!
//! Where each container runs is the book's (`book`), and the book alone:
//! a copy an engine runs that the book doesn't place there is a stray,
//! never shown to the platform and destroyed at that engine's next probe.
//! A machine that stops answering for `gone_after` counts as gone: its
//! placements end, their held `wait`s end as a crash (so the platform
//! starts them again, elsewhere, from their saves), and when it answers
//! again its copies are strays.
//!
//! The placer holds no privilege: it reaches this machine's engine through
//! its sockets, the others through their nodes, and serves its own sockets
//! to celld's user alone.

#![cfg(unix)]

pub mod api;
pub mod book;
pub mod config;
pub mod egress;
pub mod engines;
pub mod ports;
pub mod watch;

use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex};

use hyper::Method;

pub use book::Book;
pub use config::PlacerConfig;
use engines::{CallError, Engine, Reach, Where};

pub struct Placer {
    pub config: PlacerConfig,
    /// The engines, in the configuration's order.
    pub engines: Vec<Engine>,
    book: Mutex<Book>,
    /// Told of each change to the book, so a held `wait` looks again.
    pub(crate) changes: tokio::sync::watch::Sender<()>,
    /// One lock per container name a call is changing: a start, a destroy
    /// and a stray's destroy of one name never cross.
    names: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Image pulls to other machines under way: (engine, reference).
    pub(crate) pulls: Mutex<BTreeSet<(String, String)>>,
}

/// A name's lock, held: dropped, it leaves the map if no one else waits.
pub struct NameGuard {
    placer: Arc<Placer>,
    name: String,
    guard: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Drop for NameGuard {
    fn drop(&mut self) {
        self.guard.take();
        let mut names = self.placer.names.lock().expect("never poisoned");
        if names.get(&self.name).is_some_and(|m| Arc::strong_count(m) == 1) {
            names.remove(&self.name);
        }
    }
}

impl Placer {
    /// The placer for `config`: each node's secret read, and the book.
    pub fn new(config: PlacerConfig) -> Result<Placer, String> {
        config.check()?;
        let mut engines = vec![];
        let mut secrets = BTreeSet::new();
        for e in &config.engines {
            let at = match (&e.socket, &e.node, &e.secret_file) {
                (Some(socket), None, None) => {
                    let ports = socket.parent().map(|d| d.join("ports.sock")).ok_or_else(|| format!("engines: {}'s socket has no directory", e.id))?;
                    Where::Local { socket: socket.clone(), ports }
                }
                (None, Some(node), Some(file)) => {
                    let u = url::Url::parse(node).map_err(|err| format!("engines: {}'s node: {err}", e.id))?;
                    let bytes = std::fs::read(file).map_err(|err| format!("engines: {}'s secret_file {}: {err}", e.id, file.display()))?;
                    let secret = sandcastle_node::auth::Secret::new(&bytes).map_err(|err| format!("engines: {}'s secret: {err}", e.id))?;
                    // each machine's own: one machine's VM can't speak for another
                    if !secrets.insert(bytes.trim_ascii().to_vec()) {
                        return Err(format!("engines: {}'s secret is another engine's too; each node has its own", e.id));
                    }
                    Where::Node {
                        host: u.host_str().expect("checked").trim_start_matches('[').trim_end_matches(']').to_string(),
                        port: u.port_or_known_default().expect("http has a port"),
                        secret,
                    }
                }
                _ => unreachable!("checked"),
            };
            engines.push(Engine { id: e.id.clone(), at, status: tokio::sync::watch::channel(engines::Status::default()).0 });
        }
        std::fs::create_dir_all(&config.state_dir).map_err(|e| format!("state_dir {}: {e}", config.state_dir.display()))?;
        let known = engines.iter().map(|e| e.id.clone()).collect();
        let (book, dropped) = Book::load(&config.state_dir, &known)?;
        for d in dropped {
            eprintln!("sandcastle-placer: the book's {d}: that engine is no longer configured, so it is forgotten");
        }
        Ok(Placer {
            config,
            engines,
            book: Mutex::new(book),
            changes: tokio::sync::watch::channel(()).0,
            names: Mutex::new(HashMap::new()),
            pulls: Mutex::new(BTreeSet::new()),
        })
    }

    pub fn engine(&self, id: &str) -> Option<&Engine> {
        self.engines.iter().find(|e| e.id == id)
    }

    pub fn local(&self) -> &Engine {
        self.engines.iter().find(|e| e.local()).expect("checked: exactly one is local")
    }

    /// Reads the book.
    pub fn read<R>(&self, f: impl FnOnce(&Book) -> R) -> R {
        f(&self.book.lock().expect("never poisoned"))
    }

    /// Changes the book, and writes it. A book that can't be written stays
    /// right in memory; the next change writes it again.
    pub fn write<R>(&self, f: impl FnOnce(&mut Book) -> R) -> R {
        self.write_saved(f).0
    }

    /// Changes the book, writes it, and says whether it was written: a
    /// start is sent only on a booking written (`api::start`), so a placer
    /// started again never reads a book that lacks a copy it sent.
    pub fn write_saved<R>(&self, f: impl FnOnce(&mut Book) -> R) -> (R, Result<(), String>) {
        let mut b = self.book.lock().expect("never poisoned");
        let r = f(&mut b);
        let saved = b.save(&self.config.state_dir).map_err(|e| format!("writing the book to {}: {e}", self.config.state_dir.display()));
        drop(b);
        if let Err(e) = &saved {
            eprintln!("sandcastle-placer: {e}");
        }
        self.changes.send_replace(());
        (r, saved)
    }

    /// `name`'s lock, waited for. The guard exists before the wait, so a
    /// call dropped while it waits still leaves the map as it found it.
    pub async fn lock_name(self: &Arc<Self>, name: &str) -> NameGuard {
        let m = self.names.lock().expect("never poisoned").entry(name.to_string()).or_default().clone();
        let mut g = NameGuard { placer: self.clone(), name: name.to_string(), guard: None };
        g.guard = Some(m.lock_owned().await);
        g
    }

    /// `name`'s lock, if no call holds it now.
    pub fn try_lock_name(self: &Arc<Self>, name: &str) -> Option<NameGuard> {
        let m = self.names.lock().expect("never poisoned").entry(name.to_string()).or_default().clone();
        let mut g = NameGuard { placer: self.clone(), name: name.to_string(), guard: None };
        g.guard = Some(m.try_lock_owned().ok()?);
        Some(g)
    }

    /// The engine `name` runs on: the book's. A run the book marks ended
    /// runs nowhere: it is found on its engine only while that engine
    /// answers, which keeps its end. A name the book places nowhere is
    /// found only as an end an answering engine keeps (a container that
    /// ended before the placer, or was destroyed), for its `wait` and
    /// `inspect`; a running copy the book doesn't place is a stray, and
    /// never found. Reads the book; never writes it.
    pub async fn locate(&self, name: &str) -> Option<&Engine> {
        if let Some(p) = self.read(|b| b.placement(name).cloned()) {
            let e = self.engine(&p.engine)?;
            if p.ended && !e.local() && e.reach() != Reach::Up {
                return None;
            }
            return Some(e);
        }
        for e in self.engines.iter().filter(|e| e.local() || e.reach() == Reach::Up) {
            let info: Result<sandcastle_engine::Info, CallError> = e.json(Method::GET, &format!("/v1/containers/{name}"), None, Some(watch::PROBE_WAIT)).await;
            if let Ok(info) = info {
                if self.read(|b| b.counts_on(name, &e.id, info.running)) {
                    return Some(e);
                }
            }
        }
        None
    }

    /// Sets what `e` runs against the book: on its first answer, takes in
    /// what runs there; marks ended each run the book placed there before
    /// the engine was asked that it no longer runs; then destroys its
    /// strays, each under its name's lock, looked at again under it (a call
    /// that holds the lock is changing that name; the next probe looks
    /// again). When it answers again (`returning`), its snapshots are the
    /// ones it lists.
    pub async fn reconcile(self: &Arc<Self>, e: &Engine, returning: bool) -> Result<(), String> {
        // its live runs, read before the engine is asked, each held under
        // its name's lock until it is marked: one a call is changing (a
        // start under way holds the lock) is left to the next probe, and no
        // start of the rest is sent between the list and the mark. So a run
        // the list doesn't hold has ended, whatever became of a start's
        // answer
        let live: Vec<(String, u64, NameGuard)> = self.read(|b| b.live_on(&e.id)).into_iter().filter_map(|(n, at)| self.try_lock_name(&n).map(|g| (n, at, g))).collect();
        let listed: Vec<sandcastle_engine::Info> = e.json(Method::GET, "/v1/containers", None, Some(watch::CALL_WAIT)).await.map_err(|err| format!("listing its containers: {err}"))?;
        let listed: Vec<(String, u64)> = listed.into_iter().filter(|i| i.running).map(|i| (i.name, i.started_at_ms)).collect();
        let running: Vec<String> = listed.iter().map(|(n, _)| n.clone()).collect();
        let gone: Vec<(String, u64)> = live.iter().filter(|(n, _, _)| !running.contains(n)).map(|(n, at, _)| (n.clone(), *at)).collect();
        if !gone.is_empty() {
            let ended: Vec<String> = self.write(|b| gone.into_iter().filter(|(n, at)| b.end(n, &e.id, *at)).map(|(n, _)| n).collect());
            if !ended.is_empty() {
                eprintln!("sandcastle-placer: {}: ended there: {}", e.id, ended.join(", "));
            }
        }
        drop(live);
        if returning {
            let snapshots: Vec<sandcastle_engine::Snapshot> = e.json(Method::GET, "/v1/snapshots", None, Some(watch::CALL_WAIT)).await.map_err(|err| format!("listing its snapshots: {err}"))?;
            let ids: Vec<String> = snapshots.into_iter().map(|s| s.id).collect();
            self.write(|b| b.set_snapshots(&e.id, &ids));
        }
        if !self.read(|b| b.adopted.contains(&e.id)) {
            let left = self.write(|b| b.adopt(&e.id, &listed));
            if !left.is_empty() {
                eprintln!("sandcastle-placer: {}: the book is full; not taken in, so destroyed: {}", e.id, left.join(", "));
            }
        }
        for name in self.read(|b| b.strays(&e.id, &running)) {
            let Some(_g) = self.try_lock_name(&name) else { continue };
            if self.read(|b| b.counts_on(&name, &e.id, true)) {
                continue;
            }
            let why = serde_json::json!({ "error": "sandcastle-placer: a stray: the book places it elsewhere, or nowhere" });
            match e.json::<serde_json::Value>(Method::POST, &format!("/v1/containers/{name}/destroy"), Some(why), Some(watch::CALL_WAIT)).await {
                Ok(_) => eprintln!("sandcastle-placer: {name}: a stray on {}, destroyed", e.id),
                Err(err) if err.status() == Some(404) => {}
                Err(err) => eprintln!("sandcastle-placer: {name}: destroying a stray on {}: {err}", e.id),
            }
        }
        Ok(())
    }
}

/// Serves the placer: its two sockets for celld (`listen`), and the
/// intercepts nodes hand it (`egress_listen`). This machine's engine is
/// probed and set against the book first, so celld's first calls see it.
pub async fn serve(placer: Arc<Placer>, api: tokio::net::UnixListener, ports: tokio::net::UnixListener, egress: tokio::net::TcpListener) {
    watch::probe(&placer, placer.engines.iter().position(Engine::local).expect("one is local")).await;
    for i in 0..placer.engines.len() {
        tokio::spawn(watch::run(placer.clone(), i));
    }
    tokio::spawn(watch::sync_images(placer.clone()));
    tokio::spawn(ports::serve(placer.clone(), ports));
    tokio::spawn(egress::serve(placer.clone(), egress));
    api::serve(placer, api).await;
}

/// Binds a unix socket for celld's user alone, past any stale one.
pub fn bind_private(path: &Path) -> std::io::Result<tokio::net::UnixListener> {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::remove_file(path);
    let l = tokio::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(l)
}
