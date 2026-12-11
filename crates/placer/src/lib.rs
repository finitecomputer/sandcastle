//! A placer (docs/placer.md): several engines, on several machines, as one
//! engine to the platform on this machine (celld). celld speaks the
//! engine's API to the placer's `engine.sock` and `ports.sock`, as it
//! would to an engine's; the placer starts each container on the engine
//! with the most room, this machine's own or another's through its
//! sandcastle-node, and sends every later call for it to that engine.
//!
//! Where each container runs is the book's (`book`). A machine that stops
//! answering for `gone_after` counts as gone: its containers are fenced,
//! their held `wait`s end as a crash (so the platform starts them again,
//! elsewhere, from their saves), and when it answers again they are
//! destroyed there before anything else of them is believed.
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
    /// One lock per container name a call is changing: a start, a destroy
    /// and a fence's destroy of one name never cross.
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
        Ok(Placer { config, engines, book: Mutex::new(book), names: Mutex::new(HashMap::new()), pulls: Mutex::new(BTreeSet::new()) })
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
    /// right in memory; the next change writes it again, and what the
    /// engines list corrects one read after a restart (`Book::reconcile`).
    pub fn write<R>(&self, f: impl FnOnce(&mut Book) -> R) -> R {
        let mut b = self.book.lock().expect("never poisoned");
        let r = f(&mut b);
        if let Err(e) = b.save(&self.config.state_dir) {
            eprintln!("sandcastle-placer: writing the book to {}: {e}", self.config.state_dir.display());
        }
        r
    }

    pub async fn lock_name(self: &Arc<Self>, name: &str) -> NameGuard {
        let m = self.names.lock().expect("never poisoned").entry(name.to_string()).or_default().clone();
        let guard = m.lock_owned().await;
        NameGuard { placer: self.clone(), name: name.to_string(), guard: Some(guard) }
    }

    /// The engine `name` runs on: the book's, or else the first engine
    /// that answers for it, not fenced there (a container from before the
    /// placer, or a book lost), which the book then places it on.
    pub async fn locate(&self, name: &str) -> Option<&Engine> {
        if let Some(id) = self.read(|b| b.engine_of(name).map(str::to_string)) {
            return self.engine(&id);
        }
        for e in &self.engines {
            if e.reach() != Reach::Up || self.read(|b| b.is_fenced_on(name, &e.id)) {
                continue;
            }
            let info: Result<sandcastle_engine::Info, CallError> = e.json(Method::GET, &format!("/v1/containers/{name}"), None, Some(watch::PROBE_WAIT)).await;
            if let Ok(info) = info {
                let placed = self.write(|b| {
                    // a start may have placed it meanwhile: that stands
                    if b.engine_of(name).is_none() && !b.is_fenced_on(name, &e.id) {
                        b.place(name, &e.id, None, info.started_at_ms).is_ok()
                    } else {
                        b.engine_of(name) == Some(e.id.as_str())
                    }
                });
                if placed {
                    return Some(e);
                }
            }
        }
        None
    }

    /// Destroys what is fenced on `e`, now that it answers. Each name under
    /// its lock, its fence looked at again under it: a start that placed
    /// it there meanwhile lifted it. A destroy refused or unanswered leaves
    /// the fence for the next probe.
    pub async fn apply_fences(self: &Arc<Self>, e: &Engine) {
        for name in self.read(|b| b.fenced_on(&e.id)) {
            let _g = self.lock_name(&name).await;
            if self.read(|b| b.is_fenced_on(&name, &e.id)) {
                self.destroy_fenced(&name, e).await;
            }
        }
    }

    /// Destroys `name` on `e`, where it is fenced; its lock is the
    /// caller's. Whether the fence is lifted: destroyed, or not there.
    pub(crate) async fn destroy_fenced(&self, name: &str, e: &Engine) -> bool {
        let why = serde_json::json!({ "error": "sandcastle-placer: fenced, since it runs elsewhere or its machine went away" });
        match e.json::<serde_json::Value>(Method::POST, &format!("/v1/containers/{name}/destroy"), Some(why), Some(watch::CALL_WAIT)).await {
            Ok(_) => eprintln!("sandcastle-placer: {name}: destroyed on {}, where it was fenced", e.id),
            Err(err) if err.status() == Some(404) => {}
            Err(err) => {
                eprintln!("sandcastle-placer: {name}: destroying it on {}, where it is fenced: {err}", e.id);
                return false;
            }
        }
        self.write(|b| b.unfence(name, &e.id));
        true
    }

    /// Sets what `e` lists against the book (`Book::reconcile`), then
    /// destroys what is fenced there. Before any of it is believed: an
    /// engine answering again is only a candidate once this is done.
    pub async fn reconcile(self: &Arc<Self>, e: &Engine) -> Result<(), String> {
        let listed: Vec<sandcastle_engine::Info> = e.json(Method::GET, "/v1/containers", None, Some(watch::CALL_WAIT)).await.map_err(|err| format!("listing its containers: {err}"))?;
        let snapshots: Vec<sandcastle_engine::Snapshot> = e.json(Method::GET, "/v1/snapshots", None, Some(watch::CALL_WAIT)).await.map_err(|err| format!("listing its snapshots: {err}"))?;
        let listed: Vec<(String, u64, bool)> = listed.into_iter().map(|i| (i.name, i.started_at_ms, i.running)).collect();
        let snapshots: Vec<String> = snapshots.into_iter().map(|s| s.id).collect();
        self.write(|b| b.reconcile(&e.id, &listed, &snapshots));
        self.apply_fences(e).await;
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
