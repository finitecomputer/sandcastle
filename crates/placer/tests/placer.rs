//! A placer in front of two machines' engines, in one process: this
//! machine's (machine-1) on its sockets, another's (machine-2) through its
//! sandcastle-node, over a TCP "wire" the test can cut, as a machine goes
//! away. Both engines are the fake engine (a lower-rung test double: no
//! VMs, nothing isolated); celld is a stand-in that speaks the engine's API
//! to the placer's sockets and takes intercepts on its handler socket, as
//! celld's krun backend does. Nothing here needs root or another process:
//! `cargo test -p sandcastle-placer --test placer`.

use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response};
use sandcastle_engine::exec_stream::{self, Decoder, Stream};
use sandcastle_engine::{EngineClient, ExecRequest, StartRequest};
use sandcastle_fake_engine::{FakeEngine, Options};
use sandcastle_placer::config::{EngineEntry, PlacerConfig};
use sandcastle_placer::Placer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SECRET: &[u8] = b"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
/// The shortest `gone_after` a configuration may set.
const GONE_AFTER_S: u64 = 10;
/// Any wait in these tests, at most, but a machine's going.
const WAIT: Duration = Duration::from_secs(20);
const PINNED: &str = "registry.test/computer@sha256:00aa00aa00aa00aa00aa00aa00aa00aa00aa00aa00aa00aa00aa00aa00aa00aa";
const LOADED: &str = "fragment-dev/loaded-here";

fn scratch(name: &str) -> PathBuf {
    // short: a unix socket's path has 107 bytes
    let dir = PathBuf::from(format!("/tmp/scp-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The network between the machines: a TCP relay to machine-2's node that
/// the test cuts (every connection dropped, none taken) and mends, and
/// that can hold the connections whose request names `hold` (taken, and
/// nothing passed on until the hold ends or the wire is cut).
struct Wire {
    addr: std::net::SocketAddr,
    cut: tokio::sync::watch::Sender<bool>,
    hold: tokio::sync::watch::Sender<Option<&'static str>>,
    /// Connections held so far.
    holds: Arc<std::sync::atomic::AtomicU32>,
}

impl Wire {
    async fn to(to: std::net::SocketAddr) -> Wire {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (cut, rx) = tokio::sync::watch::channel(false);
        let (hold, held) = tokio::sync::watch::channel(None::<&'static str>);
        let holds = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let counted = holds.clone();
        tokio::spawn(async move {
            // Unbounded by design: the test's life.
            loop {
                let (mut c, _) = listener.accept().await.unwrap();
                if *rx.borrow() {
                    continue;
                }
                let (mut rx, mut held, counted) = (rx.clone(), held.clone(), counted.clone());
                tokio::spawn(async move {
                    // a request's head comes first, in one read here
                    let mut first = vec![0u8; 4096];
                    let Ok(n) = c.read(&mut first).await else { return };
                    first.truncate(n);
                    let needle = *held.borrow();
                    if needle.is_some_and(|h| String::from_utf8_lossy(&first).contains(h)) {
                        counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        tokio::select! {
                            _ = held.wait_for(|h| h.is_none()) => {}
                            _ = rx.wait_for(|cut| *cut) => return,
                        }
                    }
                    let Ok(mut s) = tokio::net::TcpStream::connect(to).await else { return };
                    if s.write_all(&first).await.is_err() {
                        return;
                    }
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut c, &mut s) => {}
                        _ = rx.wait_for(|cut| *cut) => {}
                    }
                });
            }
        });
        Wire { addr, cut, hold, holds }
    }
}

/// One intercept as the stand-in celld's handler took it.
#[derive(Debug, Clone, PartialEq)]
struct Took {
    path: String,
    host: String,
    container: String,
    intercept: String,
    body: String,
    leaked: Vec<String>,
}

/// celld's intercept socket, standing in: takes each request, answers 200.
async fn celld_handler(path: &Path) -> Arc<Mutex<Vec<Took>>> {
    let listener = tokio::net::UnixListener::bind(path).unwrap();
    let took = Arc::new(Mutex::new(vec![]));
    let t = took.clone();
    tokio::spawn(async move {
        // Unbounded by design: the test's life.
        loop {
            let (s, _) = listener.accept().await.unwrap();
            let t = t.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                    let t = t.clone();
                    async move {
                        let h = |k: &str| req.headers().get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                        let (host, container, intercept) = (h("host"), h("x-sandcastle-container"), h("x-sandcastle-intercept"));
                        // what only the hop between the machines may carry
                        let leaked = ["x-sandcastle-auth", "x-sandcastle-path", "x-sandcastle-guest-host"].iter().filter(|k| req.headers().contains_key(**k)).map(|k| k.to_string()).collect();
                        let path = req.uri().path_and_query().unwrap().as_str().to_string();
                        let body = String::from_utf8_lossy(&req.into_body().collect().await.unwrap().to_bytes()).into_owned();
                        t.lock().unwrap().push(Took { path, host, container, intercept, body, leaked });
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"celld took it"))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(s), svc).await;
            });
        }
    });
    took
}

/// machine-2's node, on `listen`, over `fake`'s sockets, its intercepts to the
/// placer at `platform`.
async fn node(dir: &Path, fake: &FakeEngine, platform: std::net::SocketAddr) -> std::net::SocketAddr {
    let secret_file = dir.join("node.secret");
    std::fs::write(&secret_file, SECRET).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let config = sandcastle_node::NodeConfig {
        listen: Some(addr),
        engine: fake.engine.clone(),
        ports: fake.ports.clone(),
        egress: dir.join("egress.sock"),
        secret_file,
        platform: format!("http://{platform}/"),
        ca_file: None,
        uplink: None,
        labels: [("node".to_string(), "machine-2".to_string())].into(),
    };
    assert_eq!(config.check(), Ok(()));
    let node = Arc::new(sandcastle_node::Node {
        secret: sandcastle_node::auth::Secret::new(SECRET).unwrap(),
        platform: sandcastle_node::http::Platform::new(config.platform_base(), None).unwrap(),
        config,
    });
    let egress = tokio::net::UnixListener::bind(&node.config.egress).unwrap();
    tokio::spawn(sandcastle_node::egress::serve(node.clone(), egress));
    tokio::spawn(sandcastle_node::server::serve(node, listener));
    addr
}

fn placer_config(dir: &Path, a: &FakeEngine, wire: std::net::SocketAddr, egress: std::net::SocketAddr) -> PlacerConfig {
    let secret_file = dir.join("machine-2.secret");
    std::fs::write(&secret_file, SECRET).unwrap();
    PlacerConfig {
        listen: dir.join("p"),
        state_dir: dir.join("state"),
        egress_listen: egress,
        gone_after_s: GONE_AFTER_S,
        engines: vec![
            EngineEntry { id: "machine-1".into(), socket: Some(a.engine.clone()), node: None, secret_file: None },
            EngineEntry { id: "machine-2".into(), socket: None, node: Some(format!("http://{wire}")), secret_file: Some(secret_file) },
        ],
    }
}

/// The placer's health of `engine`.
async fn engine_health(placer: &EngineClient, engine: &str) -> serde_json::Value {
    let h = placer.health().await.unwrap();
    h["placer"]["engines"].as_array().unwrap().iter().find(|e| e["id"] == engine).unwrap().clone()
}

async fn until_reach(placer: &EngineClient, engine: &str, reach: &str, within: Duration) {
    let since = Instant::now();
    // Bounded by `within`.
    loop {
        let h = engine_health(placer, engine).await;
        if h["reach"] == reach {
            return;
        }
        assert!(since.elapsed() < within, "{engine} not {reach} in {within:?}: {h}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn start_of(image: &str, instance: &str, handler: &Path) -> StartRequest {
    serde_json::from_value(serde_json::json!({
        "image": image,
        "enableInternet": false,
        "instance": instance,
        "handler": format!("unix:{}", handler.display()),
        // on a port of its own: the guest's Host names it, which the
        // intercept's host alone doesn't
        "intercepts": [sandcastle_engine::api::intercept(sandcastle_egress::rules::Scheme::Http, "files.fragment.internal:8080")],
    }))
    .unwrap()
}

/// A raw call to an engine's socket (the fake's own routes, and lists).
async fn raw(socket: &Path, method: &str, path: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
    let s = tokio::net::UnixStream::connect(socket).await.unwrap();
    let (mut send, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(s)).await.unwrap();
    tokio::spawn(conn);
    let body = if body.is_null() { Bytes::new() } else { Bytes::from(serde_json::to_vec(&body).unwrap()) };
    let req = Request::builder().method(method).uri(path).header("host", "engine").body(Full::new(body)).unwrap();
    let resp = send.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, if bytes.is_empty() { serde_json::Value::Null } else { serde_json::from_slice(&bytes).unwrap_or_else(|_| serde_json::json!(String::from_utf8_lossy(&bytes))) })
}

/// What the placer lists as running (the fake keeps a destroyed
/// container's record; the engine doesn't).
async fn running(placer: &EngineClient) -> Vec<String> {
    placer.list().await.unwrap().into_iter().filter(|i| i.running).map(|i| i.name).collect()
}

/// How an exec's input ends.
#[derive(Clone, Copy, PartialEq)]
enum StdinEnd {
    /// An empty stdin frame, the write side left open.
    Frame,
    /// The write side shut, no frame.
    Shut,
}

/// An exec through the placer: its stdout, and how it ended.
async fn exec(placer: &EngineClient, name: &str, cmd: &[&str], stdin: Option<(&[u8], StdinEnd)>) -> (Vec<u8>, serde_json::Value) {
    let spec = ExecRequest { cmd: cmd.iter().map(|s| s.to_string()).collect(), stdin: stdin.is_some(), ..ExecRequest::default() };
    let up = placer.exec(name, &spec).await.unwrap();
    let (mut r, mut w) = tokio::io::split(hyper_util::rt::TokioIo::new(up));
    if let Some((input, end)) = stdin {
        w.write_all(&exec_stream::encode(Stream::Stdin, input)).await.unwrap();
        match end {
            StdinEnd::Frame => w.write_all(&exec_stream::encode(Stream::Stdin, b"")).await.unwrap(),
            StdinEnd::Shut => w.shutdown().await.unwrap(),
        }
    }
    let mut d = Decoder::default();
    let mut out = vec![];
    let mut buf = vec![0u8; 64 << 10];
    // Bounded by WAIT.
    let ended = tokio::time::timeout(WAIT, async {
        loop {
            let n = r.read(&mut buf).await.unwrap();
            assert!(n > 0, "the stream ended before its last frame");
            d.push(&buf[..n]);
            while let Some((s, p)) = d.next_frame().unwrap() {
                match s {
                    Stream::Stdout => out.extend(p),
                    Stream::Exited | Stream::Error => return serde_json::from_slice::<serde_json::Value>(&p).unwrap(),
                    _ => {}
                }
            }
        }
    })
    .await
    .expect("an exec ends");
    (out, ended)
}

/// An HTTP request to a guest's port, over the socket the placer's
/// `ports.sock` hands over.
fn guest_port(ports: &Path, name: &str, port: u16, host: &str) -> String {
    use std::io::{Read, Write};
    let mut s = match sandcastle_engine::ports::connect(ports, name, port).unwrap() {
        sandcastle_engine::ports::PortStream::Nic(s) => s,
        other => panic!("a TCP connection, not {other:?}"),
    };
    s.set_read_timeout(Some(WAIT)).unwrap();
    write!(s, "GET /hello?x=1 HTTP/1.1\r\nhost: {host}\r\nconnection: close\r\n\r\n").unwrap();
    let mut answer = String::new();
    s.read_to_string(&mut answer).unwrap();
    answer
}

// Goal: one placer runs computers on two machines as one engine, and a
// machine that goes away loses its computers safely:
// - valid: a start goes where there is room (a pinned image pulled there
//   first; an image loaded only here stays here), and refuses for room
//   only when no machine has it; on the other machine, exec (both ways),
//   a guest port, an intercept back to celld (its path, its guest's Host,
//   none of the hop's headers), a snapshot and a start from it all work;
// - invalid: when the wire is cut, a held wait on the other machine ends
//   as a crash once it counts as gone (not before), its computers' places
//   end (not listed, not inspected), and the stale copy's intercepts are
//   refused; a computer woken again starts here;
// - replay: when the wire is mended, the stale copies are destroyed there
//   before it takes a start, and only the live copy is listed;
// - restart: a placer started again over the same book knows where each
//   computer runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn places_across_machines_and_survives_one_that_goes() {
    let dir = scratch("all");
    let a = FakeEngine::start_with(&dir.join("a"), Options { memory_mib_max: Some(1024) }).await.unwrap();
    let b = FakeEngine::start_with(&dir.join("b"), Options { memory_mib_max: Some(4096) }).await.unwrap();
    let handler = dir.join("celld.sock");
    let took = celld_handler(&handler).await;
    let egress = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let egress_addr = egress.local_addr().unwrap();
    let node_addr = node(&dir.join("b"), &b, egress_addr).await;
    let wire = Wire::to(node_addr).await;
    let config = placer_config(&dir, &a, wire.addr, egress_addr);
    let placer = Arc::new(Placer::new(config.clone()).unwrap());
    std::fs::create_dir_all(&config.listen).unwrap();
    let api = sandcastle_placer::bind_private(&config.listen.join("engine.sock")).unwrap();
    let ports = sandcastle_placer::bind_private(&config.listen.join("ports.sock")).unwrap();
    tokio::spawn(sandcastle_placer::serve(placer.clone(), api, ports, egress));
    let celld = EngineClient::new(config.listen.join("engine.sock"));
    let ports_sock = config.listen.join("ports.sock");
    // the placer answers once this machine's engine is set against its book
    let since = Instant::now();
    while celld.health().await.is_err() {
        assert!(since.elapsed() < WAIT, "the placer never answered");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    until_reach(&celld, "machine-2", "up", WAIT).await;
    let h = celld.health().await.unwrap();
    assert_eq!((h["memory_mib_max"].as_u64(), h["memory_mib"].as_u64()), (Some(5120), Some(0)), "the sum of both: {h}");

    // where there is room: machine-2 has the most, and a pinned image is pulled there first
    celld.start("c1", &start_of(PINNED, "basic", &handler), true).await.unwrap();
    assert_eq!(placer.read(|bk| bk.engine_of("c1").map(str::to_string)).as_deref(), Some("machine-2"));
    let (_, images) = raw(&b.engine, "GET", "/v1/images", serde_json::Value::Null).await;
    assert_eq!(images, serde_json::json!([{ "reference": PINNED }]), "pulled onto machine-2 before its start");
    // an image only loaded here stays here, though machine-2 has more room
    celld.start("c2", &start_of(LOADED, "basic", &handler), true).await.unwrap();
    assert_eq!(placer.read(|bk| bk.engine_of("c2").map(str::to_string)).as_deref(), Some("machine-1"));
    // machine-1 is full: machine-2
    celld.start("c3", &start_of(PINNED, "basic", &handler), true).await.unwrap();
    assert_eq!(placer.read(|bk| bk.engine_of("c3").map(str::to_string)).as_deref(), Some("machine-2"));
    // a start of a running one is its engine's to refuse
    let again = celld.start("c1", &start_of(PINNED, "basic", &handler), true).await.unwrap_err();
    assert_eq!(again.status(), Some(409), "{again}");
    // no machine has room for a standard-1 (4 GiB): refused for room
    let full = celld.start("big", &start_of(PINNED, "standard-1", &handler), true).await.unwrap_err();
    assert_eq!(full.status(), Some(429), "{full}");
    assert_eq!(placer.read(|bk| bk.engine_of("big").map(str::to_string)), None);
    let listed = running(&celld).await;
    assert_eq!(listed, ["c2", "c1", "c3"], "this machine's first");

    // machine-2's computer, through the placer: exec both ways, a port, an intercept
    let (out, ended) = exec(&celld, "c1", &["echo", "from", "machine-2"], None).await;
    assert_eq!((String::from_utf8_lossy(&out).as_ref(), ended["code"].as_i64()), ("from machine-2\n", Some(0)));
    let (out, ended) = exec(&celld, "c1", &["cat"], Some((b"stdin crosses", StdinEnd::Frame))).await;
    assert_eq!((String::from_utf8_lossy(&out).as_ref(), ended["code"].as_i64()), ("stdin crosses", Some(0)));
    // input ended by shutting the write side: the output still comes, to its exit
    for name in ["c2", "c1"] {
        let (out, ended) = exec(&celld, name, &["cat"], Some((b"then shut", StdinEnd::Shut))).await;
        assert_eq!((String::from_utf8_lossy(&out).as_ref(), ended["code"].as_i64()), ("then shut", Some(0)), "{name}");
    }
    // the engine's other calls reach machine-2's: reclaim
    let (status, reclaimed) = raw(&config.listen.join("engine.sock"), "POST", "/v1/containers/c1/reclaim", serde_json::Value::Null).await;
    assert_eq!((status, reclaimed["freeKibAfter"].as_u64()), (200, Some(0)), "{reclaimed}");
    let answer = guest_port(&ports_sock, "c1", 8080, "c1.fragment.test");
    assert!(answer.starts_with("HTTP/1.1 200") && answer.contains(r#""container":"c1""#) && answer.contains(r#""host":"c1.fragment.test""#), "{answer}");
    assert!(guest_port(&ports_sock, "c2", 8080, "c2.test").contains(r#""container":"c2""#), "machine-1's port, as the engine hands it");
    let (_, fetched) = raw(&b.engine, "POST", "/fake/v1/containers/c1/fetch", serde_json::json!({ "method": "POST", "url": "http://files.fragment.internal:8080/f?x=1", "body": "a save" })).await;
    assert_eq!((fetched["status"].as_u64(), fetched["body"].as_str()), (Some(200), Some("celld took it")), "{fetched}");
    assert_eq!(
        took.lock().unwrap().last().cloned().unwrap(),
        Took { path: "/f?x=1".into(), host: "files.fragment.internal:8080".into(), container: "c1".into(), intercept: "0".into(), body: "a save".into(), leaked: vec![] }
    );
    // a body of no stated length, on a GET: whole, across both hops
    let chunked = serde_json::json!({ "method": "GET", "url": "http://files.fragment.internal:8080/g", "headers": { "transfer-encoding": "chunked" }, "body": "a chunked get" });
    let (_, fetched) = raw(&b.engine, "POST", "/fake/v1/containers/c1/fetch", chunked).await;
    assert_eq!(fetched["status"].as_u64(), Some(200), "{fetched}");
    assert_eq!(took.lock().unwrap().last().map(|t| (t.path.clone(), t.body.clone())), Some(("/g".into(), "a chunked get".into())));
    // a snapshot on machine-2, and a start from it, there
    let snap = celld.snapshot("c3", Some("kept".into())).await.unwrap();
    celld.destroy("c3", None).await.unwrap();
    let from: StartRequest = serde_json::from_value(serde_json::json!({ "containerSnapshot": { "id": snap.id }, "enableInternet": false, "instance": "basic", "handler": format!("unix:{}", handler.display()) })).unwrap();
    celld.start("c3", &from, true).await.unwrap();
    assert_eq!(placer.read(|bk| bk.engine_of("c3").map(str::to_string)).as_deref(), Some("machine-2"));

    // the wire is cut: a held wait holds, until machine-2 counts as gone
    let w = celld.clone();
    let held = tokio::spawn(async move { w.wait("c1").await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let cut = Instant::now();
    wire.cut.send_replace(true);
    until_reach(&celld, "machine-2", "unreachable", WAIT).await;
    assert!(!held.is_finished(), "held while it doesn't answer");
    let exit = tokio::time::timeout(Duration::from_secs(GONE_AFTER_S) + WAIT, held).await.expect("the wait ends").unwrap().unwrap();
    let after = cut.elapsed();
    assert!(after >= Duration::from_secs(GONE_AFTER_S - 3), "not before gone_after: {after:?}");
    assert_eq!((exit.signal, exit.destroyed), (Some(9), false), "a crash: {exit:?}");
    assert!(exit.error.as_deref().unwrap_or("").contains("went away"), "{exit:?}");
    let mb = engine_health(&celld, "machine-2").await;
    assert_eq!((mb["reach"].as_str(), mb["placed"].as_u64()), (Some("gone"), Some(0)), "{mb}");
    assert!(celld.inspect("c1").await.unwrap().is_none(), "placed nowhere: not running here");
    let listed = running(&celld).await;
    assert_eq!(listed, ["c2"]);
    // the stale copy on machine-2 still runs there, and is refused here
    let before = took.lock().unwrap().len();
    let (_, stale) = raw(&b.engine, "POST", "/fake/v1/containers/c1/fetch", serde_json::json!({ "url": "http://files.fragment.internal:8080/stale" })).await;
    assert_eq!(stale["status"].as_u64(), Some(403), "{stale}");
    assert_eq!(took.lock().unwrap().len(), before, "nothing of it reached celld");
    // woken again: here, once there is room
    celld.destroy("c2", None).await.unwrap();
    celld.start("c1", &start_of(PINNED, "basic", &handler), true).await.unwrap();
    assert_eq!(placer.read(|bk| bk.engine_of("c1").map(str::to_string)).as_deref(), Some("machine-1"));

    // mended: the stale copies are strays, destroyed there first
    wire.cut.send_replace(false);
    until_reach(&celld, "machine-2", "up", WAIT).await;
    for name in ["c1", "c3"] {
        let (status, info) = raw(&b.engine, "GET", &format!("/v1/containers/{name}"), serde_json::Value::Null).await;
        assert_eq!((status, info["running"].as_bool(), info["exit"]["destroyed"].as_bool()), (200, Some(false), Some(true)), "{name}: {info}");
        assert!(info["exit"]["error"].as_str().unwrap_or("").contains("stray"), "{info}");
    }
    let mb = engine_health(&celld, "machine-2").await;
    assert_eq!(mb["placed"].as_u64(), Some(0), "{mb}");
    let listed = running(&celld).await;
    assert_eq!(listed, ["c1"], "the live copy only");
    assert_eq!(celld.inspect("c1").await.unwrap().unwrap().labels.get("node"), None, "machine-1's, not machine-2's");

    // a placer started again over the same book
    let again = Placer::new(PlacerConfig { listen: dir.join("p2"), ..config }).unwrap();
    assert_eq!(again.read(|bk| bk.engine_of("c1").map(str::to_string)).as_deref(), Some("machine-1"));
    let _ = std::fs::remove_dir_all(&dir);
}

// Goal: a start the placer sends to a machine is in its book before
// that machine answers, and stays there until that machine answers about
// it, so neither a lost answer nor the placer's own restart leaves two
// copies, or one it doesn't know of:
// - valid: while a start waits on machine-2, the book already places it there;
// - invalid: its answer lost, the start fails (502) and is tried nowhere
//   else; the copy it made there after all is the booked one, kept, and a
//   start again is machine-2's to refuse (409);
// - restart: a placer started over a book that places a computer on a
//   machine that doesn't answer refuses to start it anywhere else (503),
//   and its destroy answers destroyed;
// - replay: once that machine answers, a copy the book places there is
//   kept, one it no longer places is a stray, destroyed, and a start it
//   booked there that never arrived is sent there again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_is_booked_before_it_is_sent() {
    let dir = scratch("book");
    let a = FakeEngine::start_with(&dir.join("a"), Options { memory_mib_max: Some(1024) }).await.unwrap();
    let b = FakeEngine::start_with(&dir.join("b"), Options { memory_mib_max: Some(4096) }).await.unwrap();
    let handler = dir.join("celld.sock");
    let _took = celld_handler(&handler).await;
    let egress = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let egress_addr = egress.local_addr().unwrap();
    let node_addr = node(&dir.join("b"), &b, egress_addr).await;
    let wire = Wire::to(node_addr).await;
    let config = placer_config(&dir, &a, wire.addr, egress_addr);
    // a placer on a runtime of its own: shut down, it is gone whole, as a
    // process that ends
    let serve = |config: &PlacerConfig, rt: &tokio::runtime::Runtime, egress: std::net::TcpListener| {
        let _in = rt.enter();
        let placer = Arc::new(Placer::new(config.clone()).unwrap());
        std::fs::create_dir_all(&config.listen).unwrap();
        let api = sandcastle_placer::bind_private(&config.listen.join("engine.sock")).unwrap();
        let ports = sandcastle_placer::bind_private(&config.listen.join("ports.sock")).unwrap();
        egress.set_nonblocking(true).unwrap();
        let egress = tokio::net::TcpListener::from_std(egress).unwrap();
        rt.spawn(sandcastle_placer::serve(placer.clone(), api, ports, egress));
        (placer, EngineClient::new(config.listen.join("engine.sock")))
    };
    let runtime = || tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let first = runtime();
    let (placer, celld) = serve(&config, &first, egress);
    until_reach(&celld, "machine-2", "up", WAIT).await;

    // in flight: the wire holds the start's connection to machine-2, and the
    // book places it there before machine-2 says anything
    wire.hold.send_replace(Some("/v1/containers/slow/start"));
    let c = celld.clone();
    let h = handler.clone();
    let slow = tokio::spawn(async move { c.start("slow", &start_of(PINNED, "basic", &h), true).await });
    let since = Instant::now();
    while placer.read(|bk| bk.placement("slow").cloned()).is_none() {
        assert!(since.elapsed() < WAIT, "never booked");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let booked = placer.read(|bk| bk.placement("slow").cloned()).unwrap();
    assert_eq!((booked.engine.as_str(), booked.started_at_ms, slow.is_finished()), ("machine-2", 0, false), "booked, unanswered");
    // its answer lost: failed, tried nowhere else, still booked there
    wire.cut.send_replace(true);
    wire.hold.send_replace(None);
    let lost = tokio::time::timeout(WAIT, slow).await.expect("the start ends").unwrap().unwrap_err();
    assert_eq!(lost.status(), Some(502), "{lost}");
    let booked = placer.read(|bk| bk.placement("slow").map(|p| (p.engine.clone(), p.started_at_ms)));
    assert_eq!(booked, Some(("machine-2".to_string(), 0)), "booked until machine-2 answers about it");
    assert_eq!(raw(&a.engine, "GET", "/v1/containers/slow", serde_json::Value::Null).await.0, 404, "not started here");
    // it started there after all (a start the engine took before the cut)
    let (status, _) = raw(&b.engine, "POST", "/v1/containers/slow/start", serde_json::to_value(start_of(PINNED, "basic", &handler)).unwrap()).await;
    assert!(status < 300, "{status}");
    wire.cut.send_replace(false);
    until_reach(&celld, "machine-2", "up", WAIT).await;
    let again = celld.start("slow", &start_of(PINNED, "basic", &handler), true).await.unwrap_err();
    assert_eq!(again.status(), Some(409), "machine-2's to refuse: {again}");
    assert_eq!(placer.read(|bk| bk.engine_of("slow").map(str::to_string)).as_deref(), Some("machine-2"), "the copy there is the booked one");
    assert_eq!(running(&celld).await, ["slow"], "kept, not a stray");
    wire.cut.send_replace(true);
    drop(placer);
    first.shutdown_background();

    // the placer went away while machine-2 ran two computers: one the book
    // places there, and one whose start there it booked and never heard of
    for name in ["kept", "mid"] {
        let (status, _) = raw(&b.engine, "POST", &format!("/v1/containers/{name}/start"), serde_json::to_value(start_of(PINNED, "basic", &handler)).unwrap()).await;
        assert!(status < 300, "{name}: {status}");
    }
    let known = ["machine-1", "machine-2"].iter().map(|s| s.to_string()).collect();
    let (mut book, _) = sandcastle_placer::Book::load(&config.state_dir, &known).unwrap();
    book.place("kept", "machine-2", None, 0).unwrap();
    book.place("mid", "machine-2", None, 0).unwrap();
    book.place("unsent", "machine-2", None, 0).unwrap();
    book.save(&config.state_dir).unwrap();
    let second = runtime();
    let (placer, celld) = serve(&PlacerConfig { listen: dir.join("p2"), ..config.clone() }, &second, std::net::TcpListener::bind(egress_addr).unwrap());
    let since = Instant::now();
    while celld.health().await.is_err() {
        assert!(since.elapsed() < WAIT, "the placer never answered");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let refused = celld.start("mid", &start_of(PINNED, "basic", &handler), true).await.unwrap_err();
    assert_eq!(refused.status(), Some(503), "it runs where nothing answers: {refused}");
    assert_eq!(raw(&a.engine, "GET", "/v1/containers/mid", serde_json::Value::Null).await.0, 404, "not started here");
    let ended = celld.destroy("mid", None).await.unwrap();
    assert!(ended.destroyed, "{ended:?}");
    assert_eq!(placer.read(|bk| bk.engine_of("mid").map(str::to_string)), None);

    // machine-2 answers: its stray is destroyed, what the book places stays
    wire.cut.send_replace(false);
    until_reach(&celld, "machine-2", "up", WAIT).await;
    let (_, mid) = raw(&b.engine, "GET", "/v1/containers/mid", serde_json::Value::Null).await;
    assert_eq!((mid["running"].as_bool(), mid["exit"]["destroyed"].as_bool()), (Some(false), Some(true)), "{mid}");
    assert!(mid["exit"]["error"].as_str().unwrap_or("").contains("stray"), "{mid}");
    let (_, kept) = raw(&b.engine, "GET", "/v1/containers/kept", serde_json::Value::Null).await;
    assert_eq!(kept["running"].as_bool(), Some(true), "{kept}");
    // booked there, not there yet: sent there alone; the booked start
    // lands first (as one mid-start would), so machine-2 refuses this one
    // (409), and the copy there is the booked one, kept
    let holds = wire.holds.load(std::sync::atomic::Ordering::SeqCst);
    wire.hold.send_replace(Some("/v1/containers/unsent/start"));
    let c = celld.clone();
    let h = handler.clone();
    let unsent = tokio::spawn(async move { c.start("unsent", &start_of(PINNED, "basic", &h), true).await });
    let since = Instant::now();
    while wire.holds.load(std::sync::atomic::Ordering::SeqCst) == holds {
        assert!(since.elapsed() < WAIT, "never sent");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (status, _) = raw(&b.engine, "POST", "/v1/containers/unsent/start", serde_json::to_value(start_of(PINNED, "basic", &handler)).unwrap()).await;
    assert!(status < 300, "{status}");
    wire.hold.send_replace(None);
    let refused = tokio::time::timeout(WAIT, unsent).await.expect("the start ends").unwrap().unwrap_err();
    assert_eq!(refused.status(), Some(409), "{refused}");
    assert_eq!(placer.read(|bk| bk.engine_of("unsent").map(str::to_string)).as_deref(), Some("machine-2"), "still booked there");
    let mut listed = running(&celld).await;
    listed.sort();
    assert_eq!(listed, ["kept", "slow", "unsent"]);
    // and the next probe keeps it: three changes of machine-2's status hold a
    // whole probe (its health, then its reconcile) begun after this
    let mut status = placer.engine("machine-2").unwrap().status.subscribe();
    for _ in 0..3 {
        tokio::time::timeout(WAIT, status.changed()).await.expect("probed again").unwrap();
    }
    let (_, unsent) = raw(&b.engine, "GET", "/v1/containers/unsent", serde_json::Value::Null).await;
    assert_eq!(unsent["running"].as_bool(), Some(true), "not destroyed as a stray: {unsent}");

    // a booking that can't be written: the start is refused and never sent,
    // so a placer started again never reads a book that lacks its copy;
    // written again, it starts
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&config.state_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let refused = celld.start("unwritten", &start_of(PINNED, "basic", &handler), true).await.unwrap_err();
    std::fs::set_permissions(&config.state_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(refused.status(), Some(503), "{refused}");
    for engine in [&a.engine, &b.engine] {
        assert_eq!(raw(engine, "GET", "/v1/containers/unwritten", serde_json::Value::Null).await.0, 404, "never sent");
    }
    celld.start("unwritten", &start_of(PINNED, "basic", &handler), true).await.unwrap();
    drop(placer);
    second.shutdown_background();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Until engine `id`'s status has changed three times: a whole probe of it
/// (its health, then its reconcile) begun after this is called.
async fn probed(placer: &Placer, id: &str) {
    let mut status = placer.engine(id).unwrap().status.subscribe();
    for _ in 0..3 {
        tokio::time::timeout(WAIT, status.changed()).await.expect("probed again").unwrap();
    }
}

// Goal: a computer that ended on another machine (asleep: its stop's
// exit) is one no copy of which runs anywhere, so while that machine
// doesn't answer it reads as not running and starts on a machine that
// does, at once, from its save; a computer still running there never
// does, so there are never two live copies:
// - valid: asleep on machine-2, its held wait told its own exit (code 0);
//   the wire cut: it reads as not running, and its start goes to machine-1
//   at once, not refused (503) until machine-2 counts as gone;
// - invalid: one awake on machine-2 is still machine-2's: its start is
//   refused (503), nothing of it starts here, and its held wait holds;
//   so is one whose start, sent as it ran, started it again there as that
//   run ended, answered or not (a probe never marks a run ended while a
//   start of it is under way);
// - restart: a placer started again over the book while machine-2 has not
//   answered it yet starts another asleep computer here, and still refuses
//   the awake one;
// - replay: the wire mended, machine-2's ended copies stay ended (never
//   destroyed as strays), the awake one there is kept, and each computer
//   is listed once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_asleep_computer_wakes_elsewhere_while_its_machine_doesnt_answer() {
    let dir = scratch("asleep");
    let a = FakeEngine::start_with(&dir.join("a"), Options { memory_mib_max: Some(2048) }).await.unwrap();
    let b = FakeEngine::start_with(&dir.join("b"), Options { memory_mib_max: Some(8192) }).await.unwrap();
    let handler = dir.join("celld.sock");
    let _took = celld_handler(&handler).await;
    let egress = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let egress_addr = egress.local_addr().unwrap();
    let node_addr = node(&dir.join("b"), &b, egress_addr).await;
    let wire = Wire::to(node_addr).await;
    let config = placer_config(&dir, &a, wire.addr, egress_addr);
    // a placer on a runtime of its own: shut down, it is gone whole, as a
    // process that ends
    let serve = |config: &PlacerConfig, rt: &tokio::runtime::Runtime, egress: std::net::TcpListener| {
        let _in = rt.enter();
        let placer = Arc::new(Placer::new(config.clone()).unwrap());
        std::fs::create_dir_all(&config.listen).unwrap();
        let api = sandcastle_placer::bind_private(&config.listen.join("engine.sock")).unwrap();
        let ports = sandcastle_placer::bind_private(&config.listen.join("ports.sock")).unwrap();
        egress.set_nonblocking(true).unwrap();
        let egress = tokio::net::TcpListener::from_std(egress).unwrap();
        rt.spawn(sandcastle_placer::serve(placer.clone(), api, ports, egress));
        (placer, EngineClient::new(config.listen.join("engine.sock")))
    };
    let runtime = || tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let first = runtime();
    let (placer, celld) = serve(&config, &first, egress);
    until_reach(&celld, "machine-2", "up", WAIT).await;

    // three computers on machine-2, the most room; celld holds a wait on each
    for name in ["asleep", "awake", "later"] {
        celld.start(name, &start_of(PINNED, "basic", &handler), true).await.unwrap();
        assert_eq!(placer.read(|bk| bk.engine_of(name).map(str::to_string)).as_deref(), Some("machine-2"), "{name}");
    }
    let held = |name: &'static str| {
        let c = celld.clone();
        tokio::spawn(async move { c.wait(name).await })
    };
    let (asleep, awake, later) = (held("asleep"), held("awake"), held("later"));
    tokio::time::sleep(Duration::from_millis(300)).await;
    // two go to sleep: their stops' exits, told to their waits as they are
    for (name, wait) in [("asleep", asleep), ("later", later)] {
        celld.signal(name, 15).await.unwrap();
        let exit = tokio::time::timeout(WAIT, wait).await.expect("its wait ends").unwrap().unwrap();
        assert_eq!((exit.code, exit.destroyed), (Some(0), false), "{name}: its own exit: {exit:?}");
    }
    probed(&placer, "machine-2").await;

    // a start of the awake one, looked at running, held on the wire while
    // its run ends there: probes leave it alone while the start is under
    // way, and the run the start makes is the book's
    let held_start = || {
        let (c, h) = (celld.clone(), handler.clone());
        let holds = wire.holds.load(std::sync::atomic::Ordering::SeqCst);
        wire.hold.send_replace(Some("/v1/containers/awake/start"));
        let start = tokio::spawn(async move { c.start("awake", &start_of(PINNED, "basic", &h), true).await });
        (start, holds)
    };
    let sent = |holds: u32| {
        let w = &wire;
        async move {
            let since = Instant::now();
            while w.holds.load(std::sync::atomic::Ordering::SeqCst) == holds {
                assert!(since.elapsed() < WAIT, "never sent");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    };
    let (again, holds) = held_start();
    sent(holds).await;
    celld.signal("awake", 15).await.unwrap();
    let exit = tokio::time::timeout(WAIT, awake).await.expect("its wait ends").unwrap().unwrap();
    assert_eq!(exit.code, Some(0), "{exit:?}");
    probed(&placer, "machine-2").await;
    assert!(placer.read(|bk| bk.placement("awake").is_some_and(|p| !p.ended)), "never marked ended while its start is under way");
    wire.hold.send_replace(None);
    tokio::time::timeout(WAIT, again).await.expect("the start ends").unwrap().unwrap();
    let (_, info) = raw(&b.engine, "GET", "/v1/containers/awake", serde_json::Value::Null).await;
    let placed = placer.read(|bk| bk.placement("awake").cloned()).unwrap();
    assert!(!placed.ended && placed.engine == "machine-2" && Some(placed.started_at_ms) == info["startedAtMs"].as_u64(), "the run it started is the book's: {placed:?} {info}");
    let awake = held("awake");
    tokio::time::sleep(Duration::from_millis(300)).await;

    // again, and this time machine-2 takes the start but its answer is lost:
    // the wire is cut with the start on it. Its run there is still the
    // book's, never marked ended
    let (lost, holds) = held_start();
    sent(holds).await;
    celld.signal("awake", 15).await.unwrap();
    let exit = tokio::time::timeout(WAIT, awake).await.expect("its wait ends").unwrap().unwrap();
    assert_eq!(exit.code, Some(0), "{exit:?}");
    probed(&placer, "machine-2").await;
    let (status, _) = raw(&b.engine, "POST", "/v1/containers/awake/start", serde_json::to_value(start_of(PINNED, "basic", &handler)).unwrap()).await;
    assert!(status < 300, "{status}");
    let awake = held("awake");
    tokio::time::sleep(Duration::from_millis(300)).await;

    // the wire is cut: machine-2 doesn't answer
    wire.cut.send_replace(true);
    until_reach(&celld, "machine-2", "unreachable", WAIT).await;
    tokio::time::timeout(WAIT, lost).await.expect("the start ends").unwrap().unwrap_err();
    wire.hold.send_replace(None);
    assert!(placer.read(|bk| bk.placement("awake").is_some_and(|p| !p.ended && p.engine == "machine-2")), "still machine-2's");
    let cut = Instant::now();
    assert!(celld.inspect("asleep").await.unwrap().is_none(), "asleep: not running anywhere");
    celld.start("asleep", &start_of(PINNED, "basic", &handler), true).await.unwrap();
    assert!(cut.elapsed() < Duration::from_secs(GONE_AFTER_S / 2), "at once, not after gone_after: {:?}", cut.elapsed());
    assert_eq!(placer.read(|bk| bk.engine_of("asleep").map(str::to_string)).as_deref(), Some("machine-1"), "woken where an engine answers");
    // the awake one is still machine-2's
    let refused = celld.start("awake", &start_of(PINNED, "basic", &handler), true).await.unwrap_err();
    assert_eq!(refused.status(), Some(503), "it runs where nothing answers: {refused}");
    assert_eq!(raw(&a.engine, "GET", "/v1/containers/awake", serde_json::Value::Null).await.0, 404, "not started here");
    assert!(!awake.is_finished(), "its wait holds");
    drop(placer);
    first.shutdown_background();

    // a placer started again over the same book, machine-2 still cut: not
    // yet answered, it is unknown
    let second = runtime();
    let (placer, celld) = serve(&PlacerConfig { listen: dir.join("p2"), ..config.clone() }, &second, std::net::TcpListener::bind(egress_addr).unwrap());
    let since = Instant::now();
    while celld.health().await.is_err() {
        assert!(since.elapsed() < WAIT, "the placer never answered");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_ne!(engine_health(&celld, "machine-2").await["reach"], "up");
    celld.start("later", &start_of(PINNED, "basic", &handler), true).await.unwrap();
    assert_eq!(placer.read(|bk| bk.engine_of("later").map(str::to_string)).as_deref(), Some("machine-1"));
    let refused = celld.start("awake", &start_of(PINNED, "basic", &handler), true).await.unwrap_err();
    assert_eq!(refused.status(), Some(503), "{refused}");

    // mended: the ended copies there stay ended, never strays; the awake one is kept
    wire.cut.send_replace(false);
    until_reach(&celld, "machine-2", "up", WAIT).await;
    probed(&placer, "machine-2").await;
    for name in ["asleep", "later"] {
        let (_, info) = raw(&b.engine, "GET", &format!("/v1/containers/{name}"), serde_json::Value::Null).await;
        assert_eq!((info["running"].as_bool(), info["exit"]["code"].as_i64(), info["exit"]["destroyed"].as_bool()), (Some(false), Some(0), Some(false)), "{name}: {info}");
    }
    let (_, kept) = raw(&b.engine, "GET", "/v1/containers/awake", serde_json::Value::Null).await;
    assert_eq!(kept["running"].as_bool(), Some(true), "{kept}");
    let mut listed = running(&celld).await;
    listed.sort();
    assert_eq!(listed, ["asleep", "awake", "later"], "each once");
    for (name, on) in [("asleep", "machine-1"), ("awake", "machine-2"), ("later", "machine-1")] {
        assert_eq!(placer.read(|bk| bk.engine_of(name).map(str::to_string)).as_deref(), Some(on), "{name}");
    }
    drop(placer);
    second.shutdown_background();
    drop(awake);
    let _ = std::fs::remove_dir_all(&dir);
}
