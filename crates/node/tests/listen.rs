//! The node on `listen`, in one process, for a platform that dials it
//! (a placer on the box beside it, docs/node.md, Placement): a guest port
//! as TCP (`server::TCP_UPGRADE`), and intercepted bodies handed to the
//! platform whole or streamed (`egress::signed_body`). Against the fake
//! engine (a lower-rung test double: no VMs) and a stand-in platform that
//! checks each intercept's signature as a platform must. Nothing here
//! needs root or another process: `cargo test -p sandcastle-node --test listen`.

use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Bytes, Frame, Incoming};
use hyper::{Request, Response};
use sandcastle_node::auth::{self, Secret};
use sandcastle_node::egress::{self, SignedBody};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
/// Any wait in these tests, at most.
const WAIT: Duration = Duration::from_secs(20);

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sc-listen-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// One intercept as the stand-in platform took it.
#[derive(Debug, Clone, PartialEq)]
struct Took {
    container: String,
    intercept: String,
    /// `whole` (its digest signed) or `unsigned` (streamed).
    signed: &'static str,
    bytes: usize,
    sha256: String,
    /// The guest's `Host`, as the platform got it back.
    guest_host: String,
}

/// The stand-in platform: `/api/nodes/egress` alone, each intercept's
/// signature checked as its headers say it was made.
struct Platform {
    addr: std::net::SocketAddr,
    took: Arc<Mutex<Vec<Took>>>,
}

impl Platform {
    async fn start() -> Platform {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let took = Arc::new(Mutex::new(vec![]));
        let t = took.clone();
        tokio::spawn(async move {
            // Unbounded by design: the test's life.
            loop {
                let (s, _) = listener.accept().await.unwrap();
                let t = t.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req| {
                        let t = t.clone();
                        async move { Ok::<_, Infallible>(Platform::egress(t, req).await) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(s), svc).await;
                });
            }
        });
        Platform { addr, took }
    }

    async fn egress(took: Arc<Mutex<Vec<Took>>>, req: Request<Incoming>) -> Response<Full<Bytes>> {
        let answer = |status: u16, body: String| {
            let mut r = Response::new(Full::new(Bytes::from(body)));
            *r.status_mut() = hyper::StatusCode::from_u16(status).unwrap();
            r
        };
        assert_eq!(req.uri().path(), egress::ROUTE);
        let h = |k: &str| req.headers().get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        let (container, intercept, host, scheme, path, sig) = (h("x-sandcastle-container"), h("x-sandcastle-intercept"), h("x-sandcastle-host"), h("x-sandcastle-scheme"), h("x-sandcastle-path"), h(auth::HEADER));
        let method = req.method().to_string();
        let guest_host_seen = h(egress::GUEST_HOST);
        let how = egress::signed_body(req.headers());
        let body = req.into_body().collect().await.unwrap().to_bytes();
        let digest = auth::sha256_hex(&body);
        let (signed, checked) = match how {
            SignedBody::Streamed => ("unsigned", auth::UNSIGNED.to_string()),
            _ => ("whole", digest.clone()),
        };
        let e = auth::Egress { method: &method, container: &container, intercept: &intercept, scheme: &scheme, host: &host, path: &path };
        if let Err(err) = Secret::new(SECRET).unwrap().verify(Some(&sig), auth::now_s(), |t| e.string(t, &checked)) {
            return answer(401, err.to_string());
        }
        let guest_host = guest_host_seen;
        took.lock().unwrap().push(Took { container, intercept, signed, bytes: body.len(), sha256: digest, guest_host });
        answer(200, format!("took {}", body.len()))
    }
}

struct Node {
    addr: std::net::SocketAddr,
    egress: PathBuf,
}

/// A node on `listen` over `fake`'s sockets, its intercepts to `platform`.
async fn node(dir: &std::path::Path, fake: &sandcastle_fake_engine::FakeEngine, platform: &Platform) -> Node {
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
        platform: format!("http://{}/", platform.addr),
        ca_file: None,
        uplink: None,
        labels: Default::default(),
    };
    assert_eq!(config.check(), Ok(()));
    let node = Arc::new(sandcastle_node::Node {
        secret: Secret::new(SECRET).unwrap(),
        platform: sandcastle_node::http::Platform::new(config.platform_base(), None).unwrap(),
        config,
    });
    let egress = tokio::net::UnixListener::bind(&node.config.egress).unwrap();
    let path = node.config.egress.clone();
    tokio::spawn(sandcastle_node::egress::serve(node.clone(), egress));
    tokio::spawn(sandcastle_node::server::serve(node, listener));
    Node { addr, egress: path }
}

/// A signed call to the node: its status and body.
async fn call(node: &Node, method: &str, path: &str, body: &[u8]) -> (u16, Bytes) {
    let s = tokio::net::TcpStream::connect(node.addr).await.unwrap();
    let (mut send, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(s)).await.unwrap();
    tokio::spawn(conn);
    let t = auth::now_s();
    let sig = Secret::new(SECRET).unwrap().header(t, &auth::call_string(method, path, t, &auth::sha256_hex(body)));
    let req = Request::builder().method(method).uri(path).header("host", "node").header(auth::HEADER, sig).body(Full::new(Bytes::copy_from_slice(body))).unwrap();
    let resp = send.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    (status, resp.into_body().collect().await.unwrap().to_bytes())
}

/// A guest port asked for as TCP, by hand: the node's answer's head, and
/// the connection, positioned just past it.
async fn tcp_port(node: &Node, name: &str, port: u16, signed: bool) -> (String, tokio::net::TcpStream) {
    let mut s = tokio::net::TcpStream::connect(node.addr).await.unwrap();
    let path = format!("/v1/containers/{name}/ports/{port}");
    let t = auth::now_s();
    let sig = Secret::new(SECRET).unwrap().header(t, &auth::call_string("GET", &path, t, auth::UNSIGNED));
    let auth_line = if signed { format!("{}: {sig}\r\n", auth::HEADER) } else { String::new() };
    let head = format!("GET {path} HTTP/1.1\r\nhost: node\r\nconnection: upgrade\r\nupgrade: {}\r\n{auth_line}\r\n", sandcastle_node::server::TCP_UPGRADE);
    s.write_all(head.as_bytes()).await.unwrap();
    // the head, a byte at a time, so nothing past it is read
    let mut got = Vec::new();
    while !got.ends_with(b"\r\n\r\n") {
        let mut b = [0u8; 1];
        let n = tokio::time::timeout(WAIT, s.read(&mut b)).await.unwrap().unwrap();
        assert_eq!(n, 1, "the node closed before its head ended: {}", String::from_utf8_lossy(&got));
        got.push(b[0]);
    }
    (String::from_utf8(got).unwrap(), s)
}

// Goal: a guest port asked for as TCP answers 101, then carries the
// port's bytes both ways, unchanged (an HTTP exchange the client speaks
// itself, a 2 MiB body each way), valid; unsigned, it is refused (401)
// and no connection to the guest is made, invalid; for a container that
// isn't there, 404, and the connection is not upgraded.
// Method: the node on `listen` in front of the fake engine, whose guest
// port is an HTTP echo server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_port_as_tcp() {
    let dir = scratch("tcp");
    let fake = sandcastle_fake_engine::FakeEngine::start(&dir.join("engine")).await.unwrap();
    let platform = Platform::start().await;
    let node = node(&dir, &fake, &platform).await;
    let (status, body) = call(&node, "POST", "/v1/containers/c1/start", br#"{"image":"stub","enableInternet":false}"#).await;
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));

    let (head, mut s) = tcp_port(&node, "c1", 8080, true).await;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    assert!(head.to_ascii_lowercase().contains("upgrade: sandcastle-tcp"), "{head}");
    // the client speaks HTTP to the guest itself, over the bytes
    let upload: Vec<u8> = (0..(2 << 20)).map(|i| (i % 241) as u8).collect();
    let req = format!("POST /echo HTTP/1.1\r\nhost: guest\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", upload.len());
    s.write_all(req.as_bytes()).await.unwrap();
    s.write_all(&upload).await.unwrap();
    let mut answer = Vec::new();
    tokio::time::timeout(WAIT, s.read_to_end(&mut answer)).await.unwrap().unwrap();
    let at = answer.windows(4).position(|w| w == b"\r\n\r\n").expect("an answer's head") + 4;
    assert!(answer.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&answer[..at]));
    assert!(answer[at..] == upload[..], "the upload comes back whole: {} of {} bytes", answer.len() - at, upload.len());

    // 2 MiB down: the guest's /bytes/n, as TCP
    let (_, mut s) = tcp_port(&node, "c1", 8080, true).await;
    let n = 2 << 20;
    s.write_all(format!("GET /bytes/{n} HTTP/1.1\r\nhost: guest\r\nconnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    tokio::time::timeout(WAIT, s.read_to_end(&mut answer)).await.unwrap().unwrap();
    let at = answer.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert_eq!(answer.len() - at, n);
    assert!(answer[at..].iter().enumerate().all(|(i, b)| *b == (i % 251) as u8));

    // unsigned: refused before any guest connection
    let (head, _) = tcp_port(&node, "c1", 8080, false).await;
    assert!(head.starts_with("HTTP/1.1 401"), "{head}");
    // a container that isn't there: no upgrade
    let (head, _) = tcp_port(&node, "nobody", 8080, true).await;
    assert!(head.starts_with("HTTP/1.1 404"), "{head}");
}

/// An intercepted request as the engine's egress proxy sends it to the
/// node's handler socket: the platform's answer's status and body.
async fn intercepted(node: &Node, body: http_body_util::combinators::BoxBody<Bytes, Infallible>, length: Option<usize>) -> (u16, String) {
    let s = tokio::net::UnixStream::connect(&node.egress).await.unwrap();
    let (mut send, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(s)).await.unwrap();
    tokio::spawn(conn);
    let mut req = Request::post("/sync?part=1")
        .header("host", "files.fragment.internal:8443")
        .header(egress::GUEST_HOST, "forged.example")
        .header("x-sandcastle-container", "c1")
        .header("x-sandcastle-intercept", "3")
        .header("x-sandcastle-host", "files.fragment.internal")
        .header("x-sandcastle-scheme", "https");
    if let Some(n) = length {
        req = req.header("content-length", n);
    }
    let resp = tokio::time::timeout(WAIT, send.send_request(req.body(body).unwrap())).await.unwrap().unwrap();
    let status = resp.status().as_u16();
    (status, String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).into_owned())
}

// Goal: an intercepted body below the threshold reaches the platform whole
// and signed by its digest; one at the threshold, one of 40 MB (an agent's
// sync, past what the node once read whole), and a chunked one of no
// declared length stream to the platform signed unsigned, each intact,
// valid; the platform checks each by the rule both sides share
// (`signed_body`). A request without the engine's headers is refused
// (400) and never reaches the platform, invalid; a streamed signature
// never verifies as a whole body's.
// Method: requests sent to the node's handler socket as the engine's
// egress proxy sends them; the stand-in platform checks and records each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn intercepted_bodies_whole_and_streamed() {
    let dir = scratch("egress");
    let fake = sandcastle_fake_engine::FakeEngine::start(&dir.join("engine")).await.unwrap();
    let platform = Platform::start().await;
    let node = node(&dir, &fake, &platform).await;
    let bytes = |n: usize| -> Vec<u8> { (0..n).map(|i| (i % 253) as u8).collect() };
    let full = |b: Vec<u8>| Full::new(Bytes::from(b)).boxed();

    let small = bytes(10);
    assert_eq!(intercepted(&node, full(small.clone()), Some(small.len())).await, (200, "took 10".to_string()));
    let edge = bytes(egress::WHOLE_BYTES_MAX);
    assert_eq!(intercepted(&node, full(edge.clone()), Some(edge.len())).await.0, 200);
    let sync = bytes(40_000_000);
    assert_eq!(intercepted(&node, full(sync.clone()), Some(sync.len())).await, (200, "took 40000000".to_string()));
    // chunked: a stream of 3 MiB in 64 KiB pieces, no length declared
    let chunked = bytes(3 << 20);
    let pieces: Vec<Result<Frame<Bytes>, Infallible>> = chunked.chunks(64 << 10).map(|c| Ok(Frame::data(Bytes::copy_from_slice(c)))).collect();
    let stream = StreamBody::new(futures_util::stream::iter(pieces)).boxed();
    assert_eq!(intercepted(&node, stream, None).await, (200, format!("took {}", 3 << 20)));

    // without the engine's headers: the node's to refuse
    let s = tokio::net::UnixStream::connect(&node.egress).await.unwrap();
    let (mut send, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(s)).await.unwrap();
    tokio::spawn(conn);
    let bare = Request::post("/sync").header("host", "files.fragment.internal").body(Full::new(Bytes::from_static(b"x"))).unwrap();
    assert_eq!(send.send_request(bare).await.unwrap().status().as_u16(), 400);
    // a streamed body's signature names no digest: it verifies as nothing else
    let secret = Secret::new(SECRET).unwrap();
    let e = auth::Egress { method: "POST", container: "c1", intercept: "3", scheme: "https", host: "files.fragment.internal", path: "/sync" };
    let unsigned = secret.header(100, &e.string(100, auth::UNSIGNED));
    assert!(secret.verify(Some(&unsigned), 100, |t| e.string(t, &auth::sha256_hex(b"x"))).is_err());

    let took = platform.took.lock().unwrap().clone();
    let seen: Vec<(&str, usize, &str)> = took.iter().map(|t| (t.signed, t.bytes, t.sha256.as_str())).collect();
    let (s1, s2, s3, s4) = (auth::sha256_hex(&small), auth::sha256_hex(&edge), auth::sha256_hex(&sync), auth::sha256_hex(&chunked));
    assert_eq!(seen, vec![("whole", 10, s1.as_str()), ("unsigned", egress::WHOLE_BYTES_MAX, s2.as_str()), ("unsigned", 40_000_000, s3.as_str()), ("unsigned", 3 << 20, s4.as_str())]);
    assert!(took.iter().all(|t| t.container == "c1" && t.intercept == "3"));
    assert!(took.iter().all(|t| t.guest_host == "files.fragment.internal:8443"), "the guest's own Host goes on beside the platform's: {took:?}");
}
