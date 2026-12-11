//! The engines a placer places on, and how it reaches each: this
//! machine's own on its unix sockets, as celld would; another machine's
//! through its sandcastle-node, every call signed with that node's secret
//! (docs/node.md, Auth), exec over a WebSocket, and a guest port as TCP
//! (the node's `sandcastle-tcp` upgrade).
//!
//! What the placer last saw of each (`Status`) is kept beside it, in a
//! watch, so a held `wait` hears the moment its machine counts as gone.

use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::{Method, Request, Response};
use sandcastle_node::auth::{self, Secret};
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::WebSocketStream;

/// How long a connection to a node may take.
pub const CONNECT_WAIT: Duration = Duration::from_secs(5);
/// An answer read whole (a JSON answer, a refusal), at most.
pub const ANSWER_BYTES_MAX: usize = 16 << 20;
/// A guest port's answer head from a node, at most.
const PORT_HEAD_BYTES_MAX: usize = 4096;
/// How long a node may take to answer a guest port's upgrade: the
/// engine's own wait for the guest, and a little more.
const PORT_ANSWER_WAIT: Duration = Duration::from_secs(10);
/// A connection to a node that stops answering is found dead after about
/// `KEEPALIVE_IDLE + KEEPALIVE_INTERVAL × KEEPALIVE_PROBES`: a held `wait`
/// that a machine's restart cut is asked again, not held forever.
const KEEPALIVE_IDLE_S: libc::c_int = 10;
const KEEPALIVE_INTERVAL_S: libc::c_int = 5;
const KEEPALIVE_PROBES: libc::c_int = 3;
/// An exec message: one of the engine's frames, its header and payload.
pub const EXEC_MESSAGE_BYTES_MAX: usize = sandcastle_engine::exec_stream::HEADER_BYTES + sandcastle_engine::exec_stream::PAYLOAD_BYTES_MAX;

pub type Body = http_body_util::combinators::BoxBody<Bytes, std::io::Error>;

pub fn full(b: impl Into<Bytes>) -> Body {
    Full::new(b.into()).map_err(|never| match never {}).boxed()
}

pub fn streamed(b: Incoming) -> Body {
    b.map_err(std::io::Error::other).boxed()
}

/// Where an engine is.
pub enum Where {
    /// This machine's: its `engine.sock`, and `ports.sock` beside it.
    Local { socket: PathBuf, ports: PathBuf },
    /// Another machine's, through its node.
    Node { host: String, port: u16, secret: Secret },
}

/// How an engine is doing, as its last probe said.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Reach {
    /// Not yet probed, or not yet set against the book (`reconcile`).
    #[default]
    Unknown,
    Up,
    /// Its last probe went unanswered; its containers are still its own.
    Unreachable,
    /// Unanswered past `gone_after`: its containers are fenced.
    Gone,
}

impl Reach {
    pub fn as_str(&self) -> &'static str {
        match self {
            Reach::Unknown => "unknown",
            Reach::Up => "up",
            Reach::Unreachable => "unreachable",
            Reach::Gone => "gone",
        }
    }
}

/// An engine's health, as it answers it (`GET /v1/health`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Health {
    pub vms: u64,
    pub vms_max: Option<u64>,
    pub memory_mib: u64,
    pub memory_mib_max: Option<u64>,
    pub ca_pem: Option<String>,
}

impl Health {
    pub fn of(v: &serde_json::Value) -> Health {
        let n = |k: &str| v.get(k).and_then(serde_json::Value::as_u64);
        Health {
            vms: n("vms").unwrap_or(0),
            vms_max: n("vms_max"),
            memory_mib: n("memory_mib").unwrap_or(0),
            memory_mib_max: n("memory_mib_max"),
            ca_pem: v.get("ca_pem").and_then(|c| c.as_str()).map(str::to_string),
        }
    }

    /// Its memory for VMs not yet admitted.
    pub fn free_mib(&self) -> Option<u64> {
        self.memory_mib_max.map(|m| m.saturating_sub(self.memory_mib))
    }
}

#[derive(Clone, Debug, Default)]
pub struct Status {
    pub reach: Reach,
    pub health: Option<Health>,
    /// Why its last probe failed.
    pub error: Option<String>,
    /// Bumped when one of its containers is fenced outside a probe, so a
    /// held `wait` on it looks again.
    pub epoch: u64,
}

pub struct Engine {
    pub id: String,
    pub at: Where,
    pub status: watch::Sender<Status>,
}

/// A call the engine, or its machine, did not answer: no connection, or
/// one cut before the answer came.
#[derive(Debug, Clone)]
pub struct Unanswered(pub String);

/// A JSON call's failure: unanswered, or the engine's refusal as it gave
/// it (`{error, kind}`), passed on as it came.
#[derive(Debug)]
pub enum CallError {
    Unanswered(String),
    Refused { status: u16, body: Bytes },
}

impl CallError {
    pub fn status(&self) -> Option<u16> {
        match self {
            CallError::Refused { status, .. } => Some(*status),
            CallError::Unanswered(_) => None,
        }
    }
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallError::Unanswered(e) => write!(f, "unanswered: {e}"),
            CallError::Refused { status, body } => write!(f, "{status}: {}", String::from_utf8_lossy(&body[..body.len().min(300)])),
        }
    }
}

/// Keeps a TCP connection's death from going unseen: probes after
/// `KEEPALIVE_IDLE_S` of quiet. Best effort: a socket that refuses the
/// options is used as it is.
pub fn keepalive(s: &impl AsRawFd) {
    let fd = s.as_raw_fd();
    let set = |level: libc::c_int, name: libc::c_int, v: libc::c_int| {
        // SAFETY: `fd` is a live socket for the call; the option's value is
        // an int, its size given.
        unsafe { libc::setsockopt(fd, level, name, &v as *const libc::c_int as *const libc::c_void, std::mem::size_of::<libc::c_int>() as libc::socklen_t) };
    };
    set(libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
    #[cfg(target_os = "linux")]
    {
        set(libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, KEEPALIVE_IDLE_S);
        set(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, KEEPALIVE_INTERVAL_S);
        set(libc::IPPROTO_TCP, libc::TCP_KEEPCNT, KEEPALIVE_PROBES);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (KEEPALIVE_IDLE_S, KEEPALIVE_INTERVAL_S, KEEPALIVE_PROBES);
}

async fn bounded<T>(wait: Option<Duration>, f: impl std::future::Future<Output = Result<T, Unanswered>>) -> Result<T, Unanswered> {
    match wait {
        Some(w) => tokio::time::timeout(w, f).await.unwrap_or_else(|_| Err(Unanswered(format!("no answer in {} s", w.as_secs())))),
        None => f.await,
    }
}

impl Engine {
    pub fn local(&self) -> bool {
        matches!(self.at, Where::Local { .. })
    }

    pub fn reach(&self) -> Reach {
        self.status.borrow().reach
    }

    /// Bumps `epoch`: a held `wait` on one of its containers looks again.
    pub fn nudge(&self) {
        self.status.send_modify(|s| s.epoch = s.epoch.wrapping_add(1));
    }

    async fn tcp(host: &str, port: u16) -> Result<tokio::net::TcpStream, Unanswered> {
        let tcp = tokio::time::timeout(CONNECT_WAIT, tokio::net::TcpStream::connect((host, port)))
            .await
            .map_err(|_| Unanswered(format!("{host}:{port}: no connection in {} s", CONNECT_WAIT.as_secs())))?
            .map_err(|e| Unanswered(format!("{host}:{port}: {e}")))?;
        let _ = tcp.set_nodelay(true);
        keepalive(&tcp);
        Ok(tcp)
    }

    /// One request, its answer's head back (an upgrade's connection kept
    /// for whoever takes it). A remote call is signed over `body`; a
    /// local one goes as it is. `wait` bounds the head's coming.
    pub async fn send(&self, req: Request<Body>, body_sha256: Option<String>, wait: Option<Duration>) -> Result<Response<Incoming>, Unanswered> {
        bounded(wait, async move {
            match &self.at {
                Where::Local { socket, .. } => {
                    let s = tokio::net::UnixStream::connect(socket).await.map_err(|e| Unanswered(format!("the engine at {}: {e}", socket.display())))?;
                    let (mut send, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(s)).await.map_err(|e| Unanswered(e.to_string()))?;
                    tokio::spawn(conn.with_upgrades());
                    send.send_request(req).await.map_err(|e| Unanswered(e.to_string()))
                }
                Where::Node { host, port, secret } => {
                    let mut req = req;
                    let path = req.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into());
                    let t = auth::now_s();
                    let digest = body_sha256.unwrap_or_else(|| auth::sha256_hex(b""));
                    let sig = secret.header(t, &auth::call_string(req.method().as_str(), &path, t, &digest));
                    let h = req.headers_mut();
                    h.insert(auth::HEADER, sig.parse().expect("an ASCII header"));
                    h.insert("host", format!("{host}:{port}").parse().map_err(|_| Unanswered("a node's address that is no host".into()))?);
                    let tcp = Engine::tcp(host, *port).await?;
                    let (mut send, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp)).await.map_err(|e| Unanswered(e.to_string()))?;
                    tokio::spawn(conn.with_upgrades());
                    send.send_request(req).await.map_err(|e| Unanswered(format!("{host}:{port}: {e}")))
                }
            }
        })
        .await
    }

    /// A call with a whole body (at most what a node reads: 1 MiB), its
    /// answer's head back.
    pub async fn call(&self, method: Method, path: &str, body: Bytes, wait: Option<Duration>) -> Result<Response<Incoming>, Unanswered> {
        let mut req = Request::builder().method(method).uri(path).header("host", "engine");
        if !body.is_empty() {
            req = req.header("content-type", "application/json");
        }
        let digest = auth::sha256_hex(&body);
        self.send(req.body(full(body)).expect("a request"), Some(digest), wait).await
    }

    /// A call whose answer is read whole: its status and bytes, or why not.
    pub async fn call_whole(&self, method: Method, path: &str, body: Bytes, wait: Option<Duration>) -> Result<(u16, Bytes), Unanswered> {
        bounded(wait, async move {
            let resp = self.call(method, path, body, None).await?;
            let status = resp.status().as_u16();
            let bytes = Limited::new(resp.into_body(), ANSWER_BYTES_MAX).collect().await.map_err(|_| Unanswered("an answer too large or cut off".into()))?.to_bytes();
            Ok((status, bytes))
        })
        .await
    }

    /// A JSON call: its answer, decoded; a refusal as it came.
    pub async fn json<T: serde::de::DeserializeOwned>(&self, method: Method, path: &str, body: Option<serde_json::Value>, wait: Option<Duration>) -> Result<T, CallError> {
        let body = body.map(|b| Bytes::from(serde_json::to_vec(&b).expect("serializes"))).unwrap_or_default();
        let (status, bytes) = self.call_whole(method, path, body, wait).await.map_err(|e| CallError::Unanswered(e.0))?;
        if status >= 400 {
            return Err(CallError::Refused { status, body: bytes });
        }
        serde_json::from_slice(&bytes).map_err(|e| CallError::Unanswered(format!("an answer that doesn't read: {e}")))
    }

    pub async fn health(&self, wait: Duration) -> Result<Health, CallError> {
        let v: serde_json::Value = self.json(Method::GET, "/v1/health", None, Some(wait)).await?;
        Ok(Health::of(&v))
    }

    /// An exec on a node: its WebSocket, the exec's JSON already sent as
    /// its first message (docs/node.md, Exec).
    pub async fn node_exec(&self, name: &str, spec: Bytes) -> Result<WebSocketStream<tokio::net::TcpStream>, CallError> {
        use futures_util::SinkExt;
        let Where::Node { host, port, secret } = &self.at else { unreachable!("a node's exec on a node") };
        let path = format!("/v1/containers/{name}/exec");
        let tcp = Engine::tcp(host, *port).await.map_err(|e| CallError::Unanswered(e.0))?;
        let mut req = format!("ws://{host}:{port}{path}").into_client_request().map_err(|e| CallError::Unanswered(e.to_string()))?;
        let t = auth::now_s();
        let sig = secret.header(t, &auth::call_string("GET", &path, t, &auth::sha256_hex(b"")));
        req.headers_mut().insert(auth::HEADER, sig.parse().expect("an ASCII header"));
        let config = WebSocketConfig::default().max_message_size(Some(EXEC_MESSAGE_BYTES_MAX)).max_frame_size(Some(EXEC_MESSAGE_BYTES_MAX));
        let ws = match tokio::time::timeout(CONNECT_WAIT, tokio_tungstenite::client_async_with_config(req, tcp, Some(config))).await {
            Err(_) => return Err(CallError::Unanswered(format!("{host}:{port}: no exec in {} s", CONNECT_WAIT.as_secs()))),
            Ok(Ok((ws, _))) => ws,
            Ok(Err(tokio_tungstenite::tungstenite::Error::Http(resp))) => {
                let status = resp.status().as_u16();
                return Err(CallError::Refused { status, body: Bytes::from(resp.into_body().unwrap_or_default()) });
            }
            Ok(Err(e)) => return Err(CallError::Unanswered(e.to_string())),
        };
        let mut ws = ws;
        let spec = String::from_utf8(spec.to_vec()).map_err(|_| CallError::Refused { status: 400, body: Bytes::from_static(br#"{"error":"an exec's JSON is UTF-8","kind":"invalid"}"#) })?;
        ws.send(tokio_tungstenite::tungstenite::Message::Text(spec.into())).await.map_err(|e| CallError::Unanswered(e.to_string()))?;
        Ok(ws)
    }
}

/// A guest port on a node, as TCP: the node's `sandcastle-tcp` upgrade,
/// asked by hand so the socket itself can be handed on (SCM_RIGHTS), its
/// answer's head read a byte at a time so none of the guest's bytes after
/// it are taken. Blocking: call it off the runtime.
pub fn node_port(host: &str, port: u16, secret: &Secret, name: &str, guest_port: u16) -> Result<std::net::TcpStream, (sandcastle_engine::ports::PortFailure, String)> {
    use sandcastle_engine::ports::PortFailure;
    use std::io::{Read, Write};
    let fail = |kind: PortFailure, e: String| (kind, e);
    let addr = std::net::ToSocketAddrs::to_socket_addrs(&(host, port)).map_err(|e| fail(PortFailure::Internal, format!("{host}:{port}: {e}")))?.next().ok_or_else(|| fail(PortFailure::Internal, format!("{host}:{port}: no address")))?;
    let mut s = std::net::TcpStream::connect_timeout(&addr, CONNECT_WAIT).map_err(|e| fail(PortFailure::Internal, format!("{host}:{port}: {e}")))?;
    let _ = s.set_nodelay(true);
    keepalive(&s);
    s.set_read_timeout(Some(PORT_ANSWER_WAIT)).map_err(|e| fail(PortFailure::Internal, e.to_string()))?;
    let path = format!("/v1/containers/{name}/ports/{guest_port}");
    let t = auth::now_s();
    let sig = secret.header(t, &auth::call_string("GET", &path, t, auth::UNSIGNED));
    let head = format!(
        "GET {path} HTTP/1.1\r\nhost: {host}:{port}\r\nconnection: Upgrade\r\nupgrade: {}\r\n{}: {sig}\r\n\r\n",
        sandcastle_node::server::TCP_UPGRADE,
        auth::HEADER
    );
    s.write_all(head.as_bytes()).map_err(|e| fail(PortFailure::Internal, format!("{host}:{port}: {e}")))?;
    let mut answer = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    // Bounded by PORT_HEAD_BYTES_MAX and the read's timeout.
    while !answer.ends_with(b"\r\n\r\n") {
        if answer.len() >= PORT_HEAD_BYTES_MAX {
            return Err(fail(PortFailure::Internal, format!("{host}:{port}: an answer's head past {PORT_HEAD_BYTES_MAX} bytes")));
        }
        match s.read(&mut byte) {
            Ok(0) => return Err(fail(PortFailure::Internal, format!("{host}:{port}: closed before its answer"))),
            Ok(_) => answer.push(byte[0]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
                return Err(fail(PortFailure::Timeout, format!("{host}:{port}: no answer in {} s", PORT_ANSWER_WAIT.as_secs())))
            }
            Err(e) => return Err(fail(PortFailure::Internal, format!("{host}:{port}: {e}"))),
        }
    }
    let line = String::from_utf8_lossy(&answer[..answer.iter().position(|b| *b == b'\r').unwrap_or(answer.len())]).into_owned();
    let status: u16 = line.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    if status != 101 {
        let kind = match status {
            400 => PortFailure::Invalid,
            404 => PortFailure::NotFound,
            504 => PortFailure::Timeout,
            502 => PortFailure::Refused,
            _ => PortFailure::Internal,
        };
        return Err(fail(kind, format!("{host}:{port}: {line}")));
    }
    s.set_read_timeout(None).map_err(|e| fail(PortFailure::Internal, e.to_string()))?;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Goal: an engine's health reads as it answers it, its free memory
    // from its budget; one without a budget has none to place by.
    #[test]
    fn reads_health() {
        let h = Health::of(&serde_json::json!({"vms": 2, "vms_max": 16, "memory_mib": 1024, "memory_mib_max": 4096, "ca_pem": "pem"}));
        assert_eq!(h, Health { vms: 2, vms_max: Some(16), memory_mib: 1024, memory_mib_max: Some(4096), ca_pem: Some("pem".into()) });
        assert_eq!(h.free_mib(), Some(3072));
        assert_eq!(Health::of(&serde_json::json!({"vms": 0})).free_mib(), None);
        assert_eq!(Health::of(&serde_json::json!({"memory_mib": 5000, "memory_mib_max": 4096})).free_mib(), Some(0), "over its budget: none");
    }
}
