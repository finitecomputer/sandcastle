//! The engine's API, as celld speaks it, on the placer's `engine.sock`
//! (docs/placer.md, The API). Most calls name a container and go to the
//! engine it runs on, as they came. These differ:
//!
//! - `start` chooses the engine (`book::choose`), pulling a pinned image
//!   onto one that lacks it, and places the container there; a refusal
//!   for room (429) moves on to the next engine;
//! - `wait` on another machine is held through a dropped connection, and
//!   ends as a crash (`signal: 9`) when that machine counts as gone;
//! - `destroy` of a container whose machine doesn't answer fences it
//!   there and answers as destroyed;
//! - `exec` on another machine goes over its node's WebSocket, bridged to
//!   the engine's framed stream;
//! - lists (`containers`, `snapshots`) are every answering engine's; a
//!   health is their sum, and each engine's own (`placer.engines`);
//! - images and data disks are this machine's engine's: a pull goes to
//!   the others too, in the background (`watch::pull_to`).

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::{Method, Request, Response};
use sandcastle_engine::exec_stream::{self, Decoder, Stream};
use sandcastle_engine::{Exit, Info, StartRequest};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::tungstenite::Message;

use crate::book::{self, Candidate};
use crate::engines::{full, streamed, Body, CallError, Engine, Reach, Unanswered};
use crate::watch::{CALL_WAIT, PROBE_WAIT, PULL_WAIT, START_WAIT};
use crate::Placer;

/// A call's body, as read: the engine's own bound, and a node's.
pub const BODY_BYTES_MAX: usize = 1 << 20;
/// How soon a held `wait` asks again after its connection was cut.
const WAIT_AGAIN: Duration = Duration::from_secs(2);

fn json(status: u16, v: &impl serde::Serialize) -> Response<Body> {
    answer(status, Bytes::from(serde_json::to_vec(v).expect("serializes")))
}

/// An answer as an engine gave it: its status and its JSON (or nothing).
fn answer(status: u16, body: Bytes) -> Response<Body> {
    let typed = !body.is_empty();
    let mut r = Response::new(full(body));
    *r.status_mut() = hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::BAD_GATEWAY);
    if typed {
        r.headers_mut().insert("content-type", "application/json".parse().expect("a header"));
    }
    r
}

/// A refusal, as the engine's are (`{error, kind}`).
fn error(status: u16, kind: &str, message: &str) -> Response<Body> {
    json(status, &serde_json::json!({ "error": message, "kind": kind }))
}

fn unanswered(e: &Engine, err: &str) -> Response<Body> {
    error(502, "upstream", &format!("sandcastle-placer: {} did not answer: {err}", e.id))
}

fn refused(err: CallError, e: &Engine) -> Response<Body> {
    match err {
        CallError::Refused { status, body } => answer(status, body),
        CallError::Unanswered(err) => unanswered(e, &err),
    }
}

/// The refusal a call ends with, boxed: an answer is large beside what
/// the calls return.
type Refusal = Box<Response<Body>>;

async fn read_whole(req: Request<Incoming>) -> Result<(hyper::http::request::Parts, Bytes), Refusal> {
    let (parts, body) = req.into_parts();
    match Limited::new(body, BODY_BYTES_MAX).collect().await {
        Ok(b) => Ok((parts, b.to_bytes())),
        Err(_) => Err(Box::new(error(413, "invalid", &format!("a body of at most {BODY_BYTES_MAX} bytes")))),
    }
}

fn path_of(parts: &hyper::http::request::Parts) -> String {
    parts.uri.path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into())
}

/// How a container fenced on `engine` ended, for a `wait` on it: a crash
/// when its machine went away (its platform starts it again, from its
/// save); a destroy when it was fenced for another reason.
fn fenced_exit(p: &Placer, name: &str) -> Exit {
    let engine = p.read(|b| b.fenced.iter().find(|(_, n)| n.contains(name)).map(|(e, _)| e.clone()));
    match engine.as_deref().and_then(|e| p.engine(e)) {
        Some(e) if e.reach() == Reach::Gone => Exit {
            code: None,
            signal: Some(9),
            destroyed: false,
            error: Some(format!("sandcastle-placer: {} went away: no answer for {} s", e.id, p.config.gone_after_s)),
        },
        _ => Exit { code: None, signal: None, destroyed: true, error: Some("sandcastle-placer: fenced: destroyed where it ran once that machine answers".into()) },
    }
}

pub async fn route(p: Arc<Placer>, req: Request<Incoming>) -> Response<Body> {
    let segments: Vec<String> = req.uri().path().trim_matches('/').split('/').map(str::to_string).collect();
    let s: Vec<&str> = segments.iter().map(String::as_str).collect();
    let method = req.method().clone();
    if let ["v1", "containers", name, ..] = s.as_slice() {
        if let Err(e) = sandcastle_engine::api::validate_name(name) {
            return error(400, "invalid", &e.to_string());
        }
    }
    match (&method, s.as_slice()) {
        (&Method::GET, ["v1", "health"]) => health(&p),
        (&Method::GET, ["v1", "containers"]) => list(&p).await,
        (&Method::POST, ["v1", "containers", name, "start"]) => start(&p, name, req).await,
        (&Method::POST, ["v1", "containers", name, "destroy"]) => destroy(&p, name, req).await,
        (&Method::GET, ["v1", "containers", name, "wait"]) => wait(&p, name).await,
        (&Method::POST, ["v1", "containers", name, "exec"]) => exec(&p, name, req).await,
        (&Method::POST, ["v1", "containers", name, "snapshots"]) => snapshot(&p, name, req).await,
        (&Method::GET, ["v1", "containers", name])
        | (&Method::GET, ["v1", "containers", name, "logs"])
        | (&Method::POST, ["v1", "containers", name, "signal" | "reclaim"])
        | (&Method::PUT, ["v1", "containers", name, "intercepts"]) => match p.locate(name).await {
            Some(e) => pass(e, req).await,
            None => error(404, "not_found", &format!("no container {name}")),
        },
        (&Method::GET, ["v1", "snapshots"]) => snapshots(&p).await,
        (&Method::DELETE, ["v1", "snapshots", id]) => delete_snapshot(&p, id).await,
        (&Method::POST, ["v1", "images", "pull"]) => pull(&p, req).await,
        // this machine's: what celld loads, and data disks, stay here
        (&Method::GET, ["v1", "images"]) | (&Method::POST, ["v1", "images", "load"]) | (&Method::DELETE, ["v1", "data", _]) => pass(p.local(), req).await,
        _ => error(404, "not_found", &format!("no route {method} {}", req.uri().path())),
    }
}

/// A call to the engine `e`, as it came: streamed to this machine's (an
/// upgrade joined both ways); read whole and signed to another's.
async fn pass(e: &Engine, mut req: Request<Incoming>) -> Response<Body> {
    if e.local() {
        let platform_side = req.headers().contains_key("upgrade").then(|| hyper::upgrade::on(&mut req));
        let (parts, body) = req.into_parts();
        return match e.send(Request::from_parts(parts, streamed(body)), None, None).await {
            Ok(mut resp) => {
                if let (hyper::StatusCode::SWITCHING_PROTOCOLS, Some(side)) = (resp.status(), platform_side) {
                    tokio::spawn(sandcastle_node::http::splice(side, hyper::upgrade::on(&mut resp)));
                }
                resp.map(streamed)
            }
            Err(Unanswered(err)) => unanswered(e, &err),
        };
    }
    let (parts, body) = match read_whole(req).await {
        Ok(x) => x,
        Err(r) => return *r,
    };
    match e.call(parts.method.clone(), &path_of(&parts), body, Some(CALL_WAIT)).await {
        Ok(resp) => resp.map(streamed),
        Err(Unanswered(err)) => unanswered(e, &err),
    }
}

/// The engines' health, summed over those that answer, and each one's
/// own. Refused while this machine's engine doesn't answer, as that
/// engine's own health would be.
fn health(p: &Placer) -> Response<Body> {
    let local = p.local().status.borrow().clone();
    if local.reach != Reach::Up {
        return error(502, "upstream", &format!("sandcastle-placer: this machine's engine ({}) is {}: {}", p.local().id, local.reach.as_str(), local.error.unwrap_or_default()));
    }
    let (mut vms, mut memory_mib) = (0u64, 0u64);
    let (mut vms_max, mut memory_mib_max) = (Some(0u64), Some(0u64));
    let mut each = vec![];
    for e in &p.engines {
        let s = e.status.borrow().clone();
        let (placed, fenced) = p.read(|b| b.count_on(&e.id));
        let h = s.health.clone().unwrap_or_default();
        if s.reach == Reach::Up {
            vms += h.vms;
            memory_mib += h.memory_mib;
            vms_max = vms_max.zip(h.vms_max).map(|(a, b)| a + b);
            memory_mib_max = memory_mib_max.zip(h.memory_mib_max).map(|(a, b)| a + b);
        }
        each.push(serde_json::json!({
            "id": e.id,
            "where": if e.local() { "local" } else { "node" },
            "reach": s.reach.as_str(),
            "vms": h.vms,
            "vms_max": h.vms_max,
            "memory_mib": h.memory_mib,
            "memory_mib_max": h.memory_mib_max,
            "placed": placed,
            "fenced": fenced,
            "error": s.error,
        }));
    }
    json(
        200,
        &serde_json::json!({
            "vms": vms,
            "vms_max": vms_max,
            "memory_mib": memory_mib,
            "memory_mib_max": memory_mib_max,
            "ca_pem": local.health.and_then(|h| h.ca_pem),
            "placer": { "version": env!("CARGO_PKG_VERSION"), "gone_after_s": p.config.gone_after_s, "engines": each },
        }),
    )
}

/// The engines that answer now: this machine's always (its own answer
/// decides), the others' once up.
fn answering(p: &Placer) -> Vec<&Engine> {
    p.engines.iter().filter(|e| e.local() || e.reach() == Reach::Up).collect()
}

/// Every answering engine's containers, but for copies the book says
/// don't count: fenced there, or placed elsewhere.
async fn list(p: &Placer) -> Response<Body> {
    let engines = answering(p);
    let lists = futures_util::future::join_all(engines.iter().map(|e| e.json::<Vec<serde_json::Value>>(Method::GET, "/v1/containers", None, Some(CALL_WAIT)))).await;
    let mut out = vec![];
    for (e, l) in engines.iter().zip(lists) {
        match l {
            Ok(l) => out.extend(l.into_iter().filter(|c| {
                let name = c.get("name").and_then(|n| n.as_str()).unwrap_or("");
                p.read(|b| !b.is_fenced_on(name, &e.id) && b.engine_of(name).is_none_or(|on| on == e.id))
            })),
            // this machine's engine refuses as it would; another's is left out
            Err(err) if e.local() => return refused(err, e),
            Err(err) => eprintln!("sandcastle-placer: listing {}'s containers: {err}", e.id),
        }
    }
    json(200, &out)
}

/// Whether `e` holds `image` now.
async fn holds(e: &Engine, image: &str) -> bool {
    match e.json::<Vec<serde_json::Value>>(Method::GET, "/v1/images", None, Some(PROBE_WAIT)).await {
        Ok(l) => l.iter().any(|i| i.get("reference").and_then(|r| r.as_str()) == Some(image)),
        Err(_) => false,
    }
}

/// An image another machine can be given by name: one pinned by its
/// digest, the same bytes wherever it is pulled. A tag may name other
/// bytes there; a loaded image (`images/load`) is only where it was loaded.
pub fn pinned(image: &str) -> bool {
    image.contains("@sha256:")
}

/// The engine holding snapshot `id`: the book's, or found by asking each
/// answering engine.
async fn snapshot_owner<'a>(p: &'a Placer, id: &str) -> Result<&'a Engine, Refusal> {
    if let Some(owner) = p.read(|b| b.snapshot_engine(id).map(str::to_string)) {
        let e = p.engine(&owner).expect("the book names configured engines");
        if e.local() || e.reach() == Reach::Up {
            return Ok(e);
        }
        return Err(Box::new(error(503, "unavailable", &format!("sandcastle-placer: snapshot {id} is on {}, which is {}", e.id, e.reach().as_str()))));
    }
    for e in answering(p) {
        if let Ok(l) = e.json::<Vec<sandcastle_engine::Snapshot>>(Method::GET, "/v1/snapshots", None, Some(PROBE_WAIT)).await {
            if l.iter().any(|s| s.id == id) {
                p.write(|b| b.note_snapshot(id, &e.id));
                return Ok(e);
            }
        }
    }
    Err(Box::new(error(404, "not_found", &format!("no snapshot {id} on an engine that answers"))))
}

async fn start(p: &Arc<Placer>, name: &str, req: Request<Incoming>) -> Response<Body> {
    let (parts, body) = match read_whole(req).await {
        Ok(x) => x,
        Err(r) => return *r,
    };
    let path = path_of(&parts);
    let spec: StartRequest = match serde_json::from_slice(&body) {
        Ok(s) => s,
        Err(e) => return error(400, "invalid", &format!("the body: {e}")),
    };
    let need = match spec.validate() {
        Ok(r) => r.memory_mib as u64,
        Err(e) => return error(e.status(), e.kind(), &e.to_string()),
    };
    let _g = p.lock_name(name).await;
    // where it runs, or ran: running, it is that engine's to refuse
    let mut last = None;
    if let Some(on) = p.read(|b| b.engine_of(name).map(str::to_string)) {
        let e = p.engine(&on).expect("the book names configured engines");
        if !e.local() && e.reach() != Reach::Up {
            return error(
                503,
                "unavailable",
                &format!("sandcastle-placer: {name} runs on {}, which is {}; it counts as gone after {} s without an answer", e.id, e.reach().as_str(), p.config.gone_after_s),
            );
        }
        match e.json::<Info>(Method::GET, &format!("/v1/containers/{name}"), None, Some(CALL_WAIT)).await {
            Ok(info) if info.running => {
                return match e.call_whole(Method::POST, &path, body, Some(START_WAIT)).await {
                    Ok((s, b)) => answer(s, b),
                    Err(Unanswered(err)) => unanswered(e, &err),
                }
            }
            Ok(_) => last = Some(e.id.clone()),
            Err(err) if err.status() == Some(404) => {
                p.write(|b| b.forget(name, &e.id));
                last = Some(e.id.clone());
            }
            Err(err) => return refused(err, e),
        }
    }
    // a fenced copy where one answers goes before it starts anywhere
    for e in &p.engines {
        if (e.local() || e.reach() == Reach::Up) && p.read(|b| b.is_fenced_on(name, &e.id)) {
            p.destroy_fenced(name, e).await;
        }
    }
    let engines: Vec<&Engine> = if let Some(snap) = &spec.container_snapshot {
        match snapshot_owner(p, &snap.id).await {
            Ok(e) => vec![e],
            Err(r) => return *r,
        }
    } else if spec.data.is_some() {
        // a data disk is on this machine's engine, where `/v1/data` is
        vec![p.local()]
    } else {
        answering(p)
    };
    let engines: Vec<&Engine> = engines.into_iter().filter(|e| !p.read(|b| b.is_fenced_on(name, &e.id))).collect();
    let image = spec.image.clone();
    let held: Vec<bool> = match &image {
        Some(i) => futures_util::future::join_all(engines.iter().map(|e| holds(e, i))).await,
        None => vec![true; engines.len()],
    };
    let can_pull = image.as_deref().is_some_and(pinned);
    let candidates: Vec<Candidate> = engines
        .iter()
        .zip(&held)
        .filter(|(e, h)| **h || e.local() || can_pull)
        .map(|(e, h)| Candidate { id: e.id.clone(), local: e.local(), free_mib: e.status.borrow().health.as_ref().and_then(|h| h.free_mib()), holds_image: *h })
        .collect();
    let held_by = |id: &str| candidates.iter().find(|c| c.id == id).is_some_and(|c| c.holds_image);
    let order = book::choose(candidates.clone(), need, last.as_deref());
    let mut refusal: Option<Response<Body>> = None;
    for id in order {
        let e = p.engine(&id).expect("a configured engine");
        if let (Some(i), false, false) = (&image, held_by(&id), e.local()) {
            if let Err(err) = e.json::<serde_json::Value>(Method::POST, "/v1/images/pull", Some(serde_json::json!({ "reference": i })), Some(PULL_WAIT)).await {
                eprintln!("sandcastle-placer: {name}: pulling {i} onto {}: {err}", e.id);
                refusal = Some(error(503, "unavailable", &format!("sandcastle-placer: {} could not pull {i}: {err}", e.id)));
                continue;
            }
        }
        match e.call_whole(Method::POST, &path, body.clone(), Some(START_WAIT)).await {
            Ok((s, b)) if s < 300 => {
                let started = serde_json::from_slice::<Info>(&b).map(|i| i.started_at_ms).unwrap_or(0);
                if let Err(err) = p.write(|bk| bk.place(name, &e.id, spec.handler.clone(), started)) {
                    let _ = e.json::<serde_json::Value>(Method::POST, &format!("/v1/containers/{name}/destroy"), Some(serde_json::json!({})), Some(CALL_WAIT)).await;
                    return error(503, "exhausted", &format!("sandcastle-placer: {err}"));
                }
                eprintln!("sandcastle-placer: {name}: started on {}", e.id);
                return answer(s, b);
            }
            Ok((429, b)) => refusal = Some(answer(429, b)),
            Ok((s, b)) => return answer(s, b),
            Err(Unanswered(err)) => {
                // it may have started there: fenced, so it can't count, and
                // destroyed once that engine answers
                eprintln!("sandcastle-placer: {name}: starting it on {}: {err}; fenced there", e.id);
                let _ = p.write(|bk| bk.fence(name, &e.id));
                refusal = Some(unanswered(e, &err));
            }
        }
    }
    refusal.unwrap_or_else(|| error(429, "exhausted", &format!("sandcastle-placer: no engine that answers can take {name}")))
}

async fn destroy(p: &Arc<Placer>, name: &str, req: Request<Incoming>) -> Response<Body> {
    let (_, body) = match read_whole(req).await {
        Ok(x) => x,
        Err(r) => return *r,
    };
    let _g = p.lock_name(name).await;
    let Some(e) = p.locate(name).await else {
        if p.read(|b| b.is_fenced(name)) {
            return json(200, &fenced_exit(p, name));
        }
        return error(404, "not_found", &format!("no container {name}"));
    };
    let wait = if e.local() { None } else { Some(CALL_WAIT) };
    match e.call_whole(Method::POST, &format!("/v1/containers/{name}/destroy"), body, wait).await {
        Ok((s, b)) => {
            if s < 300 || s == 404 {
                p.write(|bk| bk.forget(name, &e.id));
            }
            answer(s, b)
        }
        Err(Unanswered(err)) if !e.local() => {
            if let Err(full) = p.write(|bk| bk.fence(name, &e.id)) {
                return error(503, "exhausted", &format!("sandcastle-placer: {} did not answer ({err}), and {full}", e.id));
            }
            e.nudge();
            json(200, &Exit { code: None, signal: None, destroyed: true, error: Some(format!("sandcastle-placer: {} did not answer ({err}); destroyed there once it does", e.id)) })
        }
        Err(Unanswered(err)) => unanswered(e, &err),
    }
}

/// A container's end. On another machine it is held while that machine
/// doesn't answer: asked again when the connection is cut, and ended as
/// `fenced_exit` once the book no longer places it there.
async fn wait(p: &Arc<Placer>, name: &str) -> Response<Body> {
    let path = format!("/v1/containers/{name}/wait");
    // Bounded by the container's run, or by its machine counting as gone
    // (`gone_after`), which fences it.
    loop {
        let Some(e) = p.locate(name).await else {
            if p.read(|b| b.is_fenced(name)) {
                return json(200, &fenced_exit(p, name));
            }
            return error(404, "not_found", &format!("no container {name}"));
        };
        if e.local() {
            return match e.call(Method::GET, &path, Bytes::new(), None).await {
                Ok(resp) => resp.map(streamed),
                Err(Unanswered(err)) => unanswered(e, &err),
            };
        }
        let mut status = e.status.subscribe();
        let still_there = || p.read(|b| b.engine_of(name) == Some(e.id.as_str()));
        let call = e.call_whole(Method::GET, &path, Bytes::new(), None);
        tokio::pin!(call);
        let ended = loop {
            tokio::select! {
                r = &mut call => break Some(r),
                changed = status.changed() => if changed.is_err() || !still_there() { break None },
            }
        };
        match ended {
            Some(Ok((s, b))) => return answer(s, b),
            Some(Err(Unanswered(err))) => {
                eprintln!("sandcastle-placer: {name}: its wait on {}: {err}; asking again", e.id);
                let again = tokio::time::sleep(WAIT_AGAIN);
                tokio::pin!(again);
                loop {
                    tokio::select! {
                        _ = &mut again => break,
                        changed = status.changed() => if changed.is_err() || !still_there() { break },
                    }
                }
            }
            None => {}
        }
    }
}

async fn exec(p: &Arc<Placer>, name: &str, mut req: Request<Incoming>) -> Response<Body> {
    let Some(e) = p.locate(name).await else { return error(404, "not_found", &format!("no container {name} running")) };
    if e.local() {
        return pass(e, req).await;
    }
    if !sandcastle_node::http::upgrades_to(req.headers(), exec_stream::UPGRADE) {
        return error(400, "invalid", &format!("exec upgrades to {}", exec_stream::UPGRADE));
    }
    let platform_side = hyper::upgrade::on(&mut req);
    let (_, body) = match read_whole(req).await {
        Ok(x) => x,
        Err(r) => return *r,
    };
    let ws = match e.node_exec(name, body).await {
        Ok(ws) => ws,
        Err(err) => return refused(err, e),
    };
    tokio::spawn(bridge(platform_side, ws, e.id.clone()));
    let mut r = answer(101, Bytes::new());
    r.headers_mut().insert("connection", "Upgrade".parse().expect("a header"));
    r.headers_mut().insert("upgrade", exec_stream::UPGRADE.parse().expect("a header"));
    r
}

/// Whether a node's message is one whole frame of the engine's, and its
/// stream.
fn frame_of(m: &[u8]) -> Option<u8> {
    if m.len() < exec_stream::HEADER_BYTES {
        return None;
    }
    let len = u32::from_be_bytes([m[4], m[5], m[6], m[7]]) as usize;
    (len == m.len() - exec_stream::HEADER_BYTES).then_some(m[0])
}

/// An exec on another machine: its node's messages, each one of the
/// engine's frames, written to the platform as the engine's stream; the
/// platform's stream split into frames, each one message. A connection
/// that ends before the process's last frame ends with an error frame.
async fn bridge(platform: hyper::upgrade::OnUpgrade, ws: tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>, engine: String) {
    let Ok(up) = platform.await else { return };
    let (mut pr, mut pw) = tokio::io::split(hyper_util::rt::TokioIo::new(up));
    let (mut tx, mut rx) = ws.split();
    let to_platform = async move {
        let mut last = false;
        // Bounded by the node's socket: it closes after the last frame.
        while let Some(Ok(m)) = rx.next().await {
            let bytes = match m {
                Message::Binary(b) => b,
                Message::Close(_) => break,
                _ => continue,
            };
            let Some(stream) = frame_of(&bytes) else { break };
            last = stream == Stream::Exited as u8 || stream == Stream::Error as u8;
            if pw.write_all(&bytes).await.is_err() {
                return;
            }
            if last {
                break;
            }
        }
        if !last {
            let e = exec_stream::ErrorFrame { error: format!("sandcastle-placer: the exec's connection to {engine} ended before its process did") };
            let _ = pw.write_all(&exec_stream::encode_json(Stream::Error, &e)).await;
        }
        let _ = pw.shutdown().await;
    };
    let to_node = async move {
        let mut d = Decoder::default();
        let mut buf = vec![0u8; 64 << 10];
        // Bounded by the platform's side: its end, or a frame that doesn't read.
        loop {
            let n = match pr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            d.push(&buf[..n]);
            loop {
                match d.next_frame() {
                    Ok(Some((s, payload))) => {
                        if tx.send(Message::Binary(exec_stream::encode(s, &payload).into())).await.is_err() {
                            return;
                        }
                    }
                    Ok(None) => break,
                    Err(_) => {
                        let _ = tx.close().await;
                        return;
                    }
                }
            }
        }
        let _ = tx.close().await;
    };
    tokio::select! {
        _ = to_platform => {}
        _ = to_node => {}
    }
}

/// A snapshot of `name`, on its engine: the book notes where it is.
async fn snapshot(p: &Arc<Placer>, name: &str, req: Request<Incoming>) -> Response<Body> {
    let Some(e) = p.locate(name).await else { return error(404, "not_found", &format!("no container {name} running")) };
    let (parts, body) = match read_whole(req).await {
        Ok(x) => x,
        Err(r) => return *r,
    };
    let wait = if e.local() { None } else { Some(START_WAIT) };
    match e.call_whole(Method::POST, &path_of(&parts), body, wait).await {
        Ok((s, b)) => {
            if s < 300 {
                if let Some(id) = serde_json::from_slice::<serde_json::Value>(&b).ok().and_then(|v| v.get("id").and_then(|i| i.as_str()).map(str::to_string)) {
                    p.write(|bk| bk.note_snapshot(&id, &e.id));
                }
            }
            answer(s, b)
        }
        Err(Unanswered(err)) => unanswered(e, &err),
    }
}

async fn snapshots(p: &Placer) -> Response<Body> {
    let engines = answering(p);
    let lists = futures_util::future::join_all(engines.iter().map(|e| e.json::<Vec<serde_json::Value>>(Method::GET, "/v1/snapshots", None, Some(CALL_WAIT)))).await;
    let mut out = vec![];
    for (e, l) in engines.iter().zip(lists) {
        match l {
            Ok(l) => out.extend(l),
            Err(err) if e.local() => return refused(err, e),
            Err(err) => eprintln!("sandcastle-placer: listing {}'s snapshots: {err}", e.id),
        }
    }
    json(200, &out)
}

async fn delete_snapshot(p: &Placer, id: &str) -> Response<Body> {
    let e = match snapshot_owner(p, id).await {
        Ok(e) => e,
        Err(r) => return *r,
    };
    match e.call_whole(Method::DELETE, &format!("/v1/snapshots/{id}"), Bytes::new(), Some(CALL_WAIT)).await {
        Ok((s, b)) => {
            if s < 300 || s == 404 {
                p.write(|bk| bk.forget_snapshot(id));
            }
            answer(s, b)
        }
        Err(Unanswered(err)) => unanswered(e, &err),
    }
}

/// A pull, on this machine's engine; a pinned image goes to every other
/// answering engine too, in the background, so a start there needn't wait.
async fn pull(p: &Arc<Placer>, req: Request<Incoming>) -> Response<Body> {
    let (parts, body) = match read_whole(req).await {
        Ok(x) => x,
        Err(r) => return *r,
    };
    let reference = serde_json::from_slice::<serde_json::Value>(&body).ok().and_then(|v| v.get("reference").and_then(|r| r.as_str()).map(str::to_string));
    let local = p.local();
    match local.call_whole(Method::POST, &path_of(&parts), body, None).await {
        Ok((s, b)) => {
            if let (true, Some(r)) = (s < 300, reference.filter(|r| pinned(r))) {
                for (i, e) in p.engines.iter().enumerate() {
                    if !e.local() && e.reach() == Reach::Up {
                        tokio::spawn(crate::watch::pull_to(p.clone(), i, r.clone()));
                    }
                }
            }
            answer(s, b)
        }
        Err(Unanswered(err)) => unanswered(local, &err),
    }
}

/// Serves the API on `listener` until the process ends.
pub async fn serve(p: Arc<Placer>, listener: tokio::net::UnixListener) {
    // Unbounded by design: one task per connection, for the placer's life.
    loop {
        let Ok((s, _)) = listener.accept().await else { continue };
        let p = p.clone();
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |req| {
                let p = p.clone();
                async move { Ok::<_, Infallible>(route(p, req).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(s), svc).with_upgrades().await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Goal: only an image pinned by its digest is pulled onto another
    // machine; a tag, or a name only loaded here, is not.
    #[test]
    fn what_is_pinned() {
        assert!(pinned("ghcr.io/finitecomputer/hermes@sha256:0123"));
        assert!(pinned("registry.local/x:1@sha256:ab"));
        assert!(!pinned("ghcr.io/finitecomputer/hermes:latest"));
        assert!(!pinned("fragment-dev/stub"));
    }

    // Goal: a node's message is passed on only as one whole frame.
    #[test]
    fn frames() {
        let f = exec_stream::encode(Stream::Stdout, b"hi");
        assert_eq!(frame_of(&f), Some(1));
        assert_eq!(frame_of(&f[..f.len() - 1]), None, "short");
        assert_eq!(frame_of(&[f.clone(), f.clone()].concat()), None, "two");
        assert_eq!(frame_of(b"abc"), None);
        assert_eq!(frame_of(&exec_stream::encode(Stream::Exited, b"{}")), Some(3));
    }
}
