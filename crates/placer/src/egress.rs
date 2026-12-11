//! Intercepts from other machines (docs/placer.md, Intercepts). A node
//! hands each intercepted request of its containers to its platform,
//! signed (sandcastle-node's `egress`): here, the placer, at
//! `egress_listen`. The placer believes it only from the node of the
//! engine the book places that container on, its signature checked with
//! that node's secret: a stray (a copy the book doesn't place there, such
//! as one left on a machine that went away and came back) is refused. A believed request
//! goes to the handler its start named (celld's intercept socket) as the
//! engine would have sent it on this machine: its path and its guest's
//! `Host` given back, the engine's `x-sandcastle-*` headers kept, the
//! node's own removed. The answer streams back; a WebSocket's upgrade is
//! joined both ways.

use std::convert::Infallible;
use std::sync::Arc;

use http_body_util::{BodyExt, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response};
use sandcastle_node::auth;
use sandcastle_node::egress::{signed_body, SignedBody, GUEST_HOST, ROUTE, WHOLE_BYTES_MAX};

use crate::engines::{full, streamed, Body, Where};
use crate::Placer;

fn error(status: u16, kind: &str, message: &str) -> Response<Body> {
    let mut r = Response::new(full(serde_json::to_vec(&serde_json::json!({ "error": message, "kind": kind })).expect("serializes")));
    *r.status_mut() = hyper::StatusCode::from_u16(status).expect("a status");
    r.headers_mut().insert("content-type", "application/json".parse().expect("a header"));
    r
}

async fn relay(p: Arc<Placer>, mut req: Request<Incoming>) -> Response<Body> {
    if req.uri().path() != ROUTE || req.method() == hyper::Method::CONNECT {
        return error(404, "not_found", &format!("the placer takes intercepts at {ROUTE}"));
    }
    let h = req.headers();
    let get = |k: &str| h.get(k).and_then(|v| v.to_str().ok()).map(str::to_string);
    let (Some(container), Some(intercept), Some(host), Some(scheme), Some(path)) =
        (get("x-sandcastle-container"), get("x-sandcastle-intercept"), get("x-sandcastle-host"), get("x-sandcastle-scheme"), get("x-sandcastle-path"))
    else {
        return error(400, "invalid", "an intercept names its container, intercept, host, scheme and path");
    };
    if !path.starts_with('/') {
        return error(400, "invalid", "an intercept's path starts with /");
    }
    // the node of the engine the book places it on, and that alone
    let placed = p.read(|b| b.placement(&container).cloned().map(|pl| (pl.engine, pl.handler.or_else(|| b.handler.clone()))));
    let Some((engine, handler)) = placed else {
        return error(403, "forbidden", &format!("sandcastle-placer: {container} doesn't run on a machine that answers for it"));
    };
    let Some(Where::Node { secret, .. }) = p.engine(&engine).map(|e| &e.at) else {
        return error(403, "forbidden", &format!("sandcastle-placer: {container} runs on this machine, whose intercepts don't come here"));
    };
    let Some(handler) = handler.as_deref().and_then(|h| h.strip_prefix("unix:")).map(std::path::PathBuf::from) else {
        return error(502, "upstream", &format!("sandcastle-placer: no handler for {container}'s intercepts yet"));
    };
    let websocket = sandcastle_node::http::websocket(req.headers());
    let node_side = websocket.then(|| hyper::upgrade::on(&mut req));
    let sig = req.headers().get(auth::HEADER).and_then(|v| v.to_str().ok()).map(str::to_string);
    let method = req.method().clone();
    let shape = signed_body(req.headers());
    let (parts, incoming) = req.into_parts();
    let (body, digest) = match shape {
        SignedBody::Empty => (full(Bytes::new()), auth::sha256_hex(b"")),
        SignedBody::Whole(_) => match Limited::new(incoming, WHOLE_BYTES_MAX).collect().await {
            Ok(b) => {
                let b = b.to_bytes();
                let d = auth::sha256_hex(&b);
                (full(b), d)
            }
            Err(_) => return error(400, "invalid", "an intercepted body longer than it declared"),
        },
        SignedBody::Streamed => (streamed(incoming), auth::UNSIGNED.to_string()),
    };
    let signed = auth::Egress { method: method.as_str(), container: &container, intercept: &intercept, scheme: &scheme, host: &host, path: &path };
    if let Err(e) = secret.verify(sig.as_deref(), auth::now_s(), |t| signed.string(t, &digest)) {
        return error(401, "unauthorized", &format!("sandcastle-placer: {container}'s intercept, not from {engine}'s node: {e}"));
    }
    // the request as the engine would hand it to the handler
    let mut out = Request::builder().method(method).uri(path.as_str()).body(body).expect("a request");
    let mut headers = parts.headers;
    let guest_host = headers.remove(GUEST_HOST);
    let chunked = headers.contains_key("transfer-encoding");
    for k in sandcastle_node::http::HOP {
        if !(websocket && (k == "connection" || k == "upgrade")) {
            headers.remove(k);
        }
    }
    headers.remove(auth::HEADER);
    headers.remove("x-sandcastle-path");
    let host = guest_host.unwrap_or_else(|| host.parse().unwrap_or_else(|_| "intercepted".parse().expect("a header")));
    headers.insert("host", host);
    // a body of no stated length is sent as one: hyper sends none with a
    // GET that doesn't say it has one
    if chunked && shape == SignedBody::Streamed {
        headers.insert("transfer-encoding", "chunked".parse().expect("a header"));
    }
    *out.headers_mut() = headers;
    let to_handler = async {
        let s = tokio::net::UnixStream::connect(&handler).await.map_err(|e| format!("the handler at {}: {e}", handler.display()))?;
        let (mut send, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(s)).await.map_err(|e| e.to_string())?;
        tokio::spawn(conn.with_upgrades());
        send.send_request(out).await.map_err(|e| e.to_string())
    };
    match to_handler.await {
        Ok(mut resp) => {
            if let (hyper::StatusCode::SWITCHING_PROTOCOLS, Some(node_side)) = (resp.status(), node_side) {
                tokio::spawn(sandcastle_node::http::splice(node_side, hyper::upgrade::on(&mut resp)));
            }
            resp.map(streamed)
        }
        Err(e) => error(502, "upstream", &format!("sandcastle-placer: {e}")),
    }
}

/// Serves intercepts on `listener` until the process ends.
pub async fn serve(p: Arc<Placer>, listener: tokio::net::TcpListener) {
    // Unbounded by design: one task per connection, for the placer's life.
    loop {
        let Ok((s, _)) = listener.accept().await else { continue };
        let _ = s.set_nodelay(true);
        let p = p.clone();
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |req| {
                let p = p.clone();
                async move { Ok::<_, Infallible>(relay(p, req).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(s), svc).with_upgrades().await;
        });
    }
}
