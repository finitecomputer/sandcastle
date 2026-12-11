//! Intercepts, handed to the platform (docs/node.md, Intercepts). Every
//! container this node starts names this node's handler socket to the
//! engine. The engine's egress proxy sends each intercepted request here,
//! with `x-sandcastle-container`, `-intercept`, `-host` and `-scheme` set
//! (overwriting whatever the guest sent). The node signs it
//! (`auth::Egress`) and sends it to the platform's `/api/nodes/egress` with
//! its path in `x-sandcastle-path`. The platform's answer streams back to
//! the guest.
//!
//! The guest's own `Host` goes on as `x-sandcastle-guest-host`
//! (`GUEST_HOST`), since the request's `host` is the platform's.
//!
//! A body that declares a length below `WHOLE_BYTES_MAX` is read whole and
//! its SHA-256 signed. A larger one, or one of no declared length, streams
//! as it comes, and its signature names `auth::UNSIGNED` in the digest's
//! place, as a guest port's does: an agent's sync of 40 MB crosses, and the
//! platform bounds it. Which of the two is told by the headers alone
//! (`signed_body`), so the node and the platform agree before either reads
//! the body.
//!
//! A WebSocket's upgrade has no body: it is signed over the empty one, and
//! goes on with its `connection` and `upgrade` (the only hop headers that
//! pass). On the platform's 101 the node answers 101 with the platform's
//! headers, and joins the two connections both ways; any other answer
//! passes back as one.

use std::convert::Infallible;
use std::sync::Arc;

use http_body_util::{BodyExt, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response};

use crate::auth;
use crate::http::{self, Body};
use crate::Node;

/// An intercepted body that declares a length below this is read whole and
/// signed by its digest; any other streams, unsigned (`signed_body`).
/// celld's own threshold for an intercepted body (its
/// `INTERCEPT_WHOLE_BYTES_MAX`), past which it streams to the binding.
pub const WHOLE_BYTES_MAX: usize = 1 << 20;
/// The platform's route for intercepts.
pub const ROUTE: &str = "/api/nodes/egress";
/// The guest's own `Host`, which the request to the platform carries in
/// this header, its `host` naming the platform (a platform that hands the
/// request on, a placer to celld, gives it back its own). Unsigned, as the
/// guest's other headers are: it is the guest's to say.
pub const GUEST_HOST: &str = "x-sandcastle-guest-host";

/// How an intercepted request's body is signed, as its headers say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignedBody {
    /// A WebSocket's upgrade: the empty body's digest.
    Empty,
    /// A declared length below `WHOLE_BYTES_MAX`: read whole, its digest.
    Whole(usize),
    /// A declared length at or past it, or none (chunked): streamed, and
    /// `auth::UNSIGNED` in the digest's place.
    Streamed,
}

/// How a request with these headers is signed, for the node that signs it
/// and the platform that checks it. An HTTP/1.1 request that declares
/// neither a length nor a chunked body has none.
pub fn signed_body(h: &hyper::HeaderMap) -> SignedBody {
    if http::websocket(h) {
        return SignedBody::Empty;
    }
    if h.contains_key("transfer-encoding") {
        return SignedBody::Streamed;
    }
    match h.get("content-length").map(|v| v.to_str().ok().and_then(|v| v.parse::<usize>().ok())) {
        None => SignedBody::Whole(0),
        Some(Some(n)) if n < WHOLE_BYTES_MAX => SignedBody::Whole(n),
        // past it, or a length that doesn't parse: streamed, which the
        // platform reads as its HTTP reads it
        Some(_) => SignedBody::Streamed,
    }
}

async fn forward(node: Arc<Node>, mut req: Request<Incoming>) -> Response<Body> {
    let websocket = http::websocket(req.headers());
    let engine_side = websocket.then(|| hyper::upgrade::on(&mut req));
    let h = req.headers();
    let get = |k: &str| h.get(k).and_then(|v| v.to_str().ok()).map(str::to_string);
    let (Some(container), Some(intercept), Some(host), Some(scheme)) =
        (get("x-sandcastle-container"), get("x-sandcastle-intercept"), get("x-sandcastle-host"), get("x-sandcastle-scheme"))
    else {
        return http::error(400, "invalid", "an intercept without the engine's x-sandcastle headers");
    };
    let path = req.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into());
    let method = req.method().clone();
    let mut headers = req.headers().clone();
    let guest_host = headers.get("host").cloned();
    let shape = signed_body(req.headers());
    let req_chunked = shape == SignedBody::Streamed && req.headers().contains_key("transfer-encoding");
    let (body, digest) = match shape {
        SignedBody::Empty => (http::full(Bytes::new()), auth::sha256_hex(b"")),
        SignedBody::Whole(_) => match Limited::new(req.into_body(), WHOLE_BYTES_MAX).collect().await {
            Ok(b) => {
                let b = b.to_bytes();
                let digest = auth::sha256_hex(&b);
                (http::full(b), digest)
            }
            Err(_) => return http::error(400, "invalid", "an intercepted body longer than it declared"),
        },
        // the platform bounds it, as it bounds any request's
        SignedBody::Streamed => (http::streamed(req.into_body()), auth::UNSIGNED.to_string()),
    };
    let t = auth::now_s();
    let signed = auth::Egress { method: method.as_str(), container: &container, intercept: &intercept, scheme: &scheme, host: &host, path: &path };
    let signature = node.secret.header(t, &signed.string(t, &digest));
    for k in http::HOP {
        if !(websocket && (k == "connection" || k == "upgrade")) {
            headers.remove(k);
        }
    }
    headers.remove(auth::HEADER);
    let mut out = Request::builder().method(method).uri(ROUTE).body(body).expect("a request");
    if req_chunked {
        // a body of no stated length is sent as one: hyper sends none with
        // a GET that doesn't say it has one
        headers.insert("transfer-encoding", "chunked".parse().expect("a header"));
    }
    *out.headers_mut() = headers;
    let oh = out.headers_mut();
    oh.insert("host", node.platform.authority().parse().expect("a host"));
    // the guest's own, which `host` now names the platform in place of
    match guest_host {
        Some(h) => oh.insert(GUEST_HOST, h),
        None => oh.remove(GUEST_HOST),
    };
    oh.insert("x-sandcastle-path", path.parse().unwrap_or_else(|_| "/".parse().expect("a header")));
    oh.insert(auth::HEADER, signature.parse().expect("a header"));
    match node.platform.send(out).await {
        Ok(mut resp) => {
            if let (hyper::StatusCode::SWITCHING_PROTOCOLS, Some(engine_side)) = (resp.status(), engine_side) {
                tokio::spawn(http::splice(engine_side, hyper::upgrade::on(&mut resp)));
            }
            resp.map(http::streamed)
        }
        Err(e) => http::error(502, "upstream", &e),
    }
}

/// Serves the handler socket until the process ends.
pub async fn serve(node: Arc<Node>, listener: tokio::net::UnixListener) {
    // Unbounded by design: one task per connection, for the node's life.
    loop {
        let Ok((s, _)) = listener.accept().await else { continue };
        let node = node.clone();
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |req| {
                let node = node.clone();
                async move { Ok::<_, Infallible>(forward(node, req).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(s), svc).with_upgrades().await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> hyper::HeaderMap {
        let mut m = hyper::HeaderMap::new();
        for (k, v) in pairs {
            m.append(hyper::header::HeaderName::from_bytes(k.as_bytes()).unwrap(), v.parse().unwrap());
        }
        m
    }

    // Goal: a body is signed whole only below the threshold it declares;
    // at it, past it, chunked, or a length that doesn't parse, it streams
    // unsigned; a WebSocket's upgrade signs the empty body; no length and
    // no chunks is an empty body, whole.
    #[test]
    fn which_bodies_are_signed_whole() {
        assert_eq!(signed_body(&headers(&[])), SignedBody::Whole(0));
        assert_eq!(signed_body(&headers(&[("content-length", "0")])), SignedBody::Whole(0));
        assert_eq!(signed_body(&headers(&[("content-length", &(WHOLE_BYTES_MAX - 1).to_string())])), SignedBody::Whole(WHOLE_BYTES_MAX - 1));
        assert_eq!(signed_body(&headers(&[("content-length", &WHOLE_BYTES_MAX.to_string())])), SignedBody::Streamed);
        assert_eq!(signed_body(&headers(&[("content-length", "40000000")])), SignedBody::Streamed);
        assert_eq!(signed_body(&headers(&[("transfer-encoding", "chunked")])), SignedBody::Streamed);
        assert_eq!(signed_body(&headers(&[("content-length", "12"), ("transfer-encoding", "chunked")])), SignedBody::Streamed);
        assert_eq!(signed_body(&headers(&[("content-length", "x")])), SignedBody::Streamed);
        assert_eq!(signed_body(&headers(&[("connection", "Upgrade"), ("upgrade", "websocket")])), SignedBody::Empty);
    }
}
