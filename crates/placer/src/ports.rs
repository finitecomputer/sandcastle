//! The placer's `ports.sock` (docs/placer.md, Ports): the engine's own
//! protocol (`sandcastle_engine::ports`), one request line and one reply
//! with a connected socket attached. For a container on this machine the
//! engine's socket is handed on as it came (`nic` or `vsock`). For one on
//! another machine, the socket is a TCP connection to its node, upgraded to
//! the guest port's bytes (`sandcastle-tcp`): to celld it is the guest's
//! TCP connection (`nic`), as the engine's own would be.

use std::os::fd::AsRawFd;
use std::sync::Arc;

use sandcastle_engine::ports::{parse_request, send_with_fd, PortError, PortFailure, PortReply, PortStream, Transport, REQUEST_BYTES_MAX};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

use crate::engines::Where;
use crate::Placer;

fn failed(kind: PortFailure, error: String) -> (PortReply, Option<std::os::fd::OwnedFd>) {
    (PortReply { ok: false, transport: None, kind: Some(kind), error: Some(error) }, None)
}

/// One request: its line, the container's engine, a connection there.
async fn hand_over(p: Arc<Placer>, mut conn: tokio::net::UnixStream) {
    let mut line = Vec::with_capacity(128);
    let read = {
        let mut r = BufReader::new((&mut conn).take(REQUEST_BYTES_MAX as u64 + 1));
        r.read_until(b'\n', &mut line).await
    };
    let (reply, fd) = match read {
        Ok(_) if line.last() == Some(&b'\n') => match parse_request(&line[..line.len() - 1]) {
            Ok(req) => match p.locate(&req.name).await {
                None => failed(PortFailure::NotFound, format!("no container {} running", req.name)),
                Some(e) => {
                    let (name, port) = (req.name.clone(), req.port);
                    let connected = match &e.at {
                        Where::Local { ports, .. } => {
                            let ports = ports.clone();
                            tokio::task::spawn_blocking(move || sandcastle_engine::ports::connect(&ports, &name, port).map_err(|err| match err {
                                PortError::Failed { kind, error } => (kind, error),
                                other => (PortFailure::Internal, other.to_string()),
                            }))
                            .await
                        }
                        Where::Node { host, port: node_port, .. } => {
                            let (host, node_port) = (host.clone(), *node_port);
                            let pc = p.clone();
                            let id = e.id.clone();
                            tokio::task::spawn_blocking(move || {
                                let Where::Node { secret, .. } = &pc.engine(&id).expect("configured").at else { unreachable!("a node") };
                                crate::engines::node_port(&host, node_port, secret, &name, port).map(PortStream::Nic)
                            })
                            .await
                        }
                    };
                    match connected {
                        Ok(Ok(PortStream::Nic(s))) => (PortReply { ok: true, transport: Some(Transport::Nic), kind: None, error: None }, Some(std::os::fd::OwnedFd::from(s))),
                        Ok(Ok(PortStream::Vsock(s))) => (PortReply { ok: true, transport: Some(Transport::Vsock), kind: None, error: None }, Some(std::os::fd::OwnedFd::from(s))),
                        Ok(Err((kind, error))) => failed(kind, format!("{}: {error}", e.id)),
                        Err(join) => failed(PortFailure::Internal, join.to_string()),
                    }
                }
            },
            Err(kind) => failed(kind, "a request: {\"name\", \"port\"} on one line".into()),
        },
        _ => failed(PortFailure::Invalid, "a request: {\"name\", \"port\"} on one line".into()),
    };
    let body = serde_json::to_vec(&reply).expect("serializes");
    let raw = fd.as_ref().map(|f| f.as_raw_fd());
    let _ = conn.async_io(tokio::io::Interest::WRITABLE, || send_with_fd(conn.as_raw_fd(), &body, raw)).await;
    // `fd` closes here: the platform holds its own copy now
}

/// Serves `ports.sock` until the process ends.
pub async fn serve(p: Arc<Placer>, listener: tokio::net::UnixListener) {
    // Unbounded by design: one task per request, for the placer's life.
    loop {
        let Ok((conn, _)) = listener.accept().await else { continue };
        tokio::spawn(hand_over(p.clone(), conn));
    }
}
