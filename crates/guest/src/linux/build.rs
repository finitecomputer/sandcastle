//! Build mode: the guest unpacks an image's layers into the target disk,
//! applying whiteouts, with each file's owner, mode, and time as the layer
//! says. A hostile layer is parsed only here, inside a VM whose one
//! writable disk is the target.

use std::io::{self, Read};
use std::path::Path;

use sandcastle_wire::{
    decode_message, write_message, ErrorKind, Event, FrameReader, Kind, Reply, Request, WireError, LAYER_BYTES_MAX,
};

use super::init::{InitError, Lifecycle};
use super::sys;
use super::unpack::apply;
use crate::layer::compression;
use crate::mounts;

/// A layer's bytes as the host streams them: stdin frames, ended by an
/// empty one, no more than declared.
struct LayerBytes<'a> {
    frames: &'a mut FrameReader<std::os::unix::net::UnixStream>,
    chunk: Vec<u8>,
    at: usize,
    remaining: u64,
    done: bool,
}

impl Read for LayerBytes<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        // Bounded: each pass returns bytes or reads one more frame of a
        // stream limited to `remaining`.
        loop {
            if self.at < self.chunk.len() {
                let n = out.len().min(self.chunk.len() - self.at);
                out[..n].copy_from_slice(&self.chunk[self.at..self.at + n]);
                self.at += n;
                return Ok(n);
            }
            if self.done {
                return Ok(0);
            }
            let f = self.frames.read_frame().map_err(|e| io::Error::other(e.to_string()))?;
            if f.kind != Kind::Stdin {
                return Err(io::Error::other("a layer's bytes are stdin frames"));
            }
            if f.payload.is_empty() {
                self.done = true;
                continue;
            }
            let n = f.payload.len() as u64;
            if n > self.remaining {
                return Err(io::Error::other("the layer is longer than declared"));
            }
            self.remaining -= n;
            self.chunk = f.payload;
            self.at = 0;
        }
    }
}

pub fn run(life: &mut Lifecycle) -> Result<std::convert::Infallible, InitError> {
    let io_err = |what: &'static str| move |e: io::Error| InitError::Io(what, e);
    for d in mounts::dirs_after_basics(true) {
        sys::mkdir_p(d).map_err(io_err("mkdir"))?;
    }
    sys::mount(&mounts::build_target()).map_err(io_err("mounting the target"))?;
    let listener = sys::vsock_listen(sandcastle_wire::PORT_AGENT, false).map_err(io_err("listening"))?;
    life.send(&Event::Ready { uptime_ms: sys::uptime_ms() })?;
    let target = Path::new(mounts::TARGET);
    let mut total = 0u64;
    // Unbounded by design: the host drives the build, one request per
    // connection, until it sends Finish.
    loop {
        let fd = sys::accept(std::os::fd::AsRawFd::as_raw_fd(&listener), false).map_err(io_err("accept"))?;
        let mut w = std::os::unix::net::UnixStream::from(fd);
        let mut frames = FrameReader::new(w.try_clone().map_err(io_err("clone"))?);
        let req: Result<Request, WireError> = frames.read_frame().and_then(|f| decode_message(&f));
        let reply = match req {
            Err(e) => Reply::error(ErrorKind::Invalid, e.to_string()),
            Ok(Request::Ping) => Reply::Pong { uptime_ms: sys::uptime_ms() },
            Ok(Request::Layer { media_type, bytes, .. }) => match compression(&media_type) {
                None => Reply::error(ErrorKind::Invalid, format!("media type {media_type}")),
                Some(c) => {
                    assert!(bytes <= LAYER_BYTES_MAX, "validated on decode");
                    let src = LayerBytes { frames: &mut frames, chunk: Vec::new(), at: 0, remaining: bytes, done: false };
                    match apply(src, c, target) {
                        Ok(a) => {
                            total += a.entries;
                            eprintln!(
                                "build: layer applied: {} entries, {} whiteouts, {} special files, {} xattrs, {} skipped",
                                a.entries, a.whiteouts, a.specials, a.xattrs, a.skipped
                            );
                            Reply::LayerApplied { entries: a.entries, whiteouts: a.whiteouts }
                        }
                        Err(e) => Reply::error(ErrorKind::Io, format!("unpacking: {e}")),
                    }
                }
            },
            Ok(Request::Finish) => {
                // SAFETY: sync(2) has no preconditions.
                unsafe { libc::sync() };
                sys::umount(mounts::TARGET).map_err(io_err("unmounting the target"))?;
                let _ = write_message(&mut w, &Reply::Finished { entries: total });
                sys::poweroff();
            }
            Ok(_) => Reply::error(ErrorKind::Invalid, "a build guest only builds"),
        };
        let _ = write_message(&mut w, &reply);
    }
}
