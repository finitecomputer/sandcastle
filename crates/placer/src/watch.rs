//! How the placer watches its engines (docs/placer.md, Machines that go
//! away). Each is probed (`GET /v1/health`) every `probe_every`:
//!
//! - one that answers after it didn't (or for the first time) is set
//!   against the book first (`Placer::reconcile`), its fenced containers
//!   destroyed, and only then is it up: a candidate for starts;
//! - one that is up has what is fenced on it destroyed, each probe;
//! - one that doesn't answer is unreachable, its containers still its own;
//!   past `gone_after` without an answer another machine's is gone: its
//!   containers are fenced, and their held waits end as a crash.
//!
//! This machine's engine is never gone: the placer runs beside it, and its
//! VMs end with it.
//!
//! Images follow this machine's: every `IMAGE_SYNC_EVERY`, and as each
//! other engine comes up, it pulls the pinned images this machine's holds
//! and it lacks, one at a time.

use std::sync::Arc;
use std::time::{Duration, Instant};

use hyper::Method;

use crate::engines::Reach;
use crate::Placer;

/// A probe's bound, and a quick call's.
pub const PROBE_WAIT: Duration = Duration::from_secs(5);
/// A call's bound on another machine.
pub const CALL_WAIT: Duration = Duration::from_secs(60);
/// A start's (and a snapshot's) bound on another machine: a VM's boot to
/// its readiness.
pub const START_WAIT: Duration = Duration::from_secs(300);
/// A pull's bound on another machine: an image's layers over its network.
pub const PULL_WAIT: Duration = Duration::from_secs(30 * 60);
/// How often the other machines' images are set against this one's.
pub const IMAGE_SYNC_EVERY: Duration = Duration::from_secs(10 * 60);
/// A probe's period, at most: a quarter of `gone_after` when that is less.
const PROBE_EVERY_MAX: Duration = Duration::from_secs(5);

pub fn probe_every(p: &Placer) -> Duration {
    PROBE_EVERY_MAX.min(p.config.gone_after() / 4)
}

/// One probe of engine `i`; whether it answered.
pub async fn probe(p: &Arc<Placer>, i: usize) -> bool {
    let e = &p.engines[i];
    match e.health(PROBE_WAIT).await {
        Ok(h) => {
            let was = e.reach();
            e.status.send_modify(|s| s.health = Some(h));
            if was == Reach::Up {
                e.status.send_modify(|s| s.error = None);
                p.apply_fences(e).await;
                return true;
            }
            match p.reconcile(e).await {
                Ok(()) => {
                    e.status.send_modify(|s| {
                        s.reach = Reach::Up;
                        s.error = None;
                    });
                    eprintln!("sandcastle-placer: {}: up (was {})", e.id, was.as_str());
                    if !e.local() {
                        tokio::spawn(sync_to(p.clone(), i));
                    }
                }
                Err(err) => {
                    eprintln!("sandcastle-placer: {}: answers, but {err}", e.id);
                    e.status.send_modify(|s| s.error = Some(err));
                }
            }
            true
        }
        Err(err) => {
            let was = e.reach();
            e.status.send_modify(|s| {
                s.error = Some(err.to_string());
                if s.reach == Reach::Up {
                    s.reach = Reach::Unreachable;
                }
            });
            if was == Reach::Up {
                eprintln!("sandcastle-placer: {}: unreachable: {err}", e.id);
            }
            false
        }
    }
}

/// Every container on engine `i` fenced: its machine went away.
pub fn gone(p: &Placer, i: usize) {
    let e = &p.engines[i];
    let names = p.write(|b| b.fence_engine(&e.id));
    e.status.send_modify(|s| s.reach = Reach::Gone);
    eprintln!("sandcastle-placer: {}: gone, no answer for {} s; fenced: {}", e.id, p.config.gone_after_s, if names.is_empty() { "none".into() } else { names.join(", ") });
}

/// Watches engine `i` for the placer's life.
pub async fn run(p: Arc<Placer>, i: usize) {
    let every = probe_every(&p);
    let mut answered = Instant::now();
    // Unbounded by design: the placer's life.
    loop {
        tokio::time::sleep(every).await;
        if probe(&p, i).await {
            answered = Instant::now();
        } else if !p.engines[i].local() && p.engines[i].reach() != Reach::Gone && answered.elapsed() >= p.config.gone_after() {
            gone(&p, i);
        }
    }
}

/// The pinned images this machine's engine holds.
async fn local_pinned(p: &Placer) -> Vec<String> {
    match p.local().json::<Vec<serde_json::Value>>(Method::GET, "/v1/images", None, Some(PROBE_WAIT)).await {
        Ok(l) => l.iter().filter_map(|i| i.get("reference").and_then(|r| r.as_str())).filter(|r| crate::api::pinned(r)).map(str::to_string).collect(),
        Err(_) => vec![],
    }
}

/// Pulls `reference` onto engine `i`, unless a pull of it there is under way.
pub async fn pull_to(p: Arc<Placer>, i: usize, reference: String) {
    let e = &p.engines[i];
    let key = (e.id.clone(), reference.clone());
    if !p.pulls.lock().expect("never poisoned").insert(key.clone()) {
        return;
    }
    match e.json::<serde_json::Value>(Method::POST, "/v1/images/pull", Some(serde_json::json!({ "reference": reference })), Some(PULL_WAIT)).await {
        Ok(_) => eprintln!("sandcastle-placer: {}: pulled {reference}", e.id),
        Err(err) => eprintln!("sandcastle-placer: {}: pulling {reference}: {err}", e.id),
    }
    p.pulls.lock().expect("never poisoned").remove(&key);
}

/// Engine `i` pulls the pinned images this machine's holds and it lacks.
pub async fn sync_to(p: Arc<Placer>, i: usize) {
    let want = local_pinned(&p).await;
    let e = &p.engines[i];
    let Ok(have) = e.json::<Vec<serde_json::Value>>(Method::GET, "/v1/images", None, Some(PROBE_WAIT)).await else { return };
    let have: Vec<&str> = have.iter().filter_map(|i| i.get("reference").and_then(|r| r.as_str())).collect();
    for r in want.iter().filter(|r| !have.contains(&r.as_str())) {
        pull_to(p.clone(), i, r.clone()).await;
    }
}

/// Every `IMAGE_SYNC_EVERY`, each other engine that is up syncs.
pub async fn sync_images(p: Arc<Placer>) {
    // Unbounded by design: the placer's life.
    loop {
        tokio::time::sleep(IMAGE_SYNC_EVERY).await;
        for i in 0..p.engines.len() {
            if !p.engines[i].local() && p.engines[i].reach() == Reach::Up {
                tokio::spawn(sync_to(p.clone(), i));
            }
        }
    }
}
