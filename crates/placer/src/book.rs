//! The placer's book (docs/placer.md, The book): the one authority on where
//! each container runs. It holds:
//!
//! - each container's engine (`placed`), and the platform's handler for
//!   its intercepts. A start writes it before the engine is asked, so no
//!   start, answered or not, leaves a copy the book doesn't know of. A
//!   run its engine no longer runs is marked ended (`end`): no copy of it
//!   runs anywhere, so it may start elsewhere while that engine doesn't
//!   answer;
//! - the engines whose running containers it has taken in (`adopted`), on
//!   each one's first answer. From then on, a copy running on an engine
//!   that the book doesn't place there is a stray (`counts_on`): never
//!   listed, located, or let through to the platform, and destroyed at
//!   that engine's next probe (`Placer::reconcile`). So a container placed
//!   anew elsewhere, a start that went unanswered, and a machine that went
//!   away and came back all end the same way;
//! - the engine that holds each snapshot (`snapshots`), so a start from
//!   one goes where it is.
//!
//! Pure: the placer's calls change it under one lock, and it is written
//! whole to `state.json` after each change, so a restarted placer knows
//! what it knew.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Containers the book places, at most: as many as its engines may run.
/// Past it a start is refused before any engine is asked.
pub const PLACEMENTS_MAX: usize = crate::config::ENGINES_MAX * sandcastle_engine::config::VMS_MAX as usize;
/// Snapshots the book knows the engine of, at most: past it a snapshot's
/// engine is found by asking each engine.
pub const SNAPSHOTS_MAX: usize = 4096;
/// The book's shape; a book of another is refused, not guessed at.
pub const VERSION: u32 = 1;
/// The book's file in the state directory.
pub const FILE: &str = "state.json";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct Placement {
    /// The engine it runs on (its id in the configuration).
    pub engine: String,
    /// The platform's handler for its intercepts (`unix:<path>`), as its
    /// start named it; none for a container the book took in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler: Option<String>,
    /// When its engine started it (the engine's clock); 0 while its start
    /// is unanswered. With the engine, which run this is: a held `wait`
    /// ends when it changes.
    pub started_at_ms: u64,
    /// This run has ended: its engine's list, asked after the book placed
    /// it there, no longer runs it (`end`). Nothing starts it there again
    /// but a start, which places it anew, so no copy of it runs anywhere:
    /// it may start on another engine while this one doesn't answer. The
    /// engine stays the one it ran on last.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ended: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct Book {
    pub version: u32,
    #[serde(default)]
    pub placed: BTreeMap<String, Placement>,
    #[serde(default)]
    pub adopted: BTreeSet<String>,
    #[serde(default)]
    pub snapshots: BTreeMap<String, String>,
    /// The handler the platform named last: a taken-in container's, until
    /// a start names its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler: Option<String>,
}

impl Default for Book {
    fn default() -> Book {
        Book { version: VERSION, placed: BTreeMap::new(), adopted: BTreeSet::new(), snapshots: BTreeMap::new(), handler: None }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum BookError {
    /// `PLACEMENTS_MAX` reached.
    Full,
}

impl std::fmt::Display for BookError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BookError::Full => write!(f, "the placer's book places as many containers as it may ({PLACEMENTS_MAX})"),
        }
    }
}

impl Book {
    /// The book in `dir`, or an empty one when there is none yet.
    /// What it holds of engines `known` doesn't name is dropped: a machine
    /// taken out of the configuration takes its containers with it. A book
    /// that doesn't read is an error: the placer won't guess where
    /// containers run.
    pub fn load(dir: &Path, known: &BTreeSet<String>) -> Result<(Book, Vec<String>), String> {
        let path = dir.join(FILE);
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Book::default(), vec![])),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let mut book: Book = serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        if book.version != VERSION {
            return Err(format!("{}: a book of version {}, not {VERSION}", path.display(), book.version));
        }
        let mut dropped = vec![];
        book.placed.retain(|name, p| {
            let keep = known.contains(&p.engine);
            if !keep {
                dropped.push(format!("{name} (on {})", p.engine));
            }
            keep
        });
        book.adopted.retain(|e| known.contains(e));
        book.snapshots.retain(|_, e| known.contains(e));
        Ok((book, dropped))
    }

    /// Writes the book whole: a new file, synced, renamed over the old.
    pub fn save(&self, dir: &Path) -> std::io::Result<()> {
        let path = dir.join(FILE);
        let tmp = dir.join(format!("{FILE}.new"));
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&serde_json::to_vec_pretty(self).expect("serializes"))?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &path)?;
        std::fs::File::open(dir)?.sync_all()
    }

    pub fn placement(&self, name: &str) -> Option<&Placement> {
        self.placed.get(name)
    }

    /// The engine `name` runs on.
    pub fn engine_of(&self, name: &str) -> Option<&str> {
        self.placed.get(name).map(|p| p.engine.as_str())
    }

    /// Whether a copy of `name` on `engine` is the platform's to see: the
    /// one the book places there, or one the book places nowhere that
    /// doesn't run (its end, for a `wait`) or that runs on an engine not
    /// yet taken in. Any other running copy is a stray.
    pub fn counts_on(&self, name: &str, engine: &str, running: bool) -> bool {
        match self.engine_of(name) {
            Some(on) => on == engine,
            None => !running || !self.adopted.contains(engine),
        }
    }

    /// Places `name` on `engine`, before its start there is sent (its
    /// `started_at_ms` 0), and again once it answers. A copy where it was
    /// before, on another engine, is a stray from now on.
    pub fn place(&mut self, name: &str, engine: &str, handler: Option<String>, started_at_ms: u64) -> Result<(), BookError> {
        if !self.placed.contains_key(name) && self.placed.len() >= PLACEMENTS_MAX {
            return Err(BookError::Full);
        }
        if let Some(h) = &handler {
            self.handler = Some(h.clone());
        }
        let handler = handler.or_else(|| self.placed.get(name).filter(|p| p.engine == engine).and_then(|p| p.handler.clone()));
        self.placed.insert(name.to_string(), Placement { engine: engine.to_string(), handler, started_at_ms, ended: false });
        Ok(())
    }

    /// The runs the book places on `engine` that its engine started and
    /// that have not ended, as (name, `started_at_ms`): what a probe sets
    /// against the engine's list (`end`). A start not yet answered (0) is
    /// not among them: only its engine can say whether it took it.
    pub fn live_on(&self, engine: &str) -> Vec<(String, u64)> {
        self.placed.iter().filter(|(_, p)| p.engine == engine && p.started_at_ms != 0 && !p.ended).map(|(n, p)| (n.clone(), p.started_at_ms)).collect()
    }

    /// `name`'s run that started at `started_at_ms` on `engine` has ended:
    /// marked so, if the book still places that run there (a start since
    /// placed another). Whether it was marked.
    pub fn end(&mut self, name: &str, engine: &str, started_at_ms: u64) -> bool {
        match self.placed.get_mut(name) {
            Some(p) if p.engine == engine && p.started_at_ms == started_at_ms && started_at_ms != 0 && !p.ended => {
                p.ended = true;
                true
            }
            _ => false,
        }
    }

    /// `name`'s placement on `engine` ends: destroyed there, gone from it,
    /// or its start refused or unanswered. A copy left there is a stray.
    pub fn forget(&mut self, name: &str, engine: &str) {
        if self.engine_of(name) == Some(engine) {
            self.placed.remove(name);
        }
    }

    /// Every placement on `engine` ends: its machine went away. Its copies
    /// are strays when it answers again.
    pub fn forget_engine(&mut self, engine: &str) -> Vec<String> {
        let names: Vec<String> = self.placed.iter().filter(|(_, p)| p.engine == engine).map(|(n, _)| n.clone()).collect();
        for n in &names {
            self.placed.remove(n);
        }
        names
    }

    /// `engine`'s running containers taken in, on its first answer, each
    /// with when it started there: each the book places nowhere is placed
    /// there. Those it can't place (the book is full) are returned; they
    /// are strays like any other.
    pub fn adopt(&mut self, engine: &str, running: &[(String, u64)]) -> Vec<String> {
        let mut left = vec![];
        if self.adopted.insert(engine.to_string()) {
            for (name, started_at_ms) in running {
                if self.engine_of(name).is_none() && self.place(name, engine, None, *started_at_ms).is_err() {
                    left.push(name.clone());
                }
            }
        }
        left
    }

    /// The strays among what runs on `engine`.
    pub fn strays(&self, engine: &str, running: &[String]) -> Vec<String> {
        running.iter().filter(|n| !self.counts_on(n, engine, true)).cloned().collect()
    }

    pub fn snapshot_engine(&self, id: &str) -> Option<&str> {
        self.snapshots.get(id).map(String::as_str)
    }

    pub fn note_snapshot(&mut self, id: &str, engine: &str) {
        if self.snapshots.contains_key(id) || self.snapshots.len() < SNAPSHOTS_MAX {
            self.snapshots.insert(id.to_string(), engine.to_string());
        }
    }

    pub fn forget_snapshot(&mut self, id: &str) {
        self.snapshots.remove(id);
    }

    /// `engine`'s snapshots are the ones it lists.
    pub fn set_snapshots(&mut self, engine: &str, ids: &[String]) {
        self.snapshots.retain(|_, e| e != engine);
        for id in ids {
            self.note_snapshot(id, engine);
        }
    }

    /// The containers placed on `engine` that may run there: all but the
    /// ended.
    pub fn count_on(&self, engine: &str) -> usize {
        self.placed.values().filter(|p| p.engine == engine && !p.ended).count()
    }
}

/// An engine a start may go to, as the placer sees it now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub id: String,
    /// This machine's own.
    pub local: bool,
    /// Its memory for VMs not yet admitted (`memory_mib_max - memory_mib`
    /// from its health); none when its health doesn't say.
    pub free_mib: Option<u64>,
    /// It holds the start's image already.
    pub holds_image: bool,
}

/// The order a start tries engines in: those with room for it first; among
/// them the one it ran on last, then one holding its image, then the one
/// with the most room, then this machine's own, then the configuration's
/// order. One without room is still tried, last: its health may be a
/// probe old, and the engine itself refuses a start past its budget.
pub fn choose(mut candidates: Vec<Candidate>, need_mib: u64, last: Option<&str>) -> Vec<String> {
    // stable: equal keys keep the configuration's order
    candidates.sort_by_key(|c| {
        let fits = c.free_mib.is_some_and(|f| f >= need_mib);
        (!fits, Some(c.id.as_str()) != last, !c.holds_image, std::cmp::Reverse(c.free_mib.unwrap_or(0)), !c.local)
    });
    candidates.into_iter().map(|c| c.id).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known(ids: &[&str]) -> BTreeSet<String> {
        ids.iter().map(|s| s.to_string()).collect()
    }

    fn cand(id: &str, local: bool, free: Option<u64>, holds: bool) -> Candidate {
        Candidate { id: id.into(), local, free_mib: free, holds_image: holds }
    }

    // Goal: a start goes where there is room for it; among those, where it
    // ran last, then where its image is, then the most room, then this
    // machine; an engine with no room, or no budget in its health, is
    // tried last, valid and invalid alike.
    #[test]
    fn chooses_by_room() {
        let a = |free, holds| cand("a", true, free, holds);
        let b = |free, holds| cand("b", false, free, holds);
        assert_eq!(choose(vec![a(Some(4096), true), b(Some(8192), true)], 256, None), ["b", "a"], "the most room");
        assert_eq!(choose(vec![a(Some(4096), true), b(Some(4096), true)], 256, None), ["a", "b"], "a tie: this machine");
        assert_eq!(choose(vec![a(Some(4096), true), b(Some(8192), false)], 256, None), ["a", "b"], "its image");
        assert_eq!(choose(vec![a(Some(4096), false), b(Some(8192), false)], 256, Some("a")), ["a", "b"], "where it ran last");
        assert_eq!(choose(vec![a(Some(100), true), b(Some(300), false)], 256, Some("a")), ["b", "a"], "room comes first");
        assert_eq!(choose(vec![a(None, true), b(Some(300), false)], 256, None), ["b", "a"], "no budget in its health: last");
        assert_eq!(choose(vec![a(Some(0), true), b(Some(0), true)], 256, None), ["a", "b"], "no room anywhere: still tried");
        assert!(choose(vec![], 256, None).is_empty());
    }

    // Goal: the book places each container on one engine at a time; a
    // start placed elsewhere moves it, a forget ends it only on its own
    // engine, and a machine that goes away loses all of its placements.
    #[test]
    fn places_and_forgets() {
        let mut b = Book::default();
        b.place("x", "machine-2", Some("unix:/h".into()), 1).unwrap();
        b.place("y", "machine-2", None, 2).unwrap();
        b.place("z", "machine-1", None, 3).unwrap();
        assert_eq!(b.placement("y").unwrap().handler, None, "a taken-in container has no handler of its own");
        assert_eq!(b.handler.as_deref(), Some("unix:/h"), "the platform's last handler");
        b.place("x", "machine-2", None, 4).unwrap();
        assert_eq!(b.placement("x").unwrap().handler.as_deref(), Some("unix:/h"), "a start's answer keeps its handler");
        assert_eq!(b.forget_engine("machine-2"), ["x", "y"]);
        assert_eq!((b.engine_of("x"), b.engine_of("y"), b.engine_of("z")), (None, None, Some("machine-1")));
        b.place("x", "machine-1", Some("unix:/h".into()), 10).unwrap();
        b.place("x", "machine-2", None, 0).unwrap();
        assert_eq!(b.placement("x").unwrap().handler, None, "moved: its handler there is its start's");
        b.forget("x", "machine-1");
        assert_eq!(b.engine_of("x"), Some("machine-2"), "forgotten only on its own engine");
        b.forget("x", "machine-2");
        assert_eq!(b.engine_of("x"), None);
    }

    // Goal: an engine's running containers are taken in once, on its first
    // answer; a running copy the book places elsewhere is always a stray,
    // and after it is taken in, so is one it places nowhere; an ended one
    // placed nowhere still counts (for its wait).
    // Replayed, taking in changes nothing.
    #[test]
    fn adopts_once_then_finds_strays() {
        let mut b = Book::default();
        b.place("elsewhere", "b", None, 5).unwrap();
        let running: Vec<String> = ["found", "elsewhere"].iter().map(|s| s.to_string()).collect();
        let listed: Vec<(String, u64)> = running.iter().map(|n| (n.clone(), 7)).collect();
        assert!(b.counts_on("found", "a", true), "not yet taken in: it counts");
        assert_eq!(b.strays("a", &running), ["elsewhere"], "before it is taken in, only a copy placed elsewhere is a stray");
        assert_eq!(b.adopt("a", &listed), Vec::<String>::new());
        assert_eq!((b.engine_of("found"), b.engine_of("elsewhere")), (Some("a"), Some("b")), "placed nowhere: taken in; placed elsewhere: not");
        assert_eq!(b.placement("found").unwrap().started_at_ms, 7, "taken in as the run it is, not as a start unanswered");
        assert_eq!(b.strays("a", &running), ["elsewhere"]);
        let after = b.clone();
        b.forget("found", "a");
        assert_eq!(b.adopt("a", &listed), Vec::<String>::new());
        assert_eq!(b.engine_of("found"), None, "taken in once: a forgotten copy is not taken in again");
        assert_eq!(b.strays("a", &running), ["found", "elsewhere"]);
        assert!(b.counts_on("found", "a", false), "an ended copy placed nowhere counts, for its wait");
        assert!(!b.counts_on("elsewhere", "a", false), "placed elsewhere: it doesn't, ended or not");
        let mut c = after.clone();
        c.adopt("a", &listed);
        assert_eq!(c, after, "replayed: no change");
        b.note_snapshot("s-old", "a");
        b.note_snapshot("s-b", "b");
        b.set_snapshots("a", &["s-new".into()]);
        assert_eq!((b.snapshot_engine("s-new"), b.snapshot_engine("s-old"), b.snapshot_engine("s-b")), (Some("a"), None, Some("b")));
    }

    // Goal: a run is marked ended only as the book still places it: on its
    // engine, the run that started then. A start since (unanswered, or
    // answered as another run) is never marked; a start anew clears the
    // mark. Replayed, marking changes nothing. An ended run is no longer
    // counted on its engine, and stays its last.
    #[test]
    fn ends_only_the_run_it_places() {
        let mut b = Book::default();
        b.place("x", "a", Some("unix:/h".into()), 7).unwrap();
        b.place("pending", "a", None, 0).unwrap();
        b.place("y", "b", None, 9).unwrap();
        assert_eq!(b.live_on("a"), [("x".to_string(), 7)], "a start unanswered is not live");
        assert!(!b.end("x", "b", 7), "not on that engine");
        assert!(!b.end("x", "a", 8), "not that run");
        assert!(!b.end("pending", "a", 0), "an unanswered start is never ended");
        assert_eq!(b.count_on("a"), 2);
        assert!(b.end("x", "a", 7));
        assert!(!b.end("x", "a", 7), "replayed: no change");
        let p = b.placement("x").unwrap();
        assert_eq!((p.engine.as_str(), p.ended, p.handler.as_deref()), ("a", true, Some("unix:/h")), "its last engine, ended");
        assert!(b.live_on("a").is_empty());
        assert_eq!(b.count_on("a"), 1, "the ended one no longer counts");
        b.place("x", "b", None, 0).unwrap();
        assert!(!b.placement("x").unwrap().ended, "a start places it anew");
        assert!(!b.end("x", "b", 0));
    }

    // Goal: the book survives a restart whole; one of another version, or
    // one that doesn't read, is refused; a machine taken out of the
    // configuration takes its placements with it; none yet is empty.
    #[test]
    fn saves_and_loads() {
        let dir = std::env::temp_dir().join(format!("sc-book-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ids = known(&["a", "b"]);
        assert_eq!(Book::load(&dir, &ids).unwrap(), (Book::default(), vec![]));
        let mut b = Book::default();
        b.place("x", "a", Some("unix:/h".into()), 1).unwrap();
        b.place("y", "b", None, 0).unwrap();
        b.place("z", "a", None, 3).unwrap();
        b.end("z", "a", 3);
        b.adopt("a", &[]);
        b.adopt("b", &[]);
        b.note_snapshot("s", "b");
        b.save(&dir).unwrap();
        let written = std::fs::read_to_string(dir.join(FILE)).unwrap();
        assert_eq!(written.matches("\"ended\"").count(), 1, "written only where it is true: {written}");
        assert_eq!(Book::load(&dir, &ids).unwrap(), (b.clone(), vec![]));
        let (only_a, dropped) = Book::load(&dir, &known(&["a"])).unwrap();
        assert_eq!((only_a.engine_of("x"), only_a.engine_of("y"), only_a.snapshot_engine("s")), (Some("a"), None, None));
        assert_eq!(only_a.adopted, known(&["a"]));
        assert_eq!(dropped, ["y (on b)"]);
        std::fs::write(dir.join(FILE), r#"{"version":2}"#).unwrap();
        assert!(Book::load(&dir, &ids).unwrap_err().contains("version 2"));
        std::fs::write(dir.join(FILE), "{").unwrap();
        assert!(Book::load(&dir, &ids).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Goal: the book is bounded: past its placements a start is refused,
    // and taking in returns what it couldn't place; an existing entry may
    // still change.
    #[test]
    fn bounded() {
        let mut b = Book::default();
        for i in 0..PLACEMENTS_MAX {
            b.place(&format!("c{i}"), "a", None, 0).unwrap();
        }
        assert_eq!(b.place("one-more", "a", None, 0), Err(BookError::Full));
        b.place("c0", "b", None, 1).unwrap();
        assert_eq!(b.adopt("b", &[("c1".into(), 1), ("new".into(), 1)]), ["new"]);
        assert_eq!(b.strays("b", &["new".into()]), ["new"]);
    }
}
