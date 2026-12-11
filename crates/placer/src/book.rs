//! The placer's book (docs/placer.md, The book): the one home of where
//! each container runs. It holds:
//!
//! - each container's engine (`placed`), set by the start that put it
//!   there, and the platform's handler for its intercepts;
//! - the containers fenced on an engine (`fenced`): ones that may still
//!   run there but must not, because their machine went away and they
//!   were started elsewhere, or a call to them could not be answered.
//!   Each is destroyed when that engine answers again (`Placer::apply_fences`),
//!   and nothing of it reaches the platform meanwhile: a fenced
//!   container's intercepts and ports are refused;
//! - the engine that holds each snapshot (`snapshots`), so a start from
//!   one goes where it is.
//!
//! Pure: the placer's calls change it under one lock, and it is written
//! whole to `state.json` after each change, so a restarted placer knows
//! what it knew. What an engine lists when it answers again corrects it
//! (`reconcile`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Containers the book places, at most: past it a start is refused.
pub const PLACEMENTS_MAX: usize = 4096;
/// Fenced containers, across engines, at most: past it the oldest
/// engine's are kept and a new fence is refused (its call answers an error).
pub const FENCED_MAX: usize = 4096;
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
    /// start named it; none for a container the book found running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler: Option<String>,
    /// When its engine started it (the engine's clock): of two copies, the
    /// later is kept.
    pub started_at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct Book {
    pub version: u32,
    #[serde(default)]
    pub placed: BTreeMap<String, Placement>,
    #[serde(default)]
    pub fenced: BTreeMap<String, BTreeSet<String>>,
    #[serde(default)]
    pub snapshots: BTreeMap<String, String>,
    /// The handler the platform named last: a found container's, until a
    /// start names its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler: Option<String>,
}

impl Default for Book {
    fn default() -> Book {
        Book { version: VERSION, placed: BTreeMap::new(), fenced: BTreeMap::new(), snapshots: BTreeMap::new(), handler: None }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum BookError {
    /// `PLACEMENTS_MAX` or `FENCED_MAX` reached.
    Full(&'static str),
}

impl std::fmt::Display for BookError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BookError::Full(what) => write!(f, "the placer's book holds as many {what} as it may"),
        }
    }
}

impl Book {
    /// The book in `dir`, or an empty one when there is none yet.
    /// Placements and fences on engines `known` doesn't name are dropped:
    /// a machine taken out of the configuration takes its containers with
    /// it. A book that doesn't read is an error: the placer won't guess
    /// where containers run.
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
        book.fenced.retain(|engine, names| {
            let keep = known.contains(engine);
            if !keep {
                dropped.extend(names.iter().map(|n| format!("{n} (fenced on {engine})")));
            }
            keep
        });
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

    pub fn is_fenced(&self, name: &str) -> bool {
        self.fenced.values().any(|n| n.contains(name))
    }

    pub fn is_fenced_on(&self, name: &str, engine: &str) -> bool {
        self.fenced.get(engine).is_some_and(|n| n.contains(name))
    }

    pub fn fenced_on(&self, engine: &str) -> Vec<String> {
        self.fenced.get(engine).map(|n| n.iter().cloned().collect()).unwrap_or_default()
    }

    fn fenced_count(&self) -> usize {
        self.fenced.values().map(BTreeSet::len).sum()
    }

    /// Places `name` on `engine`: what a start that answered, or a
    /// container found there, says. A fence of it there is lifted: what
    /// was there is gone, or the engine would have refused the start.
    pub fn place(&mut self, name: &str, engine: &str, handler: Option<String>, started_at_ms: u64) -> Result<(), BookError> {
        if !self.placed.contains_key(name) && self.placed.len() >= PLACEMENTS_MAX {
            return Err(BookError::Full("containers"));
        }
        if let Some(h) = &handler {
            self.handler = Some(h.clone());
        }
        let handler = handler.or_else(|| self.placed.get(name).filter(|p| p.engine == engine).and_then(|p| p.handler.clone()));
        self.unfence(name, engine);
        self.placed.insert(name.to_string(), Placement { engine: engine.to_string(), handler, started_at_ms });
        Ok(())
    }

    /// Fences `name` on `engine`: it must not run there, and is destroyed
    /// when the engine answers. Its placement there ends.
    pub fn fence(&mut self, name: &str, engine: &str) -> Result<(), BookError> {
        if !self.is_fenced_on(name, engine) && self.fenced_count() >= FENCED_MAX {
            return Err(BookError::Full("fenced containers"));
        }
        if self.engine_of(name) == Some(engine) {
            self.placed.remove(name);
        }
        self.fenced.entry(engine.to_string()).or_default().insert(name.to_string());
        Ok(())
    }

    pub fn unfence(&mut self, name: &str, engine: &str) {
        if let Some(n) = self.fenced.get_mut(engine) {
            n.remove(name);
            if n.is_empty() {
                self.fenced.remove(engine);
            }
        }
    }

    /// Every container placed on `engine`, fenced: its machine went away.
    /// Past `FENCED_MAX` the placement simply ends; the engine's next
    /// answer (`reconcile`) still finds the copy and fences it.
    pub fn fence_engine(&mut self, engine: &str) -> Vec<String> {
        let names: Vec<String> = self.placed.iter().filter(|(_, p)| p.engine == engine).map(|(n, _)| n.clone()).collect();
        for n in &names {
            if self.fence(n, engine).is_err() {
                self.placed.remove(n);
            }
        }
        names
    }

    /// `name`'s placement on `engine` ends: destroyed there, or gone from it.
    pub fn forget(&mut self, name: &str, engine: &str) {
        if self.engine_of(name) == Some(engine) {
            self.placed.remove(name);
        }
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

    /// What `engine` lists, as it answers again (or for the first time),
    /// set against the book. Each listed: its name, when it started, and
    /// whether it runs.
    ///
    /// - a container fenced there stays fenced (`apply_fences` destroys it);
    /// - one running there that the book places there is kept;
    /// - one running there that the book places elsewhere is a second copy:
    ///   the later started is kept and the other fenced;
    /// - one running there that the book doesn't know (a container from
    ///   before the placer, or a book lost) is placed there;
    /// - a fence there of a container it doesn't list ends: nothing is left
    ///   to destroy;
    /// - a placement there of one it doesn't list stays: its `wait` is the
    ///   engine's to answer, and the platform's destroy ends it;
    /// - its snapshots are the ones it lists.
    pub fn reconcile(&mut self, engine: &str, listed: &[(String, u64, bool)], snapshots: &[String]) {
        let names: BTreeSet<&str> = listed.iter().map(|(n, _, _)| n.as_str()).collect();
        for (name, started, _) in listed.iter().filter(|(_, _, running)| *running) {
            if self.is_fenced_on(name, engine) {
                continue;
            }
            match self.placed.get(name).cloned() {
                Some(p) if p.engine == engine => {
                    self.placed.get_mut(name).expect("just read").started_at_ms = *started;
                }
                Some(p) if *started > p.started_at_ms => {
                    // this one is the later: the other is fenced where it is
                    let _ = self.fence(name, &p.engine);
                    let _ = self.place(name, engine, None, *started);
                }
                Some(_) => {
                    let _ = self.fence(name, engine);
                }
                None => {
                    let _ = self.place(name, engine, None, *started);
                }
            }
        }
        if let Some(f) = self.fenced.get_mut(engine) {
            f.retain(|n| names.contains(n.as_str()));
            if f.is_empty() {
                self.fenced.remove(engine);
            }
        }
        self.snapshots.retain(|_, e| e != engine);
        for id in snapshots {
            self.note_snapshot(id, engine);
        }
    }

    pub fn count_on(&self, engine: &str) -> (usize, usize) {
        (self.placed.values().filter(|p| p.engine == engine).count(), self.fenced.get(engine).map(BTreeSet::len).unwrap_or(0))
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

    // Goal: a machine that goes away has its containers fenced, not
    // placed; a start elsewhere places one again; a fence lifts once
    // applied; placing a container lifts its fence on that engine.
    #[test]
    fn fences() {
        let mut b = Book::default();
        b.place("x", "mac-b", Some("unix:/h".into()), 1).unwrap();
        b.place("y", "mac-b", None, 2).unwrap();
        b.place("z", "mac-a", None, 3).unwrap();
        assert_eq!(b.placement("y").unwrap().handler, None, "a found container has no handler of its own");
        assert_eq!(b.handler.as_deref(), Some("unix:/h"), "the platform's last handler");
        assert_eq!(b.fence_engine("mac-b"), ["x", "y"]);
        assert_eq!((b.engine_of("x"), b.is_fenced("x"), b.is_fenced_on("x", "mac-b")), (None, true, true));
        assert_eq!(b.engine_of("z"), Some("mac-a"));
        b.place("x", "mac-a", Some("unix:/h".into()), 10).unwrap();
        assert_eq!((b.engine_of("x"), b.is_fenced_on("x", "mac-b")), (Some("mac-a"), true), "running elsewhere; still fenced where it was");
        b.unfence("x", "mac-b");
        assert_eq!(b.fenced_on("mac-b"), ["y"]);
        b.place("y", "mac-b", None, 11).unwrap();
        assert!(!b.is_fenced("y"), "a start where it was fenced: what was there is gone");
        assert!(b.fenced.is_empty(), "an engine with no fences has no entry");
        b.forget("y", "mac-a");
        assert_eq!(b.engine_of("y"), Some("mac-b"), "forgotten only on its own engine");
        b.forget("y", "mac-b");
        assert_eq!(b.engine_of("y"), None);
    }

    // Goal: what an engine lists corrects the book. A fenced copy stays
    // fenced; of two running copies the later is kept; a running container
    // the book doesn't know is placed, one that doesn't run is not; a fence
    // of something it no longer lists ends; a placement it no longer lists
    // stays, for its wait; its snapshots are what it lists. Replayed, the
    // same list changes nothing.
    #[test]
    fn reconciles() {
        let mut b = Book::default();
        b.place("kept", "a", None, 5).unwrap();
        b.place("ended", "a", None, 5).unwrap();
        b.place("newer-here", "b", None, 5).unwrap();
        b.place("older-here", "b", None, 50).unwrap();
        b.fence("stale", "a").unwrap();
        b.fence("vanished", "a").unwrap();
        b.note_snapshot("s-old", "a");
        b.note_snapshot("s-b", "b");
        let listed = vec![
            ("kept".into(), 6, true),
            ("stale".into(), 1, true),
            ("newer-here".into(), 9, true),
            ("older-here".into(), 7, true),
            ("found".into(), 3, true),
            ("dead".into(), 4, false),
        ];
        b.reconcile("a", &listed, &["s-new".into()]);
        let after = b.clone();
        assert_eq!(b.placement("kept").unwrap().started_at_ms, 6);
        assert_eq!(b.engine_of("ended"), Some("a"), "not listed: kept for its wait");
        assert_eq!(b.fenced_on("a"), ["older-here", "stale"]);
        assert_eq!(b.engine_of("newer-here"), Some("a"), "the later copy is kept");
        assert!(b.is_fenced_on("newer-here", "b"), "the earlier one is fenced where it is");
        assert_eq!(b.engine_of("older-here"), Some("b"));
        assert_eq!(b.engine_of("found"), Some("a"));
        assert_eq!(b.engine_of("dead"), None, "not running: no copy to place");
        assert!(!b.is_fenced("vanished"), "nothing left to destroy");
        assert_eq!((b.snapshot_engine("s-new"), b.snapshot_engine("s-old"), b.snapshot_engine("s-b")), (Some("a"), None, Some("b")));
        b.reconcile("a", &listed, &["s-new".into()]);
        assert_eq!(b, after, "replayed: no change");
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
        b.place("y", "b", None, 2).unwrap();
        b.fence("z", "b").unwrap();
        b.note_snapshot("s", "b");
        b.save(&dir).unwrap();
        assert_eq!(Book::load(&dir, &ids).unwrap(), (b.clone(), vec![]));
        let (only_a, dropped) = Book::load(&dir, &known(&["a"])).unwrap();
        assert_eq!((only_a.engine_of("x"), only_a.engine_of("y"), only_a.is_fenced("z"), only_a.snapshot_engine("s")), (Some("a"), None, false, None));
        assert_eq!(dropped, ["y (on b)", "z (fenced on b)"]);
        std::fs::write(dir.join(FILE), r#"{"version":2}"#).unwrap();
        assert!(Book::load(&dir, &ids).unwrap_err().contains("version 2"));
        std::fs::write(dir.join(FILE), "{").unwrap();
        assert!(Book::load(&dir, &ids).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Goal: the book is bounded: past its placements a start is refused,
    // past its fences a fence is; an existing entry may still change.
    #[test]
    fn bounded() {
        let mut b = Book::default();
        for i in 0..PLACEMENTS_MAX {
            b.place(&format!("c{i}"), "a", None, 0).unwrap();
        }
        assert_eq!(b.place("one-more", "a", None, 0), Err(BookError::Full("containers")));
        b.place("c0", "b", None, 1).unwrap();
        let mut f = Book::default();
        for i in 0..FENCED_MAX {
            f.fence(&format!("c{i}"), "a").unwrap();
        }
        assert_eq!(f.fence("one-more", "a"), Err(BookError::Full("fenced containers")));
        f.fence("c0", "a").unwrap();
    }
}
