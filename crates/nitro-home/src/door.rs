//! The parent's front door for homes that sleep (docs/nitro-home.md, "A
//! home asleep"). What it decides is here, pure and tested on any host; the
//! binary (`nitro-home-door`) holds the sockets, the timers and systemd.
//!
//! - **Routes** a connection by its TLS server name to the home whose
//!   conf names it (HOME_PLATFORM exactly, any name under HOME_SUFFIX), as
//!   the HAProxy router before it did, with a PROXY v2 header first. TLS
//!   still ends in the home.
//! - **Wakes** a home that does not answer: its unit started, the
//!   connection held until the home takes it.
//! - **Puts a home to sleep** when nothing needs it: no connection for its
//!   idle time, none of its computers running (a home asleep would cut
//!   their egress), and no wake entry due within that time.
//! - **Wakes it again** at its next wake entry's minute. The entries'
//!   names are plain in the sealed bucket (celld's docs/services/
//!   sealed-bucket.md: names, sizes and write times stay visible), so the
//!   parent lists them itself, a home asleep or crashed included.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

/// Homes on one parent: more is a conf mistake.
pub const HOMES_MAX: usize = 256;
/// A wake entry this long past its minute was delivered, or is celld's own
/// inventory seed (`wake/entries/1970-01-01T00:00/`): it keeps no home
/// awake, and wakes none.
pub const WAKE_STALE_MS: i64 = 2 * 60_000;
/// The earliest a home is woken again after it was put to sleep, so an
/// entry celld has not yet retired cannot hold it in a loop.
pub const SLEEP_MIN_MS: i64 = 60_000;
/// celld's wake entries (its `wake::ENTRY_PREFIX`), under the home's sealed
/// bucket (entry.sh: `SEALED=$HOME_BUCKET/sealed`).
pub const WAKE_ENTRIES: &str = "sealed/wake/entries/";

/// A home as the door knows it, from its running conf.
#[derive(Debug, Clone, PartialEq)]
pub struct Home {
    pub name: String,
    /// HOME_PLATFORM: served exactly.
    pub platform: String,
    /// HOME_SUFFIX: every name under it.
    pub suffix: String,
    /// The home's own 443, on its tap.
    pub guest: SocketAddr,
    /// Its wake entries: the bucket, and the prefix the minutes are under.
    pub wakes: Option<(String, String)>,
    pub region: Option<String>,
    /// The parent's sockets that reach the home (its conf's `to_guest`): a
    /// computer whose start named one of them as its egress is this home's.
    pub egress: Vec<String>,
    /// Whether it drives computers at all (`HOME_ENGINE=bridge`): one that
    /// doesn't is never kept awake for them, nor asks an engine.
    pub engine: bool,
}

fn host_name(h: &str) -> bool {
    let labels: Vec<&str> = h.split('.').collect();
    labels.len() >= 2
        && h.len() <= 253
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
}

/// A home's name, as its unit and directory use it.
pub fn home_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 63 && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') && !n.starts_with('-')
}

/// One home from its conf (`homes/<name>/current/home.json`).
pub fn home(name: &str, conf: &serde_json::Value) -> Result<Home, String> {
    if !home_name(name) {
        return Err(format!("{name:?} is no home's name"));
    }
    let env: std::collections::BTreeMap<&str, &str> = conf["env"].as_array().into_iter().flatten().filter_map(|e| e.as_str()?.split_once('=')).collect();
    let (platform, suffix) = (env.get("HOME_PLATFORM").unwrap_or(&"").to_ascii_lowercase(), env.get("HOME_SUFFIX").unwrap_or(&"").to_ascii_lowercase());
    for h in [&platform, &suffix] {
        if !host_name(h) {
            return Err(format!("{name}: {h:?} is no host name"));
        }
    }
    let guest: IpAddr = conf["guest_addr"].as_str().and_then(|a| a.parse().ok()).ok_or(format!("{name}: guest_addr"))?;
    let wakes = match env.get("HOME_BUCKET") {
        None => None,
        Some(b) => {
            let (bucket, prefix) = b.strip_prefix("s3://").and_then(|b| b.split_once('/')).filter(|(b, p)| !b.is_empty() && !p.is_empty()).ok_or(format!("{name}: HOME_BUCKET is no s3://<bucket>/<prefix>"))?;
            Some((bucket.to_string(), format!("{}/{WAKE_ENTRIES}", prefix.trim_end_matches('/'))))
        }
    };
    let egress = conf["to_guest"].as_array().into_iter().flatten().filter_map(|r| r["socket"].as_str().map(str::to_string)).collect();
    let engine = match env.get("HOME_ENGINE").copied() {
        Some("bridge") => true,
        // entry.sh's default
        None | Some("none") => false,
        Some(other) => return Err(format!("{name}: HOME_ENGINE is none or bridge, not {other:?}")),
    };
    Ok(Home { name: name.into(), platform, suffix, guest: SocketAddr::new(guest, 443), wakes, region: env.get("HOME_REGION").map(|r| r.to_string()), egress, engine })
}

/// Every home under `dir` (`<dir>/<name>/current/home.json`). A name two
/// homes claim is refused, as is any conf that does not read.
pub fn scan(dir: &Path) -> Result<Vec<Home>, String> {
    let mut names: Vec<String> = match std::fs::read_dir(dir) {
        Ok(d) => d.filter_map(|e| e.ok()?.file_name().into_string().ok()).collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![],
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    names.sort();
    let mut homes = Vec::new();
    for name in names {
        let p = dir.join(&name).join("current/home.json");
        let conf = match std::fs::read(&p) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", p.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("{}: {e}", p.display())),
        };
        homes.push(home(&name, &conf)?);
        if homes.len() > HOMES_MAX {
            return Err(format!("more than {HOMES_MAX} homes"));
        }
    }
    let mut seen = std::collections::BTreeMap::new();
    for h in &homes {
        for n in [&h.platform, &h.suffix] {
            if let Some(other) = seen.insert(n.clone(), h.name.clone()) {
                if other != h.name {
                    return Err(format!("{n} is both {other}'s and {}'s", h.name));
                }
            }
        }
    }
    Ok(homes)
}

/// The home a server name belongs to: its platform exactly, or a name under
/// its suffix (the longest suffix that matches).
pub fn route<'a>(homes: &'a [Home], name: &str) -> Option<&'a Home> {
    let name = name.to_ascii_lowercase();
    homes.iter().find(|h| h.platform == name).or_else(|| {
        homes.iter().filter(|h| name.strip_suffix(h.suffix.as_str()).is_some_and(|rest| rest.len() > 1 && rest.ends_with('.'))).max_by_key(|h| h.suffix.len())
    })
}

/// The PROXY protocol's v2 header for a TCP connection from `src` to `dst`
/// (haproxy.org/download/2.9/doc/proxy-protocol.txt, 2.2): both as IPv4
/// when both are, else both as IPv6.
pub fn proxy_v2(src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    let mut h = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    h.push(0x21); // version 2, PROXY
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            h.extend([0x11, 0, 12]); // TCP over IPv4, 12 bytes
            h.extend(s.octets());
            h.extend(d.octets());
        }
        (s, d) => {
            let six = |a: IpAddr| match a {
                IpAddr::V4(v) => v.to_ipv6_mapped(),
                IpAddr::V6(v) => v,
            };
            h.extend([0x21, 0, 36]); // TCP over IPv6, 36 bytes
            h.extend(six(s).octets());
            h.extend(six(d).octets());
        }
    }
    h.extend(src.port().to_be_bytes());
    h.extend(dst.port().to_be_bytes());
    h
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// A wake entry's minute (`YYYY-MM-DDTHH:MM`, UTC, as celld writes it), in
/// milliseconds since the epoch.
pub fn minute_ms(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 16 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' {
        return None;
    }
    let n = |r: std::ops::Range<usize>| -> Option<i64> { s.get(r).filter(|t| t.bytes().all(|c| c.is_ascii_digit()))?.parse().ok() };
    let (y, mo, d, h, mi) = (n(0..4)?, n(5..7)?, n(8..10)?, n(11..13)?, n(14..16)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 {
        return None;
    }
    Some(((days_from_civil(y, mo, d) * 24 + h) * 60 + mi) * 60_000)
}

/// The minutes of a listing's common prefixes (`<prefix><minute>/`); any
/// other name is skipped.
pub fn minutes(prefix: &str, listed: &[String]) -> Vec<i64> {
    listed.iter().filter_map(|p| minute_ms(p.strip_prefix(prefix)?.trim_end_matches('/'))).collect()
}

/// What a home's wake entries say now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wakes {
    /// An entry is due within the idle time (or came due just now): the
    /// home stays awake for it.
    pub soon: bool,
    /// When to wake it once asleep: the first entry's minute after now, and
    /// never sooner than `SLEEP_MIN_MS` from now.
    pub next_ms: Option<i64>,
}

pub fn wakes(minutes: &[i64], now_ms: i64, idle: Duration) -> Wakes {
    let window = idle.as_millis() as i64;
    Wakes {
        soon: minutes.iter().any(|&m| m > now_ms - WAKE_STALE_MS && m <= now_ms + window),
        next_ms: minutes.iter().copied().filter(|&m| m > now_ms).min().map(|m| m.max(now_ms + SLEEP_MIN_MS)),
    }
}

/// A home's unit, as `systemctl show --timestamp=unix -p ActiveState -p
/// ActiveEnterTimestamp` says it: active or not, and when it last became
/// active (unix seconds), whoever started it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unit {
    pub active: bool,
    pub since_s: Option<i64>,
}

pub fn unit(show: &str) -> Unit {
    let mut u = Unit { active: false, since_s: None };
    for line in show.lines() {
        if let Some(v) = line.strip_prefix("ActiveState=") {
            u.active = v.trim() == "active";
        } else if let Some(v) = line.strip_prefix("ActiveEnterTimestamp=@") {
            u.since_s = v.trim().parse().ok();
        }
    }
    u
}

/// How long an awake home has been quiet: since its last connection, or
/// since its start when that came later. A start the door did not make (a
/// deploy's switch, an operator's, the parent's boot) gets the whole idle,
/// so a switch's new slot is never put to sleep while it is checked. One
/// whose start is unknown is not quiet.
pub fn quiet(since_connection: Duration, now_s: i64, since_s: Option<i64>) -> Duration {
    match since_s {
        Some(s) => since_connection.min(Duration::from_secs(now_s.saturating_sub(s).max(0) as u64)),
        None => Duration::ZERO,
    }
}

/// Why an awake home stays awake, or that it may sleep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Stay(&'static str),
    Sleep,
}

/// May a home sleep? Anything unknown keeps it awake: an engine or a bucket
/// that does not answer costs an awake home, never a computer cut off or an
/// alarm missed.
pub fn decide(open: usize, quiet: Duration, idle: Duration, computers: Option<usize>, wakes: Option<Wakes>) -> Decision {
    match (open, computers, wakes) {
        (1.., _, _) => Decision::Stay("connections open"),
        _ if quiet < idle => Decision::Stay("a connection lately"),
        (_, None, _) => Decision::Stay("the engine did not answer"),
        (_, Some(1..), _) => Decision::Stay("a computer is running"),
        (_, _, None) => Decision::Stay("its wake entries did not list"),
        (_, _, Some(w)) if w.soon => Decision::Stay("a wake entry is due"),
        _ => Decision::Sleep,
    }
}

/// How many running computers in an engine's listing (`GET /v1/containers`)
/// are this home's: their egress named one of its sockets.
pub fn computers(listing: &[u8], egress: &[String]) -> Result<usize, String> {
    let list: Vec<serde_json::Value> = serde_json::from_slice(listing).map_err(|e| format!("the engine's listing: {e}"))?;
    let bare = |e: &str| e.strip_prefix("unix:").unwrap_or(e).to_string();
    let mine: Vec<String> = egress.iter().map(|e| bare(e)).collect();
    Ok(list.iter().filter(|c| c["running"] == true && c["egressTo"].as_str().is_some_and(|e| mine.contains(&bare(e)))).count())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conf(platform: &str, suffix: &str, guest: &str, bucket: Option<&str>) -> serde_json::Value {
        let mut env = vec![format!("HOME_PLATFORM={platform}"), format!("HOME_SUFFIX={suffix}"), "HOME_REGION=us-east-2".to_string(), "HOME_ENGINE=bridge".to_string()];
        env.extend(bucket.map(|b| format!("HOME_BUCKET={b}")));
        serde_json::json!({ "guest_addr": guest, "env": env, "to_guest": [{ "port": 5003, "socket": "/run/nitro-home/t1/egress.sock" }] })
    }

    /// Goal: a name goes to the home that holds it, exactly or under its
    /// suffix, and nowhere else.
    #[test]
    fn a_name_routes_to_its_home() {
        let a = home("t1", &conf("t1.homes.example.org", "t1.homes.example.org", "10.0.1.2", None)).unwrap();
        let b = home("t2", &conf("app.example.org", "t2.example.org", "10.0.2.2", None)).unwrap();
        let homes = [a, b];
        assert_eq!(route(&homes, "t1.homes.example.org").unwrap().name, "t1");
        assert_eq!(route(&homes, "Todo--K2.t1.homes.example.org").unwrap().name, "t1");
        assert_eq!(route(&homes, "app.example.org").unwrap().name, "t2");
        assert_eq!(route(&homes, "x.t2.example.org").unwrap().name, "t2");
        for none in ["example.org", "evilt1.homes.example.org", "t1.homes.example.org.evil", "", ".t2.example.org"] {
            assert!(route(&homes, none).is_none(), "{none}");
        }
        assert_eq!(homes[0].guest, "10.0.1.2:443".parse().unwrap());
        assert_eq!(homes[0].egress, vec!["/run/nitro-home/t1/egress.sock".to_string()]);
        assert!(homes[0].engine);
    }

    /// Goal: a conf that names no host, a bucket of no prefix, or a name
    /// two homes hold, is refused whole.
    #[test]
    fn a_bad_conf_is_refused() {
        assert!(home("t1", &conf("not a host", "t1.example.org", "10.0.1.2", None)).is_err());
        assert!(home("t1", &conf("t1.example.org", "t1.example.org", "nowhere", None)).is_err());
        assert!(home("t1", &conf("t1.example.org", "t1.example.org", "10.0.1.2", Some("s3://bucket"))).is_err());
        assert!(home("T1/../x", &conf("t1.example.org", "t1.example.org", "10.0.1.2", None)).is_err());
        let mut no_engine = conf("t1.example.org", "t1.example.org", "10.0.1.2", None);
        no_engine["env"].as_array_mut().unwrap().retain(|e| !e.as_str().unwrap().starts_with("HOME_ENGINE="));
        assert!(!home("t1", &no_engine).unwrap().engine);
        no_engine["env"].as_array_mut().unwrap().push("HOME_ENGINE=docker".into());
        assert!(home("t1", &no_engine).unwrap_err().contains("HOME_ENGINE"));
        let h = home("t1", &conf("t1.example.org", "t1.example.org", "10.0.1.2", Some("s3://b/homes/t1/"))).unwrap();
        assert_eq!(h.wakes, Some(("b".into(), "homes/t1/sealed/wake/entries/".into())));

        let dir = std::env::temp_dir().join(format!("door-scan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for (name, p) in [("t1", "a.example.org"), ("t2", "a.example.org")] {
            std::fs::create_dir_all(dir.join(name).join("current")).unwrap();
            std::fs::write(dir.join(name).join("current/home.json"), conf(p, &format!("{name}.example.org"), "10.0.1.2", None).to_string()).unwrap();
        }
        assert!(scan(&dir).unwrap_err().contains("both t1's and t2's"));
        std::fs::write(dir.join("t2/current/home.json"), conf("b.example.org", "t2.example.org", "10.0.2.2", None).to_string()).unwrap();
        std::fs::create_dir_all(dir.join("staged-only")).unwrap();
        assert_eq!(scan(&dir).unwrap().iter().map(|h| h.name.as_str()).collect::<Vec<_>>(), ["t1", "t2"]);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(scan(&dir).unwrap().is_empty());
    }

    /// Goal: the header is the protocol's: signature, version and command,
    /// family, length, addresses and ports, IPv4 kept as IPv4.
    #[test]
    fn the_proxy_header_is_v2() {
        let h = proxy_v2("203.0.113.7:51000".parse().unwrap(), "10.0.0.5:443".parse().unwrap());
        assert_eq!(h.len(), 16 + 12);
        assert_eq!(&h[..12], b"\r\n\r\n\0\r\nQUIT\n");
        assert_eq!(&h[12..16], [0x21, 0x11, 0, 12]);
        assert_eq!(&h[16..24], [203, 0, 113, 7, 10, 0, 0, 5]);
        assert_eq!(&h[24..], [0xc7, 0x38, 0x01, 0xbb]);
        let h6 = proxy_v2("[2001:db8::1]:51000".parse().unwrap(), "10.0.0.5:443".parse().unwrap());
        assert_eq!((h6.len(), &h6[12..16]), (16 + 36, &[0x21, 0x21, 0, 36][..]));
        assert_eq!(&h6[32..48], "::ffff:10.0.0.5".parse::<std::net::Ipv6Addr>().unwrap().octets());
    }

    /// Goal: a minute reads as celld writes it (UTC, to the minute), and
    /// nothing else reads.
    #[test]
    fn a_minute_reads_as_celld_writes_it() {
        assert_eq!(minute_ms("1970-01-01T00:00"), Some(0));
        assert_eq!(minute_ms("2026-12-09T17:05"), Some(1_796_835_900_000));
        assert_eq!(minute_ms("2000-02-29T23:59"), Some(951_868_740_000));
        for bad in ["2026-12-09T17:5", "2026-13-01T00:00", "2026-12-09 17:05", "2026-12-09T24:00", "+026-12-09T17:05", ""] {
            assert_eq!(minute_ms(bad), None, "{bad}");
        }
        let p = "homes/t1/sealed/wake/entries/";
        let listed = [format!("{p}2026-12-09T17:05/"), format!("{p}1970-01-01T00:00/"), format!("{p}junk/"), "elsewhere/2026-12-09T17:05/".to_string()];
        assert_eq!(minutes(p, &listed), [1_796_835_900_000, 0]);
    }

    /// Goal: an entry due within the idle time keeps a home awake; past
    /// ones (delivered, or celld's 1970 seed) neither keep it nor wake it;
    /// the next wake is the first future minute, never within a minute.
    #[test]
    fn wake_entries_keep_and_wake() {
        let (now, idle) = (1_796_835_900_000, Duration::from_secs(900));
        assert_eq!(wakes(&[], now, idle), Wakes { soon: false, next_ms: None });
        assert_eq!(wakes(&[0], now, idle), Wakes { soon: false, next_ms: None });
        assert_eq!(wakes(&[now - 60_000], now, idle), Wakes { soon: true, next_ms: None });
        assert_eq!(wakes(&[now - 3 * 60_000], now, idle), Wakes { soon: false, next_ms: None });
        assert_eq!(wakes(&[now + 600_000, 0], now, idle), Wakes { soon: true, next_ms: Some(now + 600_000) });
        assert_eq!(wakes(&[now + 7_200_000, now + 3_600_000], now, idle), Wakes { soon: false, next_ms: Some(now + 3_600_000) });
        assert_eq!(wakes(&[now + 1], now, idle).next_ms, Some(now + SLEEP_MIN_MS));
    }

    /// Goal: a home sleeps only when everything says it may; anything
    /// unknown keeps it awake.
    #[test]
    fn a_home_sleeps_only_when_nothing_needs_it() {
        let (idle, quiet) = (Duration::from_secs(900), Duration::from_secs(901));
        let none = Some(Wakes { soon: false, next_ms: None });
        assert_eq!(decide(0, quiet, idle, Some(0), none), Decision::Sleep);
        assert_eq!(decide(1, quiet, idle, Some(0), none), Decision::Stay("connections open"));
        assert_eq!(decide(0, Duration::from_secs(10), idle, Some(0), none), Decision::Stay("a connection lately"));
        assert_eq!(decide(0, quiet, idle, None, none), Decision::Stay("the engine did not answer"));
        assert_eq!(decide(0, quiet, idle, Some(2), none), Decision::Stay("a computer is running"));
        assert_eq!(decide(0, quiet, idle, Some(0), None), Decision::Stay("its wake entries did not list"));
        assert_eq!(decide(0, quiet, idle, Some(0), Some(Wakes { soon: true, next_ms: None })), Decision::Stay("a wake entry is due"));
    }

    /// Goal: a home's computers are the running ones whose egress is its
    /// own socket, however the start spelled the end.
    #[test]
    fn a_homes_computers_are_those_of_its_egress() {
        let listing = serde_json::json!([
            { "name": "a", "running": true, "egressTo": "unix:/run/nitro-home/t1/egress.sock" },
            { "name": "b", "running": true, "egressTo": "unix:/run/nitro-home/t2/egress.sock" },
            { "name": "c", "running": false, "egressTo": "unix:/run/nitro-home/t1/egress.sock" },
            { "name": "d", "running": true },
        ])
        .to_string();
        assert_eq!(computers(listing.as_bytes(), &["/run/nitro-home/t1/egress.sock".into()]), Ok(1));
        assert_eq!(computers(listing.as_bytes(), &["unix:/run/nitro-home/t2/egress.sock".into()]), Ok(1));
        assert_eq!(computers(listing.as_bytes(), &[]), Ok(0));
        assert!(computers(b"<html>", &[]).is_err());
    }

    /// Goal: a unit's state and start read as systemd 252 writes them,
    /// and anything else reads as asleep with no start.
    #[test]
    fn a_unit_reads_as_systemd_says_it() {
        assert_eq!(unit("ActiveState=active\nActiveEnterTimestamp=@1796839899\n"), Unit { active: true, since_s: Some(1796839899) });
        assert_eq!(unit("ActiveState=inactive\nActiveEnterTimestamp=\n"), Unit { active: false, since_s: None });
        assert_eq!(unit("ActiveState=activating\nActiveEnterTimestamp=@1\n"), Unit { active: false, since_s: Some(1) });
        assert_eq!(unit("ActiveEnterTimestamp=Wed 2026-12-09 18:29:16 UTC\nActiveState=active\n"), Unit { active: true, since_s: None });
        assert_eq!(unit(""), Unit { active: false, since_s: None });
    }

    /// Goal: a home started by another (a deploy's switch) is quiet only
    /// from that start, however long ago its last connection was; one
    /// whose start is unknown is never quiet.
    #[test]
    fn a_start_the_door_did_not_make_gets_the_whole_idle() {
        let now = 1_796_841_000;
        assert_eq!(quiet(Duration::from_secs(5000), now, Some(now - 10)), Duration::from_secs(10));
        assert_eq!(quiet(Duration::from_secs(5), now, Some(now - 1000)), Duration::from_secs(5));
        assert_eq!(quiet(Duration::from_secs(5000), now, None), Duration::ZERO);
        assert_eq!(quiet(Duration::from_secs(5000), now, Some(now + 60)), Duration::ZERO);
    }
}
