//! On the parent, as root: the front door of homes that sleep
//! (docs/nitro-home.md, "A home asleep"; what it decides is `door`'s).
//!
//!   nitro-home-door [--listen 0.0.0.0:443] [--homes /var/lib/nitro-home/homes]
//!                   [--engine /var/lib/sandcastle-engine/engine.sock]
//!                   [--idle-s 900] [--aws aws]
//!
//! Each line it writes is JSON: a home woken (why, and each step's time),
//! put to sleep (its stop's time, its next wake), or what failed. No visit
//! is logged: a connection is counted, never named.
//!
//! Its own code, not HAProxy's (the router before it): a connection to a
//! home asleep has to start the home and wait for it, and the door has to
//! count each home's connections to know when it is idle, neither of which
//! HAProxy's TCP mode does without scripts of its own.

#[cfg(target_os = "linux")]
mod door {
    use sandcastle_egress::sni;
    use sandcastle_nitro_home::door::{self as d, Decision, Home};
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, RwLock};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UnixStream};

    /// Connections held at once, across every home.
    const CONNECTIONS_MAX: usize = 4096;
    /// A client has this long to send its ClientHello.
    const HELLO_WAIT: Duration = Duration::from_secs(5);
    /// A home asleep has this long to wake and take a connection.
    const WAKE_MAX: Duration = Duration::from_secs(120);
    /// A home awake takes a connection within this, or is taken for asleep.
    const CONNECT_QUICK: Duration = Duration::from_millis(300);
    /// A home's stop (its graceful handoff included) within this.
    const STOP_MAX: Duration = Duration::from_secs(150);
    const UPKEEP_EVERY: Duration = Duration::from_secs(30);
    /// The engine's listing and the bucket's, each within this.
    const ASK_MAX: Duration = Duration::from_secs(30);
    const LISTING_BYTES_MAX: usize = 8 << 20;

    pub struct Cfg {
        pub listen: SocketAddr,
        pub homes: PathBuf,
        pub engine: PathBuf,
        pub idle: Duration,
        pub aws: String,
    }

    /// When a home asleep is to be woken.
    #[derive(Clone, Copy, PartialEq)]
    enum Alarm {
        /// Not yet listed (the door just started, or the listing failed).
        Unknown,
        None,
        At(i64),
    }

    struct Live {
        open: AtomicUsize,
        last: Mutex<Instant>,
        /// One wake or stop of this home at a time.
        turn: tokio::sync::Mutex<()>,
        alarm: Mutex<Alarm>,
    }

    pub struct Door {
        cfg: Cfg,
        homes: RwLock<Vec<Home>>,
        live: Mutex<HashMap<String, Arc<Live>>>,
        held: Arc<tokio::sync::Semaphore>,
    }

    fn now_ms() -> i64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
    }

    fn say(v: serde_json::Value) {
        println!("{v}");
    }

    async fn systemctl(args: &[&str]) -> bool {
        tokio::process::Command::new("systemctl").args(args).status().await.is_ok_and(|s| s.success())
    }

    /// The unit's state and start, whoever started it; asleep with no
    /// start when systemctl does not answer.
    async fn unit_now(unit: &str) -> d::Unit {
        match tokio::process::Command::new("systemctl").args(["show", "--timestamp=unix", "-p", "ActiveState", "-p", "ActiveEnterTimestamp", unit]).output().await {
            Ok(o) if o.status.success() => d::unit(&String::from_utf8_lossy(&o.stdout)),
            _ => d::Unit { active: false, since_s: None },
        }
    }

    async fn connect(to: SocketAddr, within: Duration) -> Option<TcpStream> {
        tokio::time::timeout(within, TcpStream::connect(to)).await.ok()?.ok()
    }

    /// Counts a connection open for its home, and its end as the home's
    /// last activity.
    struct Held(Arc<Live>);
    impl Drop for Held {
        fn drop(&mut self) {
            self.0.open.fetch_sub(1, Ordering::SeqCst);
            *self.0.last.lock().expect("never poisoned") = Instant::now();
        }
    }

    impl Door {
        pub fn new(cfg: Cfg) -> Result<Arc<Door>, String> {
            let homes = d::scan(&cfg.homes)?;
            say(serde_json::json!({"door": "homes", "count": homes.len()}));
            Ok(Arc::new(Door { cfg, homes: RwLock::new(homes), live: Mutex::new(HashMap::new()), held: Arc::new(tokio::sync::Semaphore::new(CONNECTIONS_MAX)) }))
        }

        fn live(&self, name: &str) -> Arc<Live> {
            self.live
                .lock()
                .expect("never poisoned")
                .entry(name.to_string())
                .or_insert_with(|| Arc::new(Live { open: AtomicUsize::new(0), last: Mutex::new(Instant::now()), turn: tokio::sync::Mutex::new(()), alarm: Mutex::new(Alarm::Unknown) }))
                .clone()
        }

        /// The homes' confs read again; on a conf that does not read, the
        /// homes before it are kept and the failure said.
        fn rescan(&self) {
            match d::scan(&self.cfg.homes) {
                Ok(h) => *self.homes.write().expect("never poisoned") = h,
                Err(e) => say(serde_json::json!({"door": "homes unread", "error": e})),
            }
        }

        fn route(&self, name: &str) -> Option<Home> {
            d::route(&self.homes.read().expect("never poisoned"), name).cloned()
        }

        pub async fn serve(self: Arc<Self>) -> Result<(), String> {
            let listener = TcpListener::bind(self.cfg.listen).await.map_err(|e| format!("{}: {e}", self.cfg.listen))?;
            let upkeep = self.clone();
            tokio::spawn(async move { upkeep.upkeep().await });
            // a reload (home-door.sh, at a home's switch): the confs read again
            let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).map_err(|e| format!("SIGHUP: {e}"))?;
            let reload = self.clone();
            tokio::spawn(async move {
                while hup.recv().await.is_some() {
                    reload.rescan();
                    say(serde_json::json!({"door": "homes", "count": reload.homes.read().expect("never poisoned").len()}));
                }
            });
            loop {
                let (client, from) = match listener.accept().await {
                    Ok(c) => c,
                    Err(e) => {
                        say(serde_json::json!({"door": "accept", "error": e.to_string()}));
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let Ok(permit) = self.held.clone().try_acquire_owned() else {
                    continue; // over CONNECTIONS_MAX: closed
                };
                let door = self.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    door.connection(client, from).await;
                });
            }
        }

        /// The ClientHello's server name, read without taking it: the home
        /// gets the connection's bytes whole.
        async fn server_name(client: &TcpStream) -> Option<String> {
            let mut buf = vec![0u8; sni::PEEK_BYTES_MAX];
            let mut seen = 0;
            tokio::time::timeout(HELLO_WAIT, async {
                loop {
                    let n = client.peek(&mut buf).await.ok().filter(|&n| n > 0)?;
                    match sni::peek(&buf[..n]) {
                        sni::Peek::Tls(name) => return name,
                        sni::Peek::More if n > seen && n < buf.len() => seen = n,
                        // no new bytes yet: peek answers at once with what is there
                        sni::Peek::More if n < buf.len() => tokio::time::sleep(Duration::from_millis(10)).await,
                        _ => return None,
                    }
                }
            })
            .await
            .ok()
            .flatten()
        }

        async fn connection(self: Arc<Self>, client: TcpStream, from: SocketAddr) {
            let Some(name) = Self::server_name(&client).await else { return };
            // a name no home holds is closed; a new home's names are read
            // at the next upkeep, within UPKEEP_EVERY
            let Some(home) = self.route(&name) else { return };
            let live = self.live(&home.name);
            live.open.fetch_add(1, Ordering::SeqCst);
            let _held = Held(live.clone());
            let t0 = Instant::now();
            let Some((mut home_side, woke)) = self.reach(&home, &live, "connection").await else { return };
            let Ok(to) = client.local_addr() else { return };
            if home_side.write_all(&d::proxy_v2(from, to)).await.is_err() {
                return;
            }
            let (mut cr, mut cw) = client.into_split();
            let (mut hr, mut hw) = home_side.into_split();
            let up = tokio::spawn(async move {
                let _ = tokio::io::copy(&mut cr, &mut hw).await;
                let _ = hw.shutdown().await;
            });
            // the home's first bytes timed: a woken home's first answer
            let mut first = vec![0u8; 16 * 1024];
            if let Ok(n @ 1..) = hr.read(&mut first).await {
                if let Some(w) = woke {
                    say(serde_json::json!({"door": "first byte", "home": home.name, "ms": t0.elapsed().as_millis() as u64, "wake_ms": w.as_millis() as u64}));
                }
                if cw.write_all(&first[..n]).await.is_ok() {
                    let _ = tokio::io::copy(&mut hr, &mut cw).await;
                }
            }
            let _ = cw.shutdown().await;
            let _ = up.await;
        }

        /// A connection to the home, woken first if it does not answer;
        /// with how long the wake took, if there was one.
        async fn reach(&self, home: &Home, live: &Live, why: &str) -> Option<(TcpStream, Option<Duration>)> {
            if let Some(s) = connect(home.guest, CONNECT_QUICK).await {
                return Some((s, None));
            }
            let _turn = live.turn.lock().await;
            if let Some(s) = connect(home.guest, CONNECT_QUICK).await {
                return Some((s, None));
            }
            let t0 = Instant::now();
            let unit = format!("nitro-home@{}", home.name);
            let started = !systemctl(&["is-active", "--quiet", &unit]).await;
            if started && !systemctl(&["start", "--no-block", &unit]).await {
                say(serde_json::json!({"door": "wake failed", "home": home.name, "why": why, "error": "systemctl start"}));
                return None;
            }
            *live.alarm.lock().expect("never poisoned") = Alarm::Unknown;
            while t0.elapsed() < WAKE_MAX {
                if let Some(s) = connect(home.guest, CONNECT_QUICK).await {
                    let ms = t0.elapsed();
                    *live.last.lock().expect("never poisoned") = Instant::now();
                    say(serde_json::json!({"door": "woke", "home": home.name, "why": why, "started": started, "answer_ms": ms.as_millis() as u64}));
                    return Some((s, Some(ms)));
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            say(serde_json::json!({"door": "wake failed", "home": home.name, "why": why, "error": format!("no answer within {} s", WAKE_MAX.as_secs())}));
            None
        }

        /// How many of the home's computers run, by the engine's listing.
        async fn computers(&self, home: &Home) -> Option<usize> {
            if !home.engine {
                return Some(0);
            }
            let ask = async {
                let mut s = UnixStream::connect(&self.cfg.engine).await.ok()?;
                s.write_all(b"GET /v1/containers HTTP/1.0\r\nHost: engine\r\n\r\n").await.ok()?;
                let mut got = Vec::new();
                (&mut s).take(LISTING_BYTES_MAX as u64 + 1).read_to_end(&mut got).await.ok()?;
                let end = got.windows(4).position(|w| w == b"\r\n\r\n")?;
                let ok = got.starts_with(b"HTTP/1.1 200") || got.starts_with(b"HTTP/1.0 200");
                (ok && got.len() <= LISTING_BYTES_MAX).then(|| got.split_off(end + 4))
            };
            let body = tokio::time::timeout(ASK_MAX, ask).await.ok().flatten();
            match body.map(|b| d::computers(&b, &home.egress)) {
                Some(Ok(n)) => Some(n),
                Some(Err(e)) => {
                    say(serde_json::json!({"door": "engine", "home": home.name, "error": e}));
                    None
                }
                None => None,
            }
        }

        /// The home's wake entries' minutes, from its bucket's listing.
        async fn minutes(&self, home: &Home) -> Option<Vec<i64>> {
            let (bucket, prefix) = home.wakes.as_ref()?;
            let mut cmd = tokio::process::Command::new(&self.cfg.aws);
            cmd.args(["s3api", "list-objects-v2", "--bucket", bucket, "--prefix", prefix, "--delimiter", "/", "--query", "CommonPrefixes[].Prefix", "--output", "json"]);
            if let Some(r) = &home.region {
                cmd.args(["--region", r]);
            }
            cmd.stdin(std::process::Stdio::null()).kill_on_drop(true);
            let out = match tokio::time::timeout(ASK_MAX, cmd.output()).await {
                Ok(Ok(o)) if o.status.success() => o.stdout,
                Ok(Ok(o)) => {
                    say(serde_json::json!({"door": "wakes unlisted", "home": home.name, "error": String::from_utf8_lossy(&o.stderr).chars().take(300).collect::<String>()}));
                    return None;
                }
                _ => return None,
            };
            let listed: Option<Vec<String>> = serde_json::from_slice(&out).ok()?;
            Some(d::minutes(prefix, &listed.unwrap_or_default()))
        }

        async fn upkeep(self: Arc<Self>) {
            loop {
                self.rescan();
                let homes = self.homes.read().expect("never poisoned").clone();
                // each home on its own: one home's stop (up to STOP_MAX)
                // holds back no other's
                let mut round = tokio::task::JoinSet::new();
                for home in homes {
                    let door = self.clone();
                    round.spawn(async move {
                        let live = door.live(&home.name);
                        let unit = format!("nitro-home@{}", home.name);
                        let now = unit_now(&unit).await;
                        if now.active {
                            door.maybe_sleep(&home, &live, &unit, now.since_s).await;
                        } else {
                            door.maybe_wake(&home, &live).await;
                        }
                    });
                }
                while round.join_next().await.is_some() {}
                tokio::time::sleep(UPKEEP_EVERY).await;
            }
        }

        async fn maybe_sleep(&self, home: &Home, live: &Live, unit: &str, since_s: Option<i64>) {
            if since_s.is_none() {
                say(serde_json::json!({"door": "kept awake", "home": home.name, "why": "its start did not read"}));
                return;
            }
            let quiet = |since_s| d::quiet(live.last.lock().expect("never poisoned").elapsed(), now_ms() / 1000, since_s);
            let open = live.open.load(Ordering::SeqCst);
            let quiet_now = quiet(since_s);
            if open > 0 || quiet_now < self.cfg.idle {
                return;
            }
            let computers = self.computers(home).await;
            let wakes = self.minutes(home).await.map(|m| d::wakes(&m, now_ms(), self.cfg.idle));
            if let Decision::Stay(why) = d::decide(open, quiet_now, self.cfg.idle, computers, wakes) {
                // a home kept awake by its own work is no news; one kept
                // awake because the door could not tell is
                if computers.is_none() || wakes.is_none() {
                    say(serde_json::json!({"door": "kept awake", "home": home.name, "why": why}));
                }
                return;
            }
            let _turn = live.turn.lock().await;
            // a connection came while it was asked, or another started it
            // again (a switch's restart is a stop and a start in one round)
            let again = unit_now(unit).await;
            if live.open.load(Ordering::SeqCst) > 0 || !again.active || again.since_s != since_s || quiet(again.since_s) < self.cfg.idle {
                return;
            }
            let t0 = Instant::now();
            let stopped = tokio::time::timeout(STOP_MAX, systemctl(&["stop", unit])).await.unwrap_or(false);
            let next = self.minutes(home).await.map(|m| d::wakes(&m, now_ms(), self.cfg.idle).next_ms);
            *live.alarm.lock().expect("never poisoned") = match next {
                Some(Some(at)) => Alarm::At(at),
                Some(None) => Alarm::None,
                None => Alarm::Unknown,
            };
            say(serde_json::json!({"door": "asleep", "home": home.name, "stopped": stopped, "stop_ms": t0.elapsed().as_millis() as u64, "next_wake_ms": next.flatten()}));
        }

        async fn maybe_wake(&self, home: &Home, live: &Live) {
            let alarm = *live.alarm.lock().expect("never poisoned");
            let alarm = match alarm {
                Alarm::Unknown => match self.minutes(home).await {
                    Some(m) => {
                        let a = d::wakes(&m, now_ms(), self.cfg.idle).next_ms.map_or(Alarm::None, Alarm::At);
                        *live.alarm.lock().expect("never poisoned") = a;
                        a
                    }
                    None => return,
                },
                a => a,
            };
            if let Alarm::At(at) = alarm {
                if at <= now_ms() {
                    // its entry's minute: the home woken, its due scan delivers
                    if self.reach(home, live, "alarm").await.is_some() {
                        *live.last.lock().expect("never poisoned") = Instant::now();
                    }
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn run(args: &[String]) -> Result<(), String> {
    let flag = |name: &str| args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone());
    let cfg = door::Cfg {
        listen: flag("--listen").unwrap_or_else(|| "0.0.0.0:443".into()).parse().map_err(|_| "--listen is an address:port")?,
        homes: flag("--homes").unwrap_or_else(|| "/var/lib/nitro-home/homes".into()).into(),
        engine: flag("--engine").unwrap_or_else(|| "/var/lib/sandcastle-engine/engine.sock".into()).into(),
        idle: std::time::Duration::from_secs(flag("--idle-s").unwrap_or_else(|| "900".into()).parse().map_err(|_| "--idle-s is seconds")?),
        aws: flag("--aws").unwrap_or_else(|| "aws".into()),
    };
    if cfg.idle < std::time::Duration::from_secs(60) {
        return Err("--idle-s is at least 60".into());
    }
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|e| e.to_string())?;
    rt.block_on(async { door::Door::new(cfg)?.serve().await })
}

#[cfg(not(target_os = "linux"))]
fn run(_: &[String]) -> Result<(), String> {
    Err("nitro-home-door runs on a Linux parent".into())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(&args) {
        eprintln!("nitro-home-door: {e}");
        std::process::exit(1);
    }
}
