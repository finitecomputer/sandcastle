# A Fragment home on Nitro

> **This branch merges nowhere until the owner decides.** It builds on the
> Nitro spike ([nitro-spike.md](nitro-spike.md)) and is phase 1 of "the
> real thing": a Fragment deployment people use from a browser, with the
> platform and each agent's computer inside confidential Nitro sandboxes.

## In plain words

A **home** is one organisation's Fragment, inside one confidential Nitro
sandbox of its own. It runs celld with fragment's real cell, its sign-in,
its files and its secrets. The parent EC2 instance boots it and carries its
bytes, but cannot read its memory. Its computers (lane A's work) are
sibling sandboxes on the same parent.

A person reaches the home from a browser over public HTTPS. The parent
forwards port 443 to the home untouched. The home ends TLS itself, with
certificates it gets itself from Let's Encrypt (TLS-ALPN-01), so the parent
carries ciphertext.

People sign in with their own passkeys, checked by the home's identity
door, so nobody else can sign in as them, the home's operators included.
A first passkey comes only with a one-time invite. A later one needs the
account's own passkey, or one of its recovery codes.

The home's secrets come to it sealed: KMS releases their key only to the
home's own image, measured by its PCR0. Its local disk is encrypted with a
key KMS releases the same way. Its durable state is in an S3 bucket, and
only the home holds the bucket's credentials.

## What runs in the home

| Piece | What it is | Where its state is |
|---|---|---|
| celld | The node (the fork's `selfhost` line), running the cell's release build, on loopback behind Caddy | The fleet bucket (S3); its work files on the encrypted disk |
| The cell | fragment master's release build. The home deploys it to the bucket at boot whenever its release changed | The bucket |
| The identity door | fragment's `crates/identity-door` in its passkey mode, at `<platform>/__door`, playing WorkOS's endpoints to the cell | The encrypted disk (accounts, public keys, hashes) |
| macrofiche | The fragments' git, the code-store contract, at `<platform>/__git` (the CLI and computers reach it there) | The encrypted disk |
| OpenBao | celld's secrets backend, in memory (`-dev`), seeded at each boot from the sealed bundle and the secrets the home makes; its root token is revoked once the cell's is minted | Memory |
| Caddy | The front door: TLS ended here, its certificates got by TLS-ALPN-01 (the platform's at the start, a fragment's on its first visit, once `nitro-home-guest ask` says the cell holds that name) | The encrypted disk |

## A boot

The parent's launcher (`nitro-home up`, a systemd service) boots the
sandbox with:

- sandcastle's guest as init (lane A's node line, `nitro/home-no-door`),
  with a static `mke2fs` beside it in the initrd;
- the home's root under dm-verity, with its root hash, the home's KMS key
  id and two more words on the measured command line:
  `sandcastle.agent=none` (the guest takes no exec and no session; its
  host may only ping it and signal its entrypoint) and
  `sandcastle.start=image` (the guest runs `/etc/sandcastle/start.json`
  from the measured root, and ignores the entrypoint and environment the
  start message names);
- a fresh, bare scratch disk for the overlay, which the guest seals under
  a key of its own and formats inside;
- the home's data disk, which the guest leaves raw for the workload.

The image carries its own start (`start.json`: `entry.sh` and its
settings), its sealed bundle, and its computers' pins. So what the home
runs, with what, is a function of its PCR0, and a key released only to
that PCR0 is released only to it.

The workload (`host/entry.sh`) then:

1. sets the clock from the NSM;
2. prints an attestation document, whose PCR0 the key policy names;
3. opens the sealed bundle: its key comes from KMS over TLS the guest ends
   (`nitro-key wake`), and its files go to a tmpfs;
4. opens the data disk with dm-crypt, under a key from KMS. A disk whose
   first block is blank is new: `nitro-key new` makes its key, the home
   makes its filesystem, and then writes the key's wrapped form to the
   first block (so a disk whose making stopped before its header was
   written is still blank, and made anew). Later boots use `nitro-key
   wake`. A disk with a header that opens to no filesystem (a header
   copied from another disk, blocks damaged or changed, or a header
   written only in part) is refused, and nothing on it is erased: the
   home stays down until its first block is blanked, which gives up what
   the disk held. A blank first block still reads as a new disk;
5. makes its own secrets ("Secrets", below), seeds OpenBao with them and
   the bundle's, then starts macrofiche, the door and the certificate
   check;
6. deploys the release to the bucket when it changed, then starts celld;
7. starts Caddy last, once what it lets in is ready behind it.

Any service that exits takes the home down, and the systemd service
starts it again. A stop is graceful: the launcher signals `entry.sh`
(SIGTERM, the one thing besides a ping the guest takes from its host);
celld goes first, asked to keep its computers running for the next start,
so its last writes reach the bucket; then the rest, and the disk is closed
last.

Nothing runs a command in the home, its operator included: its logs are
its only voice. Invites come only through its door (`passkeys.inviter`:
a hosted platform's signed ask; fragment#1449), and a new computer image's
pin is a new home image.

## Secrets

`nitro-home-seal` makes the bundle (`src/sealed.rs`) on the operator's
machine. It seals every file of a directory with AES-256-GCM under a fresh
key K, and K goes to KMS's `Encrypt` under the home's key. The parent hands
the home the bundle as it came.

The key's policy:

- The project's administrators may manage the key and `Encrypt`, never
  `Decrypt` or `GenerateDataKey`.
- The parent's role may `Decrypt` and `GenerateDataKey` only for a
  recipient document whose PCR0 is the home image's. KMS then answers only
  inside an envelope to the document's key. `nitro-key` takes that answer
  only from KMS's own TLS, which ends in the guest.

The bundle holds only what is given from outside:

- the model keys, one for each key the home's models call with (each the
  cell's store secret by the name its deploy config gives it);
- the fleet bucket's credentials, for an IAM user whose policy names that
  bucket alone, so the parent's role cannot reach it;
- the bucket counter's place and credentials (`bucket-counter.json`), for
  another IAM user, which reaches `homes/<name>/` in the counter bucket
  alone.

Every secret of the home's own is made in the home, never on the
operator's machine (`src/made.rs`, `nitro-home-guest made`):

- **Lasting:** the cell's host secret (what the cell seals its stored
  values with) and the fleet bucket's seal key (celld's
  `CELLD_BUCKET_SEAL`, with the counter's place). Each is HKDF-SHA256,
  under a label of its own, of the home's key: a data key KMS makes at the
  home's first boot (`nitro-key new`), released only to its image. Its
  wrapped form is kept beside the bucket's counter
  (`homes/<name>/home-key`, outside the fleet prefix the bucket's
  migration copies, written only where none is), and the key itself on
  the encrypted disk, so a wake asks nothing more. A new disk takes it
  from beside the counter (`nitro-key wake`). With none there, a key is
  made only while the home holds no data, in the fleet prefix or beside
  the counter: one made again would open nothing the first sealed, so a
  home whose key is gone is refused, and nothing is made.
- **New each boot,** since nothing they sign outlives a restart: the
  door's own secret (its sign-in flows and states, ten minutes at most),
  the cell's secret at the door (its `WORKOS_KEY`; the door's config gets
  its SHA-256 at boot), and the code store's key (the cell's tokens for
  macrofiche, fifteen minutes at most; macrofiche reads the public half
  from its file). A restart in the middle of a sign-in asks the person to
  start it again.

A bundle that holds a secret the home makes (a release rendered before
the home made its own) is refused.

`cargo xtask home render` (fragment, `nitro/m1-home-render`, a draft until
a home runs the self-hosted box) writes what the image carries and what
the bundle seals, apart. Its release holds the cell's config and those of
the admin and cleaner Workers it binds; the entrypoint deploys those two
first, each under its own name (`celld deploy --named`), then the cell. The image carries the
bundle too, sealed (`/opt/fragment-home/sealed.json`): the guest runs the
image's own start and takes no environment from the parent. Nothing in
the image is secret in the clear.

## The release rule

A new image has a new PCR0, and the key releases nothing to it until the
policy names that PCR0. `host/pin-pcr0.sh` does that on the operator's
machine: it verifies the image's own attestation document down to AWS's
pinned root (`nitro-verify`), and puts the document's PCR0 into the
policy, beside the running image's (`--keep`), for a rollback.

## Deploys

One command on the operator's machine, `host/home-deploy.sh`, takes a
running home to a new image: a new release (`cargo xtask home render`'s),
new programs, or a computer image's pin (`--pin <pcr0>`). It:

1. seals the bundle again only when what it seals changed;
2. ships the trees, the release, the bundle, the conf and the pins, and
   has the parent build what changed (`home-build.sh`);
3. stages the image in a slot of its own beside the running home
   (`home-stage.sh`: `/var/lib/nitro-home/slots/<time>`; the unit runs
   whichever slot `current` names);
4. measures it beside the running home (`nitro-home measure`: its own CID,
   no NIC, 1 vCPU, 1 GiB, throwaway disks; it prints its attestation and
   dies at KMS), verifies the document on the operator's machine, records
   the slot's PCR0 there (`attest/slots.tsv`), and pins it, keeping the
   running slot's from that record;
5. switches the home onto it (`home-switch.sh`): a graceful restart (its
   computers kept), healthy when this start serves with its door holding
   as many accounts as the start before; otherwise back onto the slot it
   ran, by itself.

`home-deploy.sh --rollback` moves the home back onto the slot before (its
PCR0 is the policy's second).

Measured on the owner's home (2026-11-22): a deploy 121 to 127 s end to
end; the pause, from the restart to serving, 10.2 to 11.8 s; a rollback
10.9 to 11.3 s; the door's accounts and the operator's counts (people,
fragments) unchanged across each. The measuring boot reads PCR0 in 0.9 s,
the same PCR0 as the image's own boot.

## Upgrades

One command on the operator's machine upgrades a parent and every home on
it, and brings a new parent up before its first home:

    host/home-upgrade.sh --parent <dir>

1. **The engine** (`parent-engine.sh`, on the parent): sandcastle at the
   commit the homes' bridge is built from (`home-build.sh`'s `BRIDGE_SHA`),
   so the engine, its guest and the bridge speak one session; its guest
   kernel and nft; installed in `/opt/sandcastle` with its config and its
   two units (sandcastle's docs/nitro.md, "Restarts"). It restarts only
   when something changed, and the running computers are adopted, never
   stopped.
2. **The computer image**: built for arm64 on the parent's Docker from the
   fragment tree and ref `homes.json` names (`computers`), loaded into the
   engine under the name celld gives it, measured there, its NSM document
   verified on the operator's machine. A PCR0 is the image with the
   engine's guest, kernel and firmware, so the verified ones are kept in
   `<dir>/measured.json` by the hash of the engine's installed files, and
   none is taken on the engine's word. `<dir>/computers.json` then names
   the image and the PCR0s every home pins: this one and the two before,
   each verified under the engine installed now, so a computer of the
   image before still starts. Each is measured again after an engine
   change, or when the engine claims another PCR0 for it (an image loaded
   again gets a new verity salt). It is dropped once the engine answers
   that it doesn't hold it. Any other answer, or none, stops the upgrade
   before a home is touched. So does a pin with no image key (a
   `computers.json` from before keys were kept), unless it is this
   image's PCR0: its operator gives it a key or takes it out.
3. **Each home** of the parent, one at a time: its confs and release
   written again (`home-confs.sh`: rendered again when the render's conf,
   the deploy config its models come from or their keys, or the fragment
   tree changed), then its deploy
   (`home-deploy.sh --home`, "Deploys" above). A deploy never touches the
   home's data: its encrypted disk and its bucket stay, the restart is
   graceful, and a start that is not healthy goes back onto the image
   before by itself.

Steps 1 and 2 keep what is unchanged. Step 3 deploys each home again even
when nothing changed: its image is built again to the same PCR0 (the
build is reproducible) and switched to, a graceful restart whose pause
was 6 to 8 s on preview's parent, its data and certificate kept. So an
upgrade with nothing new takes about a minute a home. Step 3 takes the
operator's AWS session: each deploy pins the
home's KMS key to its new image's PCR0 (`pin-pcr0.sh`), and the command
asks for the session before it starts when the parent has homes. A home is added with `home-create.sh --parent <dir>` after the
parent's first upgrade.

**Preview's host.** Preview's private homes run on one always-on parent:
an `m8g.2xlarge` (8 vCPUs, 32 GiB, a 22 GiB sandbox pool) in the Finite
AWS account's `us-east-2`, tagged `Name=nitro-homes-test`, behind
`*.homes.finite.house`. Its operator directory is
`~/.cache/nitro-real/homes-preview` on the operator's machine (`homes.json`,
`computers.json`; never in a repo), and preview's config lists each home's
door (fragment's `private_homes`). To upgrade it: update the fragment tree
`homes.json` names (`fragment_tree`, `door`, `computers.fragment`), run
`cargo xtask build` there, then `home-upgrade.sh --parent
~/.cache/nitro-real/homes-preview`. Its sizes: each home 2 vCPUs (shared)
and 3 GiB; the engine's computers at most 15,872 MiB of the pool, two
computers of the cell's size (2 vCPUs, 6 GiB) awake at once.

## Logs and numbers

The parent sees the home's console: sandcastle's guest sends it every line
of the home's stdout and stderr. So the console carries the home's own
`home: …` lines alone, its steps and counts, never anyone's words
(`host/console.sh`). Every other line, each program's own, goes to a file
inside the home: a tmpfs until the data disk opens, then `log/` on that
encrypted disk. Each service starts with the console's descriptor closed.
celld's log, its cells' `console.log` lines among it, never reaches the
parent; nor do a failed deploy's or migration's words (the console says
which step failed, and its log is on the disk).

- **at each boot:** its steps and their times, how many accounts its door
  holds, the bucket's migration (objects, bytes), and its time to serve
  (and if the console's own file can't open, one fixed line,
  `home: failed: its console`);
- **at its stop:** `stopped` once the data disk is closed, nothing of the
  home's holding it, or that it was left open;
- **a line a minute** (`home: stats {…}`): resident cells, the isolates'
  census (cells, heap and external bytes, requests), the deployment's
  version and generation, memory, load, the data disk's use, celld's RSS,
  the computer starts the bridge refused (an image this home doesn't pin,
  or a computer that didn't attest), and celld's WARN and ERROR lines
  since the last minute, counted (a line still being written counts in
  the next minute's, whole):
  - celld's own lines by their event's name, when it is one of celld's own
    (`celld-events` in the image, which `home-build.sh` takes from celld's
    source at its pin), and any other as `other`;
  - a cell's `console.warn` and `console.error` lines as `app.warn` and
    `app.error`, by their level alone. celld logs those with `WARN ` or
    `ERROR ` before their words, so a `console.log` whose words begin so
    counts too.

  A line's text is never what is counted, so a message that carries a
  path or a person's words names nothing on the console.
  `host/console-test.sh` checks each of these, and that `entry.sh` says
  nothing but through `console.sh`. `host/boot-test.sh` boots `entry.sh`
  whole in a container, every program it starts a stand-in whose lines
  carry a canary, and reads its console as the parent does: each line is a
  `home: ` line, none has the canary, the stop closes the data disk with
  nothing holding it, and the canary is on the home's disk.

`host/home-status.sh` (on a parent, as root) answers JSON for each home
unit on it (state, restarts, slot, time to serve, door accounts, last
stats, the last hour's boots and failures, and its stats lines' warnings
and errors and refused computer starts, summed), the computers' engine (its health: VMs and memory), the Nitro
pool (CPUs, memory and PCIe slots free) and the host. `host/nitro-status.sh`
asks every parent listed on the operator's machine and prints a line per
home and per parent (`--json` for the whole).

## Many homes on one parent

A parent holds several homes, each a person's or an org's, each its own
confidential sandbox, disk, key and bucket prefix. One command on the
operator's machine makes one:

    host/home-create.sh --parent <dir>

It draws the home's name at random (`h` and 11 base32 letters): a home's
name is in DNS and in its certificate, so in Certificate Transparency's
public log, and none may say whose home it is. A run that stopped is
finished with `host/home-create.sh <name> --parent <dir>`, which takes no
name a run did not begin. It prints `{"home": "https://<name>.<suffix>", "door": "…/__door"}`: the
door is what a hosted platform's "Add a private agent" asks (fragment's
`private_home.door`). `<dir>/homes.json`, the operator's, names what the
parent's homes share (its ssh host, the suffix, the region, the parent's
instance role, the fleet and counter buckets, the fragment tree that
renders, the deploy config whose private models its homes run (fragment's
xtask/src/home.rs, `models_from`) and the file of each key those models
call with (`model_keys`), the inviter's npub, a home's size, and the CID
and subnet bases). Each home's own files are in `~/.cache/nitro-real/homes/<name>`
on the operator's machine. The command makes, each only when missing (a
run that stopped is run again to finish):

1. **its place:** the first number n no home on that parent holds, and
   from it a CID, a tap (`nitroh<n>`) and a /24;
2. **its key** (KMS, tagged): admins seal with it and never open; the
   parent's role opens it only for the home's own image, which the first
   deploy pins (until then, no image);
3. **its buckets' credentials:** an IAM user that reaches the prefix
   `<name>/` of the fleet bucket and nothing else (its list limited to that
   prefix too), and the bucket's counter (celld#30) at
   `homes/<name>/bucket` in the counter bucket, behind an IAM user of its
   own that reaches `homes/<name>/` alone. The bucket's seal key is the
   home's own ("Secrets");
4. **its confs and release:** `cargo xtask home render` with
   `proxy_from` (below), and a launcher conf with no port forwarded;
5. **its DNS** (`home-dns.py`, a token that edits the zone's DNS alone):
   its name and `*.<its name>` pointing at the parent (a name with any
   record of its own is no longer answered by the zone's wildcard); their
   CAA is the suffix's, which names the issuer's account alone
   (docs/nitro-issuer.md);
6. **its first deploy:** `home-deploy.sh --home <name>`, as any deploy:
   sealed, built, staged, measured, pinned, switched onto;
7. **its certificate:** one for its name and its fragments' wildcard, for
   a key the home made at its first start and keeps: the issuer's round
   (`issuer-sweep.sh`) answers the request the home left in its prefix,
   and the home serves it within seconds (docs/nitro-issuer.md). Until
   2026-11-22 each home had a CAA record naming its own Caddy's account
   and a certificate per name; Let's Encrypt's 50 new certificates a week
   for the domain could not cover that.

On the parent, a named home's slots, disks and conf are under
`/var/lib/nitro-home/homes/<name>`, its sockets under `/run/nitro-home/<name>`,
and its unit is `nitro-home@<name>` (`home-name.sh`; stage, switch and deploy
take `--home <name>`). Staging refuses a CID, tap or address another home
there holds. The parent's one home from before names keeps its layout and
unit. Deploys to one parent go one at a time (a lock on the operator's
machine); the parent's build is shared, and a step whose pin and outputs
are unchanged is kept, so a new parent given another's `out/` builds only
the sandcastle tree.

**The front door.** Several homes cannot each have the parent's 443
forwarded. `nitro-home-door` (`home-door.sh` installs it; it replaced the
HAProxy router of 2026-11-22) reads each connection's ClientHello for its
server name, without taking it, and passes the connection untouched to the
home that holds the name (its `HOME_PLATFORM` exactly, or any name under
its `HOME_SUFFIX`), first sending the PROXY protocol's header (v2) with the
client's address. TLS still ends in the home, and Let's Encrypt's
TLS-ALPN-01 passes through the same way. The home's Caddy reads that
header from the parent's address alone (`proxy_from`), so the client's
address reaches celld as before. A name no home holds, or no name, is
closed. The door reads the homes' running confs every 30 s and at each
switch (a reload). It also wakes and sleeps them: "A home asleep", below. A
parent whose one home takes 443 forwarded runs no door.

**Slots.** The Nitro driver's sandbox slot budget is set in sysfs and a
reboot puts it back to 4, so `parent-ready.sh` installs `nitro-slots.service`,
which raises it at every boot before the engine and the homes start.

Proved on 2026-11-22, on a second parent (an m8g.2xlarge, its own
instance role; test homes of 1 overcommitted vCPU and 1.5 GiB each,
`HOME_ENGINE=none`):

| | |
|---|---|
| ten homes, one command each | 203–270 s a home: about 50 s to deploy, 70 s waiting out the CAA record's TTL, then a restart for the certificate |
| a home's boot | its sandbox up in about 0.6 s, celld serving in about 4.2 s, the front door serving with a valid certificate in 7.4–12.4 s |
| an idle home | about 300–350 MiB of its 1.4 GiB used, celld about 110 MiB |
| ten at once | 5.9 GiB of the 22.5 GiB pool left, 10 of 20 slots used, the 7 sandbox CPUs shared and the parent's load 0.2 |
| from the operator's machine | each home answered 200 through its own certificate |
| one home restarted | it was down 8.0 s; the other nine answered every probe (two a second, none failed, no gap over the probe's) |
| the parent rebooted | its homes and the router came back by themselves |

## A home asleep

A home that nothing needs is stopped, and started again when something
does (the private-agents design, milestone 1: "sleep = reboot at worst").
The parent's front door decides, from what it sees itself:

- **It wakes a home** at a connection to one of its names that the home
  does not take within 0.3 s: `systemctl start nitro-home@<name>`, the
  connection held until the home's 443 answers (at most 120 s). The home's
  Caddy starts last, so a home that answers is serving. It wakes a home
  too at its next wake entry's minute (below).
- **It puts a home to sleep** (`systemctl stop`: the launcher's graceful
  stop, celld's preserve handoff) when all of these hold: no connection
  open, quiet for its idle time (`--idle-s`, 15 min by default: from the
  later of its last connection and its unit's start, so a start the door
  did not make, a deploy's switch, an operator's, the parent's boot, gets
  the whole idle), none of its computers running by the engine's listing
  (a computer is the home's when its start's `egressTo` is one of the
  home's `to_guest` sockets: a home asleep would cut its egress), and no
  wake entry due within the idle time. Anything it cannot tell (the engine
  or the bucket not answering, a unit whose start does not read) keeps the
  home awake.
- **Its next wake** is its first wake entry's minute after now. celld
  keeps those entries in the home's sealed bucket under
  `sealed/wake/entries/<minute>/`, their names plain (celld's
  `docs/services/sealed-bucket.md`: names, sizes and write times stay
  visible), so the parent lists them itself with its own role, for a home
  asleep or crashed alike. An entry more than 2 min past is taken as
  delivered (celld's 1970 inventory seed among them) and neither keeps a
  home awake nor wakes it; a home put to sleep is not woken again within a
  minute.
- **What it says:** a JSON line for each wake (`why`: connection or alarm;
  `answer_ms`, from the unit's start to the home's 443 answering; then the
  first byte of the connection that woke it), each sleep (`stop_ms`, the
  next wake), and anything that failed. No visit is logged. The home's own
  steps are its unit's lines (`home +<ms>: …`: the clock, the attestation,
  the secrets, the disk, the door, OpenBao, the bucket, celld, Caddy).

The homes' units are not enabled at boot: the door starts each when
needed, so a parent's reboot leaves every home asleep until then. The
parent's role needs `s3:ListBucket` on each home's bucket, under its
prefix's `sealed/wake/entries/`.

Measured on 2026-12-09 on the test parent (m8g.2xlarge), a home of
1 vCPU and 4 GiB with no engine, woken by a request once the door had put
it to sleep, 5 wakes: the home answered in 5.4 s (5.0–5.5), the request's
first byte came at 6.0 s at the door. Its steps (medians): the sandbox up
0.76 s, the secrets 0.22 s and the disk 0.18 s (a KMS call each),
OpenBao 1.0 s, celld 2.7 s, Caddy 0.3 s. Before a wake skipped the
bucket's seal check once the disk had seen it (10 wakes), the home
answered in 6.1 s (5.6–11.4): that check cost 1.1 s, once 5.8 s. A stop
takes about 1 s. The first wake after the parent's reboot took 8.6 s, its
page cache cold.

## A home's size and speed (S9)

Measured on 2026-11-22 on the test parent: a home of 2 vCPUs and 4 GiB
with about 1,000 todo fragments, pages, lists and adds from the parent
(each connection TLS to the home's own name, the fragment's name as its
Host, so no fragment's name asked Let's Encrypt for a certificate), every
request answered 200:

| | page p50 | p90 | p99 | add p50 / p99 | the home |
|---|---|---|---|---|---|
| a fragment's first visit after a restart (300 of them) | 219 ms | 324 ms | 7.0 s | | 1,002 cells resident |
| 100 active, 30 users (about 14 requests a second) | 226 ms | 2.8 s | 7.1 s | 298 ms / 6.3 s | load 1.5 of 2, celld 2.1 GiB |
| 300 active, 90 users (about 36 a second) | 391 ms | 5.2 s | 9.1 s | 339 ms / 8.4 s | load 2.0 (full), 746 MiB free |

What sets those numbers:

- **One write on every request.** The cell counts every request a
  fragment is handed in a SQL row (`count_request`, the owner's meter).
  In a home, every write waits for its upload to the sealed bucket before
  the answer, so even a 404 waits 85–150 ms. A cell without that count
  (a scratch build on one test home, never shipped) served the same pages
  at p50 2.5 ms, a stylesheet at 6.2 ms and a 404 at 1.8 ms: about fifty
  times faster. The platform's own page, which touches no cell, answers
  in 1.3–2 ms.
- **Memory.** About 1.2–1.65 MiB of celld, and up to 2 MiB of the
  home, per resident fragment cell, and more under load (celld grew from
  1.4 to 2.6 GiB at 300 active). celld's idle eviction
  (`HOME_IDLE_EVICT_S`, celld's `CELLD_IDLE_EVICT_S`) freed no cell here,
  so every fragment touched stays resident: a 1.5 GiB home ran out of
  memory at about 870 resident fragments, a 4 GiB one holds 1,000.
- **Requests to S3 cost more than the compute.** An idle home with no
  fragments writes about 0.5 sealed-journal objects a second, the owner's
  about 1.1, with a counter write beside each: some $13–29 a month in
  requests alone.
- **Certificates.** Let's Encrypt issues at most 50 new certificates a
  week for one registered domain, and each fragment's name gets its own:
  a home of a thousand fragments under one domain cannot give each one a
  certificate. Since 2026-11-22 each test home has one wildcard, which the
  operator's issuer gets by DNS-01 (docs/nitro-issuer.md); 50 new homes a
  week is the limit that remains.

So, within the budgets (an m8g.2xlarge is about $0.36 an hour, some $11.6
a GiB-month of its sandbox pool): an org's home of 2 vCPUs and 4 GiB is
about $47 a month of compute, plus its requests to S3, far inside $500,
but it is fast only once a request no longer waits on a write. A person's
1.5 GiB home is about $17 of compute, and its requests to S3 alone take it
past $20.

**Two ways a home could not start again,** found here, lane A's to fix:

- a commit's record lost from the sealed journal when its caller was
  dropped under memory pressure (fixed, celld#31; `home-deploy.sh` now
  refuses to restart a home whose journal has a hole after its newest
  snapshot, `home-journal-check.py`);
- `nodes/home.json` in the sealed bucket left at a version its index does
  not hold, after out-of-memory kills, and once after a graceful stop
  that reached celld's 5 s shutdown bound with about 1,000 resident cells:
  every start then refuses ("the bucket serves a version … this store did
  not write last"). Open.

**Why two stages of the same inputs measure differently:** the render
stamps its time (`FRAGMENT_DEPLOYED_AT`) and its own output path into the
release, and `mke2fs -d` copies every file's ctime, which no tool can set,
into the image. A deploy measures and pins each slot, so this is no hole;
a home's PCR0 cannot be rebuilt by someone else until both are fixed.

## Network

The home's NIC is a tap with plain NAT on the parent (`src/net.rs`):

- Every private, shared, link-local and loopback range is refused,
  including the parent's metadata service, its VPC and its own addresses.
- Inbound, only the conf's ports (443) are forwarded, untouched, from the
  parent's own addresses.

The home is our own measured code, so it takes no egress proxy. Its
traffic is KMS, S3, the model API and Let's Encrypt, all over TLS the home
ends, plus DNS.

### Certificates and CAA

This section is the owner's home's (`"certificate": "acme"`, and every home
whose conf says nothing). The homes under the homes' suffix are
`wildcard`: one certificate each, from the operator's issuer
(docs/nitro-issuer.md).

Caddy in the home holds one ACME account, at Let's Encrypt's production
directory. Its key and the certificates live in Caddy's storage on the
encrypted disk (`/var/lib/fragment-home/caddy`), so the parent never sees
the key. The DNS then names that account as the only one that may be
issued certificates for the home's names (RFC 8659, and RFC 8657 for
`accounturi`), on the platform's name alone:

```
nitro.<zone>  CAA 0 issue     "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/<n>"
nitro.<zone>  CAA 0 issuewild ";"
```

A fragment's name (`<app>.nitro.<zone>`) holds no CAA of its own, so a CA
climbs to the platform's name and finds these. Every other CA refuses
(each must check CAA), Let's Encrypt refuses every other account, and no
CA may issue a wildcard, which the home never takes.

Proved on 2026-11-21, with the records in place:

- a fragment deployed from the CLI under a new name got its certificate on
  its first visit, in 4.2 s (Let's Encrypt, issued for that name alone);
- another account (a new one, on Let's Encrypt's staging directory, by
  DNS-01) asking for a name under the platform's was refused:
  `urn:ietf:params:acme:error:caa`, "CAA record for nitro.<zone> prevents
  issuance".

The home's account URI is the `location` in
`/var/lib/fragment-home/caddy/acme/acme-v02.api.letsencrypt.org-directory/users/default/default.json`
(the account key beside it never leaves the home).

**If the home ever gets a new ACME account** (its disk remade, the home
moved, the key rotated), change the `issue` record **before** that home
needs a certificate:

1. Start the new home. Caddy registers its new account at its first order,
   which the CAA record refuses: nothing is issued yet.
2. Read the new account's URI from that `default.json`.
3. Replace the `accounturi` in the `issue` record (a DNS change, so the
   owner's), keeping the TTL at 300 s.
4. After the TTL, restart the home or wait for Caddy's retry. It then gets
   its certificates.

Caddy renews a certificate when a third of its life is left (about 30 of
90 days), always with the same account, so renewal needs no change to the
record. Losing the key by accident means losing the disk, and so the
certificates with it: the front door then has none until step 3 is done.
For a planned move, let both accounts be named for a while: two `issue`
records, one for each `accounturi`, then the old one removed.

## Computers

Lane A's engine (sandcastle's Nitro backend) runs on the parent.
`sandcastle-bridge` carries its sockets over vsock (ports 5000 and 5001 on
the host's CID, and the computers' egress sessions into the home on 5003),
and celld reaches the engine as it reaches the krun engine
(`CELLD_CONTAINER_ENGINE=krun:/run/sandcastle/engine.sock`). With no engine
(`HOME_ENGINE=none`), fragments and apps work, and a computer is refused,
typed.

Each computer is reached over its attested session alone (lane A's PR 6),
and its egress runs through the home (PR 8: port 5003, the home's CA). Its
intercepts (the calls celld answers for it, signed as its agent, with the
owner's tokens) reach celld's handler inside the home over that same
session. No port lets the parent reach that handler: the bridge refuses
`--intercepts` beside `--sessions`, since the handler trusts its caller to
say which computer is calling. The
home's bridge claims a computer at its start against the PCR0s pinned in
the home's image (`/opt/fragment-home/pins`): a start of any other image
is refused, and counts as a failed start.

**Several homes' computers on one parent.** A parent whose homes run
computers says so in its `homes.json` (`HOME_ENGINE=bridge` in `env`), and
`home-confs.sh` gives each home the rest:

- the launcher runs the bridge's parent half for the home's life
  (`parent_bridge`: `sandcastle-bridge parent --vsock
  /run/nitro-home/<name>/vsock/v.sock --engine
  /var/lib/sandcastle-engine/engine.sock`), so its celld reaches the
  parent's one engine;
- the engine sends the home's computers' egress to the home's own socket,
  `/run/nitro-home/<name>/egress.sock` (the home's bridge names it at each
  start: `HOME_EGRESS_TO`, `--egress-to`), which the launcher relays into
  the home's vsock 5003; the engine takes only ends under
  `/run/nitro-home/` (`nitro.session_egress_allow`). The front door counts
  a home's running computers by that socket, so a home stays awake while
  one runs;
- the render's `computers` (the image a new computer starts from, by the
  name celld gives it) and the pins come from the parent's
  `computers.json`, which `home-upgrade.sh` writes.

## Phase 1's acceptance

| # | What | Result |
|---|---|---|
| 1 | From a browser: sign in, make an agent, chat, a real reply | **Pass.** A passkey sign-in; the agent made from the shell; its greeting and replies from GLM-5.3 Flash through the platform's model route |
| 2 | The agent's computer is a confidential sandbox from our image; its terminal works | **Pass.** Lane A's engine starts it from our Hermes image's measured root (arm64, Hermes v0.23.2). In the chat, the agent's terminal answers `aarch64`, `/dev/nsm` present, 2 CPUs, 5,924 MiB. Its screen (the desktop, through the engine's ports over the bridge) shows |
| 3 | The agent sleeps and wakes with its data; the home restarts and everything is still there | **Pass.** A file the agent wrote survived a computer restart (save, new VM, restore) and a restart of the home (new VM, restore). The home restart lost the last minute of the computer's changes (below) |
| 4 | A fragment app deploys from the CLI and loads | **Pass** (below) |
| 5 | Numbers | Below |
| 6 | What the parent can still see or do | Below |

## Results (2026-11-21, one run each)

The home's own rows ran on one `m8g.xlarge` parent, and the computers' on
the same parent resized to `m8g.2xlarge` (pool 22 GiB). The home is a
2-vCPU, 4 GiB confidential sandbox (`cpu_overcommit` off); a computer is
2 vCPU, 6 GiB, the cell's own size. The browser was headless Chrome on the
operator's machine, reaching the home over the public internet, with a CDP
virtual authenticator (CTAP2, user verification).

| What | Result |
|---|---|
| Launch to the guest's ready | 0.72 s |
| Secrets opened (two KMS round trips through `nitro-key`) | 0.95 to 1.1 s after launch |
| The encrypted disk mounted | 1.2 to 1.7 s |
| OpenBao seeded | 2.3 to 3.4 s |
| celld serving: a warm restart, release unchanged | 3.2 s |
| celld serving: the release changed (deployed first) | 5.7 to 6.4 s; the deploy itself 1.4 to 2.0 s |
| **Launch to the front door answering with a valid certificate:** a warm restart | **3.4 s** |
| Launch to the front door answering: a first boot, its certificate got by TLS-ALPN-01 | 10.8 s |
| `systemctl restart`, to the platform answering again, seen from the operator's machine | 12.9 s (the graceful stop is 5 s of it) |
| The parent rebooted, to the home serving again by itself | about 31 s |
| A passkey enrolled from an invite, then a sign-in to the platform with it | both pass; the account and its passkey kept across door and home restarts |
| `fragment login` approved at `/cli` by that session; `fragment init <app> --template todo` | logged in; deployed in 6.0 s |
| The app's first visit, its certificate got on demand | 4.6 s; a made-up subdomain gets no certificate |
| A todo item written, the home restarted, the item read back | **there**, the CLI's key still valid, the person still signed in |
| A recovery code on a new device; the same code again | a new passkey; then refused |
| A second device added, proved by the first; the first lost; sign-out and sign-in | signed in by the second device alone |
| An invite for an email that has an account | refused |
| KMS refused an image the policy did not name | refused, then released once its own PCR0 was pinned |
| A canary written in the home, searched for in the disk files on the parent | data disk **0**; tmpfs 0; the control written to the plain scratch layer: 4,096 |
| **An agent's first start** (the cell's `start` event, fresh path) | ready at 141 ms in the cell's clock, Hermes heard at 2.6 s, its first turn begun at 3.8 s; lane A's engine reports the VM itself ready 1.3 s after its launch. The greeting then took "8 s, 3 steps" |
| **The first reply, cold:** from the agent's start to its greeting | about 12 s (3.8 s to its first turn, then 8 s of work) |
| **A warm reply:** from sending to the reply on the page | **4.1 s** ("worked for 2 to 3 s") |
| **A wake:** the computer asleep, a message sent, to the reply on the page | **8.1 s**. The cell's `start` event: VM up 1.0 s, data restored from its save (2.7 MB) at 1.3 s, Hermes heard at 1.75 s, its turn begun at 2.9 s |
| Settings → Restart computer (save, new VM, restore) | Awake again in 5.1 s; the file kept |
| The home restarted with the computer awake | the platform answering in 11.0 s; the next message woke a new VM ("up 0 min") with the file, 7.1 s from send to reply |
| The same, since its stop keeps the computers (celld's `containers=keep`, lane A's) | the platform answering in 10.7 s; a file written 6 s before the restart read back by the **same VM** (its boot time unchanged, "up 7 min"), 18 s from send to reply, the cell's wake and its adoption of the computer included |

## What the parent can still see or do

Each item is with the design PR that closes it
([nitro-spike.md](nitro-spike.md), "Design").

| # | What | Closed by |
|---|---|---|
| 1 | ~~It can run any command in the home, and picks its entrypoint and environment~~ | **Closed** 2026-11-21 on the shared parent (lane A's #27 guest): `sandcastle.agent=none` on the measured line, so the parent's exec is refused ("this guest takes that only over its attested session, or not at all"); `sandcastle.start=image`, so the home runs its measured root's `start.json`, its sealed bundle and pins in that root too. The parent keeps a ping, a signal to the entrypoint (its stop), and kill |
| 2 | **Whoever ships a new home image can ship one that skips the passkey check**, or anything else: the project's administrators can name any PCR0 in the key's policy (`kms:Put*`), and AWS can too | PR 10, a release rule we cannot change alone |
| 3 | **It can roll back or swap the home's data disk** (an older copy, or another home's under the same key). It cannot read it: AES-XTS under a key from KMS. The encryption is not authenticated, so it can also corrupt blocks | PR 9 (rollback), with dm-integrity |
| 4 | **The fleet bucket is unsealed.** The parent's role has no access, and the home's traffic to S3 is TLS the home ends. But whoever holds AWS administration, or the home's IAM key, reads every object, and can roll the bucket back | The sealed fleet bucket (phase 2) |
| 5 | ~~It could get a certificate for the home's names~~ (TLS-ALPN-01 validates whoever answers on the address the DNS names, and the parent holds that address) | **Closed** 2026-11-21: CAA records name the home's own ACME account (`accounturi`, RFC 8657), whose key never leaves the home, and forbid wildcards. Another account was refused ("Certificates and CAA"). A `wildcard` home (docs/nitro-issuer.md): the suffix's CAA names the operator's issuer alone, so the parent still cannot; the issuer can, as the zone's holder always could |
| 6 | It sees traffic metadata: clients' addresses, the names they ask for (SNI, so the fragments' names), sizes and timing, and the names the home resolves | Inherent to the parent carrying the bytes; DNS over TLS would hide the last |
| 7 | It sees the home's log lines: the boot's steps, celld's warnings, the attestation document. The door's, macrofiche's and celld's full logs stay on the encrypted disk | Keep the parent's view to the boot's steps |
| 8 | ~~It sees an invite link made over its own exec~~ | **Closed** with item 1: no exec. Invites come through the door alone (a hosted platform's signed ask, over TLS the home ends), and their links go from the home to that platform to the person's browser |
| 9 | It can stop, kill, refuse, delay or throttle the home: availability, never content | Inherent |
| 10 | ~~The home's scratch disk is plain on the parent~~ | **Closed** 2026-11-21 with #27: the home's guest seals its scratch disk under a key of its own and formats it inside; the parent hands it a bare file and holds ciphertext |

**The computers' side** (lane A's engine; nitro-spike.md's leaks):

| # | What | Closed by |
|---|---|---|
| 11 | ~~The engine's egress proxy on the parent reads every intercepted request in plaintext~~ (the computers' calls to the platform, the model route, their saves) | **Closed** 2026-11-21 on the shared parent (lane A's PR 8, sandcastle#28): each computer's egress runs through its session into the home, ended there under the home's CA. A canary the agent's terminal sent 3 times reached the home's celld 3 times, and the parent's engine and the bridge's parent half 0 times (of 8,457 and 10,775 traced syscalls); the parent can no longer reach a computer's ports |
| 12 | ~~The engine can run any command in a computer~~ (exec over vsock) | **Closed** 2026-11-21 on the shared parent: each computer is reached over its attested session alone (lane A's PR 6, sandcastle#26), claimed by the home's bridge against the PCR0s the home pins; the parent's own exec is refused ("this guest takes that only over its attested session"). The parent still picks which image it starts, and a start the home has not pinned is refused |
| 13 | The computer's `/data` lives in its saves in the bucket, unsealed (its scratch disk is sealed since lane A's PR 7, sandcastle#25, on the shared engine) | FPAC's sealed disk in place of the saves (PR 5) |
| 14 | ~~A home restart reaps its computers without a final save~~ | **Closed** 2026-11-21: the home's stop asks celld to keep its computers running (`POST /shutdown?handoff=preserve&containers=keep`, lane A's celld change), and the next start adopts them. A turn in flight at the stop still loses its model call: its retries fail until its cell is adopted, which waits for the cell to be touched |

Outside the parent:

- the operator's machine saw the secrets it sealed, which are only those
  given from outside (the model keys and the two IAM users' keys); every
  secret of the home's own is made in the home ("Secrets");
- OpenRouter sees the agents' prompts (the model route);
- an email in an invite is the invite's word, not verified;
- whoever can change the zone's DNS (its DNS host's account, or a token
  for the zone) can change the CAA records and get certificates for the
  home's names by DNS-01;
- **the hosted platform that adds private agents (preview, so Finite) can
  start new accounts at the home, and never get into an existing one.**
  Its admin asks the home's door, signed with the one key the door trusts
  (`passkeys.inviter`), for an invite for its signed-in operator's own
  email. The door makes one only for an email with no account there, and
  answers "sign in" for any other; every later passkey on an account needs
  one of its own (fragment#1449, and the platform's side on master). So
  whoever holds that key, or runs that platform, can start an account in
  any email's name that has none yet, and make its first passkey from the
  invite before its person does.

## Not verified

- A deploy of a new computer image with its pin measured by the engine
  (lane A's S3 `POST /v1/images/<key>/measure`): `--pin` takes a PCR0
  by hand until then.
- The home's image is not built reproducibly: each staging measures to a
  new PCR0 (its files' times), so a PCR0 cannot be predicted before the
  build, nor published ahead of it.

- The computer's idle sleep (the seat's) was not waited for: the wakes
  above follow a computer restart, a home restart and a reap.
- A second computer; a computer's own disk past its saves (FPAC's sealed
  disk is not in this path).
- Adding a second passkey through its page's one button. Chrome attaches
  every virtual authenticator to the ceremony, and one holding an excluded
  credential refuses the whole `create()`. So the step ran end to end
  through the door's own endpoints instead, as the page calls them: proved
  by the first device's passkey, the first device removed, the new passkey
  made on a second device. Signing out and in with the second device alone
  then worked.
- One run each; no load, no density, no x86 parent.
- The home's ACME account is Let's Encrypt's production. Its rate limits
  were not hit (50 a week for a registered domain): six certificates were
  issued for the zone's names today, the five the home holds and the
  unused DNS-01 wildcard from before the CAA records.
- A renewal under the CAA records (none is due for about 60 days), and
  any CA other than Let's Encrypt refusing.
