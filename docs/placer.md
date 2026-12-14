# The placer: a platform's computers on several machines

*Written 2026-12-11.*

The words, here and in the code:

- **machine:** what runs computers: one computer, or the Linux VM on one;
- **engine:** runs one machine's computers (`sandcastle-engine`: root,
  on its machine's unix sockets alone);
- **node:** an engine offered over the network, every call to it signed
  (`sandcastle-node`, docs/node.md);
- **placer:** chooses an engine for each computer, and keeps the book of
  where each one runs (`sandcastle-placer`).

A platform that needs more room for computers than one machine has adds
machines, each offering its engine as a node, and the placer makes their
engines one engine to the platform:

```
the platform's machine                           another machine
├── celld ── engine.sock, ports.sock             ├── sandcastle-engine   root, its unix sockets only
│              │                                 └── sandcastle-node     unprivileged, listening on a private network
├── sandcastle-placer   celld's user                         ▲
│     ├── this machine's engine, on its sockets              │
│     └── each other machine's, through its node ── signed HTTP
│     ◄── their intercepts, signed, to egress_listen
└── sandcastle-engine   root
```

The same shape serves:

- a self-hosted box that adds spare Macs for its people's computers: the
  box's machine runs the placer, and each other Mac's Linux VM a node;
- a private (TEE) home's computers on more machines than its own: placed
  the same way, their sealed traffic carried home by a transport (A
  transport, below);
- later, a person's own spare machine, offered as a node to their own
  placer, running only their computers. Not built; nothing here assumes
  a node belongs to the placer's operator.

celld speaks the engine's API to the placer's `engine.sock` and
`ports.sock`, as it would to an engine's: `CELLD_CONTAINER_ENGINE` names
the placer's socket, and nothing else of celld changes. The placer starts
each container on the engine with the most room, and sends every later
call for it to that engine. celld, the cell and fragment's code never
learn which machine a computer runs on.

The placer is unprivileged (celld's user). It reaches this machine's
engine through its sockets, and another machine's only through that
machine's sandcastle-node (docs/node.md), every call signed with that
node's own secret. Each engine stays root and local to its machine; only
the nodes are on the network.

## What a computer keeps, and where

A computer's state is not in any engine. Its saves go to the platform
(fragment's DirectoryBackup, through an intercept), and its disk, where it
has one, is backed by the platform's bucket. So a computer can start on
any machine, from its save, and a machine that goes away loses no
computer's saved state, only what it had not yet saved.

What does stay on one machine:

- **Snapshots** are the engine's that took them. A start from one goes to
  that engine; if it is gone, the start fails, and the platform starts the
  computer from its image and save instead.
- **Data disks** (a start's `data`) are this machine's engine's alone, as
  `/v1/data` is: a start with one is placed here.
- **Images loaded by hand** (`/v1/images/load`) are this machine's. A
  start of an image that only this machine holds is placed here.

## Placement

A start (`POST /v1/containers/{name}/start`) tries the engines that
answer, in this order (`book::choose`):

1. those with room for the instance (the engine's health:
   `memory_mib_max - memory_mib`) before those without;
2. the engine it ran on last;
3. an engine that holds its image already;
4. the most room;
5. this machine's own;
6. the configuration's order.

An engine without room is still tried, last: its health may be one probe
old, and the engine itself refuses a start past its budget (429), when
the placer tries the next. A start that no engine takes is refused for
room (429). An image pinned by its digest (`name@sha256:…`) is pulled
onto an engine that lacks it before the start there. A tag, or an image
loaded by hand, is never pulled elsewhere: the same name may be other
bytes on another machine.

A container that runs is its engine's: a start of one that runs goes to
that engine, which refuses it (409). A container placed on another
machine that doesn't answer is refused (503) until that machine answers
or counts as gone. A start that goes unanswered (502) stays placed
there, and is tried nowhere else: the next start asks that engine alone,
which either holds the copy it made (409, the placed one) or starts it.

## The book

Where each container runs is the placer's book (`state_dir/state.json`,
written whole after each change). It is the one place that fact lives, and
the only authority on it:

- each container's engine, and the handler its start named for its
  intercepts. A start is written to the book **before** the engine is
  asked, and a start whose booking can't be written is refused (503),
  never sent; its placement ends if the engine refuses it, and stands while
  the engine doesn't answer, until it says whether it took the start. So
  no start, answered or not, and no restart of the placer, leaves a copy
  the book doesn't know of, or two;
- whether each run has **ended**: at each probe, a run the book placed on
  that engine before the engine was asked, and that the engine no longer
  runs, is marked ended (a computer asleep, its stop's exit). The probe
  holds each such name's lock from before it asks until it marks, and
  leaves a name a call holds (a start under way) to the next probe, so
  no start lands between the list and the mark. Nothing runs it there
  again but a start, which places it anew, so no copy of it runs
  anywhere: its engine stays the one it ran on last, but a start or a
  look at it no longer waits for that engine to answer;
- the engines whose running containers the book has taken in: on each
  engine's first answer, a running container the book places nowhere
  (one from before the placer) is placed there. A placer installed in
  front of an engine with computers running takes them as they are;
- the engine that holds each snapshot.

Any other copy an engine runs is a **stray**: one the book places on
another engine, or (once that engine is taken in) nowhere. Strays come
from a destroy while the machine didn't answer, and from a machine that
went away and came back (a start it took as it went among them). A stray
is never listed, located or inspected, its intercepts and ports are
refused, and it is destroyed at that engine's next probe (each name under
its lock, so a start or destroy of the same name never crosses it).

## Machines that go away

The placer probes each engine's health every 5 s (a quarter of
`gone_after`, when that is less):

- **Unreachable:** a probe went unanswered. Its running containers are
  still its own: a start of one is refused (503), and a held `wait` on
  one is asked again when its connection is cut (the connection to a
  node is kept alive with TCP keepalives, so a machine's restart is seen
  within about 25 s). One that had ended there is no one's: it reads as
  not running, and its start goes to a machine that answers, at once.
  A machine the placer has not heard from since it started (unknown) is
  the same.
- **Gone:** another machine unanswered for `gone_after` (120 s by
  default). Every placement there ends, and each held `wait` ends as a
  crash (`signal: 9`, "went away"). The platform then starts the
  computer again, elsewhere, from its save, as after any crash.
- **Up again:** its strays destroyed (its computers from before it went
  away among them), then a candidate again.

This machine's engine is never gone: the placer runs beside it.

`gone_after` trades a person's wait for a blip's cost. A computer running
on a machine that went away waits up to `gone_after` before it starts
elsewhere (one asleep there doesn't wait: it ended); a shorter one makes
a network's blip restart computers that were fine. A machine cut off from the placer keeps its VMs running after
their placements end, until it answers and they are destroyed as strays.
Their intercepts (their saves among them) are refused from the moment
their placements end, so the copy started elsewhere is the only one
whose saves count.

## The API

celld's calls, on `engine.sock`; a container's go to its engine as they
came, but:

| Call | What the placer does |
|---|---|
| `GET /v1/health` | the sum of the engines that answer, and `placer.engines`: each one's `id`, `reach` (`up`, `unreachable`, `gone`, `unknown`), memory, VMs, and the containers placed there. Refused while this machine's engine doesn't answer, as that engine's would be |
| `GET /v1/containers` | every answering engine's, but its strays |
| `POST …/start` | Placement, above. Of a run ended on a machine that doesn't answer: placed anew where engines answer |
| `GET …/{name}` and the container's other calls | to its engine; of a run ended on a machine that doesn't answer: not found (404), as that engine would answer |
| `GET …/wait` | on another machine: held through a cut connection (or a node whose engine doesn't answer), and ended when the book no longer places that run there: a crash once its machine is gone. It never follows a later run of the same name. An engine that no longer knows it (it restarted) ends it as a crash |
| `POST …/destroy` | on another machine that doesn't answer: its placement ends (the copy there is a stray), answered as destroyed |
| `POST …/exec` | on another machine: over its node's WebSocket, bridged to the engine's framed stream. The platform's side shut ends stdin there, and the output still comes, as on this machine |
| `GET /v1/snapshots` | every answering engine's |
| `POST /v1/images/pull` | this machine's engine; a pinned image is then pulled onto every other machine that answers, in the background |
| `GET /v1/images`, `POST /v1/images/load`, `DELETE /v1/data/{disk}` | this machine's engine |

Every pinned image this machine's engine holds is pulled onto each other
machine as it comes up, and every 10 minutes, so a start there seldom
waits for one.

## Ports

`ports.sock` speaks the engine's protocol (`sandcastle_engine::ports`).
For a container on this machine, the engine's socket is handed on as it
came. For one on another machine, the socket handed over is a TCP
connection to its node, upgraded to the guest port's bytes
(`sandcastle-tcp`, docs/node.md, The API): to celld it is the guest's TCP
connection, `nic`, as the engine's own would be.

## Intercepts

A container on this machine names celld's handler, as it always did. One
on another machine names its node's (the node sets it at start). The node
hands each intercepted request to its platform, signed: here, the placer
on `egress_listen`. The placer believes one only from the node of the
engine the book places that container on, its signature checked with that
node's secret (each node's secret is its own; the placer refuses a
configuration where two share one). It then hands it to the handler the
container's start named, as the engine would have: its path, and its
guest's `Host` (`x-sandcastle-guest-host`), given back, the node's own
headers removed. A body under 1 MiB is signed whole; a larger one streams,
signed `UNSIGNED-PAYLOAD` (docs/node.md, Intercepts).

## Configuration

`/etc/sandcastle-placer/placer.json`:

```json
{
  "listen": "/run/sandcastle-placer",
  "state_dir": "/var/lib/sandcastle-placer",
  "egress_listen": "100.64.0.1:7301",
  "gone_after_s": 120,
  "engines": [
    { "id": "machine-1", "socket": "/var/lib/sandcastle/engine.sock" },
    { "id": "machine-2", "node": "http://100.64.0.2:7300", "secret_file": "/etc/sandcastle-placer/machine-2.secret" }
  ]
}
```

- `listen`: the directory of the placer's `engine.sock` and `ports.sock`
  (mode 0600, the placer's user's), which celld's
  `CELLD_CONTAINER_ENGINE=krun:<listen>/engine.sock` names.
- `state_dir`: the book.
- `egress_listen`: where the nodes hand intercepts over: this machine's
  address on the network the machines share (a tailnet, say). Each
  node's `platform` is `http://<this>`.
- `gone_after_s`: 10 to 3600.
- `engines`: 1 to 16, ids of `a-z`, `0-9` and `-`; exactly one is this
  machine's (`socket`), each other a node's origin on the private
  network (`node`, plain `http://`: the network encrypts it, a tailnet
  does, and every call is signed) and the secret it shares with that
  node (`secret_file`).

Taking a machine out of `engines` forgets the containers placed there:
the platform finds them gone and starts them again.

The placer reads its configuration only when it starts. It runs as
celld's user, under systemd (`/etc/systemd/system/sandcastle-placer.service`),
`User=` and `Group=` that user's:

```ini
[Unit]
Description=sandcastle placer
After=network-online.target sandcastle-engine.service
Wants=network-online.target sandcastle-engine.service

[Service]
User=<celld's user>
Group=<celld's group>
ExecStart=/opt/sandcastle/bin/sandcastle-placer serve --config /etc/sandcastle-placer/placer.json
RuntimeDirectory=sandcastle-placer
StateDirectory=sandcastle-placer
Restart=always
RestartSec=1

[Install]
WantedBy=multi-user.target
```

celld holds a `wait` on each container it runs. A restart of the placer
cuts them; celld then asks whether each container still runs and, when
it does, waits again, so its computers run on, for up to 10 minutes of
the placer not answering (celld's `selfhost` line since
finitecomputer/celld#58). A start under way is cut too, and celld
reads it as failed while its VM boots on, so the computer's next start
is refused (409): restart the placer when no computer is starting. An
older celld reads a cut wait as the container's end, so restart the
placer with that one stopped. celld's
own restart takes the containers back as they are, as it does an
engine's.

## Another machine

On the new machine, its engine (on a Mac, as docs/mac.md, steps 1 to 6;
its `memory_mib_max` is what this machine gives computers). Then its
node, listening, not dialing: `/etc/sandcastle-node/node.json`:

```json
{
  "listen": "0.0.0.0:7300",
  "engine": "/var/lib/sandcastle/engine.sock",
  "ports": "/var/lib/sandcastle/ports.sock",
  "egress": "/run/sandcastle-node/egress.sock",
  "secret_file": "/etc/sandcastle-node/node.secret",
  "platform": "http://100.64.0.1:7301",
  "labels": { "node": "machine-2" }
}
```

The secret is 32 random bytes (`openssl rand -hex 32`), the same file on
both ends: the node's `secret_file`, and the placer's for that engine.
The node's port is reachable from the placer's machine alone: on a Mac
its VM's port is forwarded from the Mac's tailnet address, and the
tailnet's policy lets only the placer's machine reach it. The new
machine's engine needs the platform's `front_door` and `trusted_images`
too, so its computers reach the platform's apps by name and pull what
its release pins.

## A transport

A node sends what is the platform's to one address, its `platform` (the
placer's `egress_listen`), and its computers' internet leaves from its
own machine, through its engine's egress. A private home's computers on
another machine need both carried back to the home, sealed, so that
their traffic leaves where the home's does. That is a transport beneath
those two addresses (a relay over the home's attested session), not a
second placement: the placer, its book and its signed calls stay as
they are. Not built.

## Evidence (2026-12-11)

`cargo test -p sandcastle-placer` (`crates/placer/tests/placer.rs`): a
placer in front of two fake engines (a lower-rung test double: no VMs),
one on its sockets, one through an in-process node over a TCP relay the
test cuts. In 15 s: placement by room (a pinned image pulled first; an
image loaded here kept here; 429 when no machine has room); exec both
ways, a guest port, an intercept and a snapshot on the other machine;
the relay cut: a held wait holds, then ends as a crash once the machine
is gone (7.5 to 12.5 s after the cut, with `gone_after_s: 10`), its
computers' placements ended, the stale copy's intercept refused; a
computer woken again starts here; the relay mended: the stale copies
destroyed there as strays before it is up; a placer started again over
the same book. A second test holds a start's connection to the other
machine: the book places it there before any answer; the answer lost,
the start fails and is tried nowhere else, and the copy it made there
after all is the placed one (a start again: 409). A placer restarted
over a book that places a computer on a machine that doesn't answer
refuses to start it elsewhere (503); once that machine answers its
strays are destroyed, what the book places there is kept, and a start
placed there that never arrived is sent there alone (the copy that
landed first is kept, and its next probe keeps it). A third (2026-12-14)
puts three computers on the other machine, two of them asleep (their
waits told their own exits), and cuts the wire: one asleep reads as not
running and starts here at once, the awake one is refused (503); a
placer started again with that machine still unknown starts the other
asleep one here and still refuses the awake one; mended, the ended
copies there stay ended (not strays) and the awake one is kept. Before
the cut, the awake one's start is held on the wire while its run ends
there: probes leave it alone, and the run the start makes is the
book's; again, with that start's answer lost to the cut, its run there
is still the book's, so the cut refuses it. The second test also finds
a start refused (503), and sent nowhere, while the book can't be
written.

## Not done

- **Moving a running computer.** A computer moves only by stopping and
  starting again; there is no live migration.
- **Spreading by CPU.** Placement counts memory alone, as the engine
  admits by memory alone.
- **More than one placer.** The book is one placer's; a second placer
  over the same engines would destroy the first's computers as strays.
- **Machines of other architectures.** A pinned image is pulled by its
  digest: an index's digest serves each machine its own architecture,
  and a machine with none for it fails the pull and is passed over. One
  pinned to a single architecture's manifest runs only there.
- **A machine's own failure domain.** A computer that crashes on a
  machine starts again by the same order, often on the same machine.
