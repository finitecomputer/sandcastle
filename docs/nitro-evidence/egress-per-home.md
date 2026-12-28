# Each computer's egress to its own home (2026-11-22)

One real run on a parent of lane A's: temporary home halves (homes A, B
and C, each with its own parent-half egress socket), the parent's engine,
the suite's test image. The engine's own `session_egress` is home A's
socket, and its `session_egress_allow` takes the homes' socket directory.
Homes A and B name their own sockets (`--egress-to unix:…`); home C names
none. "Internet" is `wget http://checkip.amazonaws.com` inside the
computer, through its egress sessions to its home.

The run was on #40's code, which also placed computers on a second parent
(#37, not on this line: one placer is the one way to place a computer).
These are its one-parent rows. Session N1 runs this case again on this
line.

| Step | Result |
|---|---|
| home C's computer (no `egressTo`): its egress to the engine's one socket, home A's | running in 618 ms; its internet: **`wget: bad address`** (its lookups' sessions reached a home that never claimed it) |
| a1 and b1 (3 GiB each), each home naming its own socket | running in 742 and 730 ms |
| each one's internet | **the parent's public address**: each computer's egress reached its own home |

Before this, home C's case was every home's but one: a node had one egress
socket for all its computers.
