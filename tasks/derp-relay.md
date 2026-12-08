# DERP relay as a Supabase Edge Function

Goal: a Tailscale DERP relay served from a Supabase function, so a tailnet can relay through
Supabase instead of Tailscale's own DERP servers. The endpoint is `/derp` over a websocket, which is
exactly what a DERP client dials (`GET /derp`, `Upgrade: websocket`, `Sec-WebSocket-Protocol: derp`).

## Why not `/ts2021`

`/ts2021` is the control-plane protocol: a `POST` with `Upgrade: tailscale-control-protocol` that
hijacks the TCP connection and then speaks Noise IK followed by h2c. Deno (and therefore Supabase
Edge Functions) cannot hijack a TCP connection, and stock `tailscaled` only speaks that transport, so
a `/ts2021` route cannot be served here. Websockets are the one long-lived bidirectional transport
the platform offers, and DERP already has a websocket mode.

## Platform facts that shape the port

| Real `derper`                             | Supabase function                                             |
| ----------------------------------------- | ------------------------------------------------------------- |
| Go `derpserver.Handler` + hijacked TCP    | `Deno.upgradeWebSocket`, frames over binary messages           |
| TLS cert with the server key in a metacert | `FrameServerKey` after the socket opens (one extra RTT)       |
| nacl `box` via Go `x/crypto`              | X25519 + HSalsa20 + XSalsa20-Poly1305 on BigInt, in the file    |
| one process holds every client             | one isolate holds its own clients (no cross-isolate relay)     |
| 60 s keepalive                            | `DERP_KEEPALIVE_MS` (default 30 s)                             |
| mesh between DERP nodes, STUN port        | not implemented (single region node, relay only)               |

## Plan

- [x] `supabase/functions/derp/index.ts` - one file, in order: NaCl `box`, frame codec, relay, endpoint
      (the Supabase CLI bundles only the function directory, so nothing is shared with `src/`)
- [x] `supabase/config.toml` - deploy with `verify_jwt = false` (DERP clients send no auth header)
- [x] `scripts/e2e/serve-supabase.ts` - route `/functions/v1/<name>/...` like Supabase does
- [x] `scripts/e2e/derp-relay.mjs` - two DERP clients over websockets, real nacl boxes
- [x] `package.json` - `test:e2e:derp`
- [x] `README.md` - endpoint, DERP map entry, limits

## Protocol behaviour

- Server sends `FrameServerKey` (magic + 32 byte node key), client answers `FrameClientInfo`
  (`naclbox` of its node key + `ClientInfo` JSON), server answers `FrameServerInfo` (`{"version":2}`).
- `FrameSendPacket` is forwarded to the destination node key's connection in the same isolate as
  `FrameRecvPacket` with the sender's key in front (protocol v2).
- An unknown destination answers `FramePeerGone`/`NotHere`, but only for packets that look like a
  disco wrapper and at most 3 per second, which is what `derpserver` does to avoid amplification.
- `FramePing` is echoed as `FramePong`; `FrameKeepAlive` goes out on a timer.
- `FrameWatchConns`, `FrameForwardPacket` and `FrameClosePeer` need a mesh key, so they close the
  connection instead of being ignored.

## Cross-isolate bus: `DERP_BUS=notify`

- [x] one file, an in-file PostgreSQL wire client (startup + SCRAM-SHA-256, simple query,
      `NotificationResponse`) for `LISTEN`/`NOTIFY` (session mode only, transaction pooling breaks it)
- [x] `q`/`o`/`p` notifications: who-is-there, ownership snapshots, packet itself (no table, no rows)
- [x] ownership refreshed every 10s, stale after 30s, republished on connect/disconnect
- [x] connection opened on the first peer and closed 15s after the last one leaves
- [x] `FrameServerInfo` carries `isolate` so the harness can prove two clients are apart; clients ignore it
- [x] `scripts/e2e/derp-client.mjs` shared client, `scripts/e2e/derp-notify.mjs` for the bus
- [x] `npm run test:e2e:derp:notify`: two local instances + real Postgres, packets cross, ownership expires,
      no table exists and `pg_notification_queue_usage()` stays 0

Limits: 8000 byte notification cap, so a packet above ~5.1 KB cannot be relayed and is dropped
without `FramePeerGone` (DERP allows 64 KiB, WireGuard data is ~1.35 KB, MTU probes are 8-9 KB);
at-most-once delivery; one Postgres connection per active isolate. Good for bootstrap/low throughput,
not for bulk relayed data.

## Verification

- `deno check supabase/functions/derp/index.ts`
- `npm run test:e2e:derp` - real handshake with tweetnacl's boxes (independent crypto
  implementation), packet forwarding between two clients, peer-gone, ping/pong, keepalive
- `npm run test:e2e:supabase` - unchanged, still green
## Review

All checks pass:

```
node scripts/e2e/derp-relay.mjs    # 9/9 checks against `deno run scripts/e2e/serve-supabase.ts`
npm run test:e2e:supabase         # 9/9 checks, unchanged
```

The crypto was checked against tweetnacl before the relay existed: X25519 public keys match
`nacl.scalarMult.base`, `boxSeal` output opens with `nacl.box.open` and vice versa, a tampered tag is
rejected, and payload lengths 0..1000 round-trip. `DERP_PRIVATE_KEY` produces the same public key as
`nacl.scalarMult.base`. The e2e run repeats both box directions for real.

Notes from the build:

- `Deno.upgradeWebSocket` throws when the requested subprotocol was not offered, so `derp` is only
  echoed when the client asked for it (the same trap as the wisp function).
- The greeting must be sent from the socket's `open` event: the Deno server socket is still
  `CONNECTING` when `upgradeWebSocket` returns, and writes before that are dropped.
- `FramePeerGone` is only sent for packets that look like a disco wrapper, and `derpserver` also rate
  limits it to 3/s; a relay that answered every unknown destination would be an amplifier.
- WebSocket messages are not frame boundaries, so incoming bytes go through `FrameReader`; outgoing
  frames are one message each.
- `DERP_KEEPALIVE_MS` exists because the e2e harness cannot wait 60s for a keepalive.
- The first e2e failure was the test's own bug: `'DERP🔑'.length` is 6 (surrogate pair) while the
  magic is 8 bytes, so the magic comparison has to use `Buffer.byteLength`.

## Deployment

Deployed to project `bark` (`kfjishdavxgylxstsmbw`) as function `derp` with the project secret
`DERP_BUS=notify`, so the bus talks to the project's own `SUPABASE_DB_URL` (session-mode pooler).

```
node scripts/e2e/derp-notify.mjs --url https://kfjishdavxgylxstsmbw.supabase.co/functions/v1/derp
  ok the two clients are served by different isolates (1ms)
  ok a packet crosses isolates through pg_notify (2011ms)      # cold isolate: pg_notify connect + snapshot
  ok the other direction crosses too (237ms)
  ok a ping still round-trips on the same isolate (53ms)
  ok an oversize packet is dropped quietly instead of marking the peer gone (658ms)
  ok the destination is dropped once its isolate loses the peer (562ms)

node scripts/e2e/derp-relay.mjs --url https://kfjishdavxgylxstsmbw.supabase.co/functions/v1/derp
  # 8/8, same checks as the local run
```

Revert with `supabase secrets unset DERP_BUS --yes` (relay falls back to per-isolate forwarding) and
`supabase functions delete derp --yes`. Cold isolates pay ~2s on their first cross-isolate packet
because the Postgres connection and the ownership snapshot happen then.

## Real client: tailcat v0.8.0

`https://<ref>.functions.supabase.co/<slug>` serves the function at `/<slug>`, so a function named
`derp` is reachable at exactly the `/derp` path a DERP client dials - no proxy needed:

```
tailcat genkey --key=tcderpsupa --region=kfjishdavxgylxstsmbw.functions.supabase.co
tailcat serve --key=tcderpsupa --verbose          # pipe mode
printf 'hello over supabase derp
' | tailcat tcpGFwW...
  server log: new contact: peer=[...] via=derp     # MEOW + handshake through our relay
  server log: new contact: peer=[...] via=direct   # then direct UDP
  server stdout: hello over supabase derp
tailcat ping tc...
  pong in 100.42ms via DERP(1)
```

Cloudflare answers the plain `Upgrade: DERP` request with `400`, tailcat retries over a websocket
(`feature/derpwebsocket` is linked into every build, `//go:build !js`), and `derp-1 connected`
follows. So the expected production shape is: `--region=<project-ref>.functions.supabase.co`.

## Debug logging

`DERP_DEBUG=1` turns the bus verbose: connection details, ownership snapshots, every forwarded and
delivered packet, and drops for keys another isolate holds. Off by default. The local harness sets it
for both instances and asserts the lines appear (`DERP_DEBUG=1 logs the forwarded and delivered
packets`), which is how the cross-isolate path becomes observable:

```
derp: bus: channel derp, peers 1, debug true
derp: bus: iso-b holds 1 key(s)
derp: bus: forwarded 21B a95cebfc -> 62a1468d
derp: bus: delivered 21B a95cebfc -> 62a1468d from iso-a (true)
```

Stale ownership recovery: a bus packet for a key the receiving isolate does not hold triggers a `q`
(ask-who-holds, rate limited to one per second per isolate) so the real owner republishes at once
instead of the sender waiting for the 10s refresh. Covered by the `a bus packet for an unknown key
makes the isolate ask who holds it` check, which injects three stray notifications through Postgres
and asserts one ask per instance (rate limiting) plus the drop lines.

### Reconnect latency

Supabase recycles isolates, so a peer reconnects through a cold isolate regularly. Two changes make the
resume fast: `bus.start()` runs on the websocket upgrade (so `LISTEN` is live before the handshake
finishes) and a peer announces its ownership only after `start()` resolves (so nobody can forward to an
isolate that is not listening yet). The harness's `a reconnecting peer receives bus packets the moment
it is back` check reconnects a client with the same node key and sends it a bus packet straight after
the handshake: ~80ms, against a Postgres connect that used to happen after the peer registered.

### PostgreSQL client

The bus no longer imports `npm:postgres@4.2.0`: the function carries the wire protocol it needs, so the
Supabase bundler has no npm module to resolve and no `deno.lock` entry to pin. `PgLink` opens one
session-mode socket (`Deno.connect`, or `Deno.connectTls` for every host that is not plain by
`sslmode`), authenticates with SCRAM-SHA-256 (PBKDF2/HMAC via WebCrypto, server signature verified),
cleartext or trust, sends `listen "derp"` and then does `select pg_notify(...)` for every message,
resolving each write on its `ReadyForQuery` so a dead link surfaces as a failed `send` instead of
silence. `NotificationResponse` is dispatched to the bus parser unchanged. MD5 auth is not
implemented (PostgreSQL deprecates it; Supabase roles are scram-sha-256).

Verified against a real PostgreSQL 18: trust and scram-sha-256 URLs both pass
`npm run test:e2e:derp:notify`, a wrong password logs `bus connection failed: ... password
authentication failed` while the relay keeps working on that isolate, and terminating the bus backend
logs `bus connection lost`, re-`LISTEN`s within 5s and packets cross isolates again afterwards.

### TLS against the hosted endpoint (2026-12)

The bus worked against a local PostgreSQL (no TLS) but never relayed a packet across isolates on the
deployed function, while same-isolate relaying and `FrameServerInfo` looked healthy. `derp-notify.mjs
--url <deployed>` failed with `the packet never crossed the bus`, and the `cc` diagnostic
(`supabase/functions/cc`) reduced it to one line:

```
sslrequest tls (what the bus does)   ok   auth=0  listen ok  notify round-trip received
implicit tls                         FAIL postgres closed the connection during startup
```

`Deno.connectTls` on `db.<ref>.supabase.co:5432` completes the TLS handshake and the server then hangs
up before the startup packet is answered - Supabase's endpoint only speaks TLS after the `SSLRequest`
upgrade libpq sends. `PgLink.open` now does that (`upgradeToTls`: 8 byte `SSLRequest`, expect `'S'`,
`Deno.startTls`), and `npm run test:e2e:derp:notify -- --url <deployed>` passes all six checks.

The deployed `cc` started failing with `ConnectionRefused (os error 111)` on
`db.<ref>.supabase.co:5432` while the IPv6/IPv4 controls (`2606:4700:4700::1111:443`, `1.1.1.1:443`) and
`derp`'s own bus connects kept working. The cause was a Supabase **network ban** on the edge egress
address, which `supabase --experimental network-bans get` reports:

```
{"banned_ipv4_addresses":["2406:da18:dcc:9c0a:82f5:c091:7657:d3db"]}
```

That is the same IPv6 `cc` had reported as `local` while it still worked, and every connect from it is
refused at the SYN (RST in ~93ms), which is why the failure looked isolate-local: `derp` only worked
because its isolates egress from a different address. The ban is Supabase's own protection against
repeated authentication failures - an early `cc` variant probed the pooler username
(`postgres.<ref>`) with the direct connection's password and produced
`password authentication failed` on every call. `cc` no longer tries alternate usernames, and
`supabase --experimental network-bans remove --db-unban-ip <addr>` clears the ban; after it, the same
request returns `ok: true` with `pid`, `database`, `version`, `now` and an unchanged pid after the idle
hold.

The reconnect loop in `cc` (`?attempts=&delay=&hold=`) is what made this visible: consecutive sessions, a
`select` on each, and an idle-then-reconnect path proven by `npm run test:e2e:cc` against a stub server
(drop on the second `Query`). A bus link that keeps being refused looks exactly like "relaying stopped
working after a while", so when the relay goes quiet, `cc` and `network-bans` are the first two things to
check.
