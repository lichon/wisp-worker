# wisp-worker

A [Wisp](https://github.com/MercuryWorkshop/wisp-protocol) server that runs on Cloudflare Workers.
It is a port of the server in [MercuryWorkshop/wisp-js](https://github.com/MercuryWorkshop/wisp-js),
with Node's `net` module replaced by the Workers [`connect()`](https://developers.cloudflare.com/workers/runtime-apis/tcp-sockets/)
API from `cloudflare:sockets`. The same server is also available as a Supabase Edge Function in
`supabase/functions/wisp/`, with `Deno.connect` in place of `connect()`.

Every websocket connection multiplexes any number of TCP streams, each addressed by a client
assigned stream ID, with the buffer/`CONTINUE` flow control from the protocol spec. UDP streams are
served for DNS only, relayed through DNS over HTTPS. TCP streams to Cloudflare-hosted sites on port
`443` are dialed through a NAT64 gateway, because `connect()` refuses Cloudflare's own IPv4s.

## Quick start

```bash
npm install
npm run dev                # http://localhost:8787
npm run test:e2e           # real worker + real TCP echo server, via the wisp-js client
npm run test:e2e:supabase  # same checks against the edge function, via `deno run`
npm run test:e2e:derp      # DERP relay checks against the edge function
npm run test:e2e:derp:notify  # cross-isolate relay through pg_notify (needs a local Postgres)
npm run test:e2e:derpmap   # the worker's /derpmap.json route
npm run test:e2e:cc       # the cc diagnostic: postgres select + reconnect, stub server
npm run deploy             # publish to Cloudflare (custom domain: wisp.ttysvc.cc)
supabase functions deploy wisp   # publish the wisp Edge Function
supabase functions deploy derp   # publish the DERP relay Edge Function
```

The deployed endpoint is `wss://wisp.ttysvc.cc/` (configured as a custom domain route in
`wrangler.jsonc`, so the `workers.dev` URL is disabled).

Point any wisp client at the endpoint, for example:

```js
import { client } from '@mercuryworkshop/wisp-js/client';

const connection = new client.ClientConnection('ws://localhost:8787/');
connection.onopen = () => {
	const stream = connection.create_stream('example.com', 80);
	stream.onmessage = (data) => console.log(new TextDecoder().decode(data));
	stream.send(new TextEncoder().encode('GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n'));
};
```

## Supabase Edge Function

The function lives in `supabase/functions/wisp/` and is served at
`wss://<project-ref>.supabase.co/functions/v1/wisp/` (wisp clients require the trailing slash).
`supabase/config.toml` deploys it with
`verify_jwt = false`, because wisp clients cannot send an `Authorization` header on the websocket
upgrade. The endpoint is public once deployed - add your own check in `fetch()` before upgrading if
it must not be. A plain HTTP request returns the same short text response as the worker.

Differences from the Worker deployment:

- `Deno.upgradeWebSocket` only opens the socket after the upgrade response is written, so the
  handshake is started from the socket's `open` event.
- The websocket idle timeout is disabled (`idleTimeout: 0`); connections are still bounded by the
  platform wall-clock limit, so clients have to reconnect like with any edge-deployed wisp server.
- Nothing upstream filters destinations, so the function refuses private, loopback and link-local
  IP literals itself (`0x48`). Set `WISP_ALLOW_PRIVATE=1` to allow them, which local development
  and `npm run test:e2e:supabase` do. Names that resolve to a private address are not caught.
- Ports `25`, `465` and `587` are refused (`0x48`); Deno Deploy blocks those anyway.
- UDP is only served for DNS, relayed to DNS over HTTPS exactly like the worker (`DNS_DOH_URL`
  selects the resolver, port `53` only, other UDP ports are refused).
- `EdgeRuntime.waitUntil()` keeps the isolate alive while the socket is open, and the function is a
  declarative `export default { fetch }` so the edge runtime can register it.

## DERP relay (Supabase Edge Function)

`supabase/functions/derp/` is a Tailscale [DERP](https://tailscale.com/kb/1232/derp-servers) relay
served at `wss://<project-ref>.supabase.co/functions/v1/derp`. A DERP client reaches it with a plain
websocket GET offering the `derp` subprotocol, then speaks the
[DERP frame protocol](https://pkg.go.dev/tailscale.com/derp): `FrameServerKey`, the client's sealed
`FrameClientInfo`, `FrameServerInfo`, then `FrameSendPacket`/`FrameRecvPacket` forwarding keyed by
node public key, plus `FramePing`/`FramePong` and `FrameKeepAlive` from the server.

There is no `/ts2021` endpoint here. That path is the control-plane protocol - a `POST` with
`Upgrade: tailscale-control-protocol` that hijacks the TCP connection, runs a Noise IK handshake and
then speaks h2c - and Deno cannot hijack a TCP connection, so no Supabase function can serve it
whatever the route. `/derp` over a websocket is the one long-lived transport the platform gives a
function, and Tailscale already speaks it.

What the relay does and does not do:

- Frames, node keys, `FramePeerGone` for unknown destinations (disco packets only, at most 3/s, like
  `derpserver`), keepalives. No STUN, no mesh between relays (`FrameWatchConns`,
  `FrameForwardPacket` and `FrameClosePeer` close the connection), no client verification, no rate
  limiting of forwarded bytes.
- The peer table lives in one isolate, so by default two clients can only reach each other when they
  land on the same isolate. `DERP_BUS=notify` (see below) bridges isolates through `pg_notify`; a
  Cloudflare Worker with a Durable Object is still the better home for a production relay.
- The nacl boxes of the handshake are implemented in the function itself (X25519, HSalsa20,
  XSalsa20, Poly1305) because Deno has no XSalsa20-Poly1305. Only two boxes per connection use it.
- The server key is generated per isolate, or read from `DERP_PRIVATE_KEY` (64 hex characters). The
  DERP map entry carries no key: clients learn it from `FrameServerKey` on each connection, so a key
  that changes between isolates only costs the greeting round trip.
- `DERP_KEEPALIVE_MS` (default `30000`) sets the keepalive interval; the e2e harness turns it down.
  `EdgeRuntime.waitUntil()` keeps the isolate alive and the websocket idle timeout is disabled, but
  the platform wall-clock limit still ends long-lived sockets, so clients reconnect.

### Relaying across isolates with `pg_notify`

`DERP_BUS=notify` makes an isolate publish what it holds and forward packets it cannot deliver
locally through `pg_notify` on the `derp` channel. Nothing is stored: the packet itself rides inside
the notification, so there is no table, no row and no replay (a notification is at most once and only
reaches isolates that are already listening).

```
q|<isolate>|                     who is there? every other isolate answers with `o`
o|<isolate>|<ms>|<hex,hex,...>   the node keys an isolate holds
p|<isolate>|<src>|<dst>|<base64> one relayed packet
```

- `DERP_BUS_URL` (or `SUPABASE_DB_URL`, which Supabase injects) must be a **session-mode** Postgres
  connection: `LISTEN` does not survive transaction pooling. The function carries its own minimal
  wire-protocol client (SCRAM-SHA-256 or cleartext auth, `sslmode`, `LISTEN`/`pg_notify`), so it has
  no npm dependency to bundle.
- TLS is negotiated the way libpq does it: `SSLRequest` on the plaintext socket, then the connection
  is upgraded with `Deno.startTls`. Implicit TLS (`Deno.connectTls`) is *not* accepted by Supabase's
  database endpoint - it completes the handshake and then hangs up during startup, so every bus link
  failed until this was noticed. `supabase/functions/cc` exists to check exactly this.
- A dropped database connection is re-established every 5s while the isolate still holds peers, and
  the link re-`LISTEN`s before it announces again, so a reconnect does not lose notifications.
- Ownership snapshots are broadcast on every connect/disconnect and refreshed every 10s; an entry
  goes stale after 30s, and a fresh isolate asks for a snapshot (`q`) as soon as it connects. Until
  an announcement arrives, a packet for an unknown key is answered with `FramePeerGone`, which is
  what a DERP client expects and retries.
- `pg_notify` payloads are capped at 8000 bytes, and the message carries two 64 character keys, so
  the largest packet the bus can relay is ~5.1 KB. DERP itself allows 64 KiB and WireGuard data on
  this path is at most the TUN MTU (1280 by default, ~1.35 KB once the 68 byte WireGuard header is
  added). Peer path-MTU probes (`disco` pings of 8-9 KB, only when PMTUD is enabled) do not fit and
  are dropped; they are dropped quietly rather than answered with `FramePeerGone`, because the peer
  is there, the notification cap just cannot carry it.
- Each isolate holds one Postgres connection while it has peers, and closes it 15s after the last
  one leaves. Supabase's connection limit, not the relay, is what bounds the number of isolates.
- `FrameServerInfo` carries an extra `isolate` field so `scripts/e2e/derp-notify.mjs` can prove two
  clients are on different isolates; DERP clients ignore unknown JSON fields.
- Cross-isolate relaying costs a database round trip per packet, so this is for bootstrapping and
  low-throughput tails, not bulk data.
- `LISTEN` is opened as soon as a websocket upgrade arrives, before the DERP handshake, and a peer
  only announces itself once the subscription is live. An isolate that was just recycled therefore
  receives the packets the other side is already retransmitting instead of missing them for the
  length of a Postgres connect (measured: a reconnected peer gets the next bus packet in ~80ms).
- A bus packet for a key this isolate does not hold means its ownership snapshot is stale, so the
  isolate asks every other isolate to republish (`q`, at most once a second). The sender learns the
  new owner and retries instead of the packet being lost until the 10s refresh.
- `DERP_DEBUG=1` (`supabase secrets set DERP_DEBUG=1`) logs every bus decision, which is the only way
  to see cross-isolate relaying in `supabase logs`: `bus: forwarded 21B a95cebfc -> 62a1468d` on the
  sender, `bus: delivered 21B ... from iso-a` on the receiver, plus ownership snapshots and
  "not on this isolate" drops. Off by default so relayed traffic does not cost a log line per packet.
- `npm run test:e2e:derp:notify` boots two local instances against a **session-mode** Postgres in
  `DERP_BUS_URL` (default `postgres://postgres@127.0.0.1:54329/postgres`); `--url <deployed>` runs
  the same checks against a deployment instead, and proves the isolates differ through `isolate`.

### Wiring a client to it

`derphttp` always dials `https://<HostName>:<DERPPort>/derp`, and `tailcfg.DERPNode` has no path
field, so a DERP map cannot name the `/functions/v1/derp` path. Supabase also serves each function on
a shorter domain, `https://<project-ref>.functions.supabase.co/<function-slug>`, and with the function
named `derp` that is exactly `https://<project-ref>.functions.supabase.co/derp` - the URL a DERP
client already dials, no proxy required:

```sh
tailcat genkey --key=default --region=<project-ref>.functions.supabase.co
```

Anything else in front of the function has to map `/derp` onto the function (a Cloudflare Worker
route on `derp.example.com`, say), after which a plain DERP map entry works too:

```json
{
	"Regions": {
		"900": {
			"RegionID": 900,
			"RegionCode": "supa",
			"RegionName": "supabase relay",
			"Nodes": [{ "Name": "900a", "RegionID": 900, "HostName": "derp.example.com", "DERPPort": 443 }]
		}
	}
}
```

A region-ID tailcat address is only resolvable against a DERP map that carries that region, and the
worker serves one at `https://wisp.ttysvc.cc/derpmap.json`, with region 1 pointing at the function
(`?stun=cloudflare` picks the STUN server, bilibili is the default). Without a map
(`--derpmap-url`, `TAILCAT_DERPMAP_URL`) tailcat falls back to `https://tailcat.dev/derpmap.json` and
fails with `no such region exists`.

Public STUN alongside the relay needs one trick: `tailcat serve` keeps only the region's **first**
node (`clearUnnecessaryRegionFields`), and a node has one `STUNPort`/`STUNTestIP`, so a second
`STUNOnly` node is either ignored (relay first) or breaks DERP dialing (`no non-STUNOnly nodes`,
STUN node first). Put the STUN server on the relay node with `STUNTestIP`, which netcheck resolves
as an IP literal and the DERP dialer ignores:

```json
{ "Name": "1a", "RegionID": 1, "DERPPort": 443, "STUNPort": 3478,
  "HostName": "<project-ref>.functions.supabase.co", "STUNTestIP": "106.12.251.52" }
```

That yields `netcheck: report: udp=true ... v4a=<public ip:port> derpdist=1v4:150ms` and
`pong ... via DERP(1)`. `stun.cloudflare.com:3478` and `stun.chat.bilibili.com:3478` answer;
`stun.miwifi.com` and `stun.hitv.com` did not respond from mainland China when this was written.
Because tailcat truncates the region, the two working STUN servers cannot be combined in one map -
pick one per run through the map URL the function serves; the local `supa-stun` wrapper probes them
in order and passes the first that answers.

`tailcat` always carries the fallback (`tailscale.com/feature/derpwebsocket`): its plain
`Upgrade: DERP` attempt is refused - Cloudflare answers `400` at the edge - and it retries inside a
websocket, which this function accepts. A stock `tailscaled` only does that when it was built with the
`ts_debug_websockets` build tag, or when it is the
[browser client](https://github.com/tailscale/tailscale/tree/main/cmd/tsconnect).

Verified against the deployed function with tailcat v0.8.0 on Windows:

```
derphttp.Client.Connect: HTTP upgrade failed, retrying with websocket: ... 400 Bad Request (cloudflare)
magicsock: derp-1 connected; connGen=1
$ tailcat ping tc...
pong in 100.42ms via DERP(1)
$ printf 'hello over supabase derp
' | tailcat tc...
... new contact: peer=[...] usec=23503854 cached=false via=derp      # bootstrap through the relay
... new contact: peer=[...] usec=23505763 cached=false via=direct    # then NAT traversal took over
hello over supabase derp
```

`npm run test:e2e:derp` drives the function with DERP clients over websockets and checks the whole
flow without tailcat.

## DERP map for the browser demo

The worker serves a DERP map at `https://wisp.ttysvc.cc/derpmap.json`, built in `src/index.ts`
(`DERP_REGIONS`) and with the CORS headers that header-based cross-origin fetch needs. The function
serves no map of its own, so the regions a client sees are the worker's list. The tailcat browser
demo can then load it:

```
https://tailscale.github.io/tailcat/?derpmap=https://wisp.ttysvc.cc/derpmap.json
```

That page is the js/wasm build of tailcat, so every connection it makes is DERP-only (browsers have
no UDP for STUN or hole punching) and it speaks DERP inside a websocket, which is the shape the
function serves. `?stun=` picks one of the map's STUN servers, e.g.
`/derpmap.json?stun=cloudflare` (unknown names fall back to bilibili).
`npm run test:e2e:derpmap` checks the built map: both regions, the STUN switch, CORS and the 405.

## Protocol support

| Feature                              | Status                                         |
| ------------------------------------ | ---------------------------------------------- |
| Wisp v1                              | yes (used when the upgrade has no subprotocol) |
| Wisp v2 (INFO handshake, extensions) | yes (`wisp-v2` subprotocol is echoed back)     |
| CONNECT / DATA / CONTINUE / CLOSE    | yes, including the 128 packet send buffer      |
| Server MOTD, password/key auth       | no                                             |
| UDP streams                          | DNS only (UDP/53 over DoH)                     |

UDP is only served for DNS. The v2 `INFO` packet advertises the UDP extension, and a UDP `CONNECT`
to port `53` is relayed to a DNS over HTTPS resolver (RFC 8484 `POST`, one query per DATA packet)
instead of opening a socket; the `CONNECT` hostname is ignored because no socket is dialed. Any other
UDP port is refused (`0x48`). `DNS_DOH_URL` (set in `wrangler.jsonc`) selects the resolver, defaulting
to `https://cloudflare-dns.com/dns-query`. Queries on a stream are answered in order, and the stream
stays open for more of them until the client closes it.

Endpoints must end with a trailing slash, any other path returns `404`. Plain HTTP requests get a
short text response.

## Cloudflare-hosted sites on 443

`connect()` refuses Cloudflare's own IPv4 addresses, so a stream to a Cloudflare-hosted site on port
`443` is dialed through a public NAT64 gateway instead. The gateway maps an IPv4 embedded in its `/96`
prefix back to a v4 connection that does not originate inside Cloudflare's network. The socket stays
raw, so TLS (and its SNI) is still the client's business.

- Only port `443` is inspected, and only for hostnames that are not an IPv6 literal. An IPv4 literal
  is checked directly, a hostname costs one DoH `A` query against `DNS_DOH_URL`, cached per isolate
  for 5 minutes (negative answers included). Everything else is dialed as-is.
- The address must land in [Cloudflare's IPv4 ranges](https://www.cloudflare.com/ips-v4); other
  destinations are dialed unchanged.
- The mapped address is dialed as `<dashed-ipv6>.sslip.io` rather than as an IPv6 literal, because
  `connect()` rejects IPv6 literals (`0x48`) while a hostname resolving to the same address works.
  `104.16.132.229` therefore becomes `2001-67c-2b0-db32--6810-84e5.sslip.io`, i.e.
  `2001:67c:2b0:db32::6810:84e5` on the TREX gateway.
- The gateway is best effort. If that dial fails, the stream falls back to the requested hostname,
  which is the behaviour without this. A failing or unreachable resolver also dials the hostname
  straight away.
- Cloudflare IPv6 targets cannot be remapped and stay blocked (`0x48`); the block applies to the
  resolved address, so hiding it behind a DNS name does not help.

## IPv6 literal targets

`connect()` refuses IPv6 literals in every form: bare (`2606:4700::1111`) and bracketed
(`[2606:4700::1111]`) both close with `0x48`, while a DNS name that resolves to the same address
connects. So a `CONNECT` whose hostname is an IPv6 literal is dialed as
`<dashed-ipv6>.sslip.io` - `2001:67c:2b0:db32::96ab:6e6b` becomes
`2001-67c-2b0-db32--96ab-6e6b.sslip.io` - and falls back to the literal if that dial fails. IPv4
literals are dialed as they are, `connect()` accepts them.

## Workers limitations that shape the implementation

- `connect()` is TCP only and there are no UDP sockets, so UDP is served as DNS over HTTPS (see
  above) and every other datagram service is refused with `0x48`.
- DNS is resolved by the platform; there is no custom resolver or pre-connect IP filtering.
  Cloudflare already blocks private ranges, `localhost`, Cloudflare IPs and port `25`, which are
  surfaced as `0x48` (`HostBlocked`), other connect failures as `0x03` (`NetworkError`). Cloudflare
  IPv4 destinations on `443` are the exception: they are resolved over DoH and dialed through NAT64
  (see above). IPv6 literals are refused too, so they are dialed as DNS names (see above).
- `binaryType` defaults to `blob` on compatibility dates from 2026-03-17, so it is set to
  `arraybuffer` before `accept()`.
- Outbound socket count and websocket message size (32 MiB) are platform limits. The default limits
  allow only 6 simultaneous outbound connections on the Workers Free plan (1000 on Paid), which caps
  the number of concurrent wisp streams per isolate, not just per connection.

## A client that stops reading

Wisp has no flow control towards the client: `CONTINUE` only travels server to client, so a client
never acknowledges DATA and the only signal that it is still consuming is the websocket backlog
(`WebSocket.bufferedAmount`). A stream reads its upstream socket until that backlog passes 2 MiB and
then pauses its reads, which closes the upstream TCP window instead of buffering without bound.
Reading resumes once the backlog drops below 512 KiB. If the backlog does not shrink at all for
`WISP_STALL_TIMEOUT_MS` (`3000` in `wrangler.jsonc`, `30000` when unset; the function reads the same
variable from its environment), the stream is closed with `0x47` (`TransferTimeout`) and its socket
released, so a client that stopped consuming cannot hold one of the isolate's outbound connections
forever.

The platform also caps the outgoing websocket queue: past it the socket is dropped with code `1006`,
which reaches neither `close` handler with a reason. The 2 MiB high water mark keeps a stalled
connection well below that, at the cost of no flow control when the client is slower than the
upstream for a while.

## Layout

| Path                              | Purpose                                                          |
| --------------------------------- | ---------------------------------------------------------------- |
| `src/index.ts`                    | Worker entrypoint: upgrade, subprotocol negotiation              |
| `src/wisp/packets.ts`             | Packet encode/parse, close reasons, stream types                 |
| `src/wisp/connection.ts`          | Handshake, packet routing, stream lifecycle                      |
| `src/wisp/stream.ts`              | One TCP stream: `connect()`, reads to websocket, buffered writes |
| `src/wisp/destination.ts`        | Dial target rewriting: IPv6 literals, Cloudflare IPv4 on 443     |
| `src/wisp/dns.ts`                 | UDP/53 streams relayed through DNS over HTTPS                    |
| `supabase/functions/wisp/`        | The same server as a Supabase Edge Function (`Deno.connect`)     |
| `supabase/functions/wisp/dns.ts`  | UDP/53 streams relayed through DNS over HTTPS                    |
| `supabase/functions/derp/`        | DERP relay Edge Function: frames, nacl box, relay, endpoint       |
| `supabase/functions/cc/`          | Diagnostic: postgres session, `select`, reconnect loop           |
| `supabase/config.toml`            | Function config (`verify_jwt = false`)                           |
| `scripts/e2e/serve-supabase.ts`   | Local `Deno.serve` entry for both functions, used by the harness  |
| `scripts/e2e/wisp-proxy.mjs`      | End-to-end checks against `wrangler dev` or the function         |
| `scripts/e2e/derp-relay.mjs`      | End-to-end DERP relay checks over websockets                     |
| `scripts/e2e/derp-client.mjs`     | DERP test client (tweetnacl boxes) shared by the harnesses       |
| `scripts/e2e/derp-notify.mjs`     | Cross-isolate checks through the `pg_notify` bus                  |
| `scripts/e2e/cc-probe.mjs`        | Checks the `cc` diagnostic against a stub postgres                |
| `scripts/e2e/derpmap.mjs`         | Checks for the worker's `/derpmap.json` route                     |
| `wrangler.jsonc`                  | Worker config, bindings, compatibility                           |
