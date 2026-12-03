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
npm run deploy             # publish to Cloudflare (custom domain: wisp.ttysvc.cc)
supabase functions deploy wisp   # publish the wisp Edge Function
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
| `supabase/config.toml`            | Function config (`verify_jwt = false`)                           |
| `scripts/e2e/serve-supabase.ts`   | Local `Deno.serve` entry used by the e2e harness                 |
| `scripts/e2e/wisp-proxy.mjs`      | End-to-end checks against `wrangler dev` or the function         |
| `wrangler.jsonc`                  | Worker config, bindings, compatibility                           |
