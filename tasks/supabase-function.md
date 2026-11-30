# Wisp server as a Supabase Edge Function

Goal: the same wisp server that runs on Cloudflare Workers (`src/`), implemented as a
Supabase Edge Function that any wisp client can point at over `wss://<project>.supabase.co/functions/v1/wisp`.

## Platform facts that shape the port

| Worker assumption                    | Supabase / edge-runtime equivalent                                     |
| ------------------------------------ | ---------------------------------------------------------------------- |
| `WebSocketPair` + `accept()`         | `Deno.upgradeWebSocket(req, { protocol, idleTimeout: 0 })`              |
| websocket stays alive for the request | needs `EdgeRuntime.waitUntil(promise)` until the socket closes          |
| `connect()` from `cloudflare:sockets` | `Deno.connect({ hostname, port })` returning a `Deno.TcpConn`           |
| platform blocks private ranges        | not blocked - the function must refuse them itself                     |
| platform blocks port 25               | Deno Deploy blocks 25/465/587 - refuse them itself for parity           |
| no ws idle timeout                    | Deno defaults to a 30s idle timeout - must pass `idleTimeout: 0`       |
| functions live in one isolate         | function bundles only `supabase/functions/wisp/`, so keep it self-contained |

## Plan

- [x] `supabase/functions/wisp/packets.ts` - protocol v2 encode/parse (copy of `src/wisp/packets.ts`, `.ts` import specifiers)
- [x] `supabase/functions/wisp/stream.ts` - `Deno.connect` read/write loops, buffered writes, `CONTINUE` accounting
- [x] `supabase/functions/wisp/connection.ts` - handshake (v1/v2), packet routing, stream lifecycle, destination guard
- [x] `supabase/functions/wisp/index.ts` - declarative `export default { fetch }`, protocol negotiation, keep-alive
- [x] `supabase/config.toml` - deploy the function with `verify_jwt = false` (wisp clients cannot send auth headers)
- [x] `scripts/e2e/serve-supabase.ts` - local `Deno.serve` entry so the e2e harness can drive the function
- [x] `scripts/e2e/wisp-proxy.mjs` - add a `--supabase` target, reuse every existing check against the function
- [x] `package.json` - `test:e2e:supabase`
- [x] `README.md` - deployment, limits, differences from the Worker

## Behaviour kept identical to the Worker

- Wisp v1 when the upgrade offers no subprotocol, v2 when `wisp-v2` is offered (echoed back)
- `INFO` handshake + 10s timeout, initial `CONTINUE(0, 128)`
- CONNECT/DATA/CONTINUE/CLOSE, 128 packet send buffer per stream, throttling on overflow
- close reasons: `InvalidInfo`, `HostBlocked` (UDP, blocked ports/ranges), `ConnRefused`, `NetworkError`, `Voluntary`
- non-websocket requests answer with the same plain text body

## Deliberate differences

- No trailing-slash rule: Supabase routes to `/functions/v1/wisp`, so any path upgrades.
- Private/loopback/link-local destinations are refused by the function (`HostBlocked`) because nothing
  upstream does it; `WISP_ALLOW_PRIVATE=1` disables the check for local development and e2e.
- WebSocket idle timeout disabled; connections are still bounded by the platform wall-clock limit, so
  clients must reconnect like they do for any edge-deployed wisp server.

## Verification

- `deno check supabase/functions/wisp/index.ts`
- `npm run test:e2e:supabase` - boots the function with `deno run`, runs the existing wisp-js client
  checks (v1, v2, 1 MiB flow control, concurrency, refused connect, client close teardown)
- `npm run test:e2e` - unchanged, still green against `wrangler dev`

## Review

All checks pass. `deno check` is clean and both e2e targets are green:

```
npm run test:e2e:supabase   # 6/6 checks against `deno run scripts/e2e/serve-supabase.ts`
npm run test:e2e            # 6/6 checks against `wrangler dev`, unchanged
```

Notes from the port:

- Deno creates the server-side websocket in `CONNECTING` state, so `WispConnection.start()` had to wait for
  the `open` event before sending `INFO`/`CONTINUE`. Sending right after `upgradeWebSocket()` was silently
  dropped and every client hung at the handshake.
- `EdgeRuntime` must be read off `globalThis`; a `declare const` is erased at runtime and optional chaining on
  the bare identifier throws `ReferenceError` under plain Deno.
- `Deno.upgradeWebSocket` throws if the requested subprotocol is not in the offer, so the negotiated value is
  passed only when the client offered one (v1 sends none).
- The private address guard was verified by hand: without `WISP_ALLOW_PRIVATE` a `127.0.0.1` CONNECT is
  answered with close reason `0x48`.
- Protocol code is intentionally duplicated rather than shared with `src/wisp/`, because the Supabase CLI
  bundles only `supabase/functions/wisp/` and the two copies differ in socket API (`connect()` vs `Deno.connect`).
