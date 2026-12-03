# Downstream backpressure and transfer timeout

Problem: `readLoop` drained the upstream socket unconditionally and `ws.send()` is fire-and-forget, so
a client that stops reading left the upstream connection (one of the platform's 6/1000 outbound
slots) occupied forever while the websocket backlog grew without bound. Past the platform's outgoing
queue limit the websocket is dropped with `1006`, which never reports a reason. Wisp has no reverse
flow control: `CONTINUE` only travels server to client, so the client never acknowledges DATA.

The only usable signal is `WebSocket.bufferedAmount`. Measured in `wrangler dev` with a client that
never reads: it grows with the queue (412 MiB of `send()` calls were accepted without an exception)
and drops to 0 as soon as the client reads again.

## Plan

- [x] `src/wisp/stream.ts` - pause the upstream read above 2 MiB of backlog, resume below 512 KiB,
      close the stream with `0x47` (`TransferTimeout`) when the backlog has not shrunk at all for
      `stallTimeoutMs`
- [x] `src/wisp/connection.ts` - expose `bufferedAmount()`, carry the stall timeout to the streams
- [x] `src/index.ts`, `wrangler.jsonc` - `WISP_STALL_TIMEOUT_MS` var (`3000`, code fallback 30s), types regenerated
- [x] `supabase/functions/wisp/` - the same behaviour with `Deno.env`
- [x] `scripts/e2e/wisp-proxy.mjs` - firehose TCP server plus a raw websocket client that never reads;
      asserts the upstream socket is dropped once the stall timeout passes
- [x] `README.md` - document the behaviour and its limits

## Behaviour

- The high/low water pair means a paused stream refills up to 2 MiB per wake-up instead of one chunk
  per poll, so throughput is unaffected while the client keeps up.
- The stall timer only runs while the backlog is above the high water mark, and it is reset by any
  decrease of `bufferedAmount`, so a slow but reading client is never dropped.
- Only the websocket backlog is shared: every stream on a stalled connection pauses, and each of them
  is dropped on its own timer.
- `drained()` returns early when the stream was closed meanwhile, so `closeStream` is only called for
  streams that are still registered.

## Verification

- `npx tsc --noEmit` - clean
- `npm run test:e2e` - worker, all 10 checks pass; the stalled-stream check takes ~1.1s
  (`WISP_STALL_TIMEOUT_MS=1000` is passed to `wrangler dev` by the harness)
- `npm run test:e2e:supabase` - the same checks against the edge function via `deno run`
- Negative check: with `drained()` disabled in `src/wisp/stream.ts`, the new e2e case fails after the
  full 10s `CHECK_TIMEOUT_MS`, so the assertion is not vacuous.

## Known limits

- A client that reads slower than 2 MiB per `WISP_STALL_TIMEOUT_MS` but never stops entirely keeps
  its streams; the backlog is bounded by the high water mark either way.
- Small transfers (< 2 MiB of backlog) never pause, so the kernel/patform buffers absorb them; a
  client that stops reading mid-download only loses the stream once the backlog grows past 2 MiB.
- UDP/DNS streams (`dns.ts`) are untouched: one DoH request is in flight at a time and each has a 5s
  timeout, so they cannot back up the websocket.
