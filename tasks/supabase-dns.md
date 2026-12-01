# UDP DNS for the Supabase Edge Function

Goal: a wisp client must be able to open a **UDP stream to port 53** against the Supabase function and
get real DNS answers. Deno Deploy has no UDP sockets, but it can `fetch()`, so every datagram on the
stream is relayed to a **DNS over HTTPS** resolver (RFC 8484, `POST`, `application/dns-message`).

## Platform facts

| Problem                                  | Answer                                                     |
| ---------------------------------------- | ---------------------------------------------------------- |
| no `Deno.connectUdp` on the edge runtime | relay DNS over HTTPS from `fetch()`                         |
| client refuses UDP unless negotiated     | advertise extension `0x01` (UDP) in the v2 `INFO` packet    |
| no general UDP support                   | only port `53` is accepted, other UDP ports close `0x48`    |
| datagram boundaries                      | one DATA packet in = one HTTPS query = one DATA packet out  |

## Plan

- [x] `packets.ts` - `encodeInfo()` takes extensions, `encodeExtension()` + `EXTENSION.UDP`
- [x] `stream.ts` - shared `Stream` interface (`open`/`push`/`destroy`) implemented by `WispStream`
- [x] `dns.ts` - `DnsStream`: serialises datagrams onto a DoH `POST`, answers as DATA packets
- [x] `connection.ts` - advertise UDP in `INFO`, allow UDP/53 CONNECTs, build `DnsStream` for them
- [x] `scripts/e2e/wisp-proxy.mjs` - local DoH stub + UDP/53 checks (supabase target only)
- [x] `README.md`, this file - document the behaviour, `DNS_DOH_URL`, limits

## Behaviour

- v2 handshake advertises the UDP extension, so `client.create_stream(host, 53, 'udp')` works.
  v1 clients are served too (the client enables UDP on its own for v1).
- The CONNECT hostname is ignored: the request goes to a fixed resolver (`DNS_DOH_URL`, default
  `https://cloudflare-dns.com/dns-query`), because a DoH endpoint, not a UDP socket, is what is dialed.
- One query at a time per stream, so answers keep the client's order; the transaction ID is untouched.
- The stream stays open for further queries until the client closes it or the resolver fails.
- UDP to any other port closes with `HostBlocked` (`0x48`).

## Verification

- `deno check supabase/functions/wisp/index.ts`
- `npm run test:e2e:supabase` - includes the two new UDP checks against a local DoH stub
- `npm run test:e2e` - unchanged worker target, no UDP

## Review

All checks pass:

```
deno check supabase/functions/wisp/index.ts          # clean
npm run test:e2e:supabase                           # 8/8, incl. the two new UDP checks
npm run test:e2e                                    # 6/6 worker target, unchanged
```

Also verified by hand with the real resolver (temporary script, then removed): a wisp-js v2 client
opened `create_stream('1.1.1.1', 53, 'udp')` against `deno run scripts/e2e/serve-supabase.ts` with the
default `DNS_DOH_URL` and got Cloudflare's real answer for `example.com` - transaction id preserved,
2 answer records, 61 bytes.

Notes:

- The wisp client only allows UDP when the server's `INFO` advertises extension `0x01`, and it parses
  the extension list with a zero-length payload, so the extension is `id + uint32 length` and nothing
  else.
- `fetch` in Deno does not accept a `Uint8Array<ArrayBufferLike>` as body here, so the datagram is
  copied with `slice()` and passed as an `ArrayBuffer`.
- Bodies that are not well-formed DNS messages are answered `400 Invalid query` by Cloudflare; during
  the first run the e2e builder dropped the root label byte and the stream closed `0x03`, which is
  exactly the path now covered by the stub.

