# UDP DNS for the Worker

Goal: a wisp client must be able to open a **UDP stream to port 53** against the Worker and get real
DNS answers. `connect()` is TCP only, but a Worker can `fetch()`, so every datagram on the stream is
relayed to a **DNS over HTTPS** resolver (RFC 8484, `POST`, `application/dns-message`). This mirrors
the Supabase function (`tasks/supabase-dns.md`).

## Platform facts

| Problem                          | Answer                                                    |
| -------------------------------- | --------------------------------------------------------- |
| `connect()` has no UDP sockets   | relay DNS over HTTPS from `fetch()`                        |
| client refuses UDP unless agreed | advertise extension `0x01` (UDP) in the v2 `INFO` packet   |
| no general UDP support           | only port `53` is accepted, other UDP ports close `0x48`   |
| datagram boundaries              | one DATA packet in = one HTTPS query = one DATA packet out |

## Plan

- [x] `src/wisp/packets.ts` - `encodeInfo()` takes extensions, `encodeExtension()` + `EXTENSION.UDP`
- [x] `src/wisp/stream.ts` - shared `Stream` interface (`open`/`push`/`destroy`) implemented by `WispStream`
- [x] `src/wisp/dns.ts` - `DnsStream`: serialises datagrams onto a DoH `POST`, answers as DATA packets
- [x] `src/wisp/connection.ts` - advertise UDP in `INFO`, allow UDP/53 CONNECTs, build `DnsStream` for them
- [x] `src/index.ts`, `wrangler.jsonc` - pass the resolver URL (`DNS_DOH_URL`) into the connection
- [x] `scripts/e2e/wisp-proxy.mjs` - local DoH stub + UDP/53 checks for both targets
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

- `npx tsc --noEmit` - types clean
- `npm run test:e2e` - worker target, 8/8 incl. the two UDP checks against a local DoH stub
- `npm run test:e2e:supabase` - function target, 8/8 unchanged

## Review

All checks pass:

```
npx tsc --noEmit                          # clean
npm run test:e2e                          # 8/8, incl. the two UDP checks
npm run test:e2e:supabase                 # 8/8, unchanged
npx vitest run                            # 2/2
```

The e2e harness starts a minimal DoH stub and passes its URL to `wrangler dev` as
`--var DNS_DOH_URL:http://127.0.0.1:<port>/dns-query`, so the DNS checks never touch the network and
prove the Worker finds the resolver through `env`. `connection.udp_enabled` is true only when the
`INFO` packet advertises extension `0x01`, so the first check also covers the handshake change.

Notes:

- The worker reads the resolver from `env.DNS_DOH_URL`, which is declared as a `vars` entry in
  `wrangler.jsonc` (default `https://cloudflare-dns.com/dns-query`) and regenerated into
  `worker-configuration.d.ts` with `wrangler types`.
- This sandbox has no direct outbound network - a plain `fetch()` to `cloudflare-dns.com` fails here
  with `TypeError: fetch failed`, so the default resolver could not be exercised locally end to end.
  The same query bytes were replayed through the local HTTP proxy with `curl` and got `1234 8180`
  (2 answers) back from Cloudflare, so only the sandbox network is missing, not the request shape.