# IPv4/IPv6 literal targets

Goal: a wisp client must be able to `CONNECT` to an **IP literal** destination. `connect()` accepts an
IPv4 literal but refuses an IPv6 literal in every form, so a v6 target has to be dialed under a DNS
name that resolves to the same address. The module that already rewrote Cloudflare `443` targets
(`src/wisp/nat64.ts`) now does both, so it is named `src/wisp/destination.ts`.

## Platform facts (measured against the deployed worker)

| Destination                               | Result                                              |
| ----------------------------------------- | --------------------------------------------------- |
| `150.171.110.107:80` (IPv4 literal)       | works                                               |
| `104.16.132.229:80` (Cloudflare IPv4)     | `0x48`, also when dialed as `104-16-132-229.sslip.io` |
| `2606:4700::1111:443` (IPv6 literal)      | `0x48`                                              |
| `[2606:4700::1111]:443` (bracketed)       | hangs                                               |
| `ipv6.google.com:80` (hostname -> AAAA)   | works                                               |
| `2001-67c-2b0-db32--96ab-6e6b.sslip.io`   | works (IPv6 in a DNS name)                          |

So the block is on the literal, not on the address family: the same IPv6 address is reachable when it
arrives through a DNS name, and Cloudflare's own addresses stay blocked either way.

## Plan

- [x] `src/wisp/destination.ts` - `literalHostname()` (bracketed or bare, validated and compressed with `URL`), `dashedHostname()`, `resolveDialTarget()` checks literals before the NAT64 rule
- [x] `src/wisp/stream.ts` - log the rewritten target as `dial <host>:<port> -> <target>`
- [x] `README.md`, this file - document the behaviour
- [x] `npm run deploy`, probe the deployed worker (see below)

## Behaviour

- A hostname without a `:` never takes this path, so the cost is zero for the common case.
- An IPv6 literal (bare or bracketed) is validated and compressed with `new URL('http://[...]/')`, then
  dialed as `<dashed-ipv6>.sslip.io`: `2001:67c:2b0:db32::96ab:6e6b` becomes
  `2001-67c-2b0-db32--96ab-6e6b.sslip.io`. Anything the `URL` constructor rejects is dialed unchanged.
- IPv4 literals are dialed as they are - `connect()` accepts them - except a Cloudflare IPv4 on `443`,
  which already goes through NAT64 (`tasks/fix-cf-address.md`).
- The literal path runs before the NAT64 rule, and the same fallback applies: if the rewritten dial
  fails, the stream falls back to the address the client asked for. Cloudflare IPv6 targets therefore
  still close with `0x48`.

## Verification

- `npx tsc --noEmit`, `npx vitest run`, `npm run test:e2e` - clean (the e2e harness has no IPv6, so it
  only covers the regression side)
- Deployed worker, raw wisp packets over the websocket:
  - `CONNECT 2001:67c:2b0:db32::96ab:6e6b:80` -> `HTTP/1.1 400 Bad Request` (the NAT64 gateway maps it
    to microsoft.com, which rejects the hand written request - bytes flow, which is the point)
  - `CONNECT [2001:67c:2b0:db32::96ab:6e6b]:80` -> same
  - `CONNECT 2001:67c:2b0:db32::96ab:6e6b:80` before the change -> `CLOSE 0x48`
  - `CONNECT 150.171.110.107:80` -> still dialed directly, still works
  - tail shows `dial 2001:67c:2b0:db32::96ab:6e6b:80 -> 2001-67c-2b0-db32--96ab-6e6b.sslip.io`
- Some IPv6 destinations hang instead of answering from the edge (`2404:6800:4003:c02::64` for one),
  which is a property of the destination, not of the rewrite: the same dial fails the same way when
  the sslip name is given to the worker directly.

## Risk

`sslip.io` is the only public wildcard resolver that encodes an IPv6 address in a DNS name we found;
without it the v6 literal path cannot dial anything.