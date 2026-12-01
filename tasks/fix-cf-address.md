# Cloudflare-hosted 443 targets

Goal: a wisp client must be able to open a **TCP stream to a Cloudflare-hosted site on port 443**
through the Worker. `connect()` refuses Cloudflare's own IPv4 addresses (`0x48`), so those streams are
dialed through a **public NAT64 gateway** instead: the gateway maps the embedded IPv4 back to a v4
connection that does not originate inside Cloudflare's network.

## Platform facts (measured against the deployed worker)

| Problem                                | Answer                                                                       |
| -------------------------------------- | ---------------------------------------------------------------------------- |
| `connect()` refuses Cloudflare IPv4s   | dial `2001:67c:2b0:db32::<ipv4>` (NAT64 `/96`)                               |
| `connect()` refuses IPv6 literals      | never dial the literal, dial `<dashed-ipv6>.sslip.io` instead, which resolves |
| no `dns.lookup()` in a Worker          | resolve the `A` record over DoH (`DNS_DOH_URL`, JSON response)               |
| hostnames resolving to IPv6 do work    | `ipv6.google.com:80` connects, `[2001:4860:4860::8888]:443` does not         |
| TLS is the client's business           | the socket stays raw, so SNI still names the real hostname                   |

### Gateway candidates

Same request each time: `microsoft.com:80` (and later `cloudflare.com`) mapped into the prefix and
dialed as `<dashed-ipv6>.sslip.io` through the deployed worker.

| Prefix                    | Result                                                          |
| ------------------------- | --------------------------------------------------------------- |
| `2001:67c:2b0:db32::/96`  | works (TREX) - `cloudflare.com:443` completes TLS 1.3           |
| `2a00:1098:2b::/96`       | hangs; `2a00:1098:2b::1` is nat64.net's DNS64, not a gateway     |
| `2a00:1098:2b:64::/96`    | rejected by the platform (`0x48`)                               |
| `2a02:898:146::/96`       | rejected by the platform (`0x48`)                               |
| `2001:67c:27e4:11::/96`   | hangs (go6lab Cisco test-bed)                                   |
| `64:ff9b::/96`            | rejected by the platform (`0x48`)                               |

## Plan

- [x] `src/wisp/destination.ts` - Cloudflare IPv4 ranges, `nat64Hostname()`, DoH `A` lookup with a per-isolate cache, `resolveDialTarget()`
- [x] `src/wisp/stream.ts` - `WispStream` resolves the dial target, falls back to the requested hostname when the NAT64 dial fails
- [x] `src/wisp/connection.ts` - pass the resolver URL to `WispStream`
- [x] `scripts/e2e/wisp-proxy.mjs` - DoH stub answers JSON `A` queries, checks that only 443 targets are looked up
- [x] `README.md`, this file - document the behaviour and the limits

## Behaviour

- Only `port === 443` connections are inspected, and only when the hostname is not already an IPv6
  literal. Everything else is dialed exactly as before, with no extra lookup.
- An IPv4 literal target is checked directly; a hostname costs one DoH `A` query, cached per isolate
  for 5 minutes (negative answers too) so repeated streams do not pay for it.
- When the target resolves into [Cloudflare's IPv4 ranges](https://www.cloudflare.com/ips-v4), the
  stream is dialed at `<dashed-ipv6>.sslip.io`, where the IPv6 is the NAT64 prefix plus the IPv4 in
  its last 32 bits: `104.16.132.229` becomes `2001-67c-2b0-db32--6810-84e5.sslip.io`. Dialing the
  IPv6 literal is refused by the platform, and so is a bare `::`-compressed literal; the DNS name is
  the only form that reaches the gateway.
- The gateway is best effort: if that dial fails, the stream falls back to the hostname the client
  asked for, i.e. the pre-change behaviour. A resolver failure or a non-Cloudflare answer dials the
  hostname straight away.
- Close reasons are unchanged: `0x03` when both dials fail, `0x48` for the still-blocked cases
  (port `25`, UDP other than DNS, Cloudflare IPv6 targets).

## Verification

- `npx tsc --noEmit` - types clean
- `npm run test:e2e` - worker target, including the "only 443 targets are looked up" check
- Deployed worker, wisp stream to `cloudflare.com:443` and `discord.com:443`:

  ```
  TLS TLSv1.3 cipher=TLS_AES_256_GCM_SHA384 peer CN=cloudflare.com
  GET /cdn-cgi/trace -> HTTP/1.1 200 OK
  ```

  and the tail shows `nat64 cloudflare.com:443 -> 2001-67c-2b0-db32--6810-84e5.sslip.io` with no
  fallback warning after it. Before the change the same stream closed with `0x48`.

## Costs and risks

- Every Cloudflare 443 stream is ~1.5-2.5 s slower to first byte: the DoH lookup, the extra hop to
  Finland, and the gateway's own connection back into Cloudflare's edge.
- `sslip.io` is a third-party wildcard DNS service; without it the mapped address cannot be dialed at
  all. TREX is a public test-bed, not a production gateway - swap `NAT64_PREFIX` and the DNS suffix
  together if it goes away.
- The traffic passes through the gateway in the clear at the TCP level; TLS still protects the payload.