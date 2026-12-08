# DERP map owned by the worker

Goal: `/derpmap.json` is built by the Cloudflare Worker itself. The Supabase DERP function stops
serving `?derpmap=1`, so the map has one owner and the route needs no upstream round trip.

## Plan

- [x] `src/index.ts` - region list + STUN servers as constants, `?stun=` picks a STUN address
- [x] `supabase/functions/derp/index.ts` - remove `derpMap`, `relayHost`, `STUN_SERVERS` and the `?derpmap` branch
- [x] `wrangler.jsonc` - remove `DERP_MAP_URL`, regenerate `worker-configuration.d.ts`
- [x] `scripts/e2e/derpmap.mjs` - assert the worker-built map (regions, STUN switch, CORS, 405), no stub upstream
- [x] `scripts/e2e/derp-relay.mjs` - drop the removed map endpoint check
- [x] `README.md`, `deploy/nginx-derp.conf` - document the worker as the map owner

## Review

All checks pass:

```
npm run test:e2e:derpmap   # 7/7, worker-built map, no map server needed
npm run test:e2e:derp     # 9/9, relay unchanged without the map endpoint
npx tsc --noEmit          # clean
deno check supabase/functions/derp/index.ts
```