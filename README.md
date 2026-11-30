# wisp-worker

A Cloudflare Worker built with TypeScript and [Wrangler](https://developers.cloudflare.com/workers/wrangler/).

## Quick start

```bash
npm install
npm run dev      # http://localhost:8787
npm run deploy   # publish to Cloudflare
```

## Layout

| Path                 | Purpose                                    |
| -------------------- | ------------------------------------------ |
| `src/index.ts`       | Worker entrypoint (`fetch` handler)        |
| `wrangler.jsonc`     | Worker config, bindings, compatibility     |
| `test/`              | Vitest suite run in the Workers runtime    |
