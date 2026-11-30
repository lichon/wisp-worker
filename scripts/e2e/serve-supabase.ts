import wisp from '../../supabase/functions/wisp/index.ts';

// Local stand-in for the Supabase edge runtime, used by scripts/e2e/wisp-proxy.mjs.
const port = Number(Deno.env.get('PORT') ?? 8787);
Deno.serve({ hostname: '127.0.0.1', port }, wisp.fetch);
