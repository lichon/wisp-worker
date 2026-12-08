import wisp from '../../supabase/functions/wisp/index.ts';
import derp from '../../supabase/functions/derp/index.ts';

// Local stand-in for the Supabase edge runtime, used by scripts/e2e/*.mjs. Supabase serves a function
// under /functions/v1/<name>/..., which is the shape the harness uses; /<name>/... also works.
const functions: Record<string, { fetch(request: Request): Response }> = { wisp, derp };

const port = Number(Deno.env.get('PORT') ?? 8787);

Deno.serve({ hostname: '127.0.0.1', port }, (request) => {
	const parts = new URL(request.url).pathname.split('/').filter((part) => part.length > 0);
	const name = parts[0] === 'functions' ? (parts[2] ?? '') : (parts[0] ?? 'wisp');
	const handler = functions[name] ?? wisp;
	return handler.fetch(request);
});
