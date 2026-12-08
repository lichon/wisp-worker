import { WispConnection } from './wisp/connection';
import { DEFAULT_STALL_TIMEOUT_MS } from './wisp/stream';

const WISP_V2_PROTOCOL = 'wisp-v2';

// The tailcat browser demo fetches its DERP map cross-origin and sends a `Tailcat-Mode` header
// with the request, so the map route has to answer the preflight that header triggers.
const DERP_MAP_HEADERS = {
	'Access-Control-Allow-Origin': '*',
	'Access-Control-Allow-Methods': 'GET, OPTIONS',
	'Access-Control-Allow-Headers': 'tailcat-mode',
};

export default {
	async fetch(request: Request, env: Env): Promise<Response> {
		const url = new URL(request.url);

		if (url.pathname === '/derpmap.json') return derpMap(request, url);

		if ((request.headers.get('Upgrade') ?? '').toLowerCase() !== 'websocket') {
			return new Response('wisp server - connect with a wisp client over a websocket\n', {
				headers: { 'Content-Type': 'text/plain; charset=utf-8' },
			});
		}

		if (!url.pathname.endsWith('/')) {
			return new Response('wisp endpoints end with a trailing slash\n', { status: 404 });
		}

		// the Sec-WebSocket-Protocol header selects wisp v2, its value is otherwise unspecified
		const offered = (request.headers.get('Sec-WebSocket-Protocol') ?? '')
			.split(',')
			.map((value) => value.trim())
			.filter((value) => value.length > 0);
		const protocol = offered.includes(WISP_V2_PROTOCOL) ? WISP_V2_PROTOCOL : offered[0];

		const [client, server] = Object.values(new WebSocketPair());
		// Workers default to `blob` on newer compatibility dates, wisp needs raw bytes
		server.binaryType = 'arraybuffer';
		server.accept();

		new WispConnection(
			server,
			protocol === undefined ? 1 : 2,
			env.DNS_DOH_URL,
			stallTimeout(env.WISP_STALL_TIMEOUT_MS),
		).start();

		const headers = new Headers();
		if (protocol !== undefined) headers.set('Sec-WebSocket-Protocol', protocol);

		return new Response(null, { status: 101, webSocket: client, headers });
	},
} satisfies ExportedHandler<Env>;

/** The relays the map advertises: the Supabase function, and a Function Compute deployment in
 * Shenzhen in front of the same function. */
const DERP_REGIONS = [
	{ id: 1, code: 'supa', name: 'supabase relay', host: 'kfjishdavxgylxstsmbw.functions.supabase.co' },
	{ id: 2, code: 'sz', name: 'shenzhen relay', host: 'p-exlmgjzwdv.cn-shenzhen.fcapp.run' },
] as const;

// Public STUN servers a client may pick with ?stun=. tailcat keeps only a region's first node and a
// node has one STUNTestIP, so the map can name only one of them at a time.
const STUN_SERVERS: Record<string, string> = {
	cloudflare: '162.159.207.0',
	bilibili: '106.12.251.52',
};
const DEFAULT_STUN = 'bilibili';
const STUN_PORT = 3478;
const DERP_PORT = 443;

/**
 * Serves the DERP map the tailcat browser demo loads, at /derpmap.json. Each region's relay node
 * carries a STUN test address: netcheck resolves it as an IP literal and the DERP dialer ignores
 * it, so a browser-only client still gets a STUN measurement from a region that only relays.
 */
function derpMap(request: Request, url: URL): Response {
	if (request.method === 'OPTIONS') return new Response(null, { headers: DERP_MAP_HEADERS });
	if (request.method !== 'GET') return new Response('the derp map is a GET\n', { status: 405, headers: DERP_MAP_HEADERS });

	// an unknown name falls back to the default rather than producing a map without STUN
	const asked = url.searchParams.get('stun');
	const stun = asked !== null && Object.hasOwn(STUN_SERVERS, asked) ? asked : DEFAULT_STUN;

	const map = {
		Regions: Object.fromEntries(
			DERP_REGIONS.map((region) => [
				region.id,
				{
					RegionID: region.id,
					RegionCode: region.code,
					RegionName: region.name,
					Nodes: [
						{
							Name: `${region.id}a`,
							RegionID: region.id,
							HostName: region.host,
							DERPPort: DERP_PORT,
							STUNPort: STUN_PORT,
							STUNTestIP: STUN_SERVERS[stun],
						},
					],
				},
			]),
		),
		StunCandidates: Object.entries(STUN_SERVERS).map(([name, ip]) => ({
			Name: name,
			STUNTestIP: ip,
			STUNPort: STUN_PORT,
		})),
	};

	return new Response(`${JSON.stringify(map, null, '\t')}\n`, {
		headers: {
			...DERP_MAP_HEADERS,
			'Content-Type': 'application/json; charset=utf-8',
			'Cache-Control': 'no-store',
		},
	});
}

/** How long a client may leave the websocket backlog untouched before its streams are dropped. */
function stallTimeout(value: string | undefined): number {
	const ms = Number(value);
	return Number.isFinite(ms) && ms > 0 ? ms : DEFAULT_STALL_TIMEOUT_MS;
}
