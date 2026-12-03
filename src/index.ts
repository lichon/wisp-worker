import { WispConnection } from './wisp/connection';
import { DEFAULT_STALL_TIMEOUT_MS } from './wisp/stream';

const WISP_V2_PROTOCOL = 'wisp-v2';

export default {
	async fetch(request: Request, env: Env): Promise<Response> {
		const url = new URL(request.url);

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

/** How long a client may leave the websocket backlog untouched before its streams are dropped. */
function stallTimeout(value: string | undefined): number {
	const ms = Number(value);
	return Number.isFinite(ms) && ms > 0 ? ms : DEFAULT_STALL_TIMEOUT_MS;
}
