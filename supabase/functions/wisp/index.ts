import { WispConnection } from './connection.ts';
import { DEFAULT_STALL_TIMEOUT_MS } from './stream.ts';

const WISP_V2_PROTOCOL = 'wisp-v2';

// a client that leaves the websocket backlog untouched this long loses its streams
const STALL_TIMEOUT_MS = Number(Deno.env.get('WISP_STALL_TIMEOUT_MS') ?? '');

// set by the Supabase edge runtime, absent when the function is served by plain Deno
const edgeRuntime = (globalThis as { EdgeRuntime?: { waitUntil(promise: Promise<unknown>): void } }).EdgeRuntime;

export default {
	fetch(request: Request): Response {
		if ((request.headers.get('Upgrade') ?? '').toLowerCase() !== 'websocket') {
			return new Response('wisp server - connect with a wisp client over a websocket\n', {
				headers: { 'Content-Type': 'text/plain; charset=utf-8' },
			});
		}

		// the Sec-WebSocket-Protocol header selects wisp v2, its value is otherwise unspecified
		const offered = (request.headers.get('Sec-WebSocket-Protocol') ?? '')
			.split(',')
			.map((value) => value.trim())
			.filter((value) => value.length > 0);
		const protocol = offered.includes(WISP_V2_PROTOCOL) ? WISP_V2_PROTOCOL : offered[0];

		// Deno closes idle websockets after 30s by default, wisp streams are idle for much longer
		const { socket, response } = Deno.upgradeWebSocket(request, {
			protocol,
			idleTimeout: 0,
		});
		// Deno defaults to `blob`, wisp needs raw bytes
		socket.binaryType = 'arraybuffer';

		// the HTTP request is finished after the upgrade, keep the isolate alive until the socket closes
		let resolveClosed!: () => void;
		const closed = new Promise<void>((resolve) => {
			resolveClosed = resolve;
		});
		socket.addEventListener('close', () => resolveClosed());
		socket.addEventListener('error', () => resolveClosed());
		edgeRuntime?.waitUntil(closed);

		new WispConnection(
			socket,
			protocol === undefined ? 1 : 2,
			Number.isFinite(STALL_TIMEOUT_MS) && STALL_TIMEOUT_MS > 0 ? STALL_TIMEOUT_MS : DEFAULT_STALL_TIMEOUT_MS,
		).start();

		return response;
	},
};
