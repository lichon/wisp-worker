import {
	CLOSE_REASON,
	EXTENSION,
	PACKET_TYPE,
	STREAM_TYPE,
	WISP_VERSION,
	encodeClose,
	encodeContinue,
	encodeData,
	encodeExtension,
	encodeInfo,
	parseCloseReason,
	parseConnect,
	parsePacket,
	type Packet,
} from './packets.ts';
import { DEFAULT_STALL_TIMEOUT_MS, SEND_BUFFER_SIZE, WispStream, type Stream } from './stream.ts';
import { DnsStream } from './dns.ts';

const HANDSHAKE_TIMEOUT_MS = 10_000;
// Deno Deploy refuses outbound connections on the SMTP ports
const BLOCKED_PORTS = new Set([25, 465, 587]);
// the only UDP service the function can serve, relayed through DNS over HTTPS
const DNS_PORT = 53;
// nothing upstream stops the function from reaching private addresses, so it has to check itself
const ALLOW_PRIVATE = Deno.env.get('WISP_ALLOW_PRIVATE') === '1';

/** State for a single wisp websocket: handshake, packet routing and stream lifecycle. */
export class WispConnection {
	private readonly streams = new Map<number, Stream>();
	private ready = false;
	private closed = false;
	private handshakeTimer: ReturnType<typeof setTimeout> | null = null;

	constructor(
		private readonly socket: WebSocket,
		private readonly version: 1 | 2,
		readonly stallTimeoutMs: number = DEFAULT_STALL_TIMEOUT_MS,
	) {}

	/** Bytes queued for the client but not yet on the wire, the only backpressure signal available. */
	bufferedAmount(): number {
		return this.socket.bufferedAmount;
	}

	start(): void {
		this.socket.addEventListener('message', (event) => this.onMessage(event));
		this.socket.addEventListener('close', () => this.cleanup());
		this.socket.addEventListener('error', () => this.cleanup());

		// Deno only reports the socket as open once the upgrade response has been written
		if (this.socket.readyState === WebSocket.OPEN) {
			this.beginHandshake();
		} else {
			this.socket.addEventListener('open', () => this.beginHandshake(), { once: true });
		}
	}

	private beginHandshake(): void {
		if (this.version === 2) {
			// UDP is only offered for DNS, but the client needs the extension to open any UDP stream
			this.send(encodeInfo(WISP_VERSION, 0, encodeExtension(EXTENSION.UDP)));
			// the client must answer the INFO packet with its own INFO packet
			this.handshakeTimer = setTimeout(() => {
				if (!this.ready) this.socket.close(1002, 'wisp handshake timeout');
			}, HANDSHAKE_TIMEOUT_MS);
		} else {
			// no INFO exchange in v1, the initial buffer size is sent right away
			this.ready = true;
			this.sendContinue(0, SEND_BUFFER_SIZE);
		}
	}

	sendData(streamId: number, data: Uint8Array): void {
		this.send(encodeData(streamId, data));
	}

	sendContinue(streamId: number, bufferRemaining: number): void {
		this.send(encodeContinue(streamId, bufferRemaining));
	}

	sendClose(streamId: number, reason: number): void {
		this.send(encodeClose(streamId, reason));
	}

	closeStream(streamId: number, reason?: number, notify = true): void {
		const stream = this.streams.get(streamId);
		if (!stream) return;
		this.streams.delete(streamId);
		stream.destroy();
		if (reason !== undefined && notify) this.sendClose(streamId, reason);
	}

	private async onMessage(event: MessageEvent): Promise<void> {
		const bytes = toBytes(event.data);
		if (!bytes) {
			this.socket.close(1003, 'wisp packets must be binary');
			return;
		}

		const packet = parsePacket(bytes);
		if (!packet) return;

		if (!this.ready) {
			this.onHandshakePacket(packet);
			return;
		}
		this.route(packet);
	}

	private onHandshakePacket(packet: Packet): void {
		if (packet.type !== PACKET_TYPE.INFO) {
			// a CONTINUE first means the client speaks v1; anything else is a protocol violation
			if (packet.type === PACKET_TYPE.CONTINUE && this.version === 2) {
				this.setReady();
				return;
			}
			this.socket.close(1002, 'expected a wisp INFO packet');
			return;
		}
		this.setReady();
	}

	private setReady(): void {
		if (this.handshakeTimer !== null) {
			clearTimeout(this.handshakeTimer);
			this.handshakeTimer = null;
		}
		this.ready = true;
		this.sendContinue(0, SEND_BUFFER_SIZE);
	}

	private route({ type, streamId, payload }: Packet): void {
		if (streamId === 0) return;

		if (type === PACKET_TYPE.CONNECT) {
			if (this.streams.has(streamId)) return;

			const info = parseConnect(payload);
			if (!info) {
				this.sendClose(streamId, CLOSE_REASON.InvalidInfo);
				return;
			}

			const blocked = blockedReason(info.streamType, info.hostname, info.port);
			if (blocked !== null) {
				this.sendClose(streamId, blocked);
				return;
			}

			const stream =
				info.streamType === STREAM_TYPE.UDP
					? new DnsStream(this, streamId)
					: new WispStream(this, streamId, info.hostname, info.port);
			this.streams.set(streamId, stream);
			void stream.open();
			return;
		}

		const stream = this.streams.get(streamId);
		if (!stream) return;

		switch (type) {
			case PACKET_TYPE.DATA:
				stream.push(payload);
				break;
			case PACKET_TYPE.CLOSE:
				this.closeStream(streamId, parseCloseReason(payload), false);
				break;
			default:
				break;
		}
	}

	private send(bytes: Uint8Array): void {
		if (this.closed || this.socket.readyState !== WebSocket.OPEN) return;
		try {
			this.socket.send(bytes);
		} catch {
			this.cleanup();
		}
	}

	private cleanup(): void {
		if (this.closed) return;
		this.closed = true;
		if (this.handshakeTimer !== null) {
			clearTimeout(this.handshakeTimer);
			this.handshakeTimer = null;
		}
		for (const streamId of [...this.streams.keys()]) {
			this.closeStream(streamId, undefined, false);
		}
	}
}

/** Normalises a websocket message into bytes, or null when the client sent text. */
function toBytes(data: unknown): Uint8Array | null {
	if (data instanceof ArrayBuffer) return new Uint8Array(data);
	if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
	return null;
}

/** Returns a close reason when the destination must not be dialed, otherwise null. */
function blockedReason(streamType: number, hostname: string, port: number): number | null {
	if (port === 0 || hostname.length > 253) return CLOSE_REASON.InvalidInfo;
	if (streamType === STREAM_TYPE.UDP) {
		// DNS is the only datagram service here; it never dials the requested hostname
		return port === DNS_PORT ? null : CLOSE_REASON.HostBlocked;
	}
	if (streamType !== STREAM_TYPE.TCP) return CLOSE_REASON.HostBlocked;
	if (BLOCKED_PORTS.has(port)) return CLOSE_REASON.HostBlocked;
	if (!ALLOW_PRIVATE && isPrivateHost(hostname)) return CLOSE_REASON.HostBlocked;
	return null;
}

/** Best effort check for IP literals and local hostnames; names that resolve privately still pass. */
function isPrivateHost(hostname: string): boolean {
	const host = hostname.toLowerCase().replace(/^\[(.*)\]$/, '$1');
	if (host === 'localhost' || host.endsWith('.localhost')) return true;
	if (host === '::' || host === '::1') return true;
	if (host.startsWith('::ffff:')) return isPrivateIPv4(host.slice(7));
	if (host.includes(':')) return /^f[cd]/.test(host) || /^fe[89ab]/.test(host);
	return isPrivateIPv4(host);
}

function isPrivateIPv4(host: string): boolean {
	const parts = host.split('.');
	if (parts.length !== 4) return false;
	const octets = parts.map((part) => (/^\d{1,3}$/.test(part) ? Number(part) : NaN));
	if (octets.some((octet) => Number.isNaN(octet) || octet > 255)) return false;
	const [a, b] = octets;
	return (
		a === 0 ||
		a === 10 ||
		a === 127 ||
		(a === 169 && b === 254) ||
		(a === 172 && b >= 16 && b <= 31) ||
		(a === 192 && b === 168) ||
		(a === 100 && b >= 64 && b <= 127)
	);
}
