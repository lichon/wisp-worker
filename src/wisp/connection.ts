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
} from './packets';
import { DEFAULT_STALL_TIMEOUT_MS, SEND_BUFFER_SIZE, WispStream, type Stream } from './stream';
import { DEFAULT_DOH_URL, DnsStream } from './dns';

const HANDSHAKE_TIMEOUT_MS = 10_000;
// the only UDP service a Worker can serve, relayed through DNS over HTTPS
const DNS_PORT = 53;

/** State for a single wisp websocket: handshake, packet routing and stream lifecycle. */
export class WispConnection {
	private readonly streams = new Map<number, Stream>();
	private ready = false;
	private closed = false;
	private handshakeTimer: ReturnType<typeof setTimeout> | null = null;

	constructor(
		private readonly ws: WebSocket,
		private readonly version: 1 | 2,
		private readonly dohUrl: string = DEFAULT_DOH_URL,
		readonly stallTimeoutMs: number = DEFAULT_STALL_TIMEOUT_MS,
	) {}

	/** Bytes queued for the client but not yet on the wire, the only backpressure signal available. */
	bufferedAmount(): number {
		return this.ws.bufferedAmount;
	}

	start(): void {
		this.ws.addEventListener('message', (event) => this.onMessage(event));
		this.ws.addEventListener('close', () => this.cleanup());
		this.ws.addEventListener('error', () => this.cleanup());

		if (this.version === 2) {
			// UDP is only offered for DNS, but the client needs the extension to open any UDP stream
			this.send(encodeInfo(WISP_VERSION, 0, encodeExtension(EXTENSION.UDP)));
			// the client must answer the INFO packet with its own INFO packet
			this.handshakeTimer = setTimeout(() => {
				if (!this.ready) this.ws.close(1002, 'wisp handshake timeout');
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

	private onMessage(event: MessageEvent): void {
		if (typeof event.data === 'string' || !(event.data instanceof ArrayBuffer)) {
			this.ws.close(1003, 'wisp packets must be binary');
			return;
		}

		const packet = parsePacket(new Uint8Array(event.data));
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
			this.ws.close(1002, 'expected a wisp INFO packet');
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
					? new DnsStream(this, streamId, this.dohUrl)
					: new WispStream(this, streamId, info.hostname, info.port, this.dohUrl);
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
		if (this.closed || this.ws.readyState !== 1) return;
		try {
			this.ws.send(bytes);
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

/** Returns a close reason when the destination must not be dialed, otherwise null. */
function blockedReason(streamType: number, hostname: string, port: number): number | null {
	if (port === 0 || hostname.length > 253) return CLOSE_REASON.InvalidInfo;
	if (streamType === STREAM_TYPE.UDP) {
		// DNS is the only datagram service here; it never dials the requested hostname
		return port === DNS_PORT ? null : CLOSE_REASON.HostBlocked;
	}
	if (streamType !== STREAM_TYPE.TCP) return CLOSE_REASON.HostBlocked;
	// Workers prohibit outbound connections on port 25
	if (port === 25) return CLOSE_REASON.HostBlocked;
	return null;
}
