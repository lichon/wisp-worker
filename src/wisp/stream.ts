import { connect } from 'cloudflare:sockets';
import { CLOSE_REASON } from './packets';
import { resolveDialTarget } from './destination';
import type { WispConnection } from './connection';

// Number of DATA packets the client may have queued before it has to wait for a CONTINUE packet.
export const SEND_BUFFER_SIZE = 128;

// Wisp has no flow control towards the client (CONTINUE only travels server to client), so the only
// signal that the client is keeping up is the websocket backlog. Above the high water mark the
// upstream socket is not read, which closes its TCP window; reading resumes once the backlog drained
// to the low water mark, so a paused stream is not limited to a single chunk per poll.
const DOWNSTREAM_HIGH_WATER = 2 * 1024 * 1024;
const DOWNSTREAM_LOW_WATER = 512 * 1024;
const DOWNSTREAM_POLL_MS = 1;
// A client that has not consumed a single byte for this long loses the stream, freeing its socket.
export const DEFAULT_STALL_TIMEOUT_MS = 30_000;

/** Anything the connection can route client DATA packets into. */
export interface Stream {
	readonly streamId: number;
	open(): Promise<void> | void;
	push(data: Uint8Array): void;
	destroy(): void;
}

/**
 * A single proxied TCP stream. Reads from the Workers socket are forwarded to the
 * websocket as DATA packets, DATA packets from the websocket are buffered and written
 * to the socket in order.
 */
export class WispStream implements Stream {
	private socket: Socket | null = null;
	private reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
	private writer: WritableStreamDefaultWriter<Uint8Array> | null = null;
	private queue: Uint8Array[] = [];
	private wake: (() => void) | null = null;
	private packetsSent = 0;
	private closed = false;

	constructor(
		private readonly conn: WispConnection,
		readonly streamId: number,
		readonly hostname: string,
		readonly port: number,
		private readonly dohUrl: string,
	) {}

	async open(): Promise<void> {
		let socket: Socket;
		try {
			// Cloudflare's own IPv4s are refused by connect(), a Cloudflare target on 443 goes through NAT64
			const target = await resolveDialTarget(this.hostname, this.port, this.dohUrl);
			if (this.closed) return;
			if (target !== this.hostname) console.log(`dial ${this.hostname}:${this.port} -> ${target}`);
			try {
				socket = await this.dial(target);
			} catch (error) {
				// the NAT64 gateway is best effort, so keep the connection working the way it used to
				if (target === this.hostname) throw error;
				console.warn(`dial ${target} failed (${(error as Error).message}), falling back to ${this.hostname}`);
				socket = await this.dial(this.hostname);
			}
		} catch (error) {
			this.conn.closeStream(this.streamId, connectErrorReason(error));
			return;
		}

		this.socket = socket;
		if (this.closed) {
			socket.close().catch(() => {});
			return;
		}

		this.reader = socket.readable.getReader() as ReadableStreamDefaultReader<Uint8Array>;
		this.writer = socket.writable.getWriter() as WritableStreamDefaultWriter<Uint8Array>;
		this.readLoop();
		this.writeLoop();
	}

	/** Queue data received from the client. */
	push(data: Uint8Array): void {
		if (this.closed || data.byteLength === 0) return;
		if (this.queue.length >= SEND_BUFFER_SIZE) {
			// the client ignored the advertised buffer, drop the stream instead of buffering forever
			this.conn.closeStream(this.streamId, CLOSE_REASON.ConnThrottled);
			return;
		}
		this.queue.push(data);
		this.wake?.();
		this.wake = null;
	}

	destroy(): void {
		if (this.closed) return;
		this.closed = true;
		this.queue = [];
		this.wake?.();
		this.wake = null;
		this.socket?.close().catch(() => {});
		this.socket = null;
	}

	private async dial(hostname: string): Promise<Socket> {
		const socket = connect({ hostname, port: this.port });
		// a failed socket rejects `closed`; the read loop reports the failure instead
		socket.closed.catch(() => {});
		try {
			await socket.opened;
		} catch (error) {
			socket.close().catch(() => {});
			throw error;
		}
		return socket;
	}

	private async readLoop(): Promise<void> {
		try {
			while (true) {
				const { done, value } = await this.reader!.read();
				if (done) break;
				if (value && value.byteLength > 0) this.conn.sendData(this.streamId, value);
				if (!(await this.drained())) {
					// the client stopped reading, drop the stream instead of holding onto the socket
					this.conn.closeStream(this.streamId, CLOSE_REASON.TransferTimeout);
					return;
				}
			}
			this.conn.closeStream(this.streamId, CLOSE_REASON.Voluntary);
		} catch {
			this.conn.closeStream(this.streamId, CLOSE_REASON.NetworkError);
		}
	}

	/** Waits for the client to consume the websocket backlog, false once it stopped reading. */
	private async drained(): Promise<boolean> {
		let queued = this.conn.bufferedAmount();
		if (queued <= DOWNSTREAM_HIGH_WATER) return true;
		let lastProgress = Date.now();
		while (queued > DOWNSTREAM_LOW_WATER) {
			if (this.closed) return false;
			await new Promise((resolve) => setTimeout(resolve, DOWNSTREAM_POLL_MS));
			const next = this.conn.bufferedAmount();
			if (next < queued) lastProgress = Date.now();
			queued = next;
			if (Date.now() - lastProgress >= this.conn.stallTimeoutMs) return false;
		}
		return true;
	}

	private async writeLoop(): Promise<void> {
		try {
			while (true) {
				const chunk = await this.nextChunk();
				if (chunk === null) break;
				await this.writer!.write(chunk);
				this.packetsSent++;
				if (this.packetsSent % (SEND_BUFFER_SIZE / 2) === 0) {
					this.conn.sendContinue(this.streamId, SEND_BUFFER_SIZE - this.queue.length);
				}
			}
		} catch {
			this.conn.closeStream(this.streamId, CLOSE_REASON.NetworkError);
		}
	}

	private async nextChunk(): Promise<Uint8Array | null> {
		while (true) {
			const chunk = this.queue.shift();
			if (chunk !== undefined) return chunk;
			if (this.closed) return null;
			await new Promise<void>((resolve) => {
				this.wake = resolve;
			});
		}
	}
}

function connectErrorReason(error: unknown): number {
	const message = (error instanceof Error ? error.message : String(error)).toLowerCase();
	if (message.includes('cannot connect to the specified address')) return CLOSE_REASON.HostBlocked;
	if (message.includes('prohibited')) return CLOSE_REASON.HostBlocked;
	return CLOSE_REASON.NetworkError;
}
