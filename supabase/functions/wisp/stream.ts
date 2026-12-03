import { CLOSE_REASON } from './packets.ts';
import type { WispConnection } from './connection.ts';

// Number of DATA packets the client may have queued before it has to wait for a CONTINUE packet.
export const SEND_BUFFER_SIZE = 128;
const READ_BUFFER_SIZE = 16 * 1024;

// Wisp has no flow control towards the client (CONTINUE only travels server to client), so the
// only signal that the client is keeping up is the websocket backlog. Above the high water mark the
// upstream socket is not read, which closes its TCP window; reading resumes once it has drained to
// the low water mark, so a paused stream is never limited to a single chunk per poll.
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
 * A single proxied TCP stream. Reads from the Deno socket are forwarded to the
 * websocket as DATA packets, DATA packets from the websocket are buffered and written
 * to the socket in order.
 */
export class WispStream implements Stream {
	private tcp: Deno.TcpConn | null = null;
	private queue: Uint8Array[] = [];
	private wake: (() => void) | null = null;
	private packetsSent = 0;
	private closed = false;

	constructor(
		private readonly connection: WispConnection,
		readonly streamId: number,
		readonly hostname: string,
		readonly port: number,
	) {}

	async open(): Promise<void> {
		let tcp: Deno.TcpConn;
		try {
			tcp = await Deno.connect({ hostname: this.hostname, port: this.port });
		} catch (error) {
			this.connection.closeStream(this.streamId, connectErrorReason(error));
			return;
		}

		if (this.closed) {
			closeQuietly(tcp);
			return;
		}

		this.tcp = tcp;
		void this.readLoop();
		void this.writeLoop();
	}

	/** Queue data received from the client. */
	push(data: Uint8Array): void {
		if (this.closed || data.byteLength === 0) return;
		if (this.queue.length >= SEND_BUFFER_SIZE) {
			// the client ignored the advertised buffer, drop the stream instead of buffering forever
			this.connection.closeStream(this.streamId, CLOSE_REASON.ConnThrottled);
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
		if (this.tcp !== null) closeQuietly(this.tcp);
		this.tcp = null;
	}

	private async readLoop(): Promise<void> {
		const buffer = new Uint8Array(READ_BUFFER_SIZE);
		try {
			while (true) {
				const size = await this.tcp!.read(buffer);
				if (size === null) break;
				if (size > 0) this.connection.sendData(this.streamId, buffer.slice(0, size));
				if (!(await this.drained())) {
					// the client stopped reading, drop the stream instead of holding onto the socket
					this.connection.closeStream(this.streamId, CLOSE_REASON.TransferTimeout);
					return;
				}
			}
			this.connection.closeStream(this.streamId, CLOSE_REASON.Voluntary);
		} catch {
			this.connection.closeStream(this.streamId, CLOSE_REASON.NetworkError);
		}
	}

	/** Waits for the client to consume the websocket backlog, false when it stopped reading. */
	private async drained(): Promise<boolean> {
		let queued = this.connection.bufferedAmount();
		if (queued <= DOWNSTREAM_HIGH_WATER) return true;
		let lastProgress = Date.now();
		while (queued > DOWNSTREAM_LOW_WATER) {
			if (this.closed) return false;
			await new Promise((resolve) => setTimeout(resolve, DOWNSTREAM_POLL_MS));
			const next = this.connection.bufferedAmount();
			if (next < queued) lastProgress = Date.now();
			queued = next;
			if (Date.now() - lastProgress >= this.connection.stallTimeoutMs) return false;
		}
		return true;
	}

	private async writeLoop(): Promise<void> {
		try {
			while (true) {
				const chunk = await this.nextChunk();
				if (chunk === null) break;
				await writeAll(this.tcp!, chunk);
				this.packetsSent++;
				if (this.packetsSent % (SEND_BUFFER_SIZE / 2) === 0) {
					this.connection.sendContinue(this.streamId, SEND_BUFFER_SIZE - this.queue.length);
				}
			}
		} catch {
			this.connection.closeStream(this.streamId, CLOSE_REASON.NetworkError);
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

async function writeAll(tcp: Deno.TcpConn, chunk: Uint8Array): Promise<void> {
	let offset = 0;
	while (offset < chunk.byteLength) {
		offset += await tcp.write(chunk.subarray(offset));
	}
}

function closeQuietly(tcp: Deno.TcpConn): void {
	try {
		tcp.close();
	} catch {
		// already closed
	}
}

function connectErrorReason(error: unknown): number {
	const name = error instanceof Error ? error.name : '';
	switch (name) {
		case 'ConnectionRefused':
			return CLOSE_REASON.ConnRefused;
		case 'TimedOut':
			return CLOSE_REASON.NoResponse;
		case 'HostUnreachable':
		case 'NetworkUnreachable':
		case 'AddrNotAvailable':
		case 'NotFound':
			return CLOSE_REASON.UnreachableHost;
		case 'NotCapable':
		case 'PermissionDenied':
			return CLOSE_REASON.HostBlocked;
		default:
			return CLOSE_REASON.NetworkError;
	}
}
