import { CLOSE_REASON } from './packets.ts';
import { SEND_BUFFER_SIZE, type Stream } from './stream.ts';
import type { WispConnection } from './connection.ts';

// Deno Deploy has no UDP sockets, so DNS datagrams are relayed to a DNS over HTTPS resolver (RFC 8484).
const DOH_URL = Deno.env.get('DNS_DOH_URL') ?? 'https://cloudflare-dns.com/dns-query';
const DOH_CONTENT_TYPE = 'application/dns-message';
const DOH_TIMEOUT_MS = 5_000;

/**
 * A wisp UDP stream to port 53. Every DATA packet is one datagram and becomes one DNS over HTTPS
 * request; the resolver's answer is sent back as a DATA packet on the same stream.
 */
export class DnsStream implements Stream {
	private closed = false;
	private queued = 0;
	private pending: Promise<void> = Promise.resolve();

	constructor(
		private readonly connection: WispConnection,
		readonly streamId: number,
	) {}

	open(): void {
		// nothing to dial, the resolver is reached over HTTPS like any other fetch
	}

	push(data: Uint8Array): void {
		if (this.closed || data.byteLength === 0) return;
		if (this.queued >= SEND_BUFFER_SIZE) {
			// same limit as the TCP streams, a client that pipelines this deep is not waiting for answers
			this.connection.closeStream(this.streamId, CLOSE_REASON.ConnThrottled);
			return;
		}
		// queries are answered in the order they were asked, so the resolver stays in lockstep with the client
		this.queued++;
		this.pending = this.pending.then(() => {
			this.queued--;
			return this.query(data);
		});
	}

	destroy(): void {
		this.closed = true;
	}

	private async query(datagram: Uint8Array): Promise<void> {
		if (this.closed) return;
		try {
			const response = await fetch(DOH_URL, {
				method: 'POST',
				headers: { 'Content-Type': DOH_CONTENT_TYPE, Accept: DOH_CONTENT_TYPE },
				// a copy keeps the body an ArrayBuffer, which fetch accepts regardless of the source view
				body: datagram.slice().buffer,
				signal: AbortSignal.timeout(DOH_TIMEOUT_MS),
			});
			if (!response.ok) {
				this.connection.closeStream(this.streamId, CLOSE_REASON.NetworkError);
				return;
			}
			const answer = new Uint8Array(await response.arrayBuffer());
			if (!this.closed && answer.byteLength > 0) this.connection.sendData(this.streamId, answer);
		} catch (error) {
			const reason = (error as Error)?.name === 'TimeoutError' ? CLOSE_REASON.NoResponse : CLOSE_REASON.NetworkError;
			this.connection.closeStream(this.streamId, reason);
		}
	}
}
