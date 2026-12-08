// A minimal DERP client for the e2e harnesses: websocket framing, the nacl handshake with tweetnacl,
// and a frame queue. Also the helpers both harnesses need to boot the function under plain Deno.
//
// The boxes are sealed and opened with tweetnacl, so the function's own X25519/HSalsa20/XSalsa20/
// Poly1305 is always checked against an independent implementation.

import net from 'node:net';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import nacl from 'tweetnacl';

// byte strings: 'DERP🔑' is 8 bytes but only 6 JavaScript characters
export const MAGIC = Buffer.from('DERP🔑');
export const DISCO_MAGIC = Buffer.from('TS💬');

export const FrameServerKey = 0x01;
export const FrameClientInfo = 0x02;
export const FrameServerInfo = 0x03;
export const FrameSendPacket = 0x04;
export const FrameRecvPacket = 0x05;
export const FrameKeepAlive = 0x06;
export const FrameNotePreferred = 0x07;
export const FramePeerGone = 0x08;
export const FrameWatchConns = 0x10;
export const FramePing = 0x12;
export const FramePong = 0x13;

export const BOOT_TIMEOUT_MS = 45_000;

export function encodeFrame(type, payload = Buffer.alloc(0)) {
	const header = Buffer.alloc(5);
	header[0] = type;
	header.writeUInt32BE(payload.length, 1);
	return Buffer.concat([header, payload]);
}

export function sleep(ms) {
	return new Promise((resolve) => setTimeout(resolve, ms));
}

export function withTimeout(promise, ms, name) {
	let timer;
	const timeout = new Promise((_, reject) => {
		timer = setTimeout(() => reject(new Error(`${name} timed out after ${ms}ms`)), ms);
	});
	return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

export function freePort() {
	return new Promise((resolve, reject) => {
		const server = net.createServer();
		server.on('error', reject);
		server.listen(0, '127.0.0.1', () => {
			const { port } = server.address();
			server.close(() => resolve(port));
		});
	});
}

export function killTree(child) {
	if (!child || child.exitCode !== null) return;
	if (process.platform === 'win32') {
		spawnSync('taskkill', ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore' });
	} else {
		child.kill('SIGKILL');
	}
}

/** A DERP client: websocket framing, the nacl handshake, and a frame queue. */
export class DerpClient {
	/** `keyPair` reuses a node identity, e.g. to simulate a client reconnecting after a drop. */
	static async connect(url, keyPair) {
		const ws = new WebSocket(url, 'derp');
		ws.binaryType = 'arraybuffer';
		await new Promise((resolve, reject) => {
			ws.addEventListener('open', resolve, { once: true });
			ws.addEventListener('error', () => reject(new Error(`websocket to ${url} failed`)), { once: true });
		});
		const client = new DerpClient(ws, keyPair);
		await client.handshake();
		return client;
	}

	constructor(ws, keyPair) {
		this.ws = ws;
		this.keyPair = keyPair;
		this.received = [];
		this.waiters = new Set();
		this.pending = Buffer.alloc(0);
		this.closed = new Promise((resolve) => ws.addEventListener('close', (event) => resolve(event), { once: true }));
		ws.addEventListener('message', (event) => this.onMessage(Buffer.from(event.data)));
	}

	onMessage(chunk) {
		this.pending = Buffer.concat([this.pending, chunk]);
		while (this.pending.length >= 5) {
			const length = this.pending.readUInt32BE(1);
			if (this.pending.length < 5 + length) return;
			const frame = { type: this.pending[0], payload: Buffer.from(this.pending.subarray(5, 5 + length)) };
			this.pending = this.pending.subarray(5 + length);
			const waiter = this.waiters.values().next().value;
			if (waiter) {
				this.waiters.delete(waiter);
				clearTimeout(waiter.timer);
				waiter.resolve(frame);
			} else {
				this.received.push(frame);
			}
		}
	}

	nextFrame(timeoutMs = 5000) {
		const frame = this.received.shift();
		if (frame) return Promise.resolve(frame);
		return new Promise((resolve, reject) => {
			const waiter = {
				resolve,
				timer: setTimeout(() => {
					this.waiters.delete(waiter);
					reject(new Error('timed out waiting for a frame'));
				}, timeoutMs),
			};
			this.waiters.add(waiter);
		});
	}

	async expect(frameType, timeoutMs = 5000) {
		const deadline = Date.now() + timeoutMs;
		for (;;) {
			const frame = await this.nextFrame(Math.max(1, deadline - Date.now()));
			if (frame.type === frameType) return frame.payload;
			// keepalives arrive whenever the server feels like it and answer nothing
			if (frame.type === FrameKeepAlive) continue;
			throw new Error(`expected frame 0x${frameType.toString(16)}, got 0x${frame.type.toString(16)}`);
		}
	}

	async handshake() {
		const payload = await this.expect(FrameServerKey);
		if (!payload.subarray(0, MAGIC.length).equals(MAGIC)) throw new Error('server key frame has no DERP magic');
		this.serverKey = payload.subarray(MAGIC.length, MAGIC.length + 32);
		this.keyPair ??= nacl.box.keyPair();

		const nonce = nacl.randomBytes(24);
		const info = nacl.box(Buffer.from(JSON.stringify({ version: 2, CanAckPings: true })), nonce, this.serverKey, this.keyPair.secretKey);
		this.send(FrameClientInfo, Buffer.concat([Buffer.from(this.keyPair.publicKey), nonce, info]));

		const serverInfo = await this.expect(FrameServerInfo);
		const opened = nacl.box.open(serverInfo.subarray(24), serverInfo.subarray(0, 24), this.serverKey, this.keyPair.secretKey);
		if (!opened) throw new Error('cannot open FrameServerInfo');
		this.serverInfo = JSON.parse(Buffer.from(opened).toString());
		if (this.serverInfo.version !== 2) throw new Error(`server info version ${this.serverInfo.version}, want 2`);
	}

	/** The isolate that answered, as advertised in FrameServerInfo. */
	get isolate() {
		return this.serverInfo?.isolate;
	}

	get key() {
		return Buffer.from(this.keyPair.publicKey);
	}

	send(type, payload) {
		this.ws.send(encodeFrame(type, payload));
	}

	close() {
		this.ws.close();
	}
}

/** A packet that looks like a disco wrapper, which is what triggers FramePeerGone. */
export function discoPacket() {
	return Buffer.concat([DISCO_MAGIC, Buffer.alloc(32), Buffer.alloc(24)]);
}

/**
 * Boots scripts/e2e/serve-supabase.ts under plain Deno and waits until it answers on `port`.
 * `env` is merged over the current environment, so a harness can set DERP_BUS, DERP_ISOLATE_ID, ...
 */
export function startSupabaseFunction(port, env = {}) {
	const child = spawn(
		process.env.DENO ?? 'deno',
		['run', '--allow-net', '--allow-env', fileURLToPath(new URL('./serve-supabase.ts', import.meta.url))],
		{ stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, PORT: String(port), ...env } },
	);
	let output = '';
	child.stdout.on('data', (chunk) => (output += chunk));
	child.stderr.on('data', (chunk) => (output += chunk));

	const ready = (async () => {
		const deadline = Date.now() + BOOT_TIMEOUT_MS;
		while (Date.now() < deadline) {
			if (child.exitCode !== null) throw new Error(`supabase function exited early:\n${output}`);
			try {
				const response = await fetch(`http://127.0.0.1:${port}/functions/v1/derp`, { signal: AbortSignal.timeout(1000) });
				await response.text();
				return;
			} catch {
				await sleep(200);
			}
		}
		throw new Error(`supabase function did not become ready:\n${output}`);
	})();

	return { child, ready, output: () => output };
}
