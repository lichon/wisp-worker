// A DERP relay served as a Supabase Edge Function. A DERP client reaches it with a plain websocket
// GET offering the `derp` subprotocol; see https://pkg.go.dev/tailscale.com/derp for the protocol.
//
// The peer table lives in one isolate. With `DERP_BUS=notify` the isolates relay through `pg_notify`
// so peers can reach each other across isolates; without it a packet only reaches a peer that landed
// on the same isolate. `/ts2021` is not served here: it is the control-plane protocol (a POST that
// hijacks the TCP connection, then Noise IK and h2c), which Deno cannot do.

// --- NaCl box (X25519 + XSalsa20-Poly1305), which is what the handshake frames are sealed with ---
//
// Deno has no XSalsa20-Poly1305 and its WebCrypto X25519 is not available on every edge runtime, so
// both halves live here. Only the handshake uses this, never a packet. The arithmetic is BigInt and
// therefore not constant time; the server key is generated per isolate and the handshake happens once
// per connection, so that is a deliberate trade.

const P = (1n << 255n) - 19n;
const A24 = 121665n;
const SIGMA = new Uint8Array([0x65, 0x78, 0x70, 0x61, 0x6e, 0x64, 0x20, 0x33, 0x32, 0x2d, 0x62, 0x79, 0x74, 0x65, 0x20, 0x6b]);
const ZERO16 = new Uint8Array(16);
const BASE_POINT = new Uint8Array(32);
BASE_POINT[0] = 9;

type BoxKeyPair = { publicKey: Uint8Array; privateKey: Uint8Array };

function decode(bytes: Uint8Array): bigint {
	let value = 0n;
	for (let i = bytes.length - 1; i >= 0; i--) value = (value << 8n) | BigInt(bytes[i]);
	return value;
}

function encode(value: bigint, length: number): Uint8Array {
	const out = new Uint8Array(length);
	for (let i = 0; i < length; i++) {
		out[i] = Number(value & 0xffn);
		value >>= 8n;
	}
	return out;
}

function modPow(base: bigint, exponent: bigint): bigint {
	let result = 1n;
	base %= P;
	while (exponent > 0n) {
		if (exponent & 1n) result = (result * base) % P;
		base = (base * base) % P;
		exponent >>= 1n;
	}
	return result;
}

/** X25519 scalar multiplication (RFC 7748). */
function scalarmult(scalar: Uint8Array, point: Uint8Array): Uint8Array {
	const k = scalar.slice(0, 32);
	k[0] &= 248;
	k[31] &= 127;
	k[31] |= 64;
	const n = decode(k);
	const x1 = decode(point) & ((1n << 255n) - 1n);

	let x2 = 1n;
	let z2 = 0n;
	let x3 = x1;
	let z3 = 1n;
	let swap = 0n;
	for (let t = 254; t >= 0; t--) {
		const bit = (n >> BigInt(t)) & 1n;
		swap ^= bit;
		if (swap === 1n) {
			[x2, x3] = [x3, x2];
			[z2, z3] = [z3, z2];
		}
		swap = bit;

		const a = (x2 + z2) % P;
		const b = (x2 - z2 + P) % P;
		const aa = (a * a) % P;
		const bb = (b * b) % P;
		const e = (aa - bb + P) % P;
		const c = (x3 + z3) % P;
		const d = (x3 - z3 + P) % P;
		const da = (d * a) % P;
		const cb = (c * b) % P;

		const sum = (da + cb) % P;
		x3 = (sum * sum) % P;
		const diff = (da - cb + P) % P;
		z3 = (((x1 * diff) % P) * diff) % P;
		x2 = (aa * bb) % P;
		z2 = (e * ((aa + A24 * e) % P)) % P;
	}
	if (swap === 1n) {
		[x2, x3] = [x3, x2];
		[z2, z3] = [z3, z2];
	}
	return encode((x2 * modPow(z2, P - 2n)) % P, 32);
}

function rotl(value: number, bits: number): number {
	return ((value << bits) | (value >>> (32 - bits))) >>> 0;
}

function quarterRound(x: Uint32Array, a: number, b: number, c: number, d: number): void {
	x[b] ^= rotl((x[a] + x[d]) >>> 0, 7);
	x[c] ^= rotl((x[b] + x[a]) >>> 0, 9);
	x[d] ^= rotl((x[c] + x[b]) >>> 0, 13);
	x[a] ^= rotl((x[d] + x[c]) >>> 0, 18);
}

function salsaState(key: Uint8Array, input: Uint8Array): Uint32Array {
	const x = new Uint32Array(16);
	const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
	const keyView = new DataView(key.buffer, key.byteOffset, key.byteLength);
	const sigma = new DataView(SIGMA.buffer);
	x[0] = sigma.getUint32(0, true);
	x[5] = sigma.getUint32(4, true);
	x[10] = sigma.getUint32(8, true);
	x[15] = sigma.getUint32(12, true);
	for (let i = 0; i < 4; i++) {
		x[1 + i] = keyView.getUint32(4 * i, true);
		x[6 + i] = view.getUint32(4 * i, true);
		x[11 + i] = keyView.getUint32(16 + 4 * i, true);
	}
	return x;
}

function rounds(x: Uint32Array): void {
	for (let i = 0; i < 10; i++) {
		// column rounds, then row rounds
		quarterRound(x, 0, 4, 8, 12);
		quarterRound(x, 5, 9, 13, 1);
		quarterRound(x, 10, 14, 2, 6);
		quarterRound(x, 15, 3, 7, 11);
		quarterRound(x, 0, 1, 2, 3);
		quarterRound(x, 5, 6, 7, 4);
		quarterRound(x, 10, 11, 8, 9);
		quarterRound(x, 15, 12, 13, 14);
	}
}

/** HSalsa20: the 32 byte subkey that turns Salsa20 into XSalsa20 and NaCl's box precomputation. */
function hsalsa20(key: Uint8Array, nonce: Uint8Array): Uint8Array {
	const x = salsaState(key, nonce);
	rounds(x);
	const out = new Uint8Array(32);
	const view = new DataView(out.buffer);
	[0, 5, 10, 15, 6, 7, 8, 9].forEach((word, i) => view.setUint32(4 * i, x[word], true));
	return out;
}

/** One 64 byte Salsa20 block for a 16 byte nonce-and-counter input. */
function salsaBlock(key: Uint8Array, input: Uint8Array): Uint8Array {
	const initial = salsaState(key, input);
	const x = initial.slice();
	rounds(x);
	const out = new Uint8Array(64);
	const view = new DataView(out.buffer);
	for (let i = 0; i < 16; i++) view.setUint32(4 * i, (x[i] + initial[i]) >>> 0, true);
	return out;
}

function salsaStream(key: Uint8Array, nonce: Uint8Array, length: number): Uint8Array {
	const input = new Uint8Array(16);
	input.set(nonce);
	const out = new Uint8Array(length);
	for (let offset = 0; offset < length; offset += 64) {
		const block = salsaBlock(key, input);
		out.set(block.subarray(0, Math.min(64, length - offset)), offset);
		for (let i = 8; i < 16; i++) {
			input[i] = (input[i] + 1) & 0xff;
			if (input[i] !== 0) break;
		}
	}
	return out;
}

/** XSalsa20 keystream: HSalsa20 of the first 16 nonce bytes keys a Salsa20 stream. */
function xsalsaStream(key: Uint8Array, nonce: Uint8Array, length: number): Uint8Array {
	return salsaStream(hsalsa20(key, nonce.subarray(0, 16)), nonce.subarray(16, 24), length);
}

const POLY_MODULUS = (1n << 130n) - 5n;

function poly1305(oneTimeKey: Uint8Array, message: Uint8Array): Uint8Array {
	const r = oneTimeKey.slice(0, 16);
	r[3] &= 15;
	r[7] &= 15;
	r[11] &= 15;
	r[15] &= 15;
	r[4] &= 252;
	r[8] &= 252;
	r[12] &= 252;
	const multiplier = decode(r);
	const pad = decode(oneTimeKey.subarray(16, 32));

	let accumulator = 0n;
	for (let offset = 0; offset < message.length; offset += 16) {
		const block = message.subarray(offset, Math.min(offset + 16, message.length));
		const padded = new Uint8Array(block.length + 1);
		padded.set(block);
		padded[block.length] = 1;
		accumulator = (((accumulator + decode(padded)) % POLY_MODULUS) * multiplier) % POLY_MODULUS;
	}
	return encode((accumulator + pad) % (1n << 128n), 16);
}

function equalConstantTime(a: Uint8Array, b: Uint8Array): boolean {
	if (a.length !== b.length) return false;
	let diff = 0;
	for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
	return diff === 0;
}

/** NaCl secretbox: Poly1305 tag followed by the XSalsa20 ciphertext. */
function secretboxSeal(message: Uint8Array, nonce: Uint8Array, key: Uint8Array): Uint8Array {
	const stream = xsalsaStream(key, nonce, 32 + message.length);
	const out = new Uint8Array(16 + message.length);
	for (let i = 0; i < message.length; i++) out[16 + i] = message[i] ^ stream[32 + i];
	out.set(poly1305(stream.subarray(0, 32), out.subarray(16)), 0);
	return out;
}

function secretboxOpen(box: Uint8Array, nonce: Uint8Array, key: Uint8Array): Uint8Array | null {
	if (box.length < 16) return null;
	const stream = xsalsaStream(key, nonce, 32 + box.length - 16);
	if (!equalConstantTime(poly1305(stream.subarray(0, 32), box.subarray(16)), box.subarray(0, 16))) return null;
	const out = new Uint8Array(box.length - 16);
	for (let i = 0; i < out.length; i++) out[i] = box[16 + i] ^ stream[32 + i];
	return out;
}

function beforenm(privateKey: Uint8Array, peerPublicKey: Uint8Array): Uint8Array {
	return hsalsa20(scalarmult(privateKey, peerPublicKey), ZERO16);
}

function generateKeyPair(privateKey?: Uint8Array): BoxKeyPair {
	const secret = privateKey ?? crypto.getRandomValues(new Uint8Array(32));
	return { privateKey: secret, publicKey: scalarmult(secret, BASE_POINT) };
}

function boxSeal(message: Uint8Array, nonce: Uint8Array, peerPublicKey: Uint8Array, keyPair: BoxKeyPair): Uint8Array {
	return secretboxSeal(message, nonce, beforenm(keyPair.privateKey, peerPublicKey));
}

function boxOpen(box: Uint8Array, nonce: Uint8Array, peerPublicKey: Uint8Array, keyPair: BoxKeyPair): Uint8Array | null {
	return secretboxOpen(box, nonce, beforenm(keyPair.privateKey, peerPublicKey));
}

// --- DERP framing: a one byte type, a big-endian uint32 payload length, then the payload ---

const MAGIC = new Uint8Array([0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91]); // "DERP🔑"
const DISCO_MAGIC = new Uint8Array([0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac]); // "TS💬"

const KEY_LEN = 32;
const NONCE_LEN = 24;
const MAX_PACKET_SIZE = 64 << 10;
// the largest frame a client may send: a send-packet header plus a full packet
const MAX_FRAME_LEN = KEY_LEN + MAX_PACKET_SIZE + 1024;

const FrameServerKey = 0x01;
const FrameClientInfo = 0x02;
const FrameServerInfo = 0x03;
const FrameSendPacket = 0x04;
const FrameRecvPacket = 0x05;
const FrameKeepAlive = 0x06;
const FrameNotePreferred = 0x07;
const FramePeerGone = 0x08;
const FrameWatchConns = 0x10;
const FrameForwardPacket = 0x0a;
const FrameClosePeer = 0x11;
const FramePing = 0x12;
const FramePong = 0x13;

const PeerGoneNotHere = 0x01;

type Frame = { type: number; payload: Uint8Array };

function encodeFrame(type: number, payload: Uint8Array = new Uint8Array(0)): Uint8Array {
	const frame = new Uint8Array(5 + payload.length);
	frame[0] = type;
	new DataView(frame.buffer).setUint32(1, payload.length);
	frame.set(payload, 5);
	return frame;
}

function looksLikeDisco(packet: Uint8Array): boolean {
	if (packet.length < DISCO_MAGIC.length + KEY_LEN + NONCE_LEN) return false;
	return DISCO_MAGIC.every((byte, i) => packet[i] === byte);
}

function toHex(key: Uint8Array): string {
	return Array.from(key, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

function fromHex(value: string): Uint8Array {
	const bytes = new Uint8Array(value.length / 2);
	for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(value.slice(2 * i, 2 * i + 2), 16);
	return bytes;
}

function concat(...parts: Uint8Array[]): Uint8Array {
	const out = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
	let offset = 0;
	for (const part of parts) {
		out.set(part, offset);
		offset += part.length;
	}
	return out;
}

/** Reassembles frames from websocket messages, which are arbitrary byte chunks. */
class FrameReader {
	private buffer = new Uint8Array(0);

	push(chunk: Uint8Array): void {
		const merged = new Uint8Array(this.buffer.length + chunk.length);
		merged.set(this.buffer);
		merged.set(chunk, this.buffer.length);
		this.buffer = merged;
	}

	next(): Frame | undefined {
		if (this.buffer.length < 5) return undefined;
		const length = new DataView(this.buffer.buffer, this.buffer.byteOffset).getUint32(1);
		if (length > MAX_FRAME_LEN) throw new Error(`frame too long: ${length}`);
		if (this.buffer.length < 5 + length) return undefined;
		const frame = { type: this.buffer[0], payload: this.buffer.slice(5, 5 + length) };
		this.buffer = this.buffer.subarray(5 + length);
		return frame;
	}
}

// --- The relay: handshake, peer table, packet forwarding ---

const PROTOCOL_VERSION = 2;
// how often a client is told the connection is still there; DERP clients time out after 2x KeepAlive
const KEEPALIVE_MS = positiveEnv('DERP_KEEPALIVE_MS') ?? 30_000;
// derpserver sends at most this many peer-gone frames per second
const PEER_GONE_BUDGET = 3;

const serverKeys: BoxKeyPair = generateKeyPair(privateKeyFromEnv());

/** Every client this isolate relays for, keyed by the hex of its node public key. */
const peers = new Map<string, RelayConnection>();

function positiveEnv(name: string): number | undefined {
	const value = Number(Deno.env.get(name) ?? '');
	return Number.isFinite(value) && value > 0 ? value : undefined;
}

function privateKeyFromEnv(): Uint8Array | undefined {
	const configured = Deno.env.get('DERP_PRIVATE_KEY');
	if (!configured) return undefined;
	const key = fromHex(configured);
	if (key.length !== KEY_LEN) throw new Error('DERP_PRIVATE_KEY must be 64 hex characters');
	return key;
}

class RelayConnection {
	private readonly socket: WebSocket;
	private readonly reader = new FrameReader();
	private nodeKey: Uint8Array | undefined;
	private keepalive: ReturnType<typeof setInterval> | undefined;
	private peerGoneBudget = PEER_GONE_BUDGET;
	private peerGoneRefilledAt = Date.now();

	constructor(socket: WebSocket) {
		this.socket = socket;
	}

	start(): void {
		this.socket.addEventListener('open', () => this.send(FrameServerKey, concat(MAGIC, serverKeys.publicKey)));
		this.socket.addEventListener('message', (event) => this.onMessage(event.data));
		this.socket.addEventListener('close', () => this.dispose());
		this.socket.addEventListener('error', () => this.dispose());
	}

	private onMessage(data: unknown): void {
		if (!(data instanceof ArrayBuffer)) {
			this.fail('binary messages only');
			return;
		}
		this.reader.push(new Uint8Array(data));
		try {
			for (let frame = this.reader.next(); frame !== undefined; frame = this.reader.next()) this.handleFrame(frame);
		} catch (error) {
			this.fail((error as Error).message);
		}
	}

	private handleFrame(frame: Frame): void {
		if (this.nodeKey === undefined) {
			if (frame.type !== FrameClientInfo) throw new Error(`expected FrameClientInfo, got 0x${frame.type.toString(16)}`);
			this.handleClientInfo(frame.payload);
			return;
		}

		switch (frame.type) {
			case FrameSendPacket:
				return this.handleSendPacket(frame.payload);
			case FrameNotePreferred:
				return; // only used for stats
			case FramePong:
				return;
			case FramePing:
				if (frame.payload.length < 8) throw new Error('short ping');
				// the server echoes the first 8 bytes, extra room is reserved for future use
				return void this.send(FramePong, frame.payload.subarray(0, 8));
			case FrameWatchConns:
			case FrameForwardPacket:
			case FrameClosePeer:
				throw new Error('mesh frames need a mesh key');
			default:
				return; // FrameHealth and FrameRestarting are server to client only
		}
	}

	private handleClientInfo(payload: Uint8Array): void {
		if (payload.length < KEY_LEN + NONCE_LEN + 16) throw new Error('short client info');
		const clientKey = payload.slice(0, KEY_LEN);
		const sealed = payload.subarray(KEY_LEN);
		const opened = boxOpen(sealed.subarray(NONCE_LEN), sealed.subarray(0, NONCE_LEN), clientKey, serverKeys);
		if (opened === null) throw new Error('cannot open client info');

		const info = JSON.parse(new TextDecoder().decode(opened)) as { meshKey?: string };
		if (info.meshKey) throw new Error('mesh keys are not supported');

		this.nodeKey = clientKey;
		// a reconnect can arrive before the old socket is reaped; the newest connection wins
		peers.set(toHex(clientKey), this);

		const nonce = crypto.getRandomValues(new Uint8Array(NONCE_LEN));
		const serverInfo = new TextEncoder().encode(JSON.stringify({ version: PROTOCOL_VERSION, isolate: ISOLATE }));
		this.send(FrameServerInfo, concat(nonce, boxSeal(serverInfo, nonce, clientKey, serverKeys)));

		this.keepalive = setInterval(() => this.send(FrameKeepAlive), KEEPALIVE_MS);
		debug(`peer ${short(clientKey)} registered`);
		bus?.announce();
	}

	private handleSendPacket(payload: Uint8Array): void {
		if (payload.length < KEY_LEN) throw new Error('short send packet');
		const destination = payload.subarray(0, KEY_LEN);
		const packet = payload.subarray(KEY_LEN);
		if (packet.length > MAX_PACKET_SIZE) throw new Error('packet too large');

		const key = toHex(destination);
		if (peers.get(key)?.deliver(concat(this.nodeKey!, packet))) return;

		if (owners.get(key) !== undefined && bus !== undefined) {
			const source = this.nodeKey!;
			void bus.forward(source, destination, packet).then((result) => {
				// 'too-large' means the peer is out there but cannot be reached through a notification;
				// answering FramePeerGone would claim a live peer is gone
				if (result === 'failed') this.peerGone(destination, packet);
			});
			return;
		}

		this.peerGone(destination, packet);
	}

	private peerGone(destination: Uint8Array, packet: Uint8Array): void {
		// derpserver only answers call-me-maybe packets, and rate limits the answer
		if (!looksLikeDisco(packet) || !this.allowPeerGone()) return;
		this.send(FramePeerGone, concat(destination, new Uint8Array([PeerGoneNotHere])));
	}

	/** Delivers a FrameRecvPacket payload (sender key + packet) to this peer. */
	deliver(payload: Uint8Array): boolean {
		return this.send(FrameRecvPacket, payload);
	}

	private send(type: number, payload?: Uint8Array): boolean {
		if (this.socket.readyState !== WebSocket.OPEN) return false;
		this.socket.send(encodeFrame(type, payload));
		return true;
	}

	private allowPeerGone(): boolean {
		const now = Date.now();
		if (now - this.peerGoneRefilledAt >= 1000) {
			this.peerGoneBudget = PEER_GONE_BUDGET;
			this.peerGoneRefilledAt = now;
		}
		if (this.peerGoneBudget <= 0) return false;
		this.peerGoneBudget--;
		return true;
	}

	private fail(reason: string): void {
		console.warn(`derp: closing connection: ${reason}`);
		this.dispose();
		try {
			this.socket.close(1002, reason.slice(0, 100));
		} catch {
			// already closing
		}
	}

	private dispose(): void {
		if (this.keepalive !== undefined) clearInterval(this.keepalive);
		this.keepalive = undefined;
		if (this.nodeKey === undefined) return;
		const key = toHex(this.nodeKey);
		if (peers.get(key) === this) peers.delete(key);
		this.nodeKey = undefined;
		bus?.unregister();
	}
}

// --- Cross-isolate bus (DERP_BUS=notify): packets travel inside pg_notify payloads, nothing is stored ---
//
//   q|<isolate>|<ms>                          ask every other isolate to announce its keys
//   o|<isolate>|<ms>|<hex,hex,...>            the node keys an isolate holds
//   p|<isolate>|<src hex>|<dst hex>|<base64>  one relayed packet
//
// pg_notify caps a payload at 8000 bytes, so a packet whose base64 pushes the message past
// BUS_MAX_MESSAGE is dropped; DERP clients send at most the WireGuard MTU (~1.4 KB) on this path.

const BUS_ENABLED = (Deno.env.get('DERP_BUS') ?? '').trim().toLowerCase() === 'notify';
// DERP_DEBUG=1 logs every bus decision, which is how cross-isolate relaying becomes visible in
// `supabase logs`. Off by default: relayed traffic would otherwise cost a log line per packet.
const DEBUG = ['1', 'true', 'yes'].includes((Deno.env.get('DERP_DEBUG') ?? '').trim().toLowerCase());
const ISOLATE = Deno.env.get('DERP_ISOLATE_ID') ?? Deno.env.get('SB_EXECUTION_ID') ?? crypto.randomUUID();
const BUS_CHANNEL = 'derp';
const BUS_MAX_MESSAGE = 7000;
const OWNER_REFRESH_MS = 10_000;
const OWNER_TTL_MS = 30_000;
// at most one ask-who-holds per isolate per this interval
const OWNER_ASK_INTERVAL_MS = 1_000;
const BUS_IDLE_STOP_MS = 15_000;
const BUS_RETRY_MS = 5_000;
// one ownership snapshot stays far below the notification limit at this many keys
const MAX_OWNED_KEYS = 40;

const owners = new Map<string, { isolate: string; seen: number }>();

function debug(message: string): void {
	if (DEBUG) console.log(`derp: ${message}`);
}

/** Node keys are 32 bytes; a prefix is enough to follow one in the logs. */
function short(key: Uint8Array | string): string {
	const hex = typeof key === 'string' ? key : toHex(key);
	return hex.slice(0, 8);
}

function describe(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

function toBase64(bytes: Uint8Array): string {
	let text = '';
	for (const byte of bytes) text += String.fromCharCode(byte);
	return btoa(text);
}

function fromBase64(text: string): Uint8Array {
	const decoded = atob(text);
	const bytes = new Uint8Array(decoded.length);
	for (let i = 0; i < decoded.length; i++) bytes[i] = decoded.charCodeAt(i);
	return bytes;
}

// --- Just enough PostgreSQL wire protocol for the bus: one session, LISTEN and NOTIFY ---
//
// The bus needs a long-lived session (transaction pooling drops LISTEN) and two statements, so rather
// than `npm:postgres@4.2.0` this speaks that subset of the frontend protocol itself: startup with
// SCRAM-SHA-256, cleartext or trust authentication, then the simple query protocol and
// NotificationResponse. MD5 is not implemented: PostgreSQL deprecates it and Supabase roles use SCRAM.

const PG_PROTOCOL = 196608;

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder();

function pgInt32(value: number): Uint8Array {
	const bytes = new Uint8Array(4);
	new DataView(bytes.buffer).setInt32(0, value);
	return bytes;
}

function pgCString(value: string): Uint8Array {
	return concat(utf8Encoder.encode(value), new Uint8Array(1));
}

/** A type byte, a length that counts itself but not the type, then the body. */
function pgMessage(type: string, body: Uint8Array): Uint8Array {
	return concat(utf8Encoder.encode(type), pgInt32(body.length + 4), body);
}

function pgReadCString(body: Uint8Array, offset: number): { value: string; next: number } {
	const end = body.indexOf(0, offset);
	return { value: utf8Decoder.decode(body.subarray(offset, end)), next: end + 1 };
}

/** ErrorResponse and NoticeResponse are tagged cstrings; the human text is the one tagged `M`. */
function pgErrorText(body: Uint8Array): string {
	let offset = 0;
	while (offset < body.length && body[offset] !== 0) {
		const code = String.fromCharCode(body[offset]);
		const field = pgReadCString(body, offset + 1);
		if (code === 'M') return field.value;
		offset = field.next;
	}
	return 'unknown postgres error';
}

function quoteIdent(value: string): string {
	return `"${value.replaceAll('"', '""')}"`;
}

function quoteLiteral(value: string): string {
	return `'${value.replaceAll("'", "''")}'`;
}

/** WebCrypto only accepts an ArrayBuffer-backed view; a plain Uint8Array may be typed over a shared one. */
function cryptoBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
	return new Uint8Array(bytes);
}

async function pbkdf2(password: string, salt: Uint8Array, iterations: number): Promise<Uint8Array> {
	const key = await crypto.subtle.importKey('raw', utf8Encoder.encode(password), 'PBKDF2', false, ['deriveBits']);
	const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: cryptoBytes(salt), iterations }, key, 256);
	return new Uint8Array(bits);
}

async function hmacSha256(key: Uint8Array, message: Uint8Array): Promise<Uint8Array> {
	const imported = await crypto.subtle.importKey('raw', cryptoBytes(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
	return new Uint8Array(await crypto.subtle.sign('HMAC', imported, cryptoBytes(message)));
}

function xor(left: Uint8Array, right: Uint8Array): Uint8Array {
	const out = new Uint8Array(left.length);
	for (let i = 0; i < left.length; i++) out[i] = left[i] ^ right[i];
	return out;
}

type PgTarget = {
	hostname: string;
	port: number;
	user: string;
	database: string;
	password: string | undefined;
	tls: boolean;
};

/** postgres://user:password@host:port/database?sslmode=..., which is the form Supabase hands out. */
function parseDatabaseUrl(url: string): PgTarget {
	const parsed = new URL(url);
	const local = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1' || parsed.hostname === '[::1]';
	const mode = parsed.searchParams.get('sslmode');
	const user = decodeURIComponent(parsed.username) || 'postgres';
	return {
		hostname: parsed.hostname.replace(/^\[(.*)\]$/, '$1'),
		port: parsed.port === '' ? 5432 : Number(parsed.port),
		user,
		database: decodeURIComponent(parsed.pathname.slice(1)) || user,
		password: parsed.password === '' ? undefined : decodeURIComponent(parsed.password),
		tls: mode !== 'disable' && mode !== 'allow' && (mode !== null || !local),
	};
}

/** PostgreSQL's SSLRequest message: length 8, code 80877103. */
const SSL_REQUEST = new Uint8Array([0, 0, 0, 8, 4, 210, 22, 47]);
const SSL_REQUEST_ACCEPTED = 0x53; // 'S'

/**
 * TLS the way libpq negotiates it: SSLRequest on the plaintext socket, then the connection is
 * upgraded. Supabase's database endpoint accepts an implicit TLS handshake and then hangs up
 * during startup, so `Deno.connectTls` on its own never gets a session.
 */
async function upgradeToTls(target: PgTarget): Promise<Deno.Conn> {
	const tcp = await Deno.connect({ hostname: target.hostname, port: target.port });
	try {
		let offset = 0;
		while (offset < SSL_REQUEST.length) offset += await tcp.write(SSL_REQUEST.subarray(offset));
		const answer = new Uint8Array(1);
		if ((await tcp.read(answer)) === null) throw new Error('postgres closed the socket on SSLRequest');
		if (answer[0] !== SSL_REQUEST_ACCEPTED) throw new Error(`postgres refused TLS: 0x${answer[0].toString(16)}`);
		return await Deno.startTls(tcp, { hostname: target.hostname });
	} catch (error) {
		try {
			tcp.close();
		} catch {
			// already closed
		}
		throw error;
	}
}

type PgLinkOptions = {
	channel: string;
	applicationName: string;
	onNotification: (payload: string) => void;
	/** Called when the socket drops by itself; an explicit `close()` does not call it. */
	onClose: (error: unknown) => void;
};

/** One session-mode connection that LISTENs on a channel and NOTIFYs on the same socket. */
class PgLink {
	private buffered: Uint8Array = new Uint8Array(0);
	private pending: { resolve: () => void; reject: (error: Error) => void }[] = [];
	private failure: Error | undefined;
	private closed = false;

	private constructor(
		private readonly conn: Deno.Conn,
		private readonly options: PgLinkOptions,
	) {}

	/** Connects, authenticates and LISTENs, so a link that resolves is already receiving. */
	static async open(url: string, options: PgLinkOptions): Promise<PgLink> {
		const target = parseDatabaseUrl(url);
		const conn = target.tls
			? await upgradeToTls(target)
			: await Deno.connect({ hostname: target.hostname, port: target.port });
		const link = new PgLink(conn, options);
		try {
			await link.startup(target);
			// the read loop has to own the socket before the first query, or its answer is never read
			void link.readLoop();
			await link.query(`listen ${quoteIdent(options.channel)}`);
		} catch (error) {
			await link.close();
			throw error;
		}
		return link;
	}

	async notify(payload: string): Promise<void> {
		await this.query(`select pg_notify(${quoteLiteral(this.options.channel)}, ${quoteLiteral(payload)})`);
	}

	/** Sends Terminate and drops the socket; the read loop then ends without reporting an error. */
	async close(): Promise<void> {
		if (this.closed) return;
		this.closed = true;
		this.drain(new Error('postgres connection closed'));
		try {
			await this.write(pgMessage('X', new Uint8Array(0)));
		} catch {
			// the socket is already gone
		}
		try {
			this.conn.close();
		} catch {
			// already closed
		}
	}

	private async startup(target: PgTarget): Promise<void> {
		const parameters = [
			['user', target.user],
			['database', target.database],
			['application_name', this.options.applicationName],
			['client_encoding', 'UTF8'],
		];
		const body = concat(
			pgInt32(PG_PROTOCOL),
			...parameters.map(([key, value]) => concat(pgCString(key), pgCString(value))),
			new Uint8Array(1),
		);
		await this.write(concat(pgInt32(body.length + 4), body));

		let firstBare: string | undefined;
		let serverKey: Uint8Array | undefined;
		let authMessage: Uint8Array | undefined;

		for (;;) {
			const message = await this.readMessage();
			if (message === null) throw new Error('postgres closed the connection during startup');
			if (message.type === 'E') throw new Error(pgErrorText(message.body));
			if (message.type === 'Z') return;
			if (message.type !== 'R') continue;

			const code = new DataView(message.body.buffer, message.body.byteOffset, message.body.byteLength).getInt32(0);
			if (code === 0) continue;
			if ((code === 3 || code === 10) && target.password === undefined) throw new Error('postgres asked for a password and the url has none');

			if (code === 3) {
				// cleartext, which every hosted database only accepts over TLS
				await this.write(pgMessage('p', pgCString(target.password ?? '')));
				continue;
			}

			if (code === 10) {
				// choose SCRAM-SHA-256, never -PLUS: channel binding needs the server certificate
				firstBare = `n=,r=${toBase64(crypto.getRandomValues(new Uint8Array(18)))}`;
				const initial = utf8Encoder.encode(`n,,${firstBare}`);
				await this.write(pgMessage('p', concat(pgCString('SCRAM-SHA-256'), pgInt32(initial.length), initial)));
				continue;
			}

			if (code === 11) {
				if (firstBare === undefined) throw new Error('postgres continued a SCRAM exchange that never started');
				const serverFirst = utf8Decoder.decode(message.body.subarray(4));
				const fields = new Map(serverFirst.split(',').map((field) => [field.slice(0, 1), field.slice(2)]));
				const salted = await pbkdf2(target.password ?? '', fromBase64(fields.get('s') ?? ''), Number(fields.get('i')));
				const finalBare = `c=biws,r=${fields.get('r') ?? ''}`;
				authMessage = utf8Encoder.encode(`${firstBare},${serverFirst},${finalBare}`);
				const clientKey = await hmacSha256(salted, utf8Encoder.encode('Client Key'));
				const storedKey = new Uint8Array(await crypto.subtle.digest('SHA-256', cryptoBytes(clientKey)));
				const proof = xor(clientKey, await hmacSha256(storedKey, authMessage));
				serverKey = await hmacSha256(salted, utf8Encoder.encode('Server Key'));
				await this.write(pgMessage('p', utf8Encoder.encode(`${finalBare},p=${toBase64(proof)}`)));
				continue;
			}

			if (code === 12) {
				// the server proves it knows the password too, so a middlebox cannot fake the startup
				if (serverKey === undefined || authMessage === undefined) throw new Error('postgres ended a SCRAM exchange that never started');
				const signature = `v=${toBase64(await hmacSha256(serverKey, authMessage))}`;
				if (utf8Decoder.decode(message.body.subarray(4)) !== signature) throw new Error('postgres proved the wrong SCRAM signature');
				continue;
			}

			throw new Error(`postgres authentication code ${code} is not supported`);
		}
	}

	/** Runs one statement with the simple query protocol and waits for its ReadyForQuery. */
	private async query(sql: string): Promise<void> {
		if (this.closed) throw new Error('postgres connection is closed');
		let entry!: { resolve: () => void; reject: (error: Error) => void };
		const done = new Promise<void>((resolve, reject) => {
			this.pending.push((entry = { resolve, reject }));
		});
		try {
			await this.write(pgMessage('Q', pgCString(sql)));
		} catch (error) {
			this.pending.splice(this.pending.indexOf(entry), 1);
			throw error;
		}
		await done;
	}

	private async readLoop(): Promise<void> {
		try {
			for (;;) {
				const message = await this.readMessage();
				if (message === null) throw new Error('postgres closed the connection');
				this.handle(message);
			}
		} catch (error) {
			this.fail(error);
		}
	}

	private handle(message: { type: string; body: Uint8Array }): void {
		if (message.type === 'A') {
			// NotificationResponse: pid, channel, payload
			const channel = pgReadCString(message.body, 4);
			const payload = pgReadCString(message.body, channel.next);
			this.options.onNotification(payload.value);
			return;
		}
		if (message.type === 'E') {
			this.failure = new Error(pgErrorText(message.body));
			return;
		}
		if (message.type !== 'Z') return; // notices, parameter status and command tags carry nothing here
		const failure = this.failure;
		this.failure = undefined;
		const pending = this.pending.shift();
		if (pending === undefined) return;
		if (failure === undefined) pending.resolve();
		else pending.reject(failure);
	}

	private fail(error: unknown): void {
		this.drain(error instanceof Error ? error : new Error(String(error)));
		if (this.closed) return;
		this.closed = true;
		try {
			this.conn.close();
		} catch {
			// already closed
		}
		this.options.onClose(error);
	}

	private drain(error: Error): void {
		for (const pending of this.pending.splice(0)) pending.reject(error);
	}

	private async readMessage(): Promise<{ type: string; body: Uint8Array } | null> {
		const header = await this.readExact(5);
		if (header === null) return null;
		const length = new DataView(header.buffer, header.byteOffset, header.byteLength).getInt32(1) - 4;
		const body = await this.readExact(length);
		if (body === null) throw new Error('postgres closed the connection mid message');
		return { type: String.fromCharCode(header[0]), body };
	}

	/** null means the peer closed the socket cleanly between messages. */
	private async readExact(length: number): Promise<Uint8Array | null> {
		while (this.buffered.length < length) {
			const chunk = new Uint8Array(16 * 1024);
			const read = await this.conn.read(chunk);
			if (read === null) {
				if (this.buffered.length === 0) return null;
				throw new Error('postgres closed the connection mid message');
			}
			this.buffered = concat(this.buffered, chunk.subarray(0, read));
		}
		const out = this.buffered.slice(0, length);
		this.buffered = this.buffered.slice(length);
		return out;
	}

	private async write(bytes: Uint8Array): Promise<void> {
		let offset = 0;
		while (offset < bytes.length) offset += await this.conn.write(bytes.subarray(offset));
	}
}

class NotifyBus {
	private link: PgLink | undefined;
	private listening: Promise<boolean> | undefined;
	private refresh: ReturnType<typeof setInterval> | undefined;
	private idle: ReturnType<typeof setTimeout> | undefined;
	private retry: ReturnType<typeof setTimeout> | undefined;
	private ready = false;
	private retryAt = 0;
	private askedAt = 0;

	/**
	 * Opens the subscription. Called as soon as a websocket upgrade arrives, so LISTEN is live
	 * before the DERP handshake finishes: a peer that is reconnecting then never misses the
	 * packets the other side is already retransmitting at it.
	 */
	start(): Promise<boolean> {
		if (this.listening === undefined && Date.now() >= this.retryAt) this.listening = this.connect();
		return this.listening ?? Promise.resolve(false);
	}

	/**
	 * Called when a peer appears. Announce only once the subscription is live, otherwise another
	 * isolate could learn this key and forward to us before we are able to receive it.
	 */
	announce(): void {
		clearTimeout(this.idle);
		this.idle = undefined;
		void this.start().then(async (listening) => {
			if (listening) await this.publishOwnership();
		});
	}

	/** Called when a peer leaves: republish, and drop the connection once the isolate is idle. */
	unregister(): void {
		if (this.ready) void this.publishOwnership();
		if (this.idle !== undefined) return;
		this.idle = setTimeout(() => {
			this.idle = undefined;
			if (peers.size === 0) void this.stop();
		}, BUS_IDLE_STOP_MS);
	}

	/**
	 * A packet arrived here for a key this isolate does not hold, which means its ownership snapshot
	 * is stale. Ask every isolate to republish, so the sender learns where the peer is now.
	 * Rate limited: a burst of packets for one gone peer must not turn into a burst of queries.
	 */
	private askOwnership(destination: string): void {
		const now = Date.now();
		if (now - this.askedAt < OWNER_ASK_INTERVAL_MS) return;
		this.askedAt = now;
		debug(`bus: asking who holds ${short(destination)}`);
		void this.send(`q|${ISOLATE}|${now}`);
	}

	/** Returns 'too-large' when the packet does not fit a notification, 'failed' when the bus is down. */
	async forward(source: Uint8Array, destination: Uint8Array, packet: Uint8Array): Promise<'sent' | 'too-large' | 'failed'> {
		const notification = `p|${ISOLATE}|${toHex(source)}|${toHex(destination)}|${toBase64(packet)}`;
		if (notification.length > BUS_MAX_MESSAGE) {
			console.warn(`derp: dropping a ${packet.length} byte packet, base64 does not fit a notification`);
			return 'too-large';
		}
		const sent = await this.send(notification);
		if (sent) debug(`bus: forwarded ${packet.length}B ${short(source)} -> ${short(destination)}`);
		return sent ? 'sent' : 'failed';
	}

	private async connect(): Promise<boolean> {
		const url = Deno.env.get('DERP_BUS_URL') ?? Deno.env.get('SUPABASE_DB_URL');
		if (url === undefined || url.length === 0) {
			console.warn('derp: DERP_BUS=notify needs DERP_BUS_URL or SUPABASE_DB_URL');
			return false;
		}
		try {
			// a session-mode connection, not a pool: LISTEN lives as long as the socket
			this.link = await PgLink.open(url, {
				channel: BUS_CHANNEL,
				applicationName: `derp-${ISOLATE.slice(0, 8)}`,
				onNotification: (payload) => this.onNotification(payload),
				onClose: (error) => this.onLinkClosed(error),
			});
			this.ready = true;
			this.retryAt = 0;
			debug(`bus: listening on ${BUS_CHANNEL}`);
			this.refresh ??= setInterval(() => void this.publishOwnership(), OWNER_REFRESH_MS);
			// a fresh isolate knows nobody, so ask the others who they hold before anyone sends
			await this.send(`q|${ISOLATE}|${Date.now()}`);
			console.log(`derp: bus connected as isolate ${ISOLATE}`);
			debug(`bus: channel ${BUS_CHANNEL}, peers ${peers.size}, debug ${DEBUG}`);
			return true;
		} catch (error) {
			console.warn(`derp: bus connection failed: ${describe(error)}`);
			this.listening = undefined;
			this.retryAt = Date.now() + BUS_RETRY_MS;
			await this.stop();
			this.scheduleRetry();
			return false;
		}
	}

	/** The socket died while the isolate still holds peers: reconnect instead of relaying into a hole. */
	private onLinkClosed(error: unknown): void {
		console.warn(`derp: bus connection lost: ${describe(error)}`);
		this.link = undefined;
		this.ready = false;
		this.listening = undefined;
		this.retryAt = Date.now() + BUS_RETRY_MS;
		if (this.refresh !== undefined) clearInterval(this.refresh);
		this.refresh = undefined;
		this.scheduleRetry();
	}

	private scheduleRetry(): void {
		if (this.retry !== undefined || peers.size === 0) return;
		this.retry = setTimeout(() => {
			this.retry = undefined;
			// announce, not start: the other isolates must learn our keys again after a reconnect
			if (peers.size > 0) this.announce();
		}, BUS_RETRY_MS);
	}

	private async publishOwnership(): Promise<void> {
		const now = Date.now();
		for (const [key, owner] of owners) if (now - owner.seen > OWNER_TTL_MS) owners.delete(key);
		const keys = [...peers.keys()].slice(0, MAX_OWNED_KEYS);
		await this.send(`o|${ISOLATE}|${now}|${keys.join(',')}`);
	}

	private async send(notification: string): Promise<boolean> {
		if (!this.ready || this.link === undefined) return false;
		try {
			await this.link.notify(notification);
			return true;
		} catch (error) {
			console.warn(`derp: bus notify failed: ${describe(error)}`);
			this.ready = false;
			this.listening = undefined;
			this.retryAt = Date.now() + BUS_RETRY_MS;
			await this.stop();
			this.scheduleRetry();
			return false;
		}
	}

	private onNotification(notification: string): void {
		const parts = notification.split('|');
		if (parts.length < 3 || parts[1] === ISOLATE) return;

		if (parts[0] === 'q') {
			void this.publishOwnership();
			return;
		}

		if (parts[0] === 'o' && parts.length >= 4) {
			const snapshot = new Set(parts[3].split(',').filter((key) => key.length === KEY_LEN * 2));
			debug(`bus: ${parts[1].slice(0, 8)} holds ${snapshot.size} key(s)`);
			const now = Date.now();
			for (const [key, owner] of owners) if (owner.isolate === parts[1] && !snapshot.has(key)) owners.delete(key);
			for (const key of snapshot) owners.set(key, { isolate: parts[1], seen: now });
			return;
		}

		if (parts[0] === 'p' && parts.length === 5) {
			const peer = peers.get(parts[3]);
			if (peer === undefined) {
				debug(`bus: ${short(parts[3])} is not on this isolate, dropping ${parts[4].length}B`);
				this.askOwnership(parts[3]);
				return;
			}
			const packet = fromBase64(parts[4]);
			const delivered = peer.deliver(concat(fromHex(parts[2]), packet));
			debug(`bus: delivered ${packet.length}B ${short(parts[2])} -> ${short(parts[3])} from ${parts[1].slice(0, 8)} (${delivered})`);
		}
	}

	private async stop(): Promise<void> {
		if (this.ready) debug('bus: stopping');
		if (this.refresh !== undefined) clearInterval(this.refresh);
		this.refresh = undefined;
		clearTimeout(this.idle);
		this.idle = undefined;
		clearTimeout(this.retry);
		this.retry = undefined;
		const link = this.link;
		this.link = undefined;
		this.ready = false;
		this.listening = undefined;
		if (link !== undefined) await link.close();
	}
}

const bus = BUS_ENABLED ? new NotifyBus() : undefined;

// --- The endpoint ---

const DERP_PROTOCOL = 'derp';

// set by the Supabase edge runtime, absent when the function is served by plain Deno
const edgeRuntime = (globalThis as { EdgeRuntime?: { waitUntil(promise: Promise<unknown>): void } }).EdgeRuntime;

export default {
	fetch(request: Request): Response {
		if ((request.headers.get('Upgrade') ?? '').toLowerCase() !== 'websocket') {
			return new Response('derp server - connect with a DERP client over a websocket\n', {
				headers: { 'Content-Type': 'text/plain; charset=utf-8' },
			});
		}

		// DERP clients offer the `derp` subprotocol and expect it echoed back
		const offered = (request.headers.get('Sec-WebSocket-Protocol') ?? '')
			.split(',')
			.map((value) => value.trim().toLowerCase())
			.filter((value) => value.length > 0);
		const protocol = offered.includes(DERP_PROTOCOL) ? DERP_PROTOCOL : undefined;

		// prewarm the bus: the peer may be reconnecting mid-retransmission, so LISTEN must be live
		// before the handshake rather than after the first peer registers
		void bus?.start();

		// Deno closes idle websockets after 30s by default, relayed packets can be much rarer
		const { socket, response } = Deno.upgradeWebSocket(request, {
			protocol,
			idleTimeout: 0,
		});
		// Deno defaults to `blob`, the DERP protocol needs raw bytes
		socket.binaryType = 'arraybuffer';

		// the HTTP request is finished after the upgrade, keep the isolate alive until the socket closes
		let resolveClosed!: () => void;
		const closed = new Promise<void>((resolve) => {
			resolveClosed = resolve;
		});
		socket.addEventListener('close', () => resolveClosed());
		socket.addEventListener('error', () => resolveClosed());
		edgeRuntime?.waitUntil(closed);

		new RelayConnection(socket).start();

		return response;
	},
};
