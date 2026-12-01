// Wisp protocol v2 packet encoding/decoding. All integers are little-endian.

export const PACKET_TYPE = {
	CONNECT: 0x01,
	DATA: 0x02,
	CONTINUE: 0x03,
	CLOSE: 0x04,
	INFO: 0x05,
} as const;

export const STREAM_TYPE = {
	TCP: 0x01,
	UDP: 0x02,
} as const;

export const CLOSE_REASON = {
	Unknown: 0x01,
	Voluntary: 0x02,
	NetworkError: 0x03,
	IncompatibleExtensions: 0x04,

	InvalidInfo: 0x41,
	UnreachableHost: 0x42,
	NoResponse: 0x43,
	ConnRefused: 0x44,
	TransferTimeout: 0x47,
	HostBlocked: 0x48,
	ConnThrottled: 0x49,

	ClientError: 0x81,
} as const;

export const EXTENSION = {
	UDP: 0x01,
} as const;

export const WISP_VERSION = 2;

const text_decoder = new TextDecoder();

export interface Packet {
	type: number;
	streamId: number;
	payload: Uint8Array;
}

export function parsePacket(bytes: Uint8Array): Packet | null {
	if (bytes.byteLength < 5) return null;
	const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	return {
		type: view.getUint8(0),
		streamId: view.getUint32(1, true),
		payload: bytes.subarray(5),
	};
}

function encode(type: number, streamId: number, payload: Uint8Array): Uint8Array {
	const bytes = new Uint8Array(5 + payload.byteLength);
	const view = new DataView(bytes.buffer);
	view.setUint8(0, type);
	view.setUint32(1, streamId, true);
	bytes.set(payload, 5);
	return bytes;
}

export function encodeData(streamId: number, data: Uint8Array): Uint8Array {
	return encode(PACKET_TYPE.DATA, streamId, data);
}

export function encodeContinue(streamId: number, bufferRemaining: number): Uint8Array {
	const payload = new Uint8Array(4);
	new DataView(payload.buffer).setUint32(0, bufferRemaining, true);
	return encode(PACKET_TYPE.CONTINUE, streamId, payload);
}

export function encodeClose(streamId: number, reason: number): Uint8Array {
	return encode(PACKET_TYPE.CLOSE, streamId, new Uint8Array([reason]));
}

export function encodeInfo(major: number, minor: number, extensions: Uint8Array = new Uint8Array(0)): Uint8Array {
	const payload = new Uint8Array(2 + extensions.byteLength);
	payload.set([major, minor], 0);
	payload.set(extensions, 2);
	return encode(PACKET_TYPE.INFO, 0, payload);
}

/** Encodes one extension: id, little-endian payload length, payload. */
export function encodeExtension(id: number, payload: Uint8Array = new Uint8Array(0)): Uint8Array {
	const bytes = new Uint8Array(5 + payload.byteLength);
	const view = new DataView(bytes.buffer);
	view.setUint8(0, id);
	view.setUint32(1, payload.byteLength, true);
	bytes.set(payload, 5);
	return bytes;
}

export interface ConnectInfo {
	streamType: number;
	port: number;
	hostname: string;
}

export function parseConnect(payload: Uint8Array): ConnectInfo | null {
	if (payload.byteLength < 3) return null;
	const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
	const hostname = text_decoder.decode(payload.subarray(3)).trim();
	if (hostname.length === 0) return null;
	return { streamType: view.getUint8(0), port: view.getUint16(1, true), hostname };
}

export function parseCloseReason(payload: Uint8Array): number {
	return payload.byteLength > 0 ? payload[0] : CLOSE_REASON.Unknown;
}
