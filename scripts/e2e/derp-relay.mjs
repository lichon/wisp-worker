#!/usr/bin/env node
// End-to-end check for the Supabase DERP relay (supabase/functions/derp) on a single instance: two
// DERP clients over websockets do the real nacl handshake, relay a packet to each other, get
// FramePeerGone for an unknown destination, have pings echoed and receive keepalives.
//
//   node scripts/e2e/derp-relay.mjs
//
// Exits non-zero when any check fails. Cross-isolate relaying is scripts/e2e/derp-notify.mjs.

import {
	DerpClient,
	FrameKeepAlive,
	FrameNotePreferred,
	FramePeerGone,
	FramePing,
	FramePong,
	FrameSendPacket,
	FrameWatchConns,
	FrameRecvPacket,
	discoPacket,
	freePort,
	killTree,
	startSupabaseFunction,
	withTimeout,
} from './derp-client.mjs';
import nacl from 'tweetnacl';

const CHECK_TIMEOUT_MS = 10_000;
const SUPABASE_URL = process.argv.includes('--url') ? process.argv[process.argv.indexOf('--url') + 1] : undefined;

let failures = 0;

async function check(name, fn) {
	const started = Date.now();
	try {
		await withTimeout(fn(), CHECK_TIMEOUT_MS, name);
		console.log(`ok   ${name} (${Date.now() - started}ms)`);
	} catch (error) {
		failures++;
		console.error(`FAIL ${name} (${Date.now() - started}ms)\n${error?.stack ?? error}`);
	}
}

const port = await freePort();
const server = SUPABASE_URL === undefined ? startSupabaseFunction(port, { DERP_KEEPALIVE_MS: '200' }) : undefined;
const httpUrl = SUPABASE_URL ?? `http://127.0.0.1:${port}/functions/v1/derp`;
const wsUrl = httpUrl.replace(/^http/, 'ws');

const clients = [];
async function connect() {
	const client = await DerpClient.connect(wsUrl);
	clients.push(client);
	return client;
}

try {
	if (server !== undefined) {
		await server.ready;
		console.log(`supabase function ready on ${wsUrl}`);
	} else {
		console.log(`testing ${wsUrl}`);
	}

	await check('plain http request answers with the text body', async () => {
		const response = await fetch(httpUrl);
		const body = await response.text();
		if (response.status !== 200 || !body.includes('derp server'))
			throw new Error(`status ${response.status}, body ${JSON.stringify(body)}`);
	});

	await check('the derp map endpoint describes this deployment', async () => {
		const response = await fetch(`${httpUrl}?derpmap=1`);
		if (!(response.headers.get('content-type') ?? '').includes('json')) throw new Error('map is not JSON');
		const map = await response.json();
		const node = map.Regions['1'].Nodes[0];
		if (node.HostName !== new URL(httpUrl).hostname) throw new Error(`map host ${node.HostName}`);
		if (node.DERPPort !== 443 || node.STUNPort !== 3478) throw new Error(`map ports ${node.DERPPort}/${node.STUNPort}`);
		if (typeof node.STUNTestIP !== 'string') throw new Error('map has no STUNTestIP');
		const bilibili = await (await fetch(`${httpUrl}?derpmap=1&stun=bilibili`)).json();
		if (bilibili.Regions['1'].Nodes[0].STUNTestIP === node.STUNTestIP) throw new Error('?stun= did not change the STUN server');
	});

	await check('handshake negotiates the derp subprotocol and unlocks FrameServerInfo', async () => {
		const client = await connect();
		if (client.ws.protocol !== 'derp') throw new Error(`subprotocol ${JSON.stringify(client.ws.protocol)}`);
	});

	await check('a packet is relayed to the destination node key with the sender as source', async () => {
		const [a, b] = await Promise.all([connect(), connect()]);
		if (a.isolate !== b.isolate) {
			// cross-isolate relaying needs the pg_notify bus, see derp-notify.mjs
			console.log('skip a packet is relayed: the clients landed on different isolates');
			return;
		}
		const packet = Buffer.from('wireguard-ish payload');
		a.send(FrameSendPacket, Buffer.concat([b.key, packet]));
		const relayed = await b.expect(FrameRecvPacket);
		if (!relayed.subarray(0, 32).equals(a.key)) throw new Error('FrameRecvPacket has the wrong source key');
		if (!relayed.subarray(32).equals(packet)) throw new Error('FrameRecvPacket has the wrong payload');
	});

	await check('an unknown destination answers FramePeerGone for a disco packet', async () => {
		const a = await connect();
		const unknown = nacl.randomBytes(32);
		a.send(FrameSendPacket, Buffer.concat([unknown, discoPacket()]));
		const gone = await a.expect(FramePeerGone);
		if (!gone.subarray(0, 32).equals(Buffer.from(unknown))) throw new Error('FramePeerGone has the wrong key');
		if (gone[32] !== 0x01) throw new Error(`FramePeerGone reason ${gone[32]}, want 1 (NotHere)`);
	});

	await check('an unknown destination stays silent for packets that are not disco', async () => {
		const a = await connect();
		a.send(FrameSendPacket, Buffer.concat([nacl.randomBytes(32), Buffer.from('not disco at all')]));
		const until = Date.now() + 400;
		while (Date.now() < until) {
			let frame;
			try {
				frame = await a.nextFrame(until - Date.now());
			} catch {
				return;
			}
			if (frame.type === FramePeerGone) throw new Error('FramePeerGone for a packet that is not a disco wrapper');
		}
	});

	await check('a ping is echoed as a pong', async () => {
		const a = await connect();
		const ping = nacl.randomBytes(8);
		a.send(FramePing, ping);
		const pong = await a.expect(FramePong);
		if (!pong.equals(Buffer.from(ping))) throw new Error('pong does not echo the ping');
	});

	if (SUPABASE_URL === undefined) {
		await check('keepalives arrive on an idle connection', async () => {
			const a = await connect();
			await a.expect(FrameKeepAlive, 2000);
		});
	}

	await check('notePreferred is accepted and the connection stays usable', async () => {
		const a = await connect();
		a.send(FrameNotePreferred, Buffer.from([1]));
		const ping = nacl.randomBytes(8);
		a.send(FramePing, ping);
		const pong = await a.expect(FramePong);
		if (!pong.equals(Buffer.from(ping))) throw new Error('pong does not echo the ping');
	});

	await check('mesh frames are rejected', async () => {
		const a = await connect();
		a.send(FrameWatchConns);
		const event = await withTimeout(a.closed, 3000, 'close');
		if (event.code === 1005 || event.code === 1006) throw new Error(`closed with ${event.code}, want a policy violation`);
	});
} finally {
	for (const client of clients) client.close();
	if (server !== undefined) killTree(server.child);
}

if (failures > 0) {
	console.error(`\n${failures} check(s) failed\n${server?.output() ?? ''}`);
	process.exit(1);
}
console.log('\nall derp checks passed');
