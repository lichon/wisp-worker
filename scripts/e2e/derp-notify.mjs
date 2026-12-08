#!/usr/bin/env node
// End-to-end check for the cross-isolate pg_notify bus (DERP_BUS=notify) of supabase/functions/derp.
//
//   node scripts/e2e/derp-notify.mjs                     # two local instances, real Postgres from
//                                                        # DERP_BUS_URL (default: 127.0.0.1:54329)
//   node scripts/e2e/derp-notify.mjs --url <deployed>    # one deployed function, wait until the two
//                                                        # clients land on different isolates
//   node scripts/e2e/derp-notify.mjs --url-a <a> --url-b <b>
//
// Each client is only reachable through the bus in the first and last form, and in the `--url` form
// once the two clients report different isolate ids, so a pass proves packets crossed isolates.
// Local mode also proves nothing is stored: pg_notify carries the packet itself, there is no table.

import postgres from 'postgres';
import nacl from 'tweetnacl';
import {
	DerpClient,
	FramePeerGone,
	FramePing,
	FramePong,
	FrameRecvPacket,
	FrameSendPacket,
	discoPacket,
	freePort,
	killTree,
	sleep,
	startSupabaseFunction,
	withTimeout,
} from './derp-client.mjs';

const CHECK_TIMEOUT_MS = 15_000;
const DEFAULT_DB_URL = 'postgres://postgres@127.0.0.1:54329/postgres';

function argument(name) {
	const index = process.argv.indexOf(name);
	return index === -1 ? undefined : process.argv[index + 1];
}

const urlA = argument('--url-a') ?? argument('--url');
const urlB = argument('--url-b') ?? urlA;
const deployed = urlA !== undefined;
const databaseUrl = process.env.DERP_BUS_URL ?? DEFAULT_DB_URL;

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

const children = [];
const clients = [];
let localUrls = [];
async function connect(url) {
	const client = await DerpClient.connect(url);
	clients.push(client);
	return client;
}

/** Local mode: two `deno run` instances, each reporting a different isolate id. */
async function startLocalPair() {
	const [portA, portB] = await Promise.all([freePort(), freePort()]);
	for (const [port, isolate] of [
		[portA, 'iso-a'],
		[portB, 'iso-b'],
	]) {
		const server = startSupabaseFunction(port, {
			DERP_BUS: 'notify',
			DERP_BUS_URL: databaseUrl,
			DERP_ISOLATE_ID: isolate,
			DERP_KEEPALIVE_MS: '200',
			// the last check greps the instances' output for the bus debug lines
			DERP_DEBUG: '1',
		});
		children.push(server);
	}
	await Promise.all(children.map((server) => server.ready));
	return [`ws://127.0.0.1:${portA}/functions/v1/derp`, `ws://127.0.0.1:${portB}/functions/v1/derp`];
}

/** Deployed mode with one URL: retry until the two clients report different isolates. */
async function connectOnDifferentIsolates(url) {
	for (let attempt = 1; attempt <= 20; attempt++) {
		const a = await connect(url);
		const b = await connect(url);
		if (a.isolate !== b.isolate) return [a, b];
		a.close();
		b.close();
		clients.splice(clients.indexOf(a), 1);
		clients.splice(clients.indexOf(b), 1);
		await sleep(250);
	}
	throw new Error('could not get two clients onto different isolates; pass --url-b with a second deployment');
}

try {
	let pair;
	if (deployed) {
		console.log(`testing ${urlA}${urlB === urlA ? '' : ` and ${urlB}`}`);
		pair = urlB === urlA ? await connectOnDifferentIsolates(urlA) : [await connect(urlA), await connect(urlB)];
	} else {
		const [localA, localB] = await startLocalPair();
		localUrls = [localA, localB];
		console.log(`two instances ready on ${localA} and ${localB} (database ${databaseUrl})`);
		pair = [await connect(localA), await connect(localB)];
	}
	const [a, b] = pair;

	await check('the two clients are served by different isolates', async () => {
		if (a.isolate === undefined || b.isolate === undefined) throw new Error('FrameServerInfo carries no isolate id');
		if (a.isolate === b.isolate) throw new Error(`both clients are on isolate ${a.isolate}`);
	});

	await check('a packet crosses isolates through pg_notify', async () => {
		const packet = Buffer.from('cross-isolate payload');
		// ownership snapshots are broadcast, so the first packet can race the announcement and is
		// answered with FramePeerGone; a DERP client retries, so the check does too
		const until = Date.now() + 8000;
		while (Date.now() < until) {
			a.send(FrameSendPacket, Buffer.concat([b.key, packet]));
			let relayed;
			try {
				relayed = await b.expect(FrameRecvPacket, 50);
			} catch {
				continue;
			}
			if (!relayed.subarray(0, 32).equals(a.key)) throw new Error('FrameRecvPacket has the wrong source key');
			if (!relayed.subarray(32).equals(packet)) throw new Error('FrameRecvPacket has the wrong payload');
			return;
		}
		throw new Error('the packet never crossed the bus');
	});

	await check('the other direction crosses too', async () => {
		const packet = Buffer.from('and back');
		b.send(FrameSendPacket, Buffer.concat([a.key, packet]));
		const relayed = await a.expect(FrameRecvPacket, 5000);
		if (!relayed.subarray(32).equals(packet)) throw new Error('FrameRecvPacket has the wrong payload');
	});

	await check('a ping still round-trips on the same isolate', async () => {
		const ping = nacl.randomBytes(8);
		a.send(FramePing, ping);
		const pong = await a.expect(FramePong);
		if (!pong.equals(Buffer.from(ping))) throw new Error('pong does not echo the ping');
	});

	await check('an oversize packet is dropped quietly instead of marking the peer gone', async () => {
		// 6000 bytes base64s past the 7000 byte notification ceiling; the peer is still connected,
		// so FramePeerGone would be a lie and would tear down a working path
		a.send(FrameSendPacket, Buffer.concat([b.key, Buffer.alloc(6000, 7)]));
		const until = Date.now() + 600;
		while (Date.now() < until) {
			let frame;
			try {
				frame = await a.nextFrame(until - Date.now());
			} catch {
				break;
			}
			if (frame.type === FramePeerGone) throw new Error('FramePeerGone for a packet that was only too large to relay');
		}
		const ping = nacl.randomBytes(8);
		a.send(FramePing, ping);
		const pong = await a.expect(FramePong);
		if (!pong.equals(Buffer.from(ping))) throw new Error('pong does not echo the ping');
	});

	if (!deployed) {
		await check('a reconnecting peer receives bus packets the moment it is back', async () => {
			// reconnect with the same node identity, then immediately send it a packet over the bus:
			// the instance must already be listening, otherwise a retransmission would be lost
			const first = await connect(localUrls[0]);
			const keyPair = first.keyPair;
			first.close();
			await sleep(200);

			const back = await connect(localUrls[0], keyPair);
			const sql = postgres(databaseUrl, { max: 1, prepare: false, onnotice: () => {} });
			try {
				const payload = Buffer.from('retransmit after reconnect');
				const message = `p|iso-test|${'33'.repeat(32)}|${back.key.toString('hex')}|${payload.toString('base64')}`;
				const started = Date.now();
				await sql.notify('derp', message);
				const frame = await back.expect(FrameRecvPacket, 2000);
				if (frame.subarray(32).toString() !== payload.toString()) throw new Error('wrong payload after reconnect');
				console.log(`     resumed in ${Date.now() - started}ms`);
			} finally {
				await sql.end({ timeout: 1 });
			}
		});

		await check('a bus packet for an unknown key makes the isolate ask who holds it', async () => {
			// the previous check already made one instance ask, and asks are limited to one per
			// second per isolate; wait out that window so the count below is deterministic
			await sleep(1100);
			const sql = postgres(databaseUrl, { max: 1, prepare: false, onnotice: () => {} });
			try {
				// three packets in a row: the ask is rate limited, so each instance asks once
				const unknown = '22'.repeat(32);
				for (let i = 0; i < 3; i++) await sql.notify('derp', `p|iso-test|${'11'.repeat(32)}|${unknown}|aGVsbG8=`);
				await sleep(400);
			} finally {
				await sql.end({ timeout: 1 });
			}
			const output = children.map((server) => server.output()).join(String.fromCharCode(10));
			const asks = output.split(String.fromCharCode(10)).filter((line) => line.includes('asking who holds 22'));
			if (asks.length !== 2) throw new Error(`${asks.length} ask-who-holds line(s), want one per instance (2)`);
			const drops = output.split(String.fromCharCode(10)).filter((line) => line.includes('is not on this isolate, dropping'));
			if (drops.length < 2) throw new Error('the stray packets were not reported as dropped');
		});
	}

	await check('the destination is dropped once its isolate loses the peer', async () => {
		const peerKey = b.key;
		b.close();
		clients.splice(clients.indexOf(b), 1);

		// the ownership snapshot is published on disconnect, then the sender must stop believing in it
		const until = Date.now() + 8000;
		while (Date.now() < until) {
			a.send(FrameSendPacket, Buffer.concat([peerKey, discoPacket()]));
			try {
				const gone = await a.nextFrame(500);
				if (gone.type !== FramePeerGone) continue;
				if (!gone.payload.subarray(0, 32).equals(peerKey)) continue;
				if (gone.payload[32] !== 0x01) throw new Error(`FramePeerGone reason ${gone.payload[32]}, want 1 (NotHere)`);
				return;
			} catch (error) {
				if (error instanceof Error && error.message.startsWith('FramePeerGone reason')) throw error;
				// no answer yet, retry until the ownership entry is gone
			}
		}
		throw new Error('the sender still believes the disconnected peer is reachable');
	});

	if (!deployed) {
		await check('DERP_DEBUG=1 logs the forwarded and delivered packets', async () => {
			const output = children.map((server) => server.output()).join(String.fromCharCode(10));
			for (const line of ['bus: forwarded', 'bus: delivered', 'holds ']) {
				if (!output.includes(line)) throw new Error(`no ${JSON.stringify(line)} line in the bus logs`);
			}
			const delivered = output.split(String.fromCharCode(10)).filter((line) => line.includes('bus: delivered'));
			if (!delivered.some((line) => /from iso-/.test(line))) throw new Error('delivery line does not name the source isolate');
		});

		await check('nothing is stored: no relay table, no queued notifications', async () => {
			await sleep(300);
			const sql = postgres(databaseUrl, { max: 1, prepare: false, onnotice: () => {} });
			try {
				const [{ usage }] = await sql`select pg_notification_queue_usage() as usage`;
				const [{ tables }] = await sql`
					select count(*)::int as tables from pg_class
					 where relkind = 'r' and relname like 'derp%'
				`;
				if (Number(usage) > 0) throw new Error(`notification queue is ${usage} full, notifications are piling up`);
				if (Number(tables) !== 0) throw new Error(`${tables} derp table(s) exist, the bus must not store anything`);
			} finally {
				await sql.end({ timeout: 1 });
			}
		});
	}
} finally {
	for (const client of clients) client.close();
	for (const server of children) killTree(server.child);
}

if (failures > 0) {
	console.error(`\n${failures} check(s) failed\n${children.map((server) => server.output()).join('\n')}`);
	process.exit(1);
}
console.log('\nall derp notify checks passed');
