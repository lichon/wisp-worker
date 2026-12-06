#!/usr/bin/env node
// End-to-end check: run the server, dial a real TCP echo server through it with the
// wisp-js client (v1 and v2), send UDP/53 DNS queries, and assert on the proxied bytes.
//
//   node scripts/e2e/wisp-proxy.mjs              # the Cloudflare Worker, via `wrangler dev`
//   node scripts/e2e/wisp-proxy.mjs --supabase   # the Supabase Edge Function, via `deno run`
//
// Exits non-zero when any check fails.

import net from 'node:net';
import http from 'node:http';
import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { client } from '@mercuryworkshop/wisp-js/client';

const { ClientConnection } = client;

const CHECK_TIMEOUT_MS = 10_000;
const BOOT_TIMEOUT_MS = 45_000;
const SUPABASE = process.argv.includes('--supabase');
// keep in sync with NAT64_ENABLED in src/wisp/destination.ts
const NAT64_ENABLED = true;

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

function withTimeout(promise, ms, name) {
	let timer;
	const timeout = new Promise((_, reject) => {
		timer = setTimeout(() => reject(new Error(`${name} timed out after ${ms}ms`)), ms);
	});
	return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

function sleep(ms) {
	return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(predicate, what) {
	const deadline = Date.now() + CHECK_TIMEOUT_MS;
	while (Date.now() < deadline) {
		if (predicate()) return;
		await sleep(20);
	}
	throw new Error(`timed out waiting for ${what}`);
}

function freePort() {
	return new Promise((resolve, reject) => {
		const server = net.createServer();
		server.on('error', reject);
		server.listen(0, '127.0.0.1', () => {
			const { port } = server.address();
			server.close(() => resolve(port));
		});
	});
}

function killTree(child) {
	if (!child || child.exitCode !== null) return;
	if (process.platform === 'win32') {
		spawnSync('taskkill', ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore' });
	} else {
		child.kill('SIGKILL');
	}
}

/** TCP echo server that also records when an upstream connection is closed. */
function startEchoServer() {
	const sockets = new Set();
	let closed = 0;
	const server = net.createServer((socket) => {
		sockets.add(socket);
		socket.on('data', (data) => socket.write(data));
		socket.on('error', () => {});
		socket.on('close', () => {
			sockets.delete(socket);
			closed++;
		});
	});
	return new Promise((resolve) => {
		server.listen(0, '127.0.0.1', () => {
			resolve({
				port: server.address().port,
				closedCount: () => closed,
				close: () =>
					new Promise((done) => {
						for (const socket of sockets) socket.destroy();
						server.close(done);
					}),
			});
		});
	});
}

/** TCP server that writes as fast as the peer accepts, used to back up the websocket queue. */
function startFirehoseServer() {
	const sockets = new Set();
	let closed = 0;
	const chunk = Buffer.alloc(1024 * 1024);
	const server = net.createServer((socket) => {
		sockets.add(socket);
		const pump = () => {
			while (!socket.destroyed && socket.write(chunk));
		};
		socket.on('drain', pump);
		socket.on('error', () => {});
		socket.on('close', () => {
			sockets.delete(socket);
			closed++;
		});
		pump();
	});
	return new Promise((resolve) => {
		server.listen(0, '127.0.0.1', () => {
			resolve({
				port: server.address().port,
				closedCount: () => closed,
				close: () =>
					new Promise((done) => {
						for (const socket of sockets) socket.destroy();
						server.close(done);
					}),
			});
		});
	});
}

/** Opens a wisp websocket and stops reading it, so everything the server sends backs up. */
function openUnreadWebSocket(port) {
	return new Promise((resolve, reject) => {
		const socket = net.connect(port, '127.0.0.1');
		socket.on('error', reject);
		let received = Buffer.alloc(0);
		const onData = (chunk) => {
			received = Buffer.concat([received, chunk]);
			const end = received.indexOf('\r\n\r\n');
			if (end === -1) return;
			socket.off('data', onData);
			const head = received.subarray(0, end).toString('latin1');
			if (!head.startsWith('HTTP/1.1 101')) {
				socket.destroy();
				reject(new Error(`unexpected upgrade response: ${head.split('\r\n')[0]}`));
				return;
			}
			socket.pause();
			resolve({ send: (frame) => socket.write(frame), destroy: () => socket.destroy() });
		};
		socket.on('data', onData);
		// no subprotocol, so the server speaks wisp v1 and sends its first CONTINUE right away
		socket.write(
			`GET / HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n` +
				`Sec-WebSocket-Key: ${crypto.randomBytes(16).toString('base64')}\r\nSec-WebSocket-Version: 13\r\n\r\n`,
		);
	});
}

/** One masked client-to-server websocket frame. */
function maskedFrame(opcode, payload) {
	const mask = crypto.randomBytes(4);
	let header;
	if (payload.length < 126) {
		header = Buffer.from([0x80 | opcode, 0x80 | payload.length]);
	} else if (payload.length < 65536) {
		header = Buffer.alloc(4);
		header[0] = 0x80 | opcode;
		header[1] = 0x80 | 126;
		header.writeUInt16BE(payload.length, 2);
	} else {
		header = Buffer.alloc(10);
		header[0] = 0x80 | opcode;
		header[1] = 0x80 | 127;
		header.writeBigUInt64BE(BigInt(payload.length), 2);
	}
	const masked = Buffer.alloc(payload.length);
	for (let i = 0; i < payload.length; i++) masked[i] = payload[i] ^ mask[i & 3];
	return Buffer.concat([header, mask, masked]);
}

/** A wisp CONNECT packet for a TCP stream. */
function connectPacket(hostname, port, streamId = 1) {
	const host = Buffer.from(hostname);
	const payload = Buffer.alloc(3 + host.length);
	payload[0] = 0x01; // TCP
	payload.writeUInt16LE(port, 1);
	host.copy(payload, 3);
	return wispPacket(0x01, streamId, payload);
}

function wispPacket(type, streamId, payload) {
	const packet = Buffer.alloc(5 + payload.length);
	packet[0] = type;
	packet.writeUInt32LE(streamId, 1);
	payload.copy(packet, 5);
	return packet;
}
function trackServer(child, port, label) {
	let output = '';
	child.stdout.on('data', (chunk) => {
		output += chunk;
	});
	child.stderr.on('data', (chunk) => {
		output += chunk;
	});

	const ready = (async () => {
		const deadline = Date.now() + BOOT_TIMEOUT_MS;
		while (Date.now() < deadline) {
			if (child.exitCode !== null) throw new Error(`${label} exited early:\n${output}`);
			try {
				const response = await fetch(`http://127.0.0.1:${port}/`, { signal: AbortSignal.timeout(1000) });
				await response.text();
				return;
			} catch {
				await sleep(200);
			}
		}
		throw new Error(`${label} did not become ready:\n${output}`);
	})();

	return { child, ready, output: () => output };
}

function startWorker(port, dohPort) {
	// the local stub keeps the DNS checks off the network
	return trackServer(
		spawn(
			process.execPath,
			[
				'node_modules/wrangler/bin/wrangler.js',
				'dev',
				'--ip',
				'127.0.0.1',
				'--port',
				String(port),
				'--var',
				`DNS_DOH_URL:http://127.0.0.1:${dohPort}/dns-query`,
				// short so the stall check below does not have to wait for the 30s default
				'--var',
				'WISP_STALL_TIMEOUT_MS:1000',
				'--log-level',
				'info',
			],
			{ stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, WRANGLER_SEND_METRICS: 'false', CI: '1' } },
		),
		port,
		'wrangler dev',
	);
}

function startSupabaseFunction(port, dohPort) {
	// WISP_ALLOW_PRIVATE lets the function dial the local echo server, like wrangler dev does
	return trackServer(
		spawn(
			process.env.DENO ?? 'deno',
			['run', '--allow-net', '--allow-env', fileURLToPath(new URL('./serve-supabase.ts', import.meta.url))],
			{
				stdio: ['ignore', 'pipe', 'pipe'],
				env: {
					...process.env,
					PORT: String(port),
					WISP_ALLOW_PRIVATE: '1',
					// the local stub keeps the DNS checks off the network
					DNS_DOH_URL: `http://127.0.0.1:${dohPort}/dns-query`,
					// short so the stall check below does not have to wait for the 30s default
					WISP_STALL_TIMEOUT_MS: '1000',
				},
			},
		),
		port,
		'supabase function',
	);
}

const DNS_ANSWER_IP = [1, 2, 3, 4];
// the JSON resolver answers this hostname with a Cloudflare IPv4, so a 443 stream takes the NAT64 path
const CLOUDFLARE_HOST = 'cloudflare.test';
const CLOUDFLARE_IPV4 = '104.16.1.1';

/** Builds an A query for `name` with the given transaction id. */
function dnsQuery(name, id) {
	const header = Buffer.alloc(12);
	header.writeUInt16BE(id, 0);
	header.writeUInt16BE(0x0100, 2); // recursion desired
	header.writeUInt16BE(1, 4); // QDCOUNT
	const parts = [header];
	for (const label of name.split('.')) parts.push(Buffer.from([label.length]), Buffer.from(label));
	parts.push(Buffer.from([0, 0, 1, 0, 1])); // root label, type A, class IN
	return Buffer.concat(parts);
}

/** Answers any query with a single A record, so the resolver never needs the network. */
function dnsAnswer(query) {
	let offset = 12;
	while (offset < query.length && query[offset] !== 0) offset += query[offset] + 1;
	const questionEnd = offset + 5; // root label, qtype, qclass
	if (questionEnd > query.length) throw new Error('malformed DNS query');
	const header = Buffer.from(query.subarray(0, 12));
	header.writeUInt16BE(0x8180, 2); // response, recursion desired + available, no error
	header.writeUInt16BE(1, 6); // ANCOUNT
	header.writeUInt16BE(0, 8); // NSCOUNT
	header.writeUInt16BE(0, 10); // ARCOUNT
	const answer = Buffer.from([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, ...DNS_ANSWER_IP]);
	return Buffer.concat([header, query.subarray(12, questionEnd), answer]);
}

/**
 * Minimal DNS-over-HTTPS resolver: RFC 8484 POST for the UDP checks, JSON GET for the `A` lookups the
 * 443/NAT64 path makes. The looked up names are recorded so a check can assert on them.
 */
function startDohServer() {
	const aLookups = [];
	const server = http.createServer((request, response) => {
		const name = new URL(request.url ?? '/', 'http://127.0.0.1').searchParams.get('name');
		if (request.method === 'GET' && name !== null) {
			aLookups.push(name);
			const data = name === CLOUDFLARE_HOST ? CLOUDFLARE_IPV4 : '1.2.3.4';
			response.writeHead(200, { 'Content-Type': 'application/dns-json' });
			response.end(JSON.stringify({ Answer: [{ name, type: 1, data }] }));
			return;
		}

		const chunks = [];
		request.on('data', (chunk) => chunks.push(chunk));
		request.on('end', () => {
			const answer = dnsAnswer(Buffer.concat(chunks));
			response.writeHead(200, { 'Content-Type': 'application/dns-message' });
			response.end(answer);
		});
	});
	return new Promise((resolve) => {
		server.listen(0, '127.0.0.1', () => {
			resolve({
				port: server.address().port,
				aLookups: () => aLookups,
				close: () => new Promise((done) => server.close(done)),
			});
		});
	});
}

function connectWisp(url, version) {
	return new Promise((resolve, reject) => {
		const connection = new ClientConnection(url, { wisp_version: version });
		connection.onopen = () => resolve(connection);
		connection.onerror = () => reject(new Error(`wisp v${version} connection failed`));
		connection.onclose = () => reject(new Error(`wisp v${version} connection closed during setup`));
	});
}

/** Opens a stream and resolves once the echo of `payload` arrives intact. */
async function echo(connection, port, payload) {
	const stream = connection.create_stream('127.0.0.1', port);
	const received = [];
	let failure = null;
	stream.onmessage = (data) => received.push(Buffer.from(data));
	stream.onclose = (reason) => {
		failure = failure ?? new Error(`stream closed before echo completed (reason 0x${(reason ?? 0).toString(16)})`);
	};
	stream.send(payload);
	await waitFor(() => failure !== null || Buffer.concat(received).length >= payload.length, 'echoed bytes');
	if (failure) throw failure;
	const echoed = Buffer.concat(received);
	if (!echoed.equals(Buffer.from(payload))) throw new Error(`echo mismatch (${echoed.length} of ${payload.length} bytes)`);
	stream.close();
	return echoed.length;
}

const echoServer = await startEchoServer();
const firehose = await startFirehoseServer();
const dohServer = await startDohServer();
const serverPort = await freePort();
const server = SUPABASE ? startSupabaseFunction(serverPort, dohServer.port) : startWorker(serverPort, dohServer.port);
const wsUrl = `ws://127.0.0.1:${serverPort}/`;
const connections = [];

try {
	await server.ready;
	console.log(`${SUPABASE ? 'supabase function' : 'worker'} ready on ${wsUrl} (echo server on 127.0.0.1:${echoServer.port})`);

	await check('websocket upgrade without subprotocol serves wisp v1', async () => {
		const connection = await connectWisp(wsUrl, 1);
		connections.push(connection);
		await echo(connection, echoServer.port, crypto.randomBytes(64));
		connection.close();
	});

	await check('websocket upgrade with subprotocol serves wisp v2', async () => {
		// the wisp-js client requests the `wisp-v2` subprotocol and fails the handshake
		// if the server does not echo it, so a successful connect proves the upgrade
		const connection = await connectWisp(wsUrl, 2);
		connections.push(connection);
		if (connection.wisp_version !== 2 || !connection.info_received) {
			throw new Error(`server did not negotiate wisp v2 (version ${connection.wisp_version})`);
		}
		if (connection.max_buffer_size !== 128) {
			throw new Error(`unexpected initial buffer size ${connection.max_buffer_size}`);
		}
		await echo(connection, echoServer.port, crypto.randomBytes(64));
		connection.close();
	});

	await check('v2 relays a 1 MiB payload across flow-control windows', async () => {
		const connection = await connectWisp(wsUrl, 2);
		connections.push(connection);
		const payload = crypto.randomBytes(1024 * 1024);
		const stream = connection.create_stream('127.0.0.1', echoServer.port);
		const chunks = [];
		let received = 0;
		let closed = null;
		stream.onmessage = (data) => {
			chunks.push(Buffer.from(data));
			received += data.byteLength;
		};
		stream.onclose = (reason) => {
			closed = reason ?? 1;
		};
		for (let offset = 0; offset < payload.length; offset += 4096) {
			stream.send(payload.subarray(offset, offset + 4096));
		}
		await waitFor(() => closed !== null || received >= payload.length, '1 MiB echo');
		if (closed !== null) throw new Error(`stream closed early with reason 0x${closed.toString(16)}`);
		const echoed = Buffer.concat(chunks);
		if (!echoed.equals(payload)) throw new Error(`payload mismatch (${echoed.length} bytes back)`);
		stream.close();
	});

	await check('concurrent streams stay independent', async () => {
		const connection = await connectWisp(wsUrl, 2);
		connections.push(connection);
		const [a, b] = await Promise.all([
			echo(connection, echoServer.port, Buffer.from('stream-a')),
			echo(connection, echoServer.port, Buffer.from('stream-b')),
		]);
		if (a !== 8 || b !== 8) throw new Error(`unexpected byte counts ${a}/${b}`);
		connection.close();
	});

	await check('failed connect closes the stream with a close reason', async () => {
		const connection = await connectWisp(wsUrl, 2);
		connections.push(connection);
		const stream = connection.create_stream('127.0.0.1', 1);
		const reason = await withTimeout(
			new Promise((resolve) => {
				stream.onclose = (value) => resolve(value);
			}),
			CHECK_TIMEOUT_MS,
			'close packet for refused connection',
		);
		if (typeof reason !== 'number' || reason === 0) throw new Error(`expected a close reason, got ${reason}`);
		connection.close();
	});

	await check('client close tears down the upstream TCP socket', async () => {
		const before = echoServer.closedCount();
		const connection = await connectWisp(wsUrl, 2);
		connections.push(connection);
		const stream = connection.create_stream('127.0.0.1', echoServer.port);
		stream.onmessage = () => {};
		stream.send(Buffer.from('bye'));
		await sleep(100);
		stream.close();
		await waitFor(() => echoServer.closedCount() > before, 'upstream socket close');
		connection.close();
	});

	await check('udp dns streams are answered over dns over https', async () => {
		const connection = await connectWisp(wsUrl, 2);
		connections.push(connection);
		if (!connection.udp_enabled) throw new Error('server did not advertise the UDP extension');

		const stream = connection.create_stream('1.1.1.1', 53, 'udp');
		const reply = new Promise((resolve, reject) => {
			stream.onmessage = (data) => resolve(Buffer.from(data));
			stream.onclose = (reason) => reject(new Error(`stream closed (reason 0x${(reason ?? 0).toString(16)})`));
		});
		stream.send(dnsQuery('example.com', 0x1234));

		const response = await reply;
		if (response.readUInt16BE(0) !== 0x1234) throw new Error(`transaction id was not preserved: ${response.toString('hex')}`);
		if ((response.readUInt16BE(2) & 0x8000) === 0) throw new Error('response is not a DNS answer');
		if (response.readUInt16BE(6) !== 1) throw new Error('expected a single answer record');
		if (!response.subarray(-4).equals(Buffer.from(DNS_ANSWER_IP))) throw new Error(`unexpected answer: ${response.toString('hex')}`);
		stream.close();
		connection.close();
	});

	if (!SUPABASE && NAT64_ENABLED) {
		await check('only 443 targets are resolved, cloudflare ones take the nat64 path', async () => {
			const connection = await connectWisp(wsUrl, 2);
			connections.push(connection);

			const before = dohServer.aLookups().length;
			await echo(connection, echoServer.port, Buffer.from('no-lookup'));
			if (dohServer.aLookups().length !== before) {
				throw new Error(`a non-443 stream was resolved: ${dohServer.aLookups().join(', ')}`);
			}

			const stream = connection.create_stream(CLOUDFLARE_HOST, 443);
			stream.onmessage = () => {};
			stream.onclose = () => {};
			await waitFor(() => dohServer.aLookups().includes(CLOUDFLARE_HOST), 'an A lookup for the 443 target');
			stream.close();
			connection.close();
		});
	}

	await check('udp streams to ports other than 53 are refused', async () => {
		const connection = await connectWisp(wsUrl, 2);
		connections.push(connection);
		const stream = connection.create_stream('1.1.1.1', 5353, 'udp');
		const reason = await withTimeout(
			new Promise((resolve) => {
				stream.onclose = (value) => resolve(value);
			}),
			CHECK_TIMEOUT_MS,
			'close packet for blocked udp stream',
		);
		if (reason !== 0x48) throw new Error(`expected HostBlocked (0x48), got 0x${Number(reason ?? 0).toString(16)}`);
		connection.close();
	});

	await check('a stream whose output the client never reads is dropped', async () => {
		const before = firehose.closedCount();
		const client = await openUnreadWebSocket(serverPort);
		const started = Date.now();
		try {
			// nothing is ever read from this socket, so the firehose backs up the websocket queue
			client.send(maskedFrame(0x02, connectPacket('127.0.0.1', firehose.port)));
			await waitFor(() => firehose.closedCount() > before, 'the upstream socket of the stalled stream');
		} finally {
			client.destroy();
		}
		const elapsed = Date.now() - started;
		if (elapsed < 500) throw new Error(`upstream closed after ${elapsed}ms, before the stall timeout could fire`);
	});
} catch (error) {
	failures++;
	console.error(`FAIL setup\n${error?.stack ?? error}`);
} finally {
	for (const connection of connections) {
		try {
			connection.close();
		} catch {}
	}
	killTree(server.child);
	await echoServer.close();
	await firehose.close();
	await dohServer.close();

	if (failures > 0) {
		console.error(`\n--- server output ---\n${server.output()}`);
		console.error(`\n${failures} check(s) failed`);
		process.exit(1);
	}
	console.log('\nall checks passed');
	process.exit(0);
}
