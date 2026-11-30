#!/usr/bin/env node
// End-to-end check: run the server, dial a real TCP echo server through it with the
// wisp-js client (v1 and v2), and assert on the proxied bytes.
//
//   node scripts/e2e/wisp-proxy.mjs              # the Cloudflare Worker, via `wrangler dev`
//   node scripts/e2e/wisp-proxy.mjs --supabase   # the Supabase Edge Function, via `deno run`
//
// Exits non-zero when any check fails.

import net from 'node:net';
import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { client } from '@mercuryworkshop/wisp-js/client';

const { ClientConnection } = client;

const CHECK_TIMEOUT_MS = 10_000;
const BOOT_TIMEOUT_MS = 45_000;
const SUPABASE = process.argv.includes('--supabase');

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

function startWorker(port) {
	return trackServer(
		spawn(
			process.execPath,
			['node_modules/wrangler/bin/wrangler.js', 'dev', '--ip', '127.0.0.1', '--port', String(port), '--log-level', 'info'],
			{ stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, WRANGLER_SEND_METRICS: 'false', CI: '1' } },
		),
		port,
		'wrangler dev',
	);
}

function startSupabaseFunction(port) {
	// WISP_ALLOW_PRIVATE lets the function dial the local echo server, like wrangler dev does
	return trackServer(
		spawn(
			process.env.DENO ?? 'deno',
			['run', '--allow-net', '--allow-env', fileURLToPath(new URL('./serve-supabase.ts', import.meta.url))],
			{
				stdio: ['ignore', 'pipe', 'pipe'],
				env: { ...process.env, PORT: String(port), WISP_ALLOW_PRIVATE: '1' },
			},
		),
		port,
		'supabase function',
	);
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
const serverPort = await freePort();
const server = SUPABASE ? startSupabaseFunction(serverPort) : startWorker(serverPort);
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

	if (failures > 0) {
		console.error(`\n--- server output ---\n${server.output()}`);
		console.error(`\n${failures} check(s) failed`);
		process.exit(1);
	}
	console.log('\nall checks passed');
	process.exit(0);
}
