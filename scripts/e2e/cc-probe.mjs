#!/usr/bin/env node
// End-to-end check for supabase/functions/cc: the diagnostic must return a real `select` row, and it
// must come back on its own when the server drops the session.
//
//   node scripts/e2e/cc-probe.mjs
//
// The stand-in server speaks just enough PostgreSQL wire protocol for the function: SSLRequest-free
// startup (the url carries sslmode=disable), AuthenticationOk, and for each Query a RowDescription,
// one DataRow, CommandComplete and ReadyForQuery. In `drop` mode it hangs up on the second Query, which
// is what the function's reconnect loop has to survive.

import { spawn } from 'node:child_process';
import net from 'node:net';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

const CHECK_TIMEOUT_MS = 10_000;
const ROW = { pid: '4242', database: 'postgres', version: '18.0-stub', now: '2026-01-01 00:00:00+00' };

let failures = 0;
async function check(name, fn) {
	const started = Date.now();
	try {
		await withTimeout(fn());
		console.log(`ok   ${name} (${Date.now() - started}ms)`);
	} catch (error) {
		failures++;
		console.error(`FAIL ${name} (${Date.now() - started}ms)\n${error?.stack ?? error}`);
	}
}

function withTimeout(promise) {
	let timer;
	const timeout = new Promise((_, reject) => {
		timer = setTimeout(() => reject(new Error(`timed out after ${CHECK_TIMEOUT_MS}ms`)), CHECK_TIMEOUT_MS);
	});
	return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

// --- wire protocol, server side ---

function int16(value) {
	const buffer = Buffer.alloc(2);
	buffer.writeInt16BE(value);
	return buffer;
}

function int32(value) {
	const buffer = Buffer.alloc(4);
	buffer.writeInt32BE(value);
	return buffer;
}

function cstring(value) {
	return Buffer.concat([Buffer.from(value, 'utf8'), Buffer.from([0])]);
}

function message(type, body) {
	return Buffer.concat([Buffer.from(type, 'ascii'), int32(body.length + 4), body]);
}

function rowDescription(columns) {
	const body = Buffer.concat([
		int16(columns.length),
		...columns.flatMap((name) => [cstring(name), int32(0), int16(0), int32(25), int16(-1), int32(-1), int16(0)]),
	]);
	return message('T', body);
}

function dataRow(columns, row) {
	const body = Buffer.concat([
		int16(columns.length),
		...columns.map((name) => {
			const value = Buffer.from(row[name] ?? '', 'utf8');
			return Buffer.concat([int32(value.length), value]);
		}),
	]);
	return message('D', body);
}

const columns = Object.keys(ROW);
const queryReply = Buffer.concat([
	rowDescription(columns),
	dataRow(columns, ROW),
	message('C', cstring('SELECT 1')),
	message('Z', Buffer.from('I', 'ascii')),
]);

/** Accepts sessions; `dropOnQuery` hangs up instead of answering that Query. */
function startStub({ dropOnQuery } = {}) {
	const sockets = new Set();
	const server = net.createServer((socket) => {
		sockets.add(socket);
		socket.on('close', () => sockets.delete(socket));
		socket.on('error', () => {});

		let buffered = Buffer.alloc(0);
		let started = false;
		let queries = 0;

		socket.on('data', (chunk) => {
			buffered = Buffer.concat([buffered, chunk]);
			for (;;) {
				if (!started) {
					if (buffered.length < 4) return;
					const length = buffered.readInt32BE(0);
					if (buffered.length < length) return;
					buffered = buffered.subarray(length);
					started = true;
					socket.write(Buffer.concat([message('R', int32(0)), message('Z', Buffer.from('I', 'ascii'))]));
					continue;
				}
				if (buffered.length < 5) return;
				const type = String.fromCharCode(buffered[0]);
				const length = buffered.readInt32BE(1) - 4;
				if (buffered.length < 1 + 4 + length) return;
				buffered = buffered.subarray(1 + 4 + length);
				if (type !== 'Q') continue;
				queries++;
				if (queries === dropOnQuery) {
					socket.destroy();
					return;
				}
				socket.write(queryReply);
			}
		});
	});

	return new Promise((resolve) => {
		server.listen(0, '127.0.0.1', () => {
			resolve({
				port: server.address().port,
				close: () => {
					for (const socket of sockets) socket.destroy();
					server.close();
				},
			});
		});
	});
}

// --- the function, run directly ---

const directory = await mkdtemp(path.join(tmpdir(), 'cc-probe-'));
const runner = path.join(directory, 'run.ts');
await writeFile(
	runner,
	[
		`import cc from 'file:///${process.cwd().replaceAll('\\', '/')}/supabase/functions/cc/index.ts';`,
		'const response = await cc.fetch(new Request(Deno.args[0]));',
		'console.log(JSON.stringify({ status: response.status, body: await response.json() }));',
	].join('\n'),
);

function runFunction(busUrl, requestUrl) {
	return new Promise((resolve, reject) => {
		const child = spawn('deno', ['run', '--allow-net', '--allow-env', '--allow-read', runner, requestUrl], {
			env: { ...process.env, DERP_BUS_URL: busUrl },
			stdio: ['ignore', 'pipe', 'pipe'],
		});
		let stdout = '';
		let stderr = '';
		child.stdout.on('data', (data) => (stdout += data));
		child.stderr.on('data', (data) => (stderr += data));
		child.on('close', (code) => {
			if (code !== 0) return reject(new Error(`deno exited ${code}\n${stderr}`));
			resolve(JSON.parse(stdout));
		});
	});
}

const stub = await startStub();

try {
	await check('a select returns the row the server sent', async () => {
		const { status, body } = await runFunction(
			`postgres://postgres@127.0.0.1:${stub.port}/postgres`,
			'http://cc.local/?attempts=1&hold=0&resolve=0',
		);
		const select = body.steps.find((step) => step.name === 'select (fresh session)');
		if (status !== 200 || !body.ok) throw new Error(`not ok: ${JSON.stringify(body.steps)}`);
		if (select.detail.pid !== ROW.pid) throw new Error(`pid ${select.detail.pid} !== ${ROW.pid}`);
		if (select.detail.database !== ROW.database) throw new Error(`database ${select.detail.database}`);
		if (select.detail.now !== ROW.now) throw new Error(`now ${select.detail.now}`);
		if (body.reconnected !== false) throw new Error('reported a reconnect that did not happen');
	});
} finally {
	stub.close();
}

const dropping = await startStub({ dropOnQuery: 2 });
try {
	await check('a dropped session reconnects and the select is retried', async () => {
		const { status, body } = await runFunction(
			`postgres://postgres@127.0.0.1:${dropping.port}/postgres`,
			'http://cc.local/?attempts=1&hold=200&resolve=0',
		);
		const failed = body.steps.find((step) => step.name.startsWith('select (after') && !step.ok);
		const retried = body.steps.find((step) => step.name === 'select (after reconnect)' && step.ok);
		if (body.reconnected !== true) throw new Error('reconnected was not reported');
		if (status !== 200 || !body.ok) throw new Error(`not ok: ${JSON.stringify(body.steps)}`);
		if (failed === undefined) throw new Error('the idle select was expected to fail');
		if (retried === undefined) throw new Error('the select after the reconnect did not run');
	});
} finally {
	dropping.close();
	await rm(directory, { recursive: true, force: true });
}

if (failures > 0) {
	console.error(`\n${failures} check(s) failed`);
	process.exit(1);
}
console.log('\nall cc checks passed');