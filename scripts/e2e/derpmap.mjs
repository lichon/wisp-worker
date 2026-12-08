#!/usr/bin/env node
// End-to-end check for the worker's /derpmap.json route: the real worker under `wrangler dev`, the
// map it builds itself, the `?stun=` switch and the CORS the tailcat browser demo needs.
//
//   node scripts/e2e/derpmap.mjs
//
// Exits non-zero when any check fails.

import net from 'node:net';
import { spawn, spawnSync } from 'node:child_process';

const CHECK_TIMEOUT_MS = 10_000;
const BOOT_TIMEOUT_MS = 45_000;

// what the worker advertises, see DERP_REGIONS and STUN_SERVERS in src/index.ts
const SUPABASE_RELAY = 'kfjishdavxgylxstsmbw.functions.supabase.co';
const SHENZHEN_RELAY = 'p-exlmgjzwdv.cn-shenzhen.fcapp.run';
const BILIBILI_STUN = '106.12.251.52';
const CLOUDFLARE_STUN = '162.159.207.0';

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

async function startWorker(port) {
	const child = spawn(
		process.execPath,
		['node_modules/wrangler/bin/wrangler.js', 'dev', '--ip', '127.0.0.1', '--port', String(port), '--log-level', 'info'],
		{ stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, WRANGLER_SEND_METRICS: 'false', CI: '1' } },
	);

	let output = '';
	child.stdout.on('data', (chunk) => (output += chunk));
	child.stderr.on('data', (chunk) => (output += chunk));

	const ready = (async () => {
		const deadline = Date.now() + BOOT_TIMEOUT_MS;
		while (Date.now() < deadline) {
			try {
				await fetch(`http://127.0.0.1:${port}/derpmap.json`);
				return child;
			} catch {
				await sleep(200);
			}
		}
		throw new Error(`wrangler dev did not become ready:\n${output}`);
	})();

	return { child, ready, output: () => output };
}

const port = await freePort();
const worker = await startWorker(port);
const url = `http://127.0.0.1:${port}/derpmap.json`;

function cleanup() {
	killTree(worker.child);
}
process.on('exit', cleanup);
process.on('SIGINT', () => process.exit(130));

try {
	await worker.ready;
	console.log(`wrangler dev ready on ${url}`);

	await check('the worker builds both regions, defaulting to bilibili stun', async () => {
		const response = await fetch(url);
		if (response.status !== 200) throw new Error(`status ${response.status}`);
		const map = await response.json();
		const first = map.Regions?.['1']?.Nodes?.[0];
		const second = map.Regions?.['2']?.Nodes?.[0];
		if (first?.HostName !== SUPABASE_RELAY) throw new Error(`region 1 node ${JSON.stringify(first)}`);
		if (second?.HostName !== SHENZHEN_RELAY) throw new Error(`region 2 node ${JSON.stringify(second)}`);
		for (const node of [first, second]) {
			if (node.DERPPort !== 443 || node.STUNPort !== 3478) throw new Error(`ports ${node.DERPPort}/${node.STUNPort}`);
			if (node.STUNTestIP !== BILIBILI_STUN) throw new Error(`stun ${node.STUNTestIP}`);
		}
	});

	await check('?stun= switches the STUN address on every region', async () => {
		const map = await (await fetch(`${url}?stun=cloudflare`)).json();
		for (const region of ['1', '2']) {
			const node = map.Regions?.[region]?.Nodes?.[0];
			if (node?.STUNTestIP !== CLOUDFLARE_STUN) throw new Error(`region ${region} stun ${node?.STUNTestIP}`);
		}
	});

	await check('an unknown or inherited ?stun= falls back to the default', async () => {
		for (const name of ['bogus', 'toString']) {
			const map = await (await fetch(`${url}?stun=${name}`)).json();
			const node = map.Regions?.['1']?.Nodes?.[0];
			if (node?.STUNTestIP !== BILIBILI_STUN) throw new Error(`?stun=${name} gave ${JSON.stringify(node)}`);
		}
	});

	await check('the candidates list advertises every STUN server', async () => {
		const map = await (await fetch(url)).json();
		const names = (map.StunCandidates ?? []).map((candidate) => candidate.Name);
		if (!names.includes('bilibili') || !names.includes('cloudflare')) throw new Error(`candidates ${names}`);
	});

	await check("the demo's cross-origin fetch is allowed", async () => {
		const response = await fetch(url, { headers: { Origin: 'https://tailscale.github.io' } });
		if (response.headers.get('access-control-allow-origin') !== '*') {
			throw new Error(`allow-origin ${response.headers.get('access-control-allow-origin')}`);
		}
	});

	await check('the Tailcat-Mode preflight is allowed', async () => {
		const response = await fetch(url, {
			method: 'OPTIONS',
			headers: {
				Origin: 'https://tailscale.github.io',
				'Access-Control-Request-Method': 'GET',
				'Access-Control-Request-Headers': 'tailcat-mode',
			},
		});
		if (!response.ok) throw new Error(`status ${response.status}`);
		const allowed = (response.headers.get('access-control-allow-headers') ?? '').toLowerCase();
		if (!allowed.includes('tailcat-mode')) throw new Error(`allow-headers ${allowed}`);
	});

	await check('a non-GET is refused', async () => {
		const response = await fetch(url, { method: 'POST' });
		if (response.status !== 405) throw new Error(`status ${response.status}`);
	});
} catch (error) {
	failures++;
	console.error(`FAIL startup\n${error?.stack ?? error}\n${worker.output()}`);
} finally {
	cleanup();
}

if (failures > 0) {
	console.error(`\n${failures} check(s) failed`);
	process.exit(1);
}
console.log('\nall checks passed');