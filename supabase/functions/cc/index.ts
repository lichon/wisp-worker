// Diagnostic edge function for the DERP cross-isolate bus: can this isolate hold a PostgreSQL session
// to `DERP_BUS_URL`, run a `select` on it, and come back after the server drops it?
//
//   GET /functions/v1/cc            one session, one select, 5 connect attempts, 3s idle hold
//   GET /functions/v1/cc?attempts=3&delay=500&hold=10000
//
// The wire protocol code is a trimmed copy of supabase/functions/derp/index.ts on purpose: TLS is
// negotiated with SSLRequest the way libpq does it, which is the flow that endpoint accepts.

const DEFAULT_PORT = 5432;
const SELECT_SQL =
	"select pg_backend_pid() as pid, current_database() as database, current_setting('server_version') as version, now() as now";
const DEFAULT_ATTEMPTS = 5;
const DEFAULT_DELAY_MS = 1_000;
const MAX_DELAY_MS = 8_000;
const DEFAULT_HOLD_MS = 3_000;
const QUERY_TIMEOUT_MS = 10_000;

// module scope, so a number that repeats across requests proves the same isolate answered both
const ISOLATE_ID = crypto.randomUUID();
const ISOLATE_STARTED = Date.now();

type Step = { name: string; ok: boolean; ms: number; error?: string; detail?: unknown };

type Options = { attempts: number; delayMs: number; holdMs: number };

function options(url: URL): Options {
	const number = (name: string, fallback: number): number => {
		const raw = url.searchParams.get(name)?.trim();
		const value = raw === undefined || raw === '' ? Number.NaN : Number(raw);
		return Number.isFinite(value) && value >= 0 ? value : fallback;
	};
	return {
		attempts: Math.max(1, Math.min(10, number('attempts', DEFAULT_ATTEMPTS))),
		delayMs: number('delay', DEFAULT_DELAY_MS),
		holdMs: number('hold', DEFAULT_HOLD_MS),
	};
}

function describe(error: unknown): string {
	return error instanceof Error ? `${error.name}: ${error.message}` : String(error);
}

function sleep(ms: number): Promise<void> {
	return new Promise((resolve) => setTimeout(resolve, ms));
}

/** Runs one named check and records its outcome, so one failure does not hide the rest. */
async function step(log: Step[], name: string, fn: () => Promise<unknown>): Promise<void> {
	const started = Date.now();
	try {
		const detail = await fn();
		log.push({ name, ok: true, ms: Date.now() - started, detail: detail ?? undefined });
	} catch (error) {
		log.push({ name, ok: false, ms: Date.now() - started, error: describe(error) });
	}
}

function withTimeout<T>(promise: Promise<T>, ms: number, name: string): Promise<T> {
	let timer: ReturnType<typeof setTimeout> | undefined;
	const timeout = new Promise<T>((_, reject) => {
		timer = setTimeout(() => reject(new Error(`${name} timed out after ${ms}ms`)), ms);
	});
	return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

// --- database url ---

type PgTarget = { hostname: string; port: number; user: string; database: string; password?: string; tls: boolean };

function parseDatabaseUrl(url: string): PgTarget {
	const parsed = new URL(url);
	const local = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1' || parsed.hostname === '[::1]';
	const mode = parsed.searchParams.get('sslmode');
	const user = decodeURIComponent(parsed.username) || 'postgres';
	return {
		hostname: parsed.hostname.replace(/^\[(.*)\]$/, '$1'),
		port: parsed.port === '' ? DEFAULT_PORT : Number(parsed.port),
		user,
		database: decodeURIComponent(parsed.pathname.slice(1)) || user,
		password: parsed.password === '' ? undefined : decodeURIComponent(parsed.password),
		tls: mode !== 'disable' && mode !== 'allow' && (mode !== null || !local),
	};
}

// --- just enough PostgreSQL wire protocol for startup, one select, and the row it returns ---

const PG_PROTOCOL = 196608;
/** SSLRequest: length 8, code 80877103. */
const SSL_REQUEST = new Uint8Array([0, 0, 0, 8, 4, 210, 22, 47]);
const SSL_REQUEST_ACCEPTED = 0x53; // 'S'

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder();

type Row = Record<string, string | null>;

function concat(...parts: Uint8Array[]): Uint8Array {
	const out = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
	let offset = 0;
	for (const part of parts) {
		out.set(part, offset);
		offset += part.length;
	}
	return out;
}

function pgInt32(value: number): Uint8Array {
	const bytes = new Uint8Array(4);
	new DataView(bytes.buffer).setInt32(0, value);
	return bytes;
}

function pgCString(value: string): Uint8Array {
	return concat(utf8Encoder.encode(value), new Uint8Array(1));
}

function pgMessage(type: string, body: Uint8Array): Uint8Array {
	return concat(utf8Encoder.encode(type), pgInt32(body.length + 4), body);
}

function pgReadCString(body: Uint8Array, offset: number): { value: string; next: number } {
	const end = body.indexOf(0, offset);
	return { value: utf8Decoder.decode(body.subarray(offset, end)), next: end + 1 };
}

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

function cryptoBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
	return new Uint8Array(bytes);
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

/** TLS the way libpq negotiates it: SSLRequest on the plaintext socket, then the connection is upgraded. */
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

/** One session: startup + auth, then simple queries. Nothing is stored, everything is per request. */
class PgSession {
	private buffered: Uint8Array = new Uint8Array(0);
	private pending: { resolve: (rows: Row[]) => void; reject: (error: Error) => void }[] = [];
	private failure: Error | undefined;
	private columns: string[] = [];
	private rows: Row[] = [];
	private closed = false;
	authCode = 'none';
	peer = '';
	local = '';

	private constructor(private readonly conn: Deno.Conn) {}

	static async open(url: string): Promise<PgSession> {
		const target = parseDatabaseUrl(url);
		const conn = target.tls ? await upgradeToTls(target) : await Deno.connect({ hostname: target.hostname, port: target.port });
		const session = new PgSession(conn);
		try {
			const local = conn.localAddr as Deno.NetAddr;
			const remote = conn.remoteAddr as Deno.NetAddr;
			session.local = `${local.hostname}:${local.port}`;
			session.peer = `${remote.hostname}:${remote.port}`;
			await session.startup(target);
			void session.readLoop();
			return session;
		} catch (error) {
			session.close();
			throw error;
		}
	}

	/** Runs one statement and returns its rows, so a `select` proves the session is usable. */
	query(sql: string): Promise<Row[]> {
		if (this.closed) return Promise.reject(new Error('session is closed'));
		let entry!: { resolve: (rows: Row[]) => void; reject: (error: Error) => void };
		const done = new Promise<Row[]>((resolve, reject) => {
			this.pending.push((entry = { resolve, reject }));
		});
		this.columns = [];
		this.rows = [];
		this.write(pgMessage('Q', pgCString(sql))).catch((error) => {
			const index = this.pending.indexOf(entry);
			if (index !== -1) this.pending.splice(index, 1);
			entry.reject(error);
		});
		return withTimeout(done, QUERY_TIMEOUT_MS, 'query');
	}

	close(): void {
		if (this.closed) return;
		this.closed = true;
		this.drain(new Error('session closed'));
		try {
			this.conn.close();
		} catch {
			// already closed
		}
	}

	get isClosed(): boolean {
		return this.closed;
	}

	private async startup(target: PgTarget): Promise<void> {
		const parameters = [
			['user', target.user],
			['database', target.database],
			['application_name', 'derp-cc'],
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
			this.authCode = String(code);
			if (code === 0) continue;
			if ((code === 3 || code === 10) && target.password === undefined) throw new Error('postgres asked for a password and the url has none');

			if (code === 3) {
				await this.write(pgMessage('p', pgCString(target.password ?? '')));
				continue;
			}

			if (code === 10) {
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
				if (serverKey === undefined || authMessage === undefined) throw new Error('postgres ended a SCRAM exchange that never started');
				const signature = `v=${toBase64(await hmacSha256(serverKey, authMessage))}`;
				if (utf8Decoder.decode(message.body.subarray(4)) !== signature) throw new Error('postgres proved the wrong SCRAM signature');
				continue;
			}

			throw new Error(`postgres authentication code ${code} is not supported`);
		}
	}

	private async readLoop(): Promise<void> {
		try {
			for (;;) {
				const message = await this.readMessage();
				if (message === null) throw new Error('postgres closed the connection');
				this.handle(message);
			}
		} catch (error) {
			this.fail(error instanceof Error ? error : new Error(String(error)));
		}
	}

	private handle(message: { type: string; body: Uint8Array }): void {
		if (message.type === 'T') {
			this.columns = rowDescription(message.body);
			return;
		}
		if (message.type === 'D') {
			this.rows.push(dataRow(this.columns, message.body));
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
		if (failure === undefined) pending.resolve(this.rows);
		else pending.reject(failure);
	}

	private fail(error: Error): void {
		this.drain(error);
		if (this.closed) return;
		this.closed = true;
		try {
			this.conn.close();
		} catch {
			// already closed
		}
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

/** RowDescription: int16 field count, then per field a name and six fixed fields. */
function rowDescription(body: Uint8Array): string[] {
	const view = new DataView(body.buffer, body.byteOffset, body.byteLength);
	const count = view.getInt16(0);
	const names: string[] = [];
	let offset = 2;
	for (let i = 0; i < count; i++) {
		const name = pgReadCString(body, offset);
		names.push(name.value);
		offset = name.next + 18; // table oid, column attnum, type oid, type size, modifier, format
	}
	return names;
}

/** DataRow: int16 column count, then per column an int32 length (-1 for null) and the bytes. */
function dataRow(columns: string[], body: Uint8Array): Row {
	const view = new DataView(body.buffer, body.byteOffset, body.byteLength);
	const count = view.getInt16(0);
	const row: Row = {};
	let offset = 2;
	for (let i = 0; i < count; i++) {
		const length = view.getInt32(offset);
		offset += 4;
		const name = columns[i] ?? String(i);
		if (length < 0) {
			row[name] = null;
			continue;
		}
		row[name] = utf8Decoder.decode(body.subarray(offset, offset + length));
		offset += length;
	}
	return row;
}

// --- what the name resolves to, and can this isolate reach each address ---

/** A and AAAA for the database host, asked over DoH so the answer is independent of the isolate's resolver. */
async function resolveHost(hostname: string): Promise<{ a: string[]; aaaa: string[] }> {
	const query = async (type: 'A' | 'AAAA'): Promise<string[]> => {
		const url = new URL('https://cloudflare-dns.com/dns-query');
		url.searchParams.set('name', hostname);
		url.searchParams.set('type', type);
		const response = await fetch(url, { headers: { Accept: 'application/dns-json' }, signal: AbortSignal.timeout(5_000) });
		const body = (await response.json()) as { Answer?: { type: number; data: string }[] };
		return (body.Answer ?? []).filter((record) => record.type === (type === 'A' ? 1 : 28)).map((record) => record.data);
	};
	const [a, aaaa] = await Promise.all([query('A'), query('AAAA')]);
	return { a, aaaa };
}

/** One TCP connect to an address literal, so IPv4 and IPv6 egress can be told apart. */
async function probeAddress(address: string, port: number): Promise<Record<string, unknown>> {
	const started = Date.now();
	try {
		const conn = await withTimeout(Deno.connect({ hostname: address, port }), 3_000, `connect ${address}`);
		conn.close();
		return { address, port, ok: true, ms: Date.now() - started };
	} catch (error) {
		return { address, port, ok: false, ms: Date.now() - started, error: describe(error) };
	}
}

// --- the check itself: connect (with retry), select, survive an idle period, reconnect if dropped ---

async function connectWithRetry(url: string, options: Options, log: Step[]): Promise<PgSession> {
	let delay = options.delayMs;
	for (let attempt = 1; attempt <= options.attempts; attempt++) {
		const started = Date.now();
		try {
			const session = await PgSession.open(url);
			log.push({
				name: `connect #${attempt}`,
				ok: true,
				ms: Date.now() - started,
				detail: { local: session.local, peer: session.peer, authCode: session.authCode },
			});
			return session;
		} catch (error) {
			const last = attempt === options.attempts;
			log.push({
				name: `connect #${attempt}`,
				ok: false,
				ms: Date.now() - started,
				error: describe(error),
				detail: last ? undefined : { retryInMs: delay },
			});
			if (last) throw new Error(`no session after ${options.attempts} attempt(s)`);
			await sleep(delay);
			delay = Math.min(delay * 2, MAX_DELAY_MS);
		}
	}
	throw new Error('unreachable');
}

async function select(session: PgSession, label: string, log: Step[]): Promise<Row | undefined> {
	const started = Date.now();
	try {
		const rows = await session.query(SELECT_SQL);
		log.push({ name: label, ok: true, ms: Date.now() - started, detail: rows[0] ?? null });
		return rows[0];
	} catch (error) {
		log.push({ name: label, ok: false, ms: Date.now() - started, error: describe(error) });
		return undefined;
	}
}

export default {
	async fetch(request: Request): Promise<Response> {
		const log: Step[] = [];
		const busFlag = (Deno.env.get('DERP_BUS') ?? '').trim();
		const busUrl = Deno.env.get('DERP_BUS_URL');
		const dbUrl = Deno.env.get('SUPABASE_DB_URL');
		const url = busUrl ?? dbUrl;
		const settings = options(new URL(request.url));

		const config = {
			isolate: { id: ISOLATE_ID.slice(0, 8), upMs: Date.now() - ISOLATE_STARTED },
			derpBus: busFlag,
			busEnabled: busFlag.toLowerCase() === 'notify',
			source: busUrl === undefined ? (dbUrl === undefined ? 'none' : 'SUPABASE_DB_URL') : 'DERP_BUS_URL',
			...settings,
		};
		if (url === undefined || url.length === 0) {
			return Response.json({ ok: false, config, steps: [{ name: 'config', ok: false, ms: 0, error: 'no database url' }] }, { status: 500 });
		}

		const target = parseDatabaseUrl(url);
		log.push({
			name: 'config',
			ok: true,
			ms: 0,
			detail: {
				...config,
				hostname: target.hostname,
				port: target.port,
				user: target.user,
				database: target.database,
				hasPassword: target.password !== undefined,
				tls: target.tls,
			},
		});

		let session: PgSession | undefined;
		let reconnected = false;
		try {
			if (new URL(request.url).searchParams.get('resolve') !== '0') {
				await step(log, 'resolve+probe', async () => {
					const addresses = await resolveHost(target.hostname);
					const probes = await Promise.all([
						...[...addresses.a, ...addresses.aaaa].map((address) => probeAddress(address, target.port)),
						// controls: is IPv6 egress broken for everything, or only for the database address
						probeAddress('2606:4700:4700::1111', 443),
						probeAddress('1.1.1.1', 443),
						probeAddress(target.hostname, target.port),
					]);
					return { ...addresses, probes };
				});
			}
			session = await connectWithRetry(url, settings, log);
			const first = await select(session, 'select (fresh session)', log);

			if (settings.holdMs > 0) {
				await sleep(settings.holdMs);
				const again = await select(session, `select (after ${settings.holdMs}ms idle)`, log);
				if (again === undefined) {
					// the server dropped the session: reconnect once, then repeat the same select
					session.close();
					session = await connectWithRetry(url, settings, log);
					reconnected = true;
					await select(session, 'select (after reconnect)', log);
				} else if (first !== undefined && again.pid !== first.pid) {
					log.push({ name: 'backend pid changed under us', ok: false, ms: 0, detail: { before: first.pid, after: again.pid } });
				}
			}
		} catch (error) {
			log.push({ name: 'runner', ok: false, ms: 0, error: describe(error) });
		} finally {
			session?.close();
		}

		// a retry that eventually connected is the feature, not a failure: judge the last step only
		const queried = log.some((entry) => entry.name.startsWith('select') && entry.ok);
		const ok = queried && log[log.length - 1]?.ok === true;
		const retried = log.filter((entry) => entry.name.startsWith('connect #') && !entry.ok).length;
		return Response.json({ ok, retried, reconnected, steps: log }, { status: ok ? 200 : 502 });
	},
};