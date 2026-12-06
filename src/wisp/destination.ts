/**
 * Two shapes of destination need work on top of the platform's `connect()`:
 *
 * - Cloudflare's own IPv4 addresses are refused, so a stream to a Cloudflare-hosted site on port
 *   443 is dialed through a NAT64 gateway instead, which turns the embedded IPv4 back into a v4
 *   connection that does not originate inside Cloudflare's network.
 * - IPv6 literals are refused, so any IPv6 target is dialed under a DNS name that resolves to the
 *   same address.
 */

/**
 * Public NAT64 gateway (TREX, Tampere) whose `/96` prefix carries the IPv4 in its last 32 bits.
 * `2a00:1098:2b::1` and `2a02:898:146:64::64` are DNS64 resolvers; their gateways did not forward.
 */
export const NAT64_PREFIX = '2001:67c:2b0:db32::';

/** Wildcard resolver that turns a dashed address into a DNS name, e.g. `2606-4700--1111.sslip.io`. */
const SLIP_DOMAIN = 'sslip.io';

const NAT64_PORT = 443;

/** Temporarily disabled when false: targets are dialed directly instead of through NAT64. */
const NAT64_ENABLED: boolean = true;
const RESOLVE_TIMEOUT_MS = 2_000;
const RESOLVE_CACHE_TTL_MS = 5 * 60_000;
const RESOLVE_CACHE_MAX_ENTRIES = 512;
const DOH_JSON_TYPE = 'application/dns-json';

// https://www.cloudflare.com/ips-v4
const CLOUDFLARE_IPV4_CIDRS = [
	'173.245.48.0/20',
	'103.21.244.0/22',
	'103.22.200.0/22',
	'103.31.4.0/22',
	'141.101.64.0/18',
	'108.162.192.0/18',
	'190.93.240.0/20',
	'188.114.96.0/20',
	'197.234.240.0/22',
	'198.41.128.0/17',
	'162.158.0.0/15',
	'104.16.0.0/13',
	'104.24.0.0/14',
	'172.64.0.0/13',
	'131.0.72.0/22',
];

const cloudflare_ranges = CLOUDFLARE_IPV4_CIDRS.map(toRange);

/** Hostname to the Cloudflare IPv4 it resolves to (`null` for anything else), cached per isolate. */
const resolved = new Map<string, { address: string | null; expires: number }>();

/** The address `connect()` should dial for this CONNECT: never a bare IPv6 literal, NAT64 on 443. */
export async function resolveDialTarget(hostname: string, port: number, dohUrl: string): Promise<string> {
	// a v6 literal is refused by connect(), the same address behind a DNS name is not
	const literal = literalHostname(hostname);
	if (literal !== null) return literal;

	if (!NAT64_ENABLED || port !== NAT64_PORT) return hostname;
	const address = isCloudflareIPv4(hostname) ? hostname : await resolveIPv4(hostname, dohUrl);
	if (address === null) return hostname;
	return nat64Hostname(address) ?? hostname;
}

/**
 * `2606:4700::1111` (bracketed or not) becomes `2606-4700--1111.sslip.io`, which resolves to the
 * same address. IPv4 literals are dialed as they are, `connect()` accepts them.
 */
export function literalHostname(hostname: string): string | null {
	if (!hostname.includes(':')) return null;
	const bare = hostname.startsWith('[') ? hostname.slice(1, -1) : hostname;
	try {
		// URL validates and compresses the literal, so `[...]` is what comes back
		const { hostname: normalized } = new URL(`http://[${bare}]/`);
		return dashedHostname(normalized.slice(1, -1));
	} catch {
		return null;
	}
}

export function isCloudflareIPv4(address: string): boolean {
	const value = parseIPv4(address);
	if (value === null) return false;
	return cloudflare_ranges.some(([start, end]) => value >= start && value <= end);
}

/** `104.16.0.1` becomes `2001-67c-2b0-db32--6810-1.sslip.io`, i.e. `2001:67c:2b0:db32::6810:1`. */
export function nat64Hostname(address: string): string | null {
	const value = parseIPv4(address);
	if (value === null) return null;
	return dashedHostname(`${NAT64_PREFIX}${(value >>> 16).toString(16)}:${(value & 0xffff).toString(16)}`);
}

function dashedHostname(ipv6: string): string {
	return `${ipv6.replace(/:/g, '-')}.${SLIP_DOMAIN}`;
}

async function resolveIPv4(hostname: string, dohUrl: string): Promise<string | null> {
	const cached = resolved.get(hostname);
	if (cached && cached.expires > Date.now()) return cached.address;

	const url = new URL(dohUrl);
	url.searchParams.set('name', hostname);
	url.searchParams.set('type', 'A');

	let address: string | null;
	try {
		const response = await fetch(url, {
			headers: { Accept: DOH_JSON_TYPE },
			signal: AbortSignal.timeout(RESOLVE_TIMEOUT_MS),
		});
		if (!response.ok) return null;
		const { Answer } = (await response.json()) as { Answer?: { type: number; data: string }[] };
		address = Answer?.find((record) => record.type === 1 && isCloudflareIPv4(record.data))?.data ?? null;
	} catch {
		// a resolver that is slow or unreachable is no reason to refuse the stream; do not cache it
		return null;
	}

	remember(hostname, address);
	return address;
}

function remember(hostname: string, address: string | null): void {
	if (resolved.size >= RESOLVE_CACHE_MAX_ENTRIES && !resolved.has(hostname)) {
		// isolates outlive the request, keep the map bounded for clients that spray hostnames
		const oldest = resolved.keys().next();
		if (!oldest.done) resolved.delete(oldest.value);
	}
	resolved.set(hostname, { address, expires: Date.now() + RESOLVE_CACHE_TTL_MS });
}

function parseIPv4(address: string): number | null {
	const octets = address.split('.');
	if (octets.length !== 4) return null;
	let value = 0;
	for (const octet of octets) {
		if (!/^\d{1,3}$/.test(octet)) return null;
		const byte = Number(octet);
		if (byte > 255) return null;
		value = value * 256 + byte;
	}
	return value;
}

function toRange(cidr: string): [number, number] {
	const [address, bits] = cidr.split('/');
	const value = parseIPv4(address) ?? 0;
	const size = 2 ** (32 - Number(bits));
	const start = Math.floor(value / size) * size;
	return [start, start + size - 1];
}