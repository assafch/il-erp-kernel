// Layer 5 — webhook anti-SSRF (spec §2.1, L5-ADJ-16, torture #30).
// Every A/AAAA answer is checked against the full bogon list; the URL must be https,
// port 443 (no explicit port), no userinfo and a public DNS name (never an IP literal).
import dns from 'node:dns';
import net from 'node:net';

/** Spec §2.1 bogon list, plus a few IPv6 ranges that embed or alias IPv4 / private space. */
export const BLOCKED_IPV4_CIDRS: ReadonlyArray<readonly [string, number]> = [
  ['0.0.0.0', 8], // "this network" (incl. 0.0.0.0)
  ['10.0.0.0', 8], // RFC 1918
  ['100.64.0.0', 10], // CGNAT
  ['127.0.0.0', 8], // loopback
  ['169.254.0.0', 16], // link-local incl. cloud metadata 169.254.169.254
  ['172.16.0.0', 12], // RFC 1918
  ['192.0.0.0', 24], // IETF protocol assignments (incl. 192.0.0.192 metadata on some clouds)
  ['192.0.2.0', 24], // TEST-NET-1
  ['192.168.0.0', 16], // RFC 1918
  ['198.18.0.0', 15], // benchmarking
  ['198.51.100.0', 24], // TEST-NET-2
  ['203.0.113.0', 24], // TEST-NET-3
  ['224.0.0.0', 4], // multicast
  ['240.0.0.0', 4], // reserved + 255.255.255.255
];

export const BLOCKED_IPV6_CIDRS: ReadonlyArray<readonly [string, number]> = [
  ['::', 128], // unspecified
  ['::1', 128], // loopback
  ['::', 96], // deprecated IPv4-compatible (::a.b.c.d)
  ['::ffff:0:0', 96], // IPv4-mapped
  ['64:ff9b::', 96], // NAT64 well-known prefix
  ['64:ff9b:1::', 48], // NAT64 local-use
  ['100::', 64], // discard-only
  ['2001::', 32], // Teredo (embeds IPv4)
  ['2001:db8::', 32], // documentation
  ['2002::', 16], // 6to4 (embeds IPv4)
  ['fc00::', 7], // unique local (incl. fd00:ec2::254 IMDS)
  ['fe80::', 10], // link-local
  ['fec0::', 10], // deprecated site-local
  ['ff00::', 8], // multicast
];

// Two separate lists: net.BlockList matches an IPv4 query against IPv6 rules in IPv4-mapped
// form, so a shared list holding ::ffff:0:0/96 would block every IPv4 address.
const BLOCK_LIST_V4 = (() => {
  const bl = new net.BlockList();
  for (const [addr, prefix] of BLOCKED_IPV4_CIDRS) bl.addSubnet(addr, prefix, 'ipv4');
  return bl;
})();
const BLOCK_LIST_V6 = (() => {
  const bl = new net.BlockList();
  for (const [addr, prefix] of BLOCKED_IPV6_CIDRS) bl.addSubnet(addr, prefix, 'ipv6');
  return bl;
})();

/** True when `ip` (IPv4 or IPv6 text, optional brackets / zone id) must never be dialled. */
export function isBlockedAddress(ip: string): boolean {
  const bare = ip.trim().replace(/^\[|\]$/g, '').replace(/%.*$/, '');
  const family = net.isIP(bare);
  if (family === 4) return BLOCK_LIST_V4.check(bare, 'ipv4');
  if (family === 6) {
    if (BLOCK_LIST_V6.check(bare, 'ipv6')) return true;
    // defence in depth: a dotted IPv4 tail (::ffff:a.b.c.d, ::a.b.c.d, 64:ff9b::a.b.c.d)
    const tail = /:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(bare);
    return tail ? BLOCK_LIST_V4.check(tail[1]!, 'ipv4') : false;
  }
  return true; // not an IP at all: refuse
}

export class WebhookUrlRejected extends Error {
  constructor(public readonly reason: string, message: string) {
    super(`${reason}: ${message}`);
    this.name = 'WebhookUrlRejected';
  }
}

const LOCAL_SUFFIX = /(^|\.)(localhost|local|internal|localdomain|home\.arpa)$/i;

/**
 * Static URL policy, mirroring the webhook_endpoints CHECKs: https only, no explicit
 * port (=> 443), no userinfo, a dotted public DNS name, never an IP literal.
 */
export function assertWebhookUrl(raw: string): URL {
  if (/@/.test(raw)) throw new WebhookUrlRejected('URL_USERINFO', 'userinfo is not allowed');
  if (/:[0-9]+/.test(raw)) throw new WebhookUrlRejected('URL_PORT', 'only the default port 443 is allowed');
  if (!/^https:\/\/[a-zA-Z0-9.-]+(\/.*)?$/.test(raw)) {
    throw new WebhookUrlRejected('URL_SHAPE', 'only https://<dns-name>[/path] is allowed');
  }
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new WebhookUrlRejected('URL_PARSE', 'unparseable URL');
  }
  if (url.protocol !== 'https:') throw new WebhookUrlRejected('URL_SCHEME', 'https only');
  if (url.port !== '' || url.username !== '' || url.password !== '') {
    throw new WebhookUrlRejected('URL_PORT', 'explicit port or userinfo');
  }
  const host = url.hostname.toLowerCase();
  // WHATWG parsing turns "https://2852039166/" or "0x7f.1" into a dotted IPv4 literal
  if (net.isIP(host.replace(/^\[|\]$/g, '')) !== 0) {
    throw new WebhookUrlRejected('URL_IP_LITERAL', 'IP-literal hosts are not allowed');
  }
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(host) || LOCAL_SUFFIX.test(host)) {
    throw new WebhookUrlRejected('URL_HOST', 'a public, dotted DNS host name is required');
  }
  return url;
}

export interface ResolvedAddress {
  address: string;
  family: 4 | 6;
}
export type WebhookResolver = (hostname: string) => Promise<ResolvedAddress[]>;

export const systemResolver: WebhookResolver = async (hostname) => {
  const all = await dns.promises.lookup(hostname, { all: true, verbatim: true });
  return all.map((a) => ({ address: a.address, family: a.family === 6 ? 6 : 4 }));
};

/**
 * Resolve exactly once and pin. If ANY A/AAAA answer is a bogon the whole host is refused
 * (a mixed answer is a rebinding tell). The pinned address is what the socket connects to;
 * nothing re-resolves the name afterwards, so a TTL=0 rebinding cannot redirect the request.
 */
export async function resolveAndPin(hostname: string, resolver: WebhookResolver): Promise<ResolvedAddress> {
  const answers = await resolver(hostname);
  if (answers.length === 0) throw new WebhookUrlRejected('DNS_EMPTY', `no address for ${hostname}`);
  const blocked = answers.filter((a) => isBlockedAddress(a.address));
  if (blocked.length > 0) {
    throw new WebhookUrlRejected('DNS_BOGON', `${hostname} resolves to a blocked address (${blocked[0]!.address})`);
  }
  return answers[0]!;
}
