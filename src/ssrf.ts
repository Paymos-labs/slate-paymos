/**
 * Full IPv4 (32-bit BigInt) & IPv6 (128-bit BigInt) SSRF CIDR denylist and
 * DNS lookup guard for `slate-paymos/server`.
 *
 * Blocks all non-public IPv4/IPv6 ranges including loopback, RFC 1918 private,
 * CGNAT (`100.64.0.0/10`), link-local & cloud metadata (`169.254.0.0/16`),
 * multicast/reserved, IPv6 ULA (`fc00::/7`), link-local (`fe80::/10`),
 * IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible (`::/96`), IPv4-translated
 * (`::ffff:0:0:0/96`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), Teredo
 * (`2001::/32`), 6to4 (`2002::/16`), documentation (`2001:db8::/32`),
 * discard (`100::/64`), benchmarking, and ORCHID ranges.
 *
 * SERVER-ONLY: uses `node:net`.
 */

import { isIP } from "node:net";

interface BigIntCidr {
  readonly base: bigint;
  readonly mask: bigint;
}

function makeIpv4Cidr(octets: readonly [number, number, number, number], prefix: number): BigIntCidr {
  const ip =
    (BigInt(octets[0]) << 24n) |
    (BigInt(octets[1]) << 16n) |
    (BigInt(octets[2]) << 8n) |
    BigInt(octets[3]);
  const shift = BigInt(32 - prefix);
  const mask = prefix === 0 ? 0n : ((0xffffffffn << shift) & 0xffffffffn);
  return Object.freeze({ base: ip & mask, mask });
}

function makeIpv6Cidr(rawIpv6: string, prefix: number): BigIntCidr {
  const ip = parseIpv6ToBigInt(rawIpv6);
  if (ip === null) {
    throw new RangeError(`Invalid static IPv6 CIDR base: ${rawIpv6}`);
  }
  const shift = BigInt(128 - prefix);
  const fullMask = (1n << 128n) - 1n;
  const mask = prefix === 0 ? 0n : ((fullMask << shift) & fullMask);
  return Object.freeze({ base: ip & mask, mask });
}

const IPV4_DENY_CIDRS: readonly BigIntCidr[] = Object.freeze([
  makeIpv4Cidr([0, 0, 0, 0], 8), // "This host" / unspecified
  makeIpv4Cidr([10, 0, 0, 0], 8), // RFC 1918 private
  makeIpv4Cidr([100, 64, 0, 0], 10), // RFC 6598 CGNAT
  makeIpv4Cidr([127, 0, 0, 0], 8), // Loopback
  makeIpv4Cidr([169, 254, 0, 0], 16), // Link-local & cloud metadata
  makeIpv4Cidr([172, 16, 0, 0], 12), // RFC 1918 private
  makeIpv4Cidr([192, 0, 0, 0], 24), // IETF Protocol Assignments
  makeIpv4Cidr([192, 0, 2, 0], 24), // TEST-NET-1
  makeIpv4Cidr([192, 88, 99, 0], 24), // 6to4 Relay Anycast (deprecated)
  makeIpv4Cidr([192, 168, 0, 0], 16), // RFC 1918 private
  makeIpv4Cidr([198, 18, 0, 0], 15), // Benchmarking
  makeIpv4Cidr([198, 51, 100, 0], 24), // TEST-NET-2
  makeIpv4Cidr([203, 0, 113, 0], 24), // TEST-NET-3
  makeIpv4Cidr([224, 0, 0, 0], 4), // Multicast (224.0.0.0 - 239.255.255.255)
  makeIpv4Cidr([240, 0, 0, 0], 4), // Reserved & broadcast (240.0.0.0 - 255.255.255.255)
]);

const IPV4_OCTET_RE = /^(?:0|[1-9][0-9]{0,2})$/;
const IPV6_HEXTET_RE = /^[0-9a-fA-F]{1,4}$/;

/** Parses a strict dotted-quad IPv4 string into an unsigned 32-bit BigInt. */
export function parseIpv4ToBigInt(ip: string): bigint | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    if (!IPV4_OCTET_RE.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    value = (value << 8n) | BigInt(n);
  }
  return value;
}

/** Parses an RFC 4291 IPv6 string (including compressed `::` and dotted-quad tail) into a 128-bit BigInt.
 * Fails closed on any scoped zone ID (`%`) or bracketed non-IPv6 literal. */
export function parseIpv6ToBigInt(rawIp: string): bigint | null {
  if (typeof rawIp !== "string" || rawIp.length === 0 || rawIp.length > 64) return null;
  let ip = rawIp.trim();
  if (ip.includes("%")) return null;
  if (ip.startsWith("[") || ip.endsWith("]")) {
    if (!ip.startsWith("[") || !ip.endsWith("]")) return null;
    ip = ip.slice(1, -1);
    if (!ip.includes(":")) return null;
  }
  if (ip.length === 0) return null;

  const doubleColonCount = ip.split("::").length - 1;
  if (doubleColonCount > 1) return null;

  const expandSide = (side: string): number[] | null => {
    if (side === "") return [];
    const tokens = side.split(":");
    const hextets: number[] = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i]!;
      if (tok.includes(".")) {
        if (i !== tokens.length - 1) return null;
        const v4 = parseIpv4ToBigInt(tok);
        if (v4 === null) return null;
        hextets.push(Number((v4 >> 16n) & 0xffffn));
        hextets.push(Number(v4 & 0xffffn));
      } else {
        if (!IPV6_HEXTET_RE.test(tok)) return null;
        hextets.push(Number.parseInt(tok, 16));
      }
    }
    return hextets;
  };

  let groups: number[];
  if (doubleColonCount === 1) {
    const [leftRaw, rightRaw] = ip.split("::");
    const left = expandSide(leftRaw ?? "");
    const right = expandSide(rightRaw ?? "");
    if (left === null || right === null) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...new Array<number>(missing).fill(0), ...right];
  } else {
    const parsed = expandSide(ip);
    if (parsed === null || parsed.length !== 8) return null;
    groups = parsed;
  }

  let out = 0n;
  for (const g of groups) {
    out = (out << 16n) | BigInt(g);
  }
  return out;
}

const IPV6_GLOBAL_UNICAST_CIDR: BigIntCidr = makeIpv6Cidr("2000::", 3);

/** Special-purpose / non-public sub-ranges carved out inside Global Unicast `2000::/3`. */
const IPV6_GLOBAL_UNICAST_DENY_CIDRS: readonly BigIntCidr[] = Object.freeze([
  makeIpv6Cidr("2001::", 32), // Teredo tunneling (RFC 4380)
  makeIpv6Cidr("2001:2::", 48), // Benchmarking (RFC 5180)
  makeIpv6Cidr("2001:3::", 32), // AMT (RFC 7450)
  makeIpv6Cidr("2001:10::", 28), // ORCHID (RFC 4843)
  makeIpv6Cidr("2001:20::", 28), // ORCHIDv2 (RFC 7343)
  makeIpv6Cidr("2001:30::", 28), // Drone Remote ID / DRIP (RFC 9374)
  makeIpv6Cidr("2001:db8::", 32), // Documentation (RFC 3849)
  makeIpv6Cidr("2002::", 16), // 6to4 tunneling (RFC 3056)
  makeIpv6Cidr("3fff::", 20), // Documentation (RFC 9637)
]);

/** Returns `true` if a 32-bit BigInt IPv4 address falls within any non-public SSRF CIDR. */
export function isDisallowedIpv4BigInt(ip: bigint): boolean {
  for (const cidr of IPV4_DENY_CIDRS) {
    if ((ip & cidr.mask) === cidr.base) {
      return true;
    }
  }
  return false;
}

/**
 * Returns `true` if a 128-bit BigInt IPv6 address is NOT a public Global Unicast address:
 * allowlist-first `2000::/3` (automatically blocking loopback, unspecified, ULA, link-local,
 * site-local, multicast, IPv4-mapped/compatible/translated, NAT64, discard, and all unallocated
 * ranges), then denies all special-purpose sub-ranges within `2000::/3`.
 */
export function isDisallowedIpv6BigInt(ip: bigint): boolean {
  if ((ip & IPV6_GLOBAL_UNICAST_CIDR.mask) !== IPV6_GLOBAL_UNICAST_CIDR.base) {
    return true;
  }
  for (const cidr of IPV6_GLOBAL_UNICAST_DENY_CIDRS) {
    if ((ip & cidr.mask) === cidr.base) {
      return true;
    }
  }
  return false;
}

/**
 * Fail-closed SSRF IP address classifier.
 * Returns `true` for ANY private, loopback, link-local, metadata, CGNAT, multicast,
 * tunneling (`6to4`/`Teredo`/`NAT64`), IPv4-mapped/compatible, non-Global-Unicast IPv6,
 * scoped zone-ID (`%`), bracketed IPv4 (`[1.2.3.4]`), reserved, or unparseable IP.
 */
export function isPrivateOrDisallowedIp(address: string): boolean {
  if (typeof address !== "string" || address.length === 0) return true;
  const trimmed = address.trim().toLowerCase();
  if (trimmed.length === 0 || trimmed.includes("%")) return true;

  if (trimmed.startsWith("[") || trimmed.endsWith("]")) {
    if (!trimmed.startsWith("[") || !trimmed.endsWith("]")) return true;
    const inner = trimmed.slice(1, -1);
    if (isIP(inner) !== 6) return true;
    const v6 = parseIpv6ToBigInt(inner);
    return v6 === null ? true : isDisallowedIpv6BigInt(v6);
  }

  const family = isIP(trimmed);
  if (family === 4) {
    const v4 = parseIpv4ToBigInt(trimmed);
    return v4 === null ? true : isDisallowedIpv4BigInt(v4);
  }
  if (family === 6) {
    const v6 = parseIpv6ToBigInt(trimmed);
    return v6 === null ? true : isDisallowedIpv6BigInt(v6);
  }
  return true;
}

/** Returns `true` only for canonical loopback addresses (`127.0.0.1`, `::1`, or `[::1]`). */
export function isCanonicalLoopbackIp(address: string): boolean {
  if (typeof address !== "string") return false;
  const clean = address.trim().toLowerCase();
  if (clean.includes("%")) return false;
  return clean === "127.0.0.1" || clean === "::1" || clean === "[::1]";
}
