export type OpenAsnCategory = "" | "isp" | "hosting" | "business" | "education" | "government";
export type OpenAsnRole =
  | ""
  | "tier1_transit"
  | "major_transit"
  | "midsize_transit"
  | "access_provider"
  | "content_network"
  | "stub";

export type OpenAsnHit = {
  asn: number;
  category: OpenAsnCategory;
  role: OpenAsnRole;
  badAsn: boolean;
  vpnProvider: boolean;
  mobileCarrier: boolean;
  enterpriseGw: boolean;
  cdn: boolean;
  hostingExtra: boolean;
  inVpn: boolean;
  inDc: boolean;
};

type ParsedOpenAsn = {
  af: 4 | 6;
  dv: DataView;
  baseCount: number;
  vpnCount: number;
  dcCount: number;
  baseOffset: number;
  vpnOffset: number;
  dcOffset: number;
};

const CATEGORIES: OpenAsnCategory[] = ["", "isp", "hosting", "business", "education", "government"];
const ROLES: OpenAsnRole[] = [
  "",
  "tier1_transit",
  "major_transit",
  "midsize_transit",
  "access_provider",
  "content_network",
  "stub",
];

const GITHUB_RELEASE_BASE = "https://github.com/openasn/openasn/releases/download/latest";
const RETRY_COOLDOWN_MS = 60 * 1000;

let v4Data: ParsedOpenAsn | null = null;
let v6Data: ParsedOpenAsn | null = null;
let v4RetryAt = 0;
let v6RetryAt = 0;
let v4Pending: Promise<ParsedOpenAsn | null> | null = null;
let v6Pending: Promise<ParsedOpenAsn | null> | null = null;

function parseIpv4(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let out = 0;
  for (let i = 0; i < 4; i++) {
    const n = Number(parts[i]);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    out = ((out << 8) | n) >>> 0;
  }
  return out >>> 0;
}

function parseIpv6(ip: string): [number, number, number, number] | null {
  const clean = ip.split("%")[0].trim().toLowerCase();
  if (!clean.includes(":")) return null;
  const halves = clean.split("::");
  if (halves.length > 2) return null;

  const parseGroups = (part: string): number[] | null => {
    if (!part) return [];
    const tokens = part.split(":");
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (!tok) return null;
      if (tok.includes(".")) {
        if (i !== tokens.length - 1) return null;
        const v4 = parseIpv4(tok);
        if (v4 === null) return null;
        out.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };

  const left = parseGroups(halves[0]);
  if (!left) return null;
  let groups: number[];
  if (halves.length === 2) {
    const right = parseGroups(halves[1]);
    if (!right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...new Array(missing).fill(0), ...right];
  } else {
    if (left.length !== 8) return null;
    groups = left;
  }
  if (groups.length !== 8) return null;

  return [
    ((groups[0] << 16) | groups[1]) >>> 0,
    ((groups[2] << 16) | groups[3]) >>> 0,
    ((groups[4] << 16) | groups[5]) >>> 0,
    ((groups[6] << 16) | groups[7]) >>> 0,
  ];
}

function parseOasnBuffer(buf: ArrayBuffer, expectedAf: 4 | 6): ParsedOpenAsn | null {
  if (buf.byteLength < 32) return null;
  const dv = new DataView(buf);
  const magic =
    String.fromCharCode(dv.getUint8(0), dv.getUint8(1), dv.getUint8(2), dv.getUint8(3));
  if (magic !== "OASN") return null;
  if (dv.getUint8(4) !== 1 || dv.getUint8(5) !== expectedAf) return null;

  const baseCount = dv.getUint32(16, false);
  const vpnCount = dv.getUint32(20, false);
  const dcCount = dv.getUint32(24, false);

  const addrBytes = expectedAf === 4 ? 4 : 16;
  const baseRecSize = addrBytes * 2 + 6;
  const overlayRecSize = addrBytes * 2;
  const baseOffset = 32;
  const vpnOffset = baseOffset + baseCount * baseRecSize;
  const dcOffset = vpnOffset + vpnCount * overlayRecSize;
  const required = dcOffset + dcCount * overlayRecSize;
  if (buf.byteLength < required) return null;

  return { af: expectedAf, dv, baseCount, vpnCount, dcCount, baseOffset, vpnOffset, dcOffset };
}

async function fetchAssetBuffer(
  filename: string,
  env?: Record<string, unknown>,
  assetOrigin?: string,
): Promise<ArrayBuffer | null> {
  const path = `/data/${filename}`;
  const assets = env?.ASSETS as { fetch?: (input: Request | string) => Promise<Response> } | undefined;
  const baseOrigin = assetOrigin && /^https?:\/\//i.test(assetOrigin) ? assetOrigin : "https://assets.ipspot.internal";

  if (assets && typeof assets.fetch === "function") {
    try {
      const res = await assets.fetch(new Request(`${baseOrigin}${path}`));
      if (res.ok) return await res.arrayBuffer();
    } catch { /* fall through */ }
  }

  if (assetOrigin && /^https?:\/\//i.test(assetOrigin)) {
    try {
      const res = await fetch(`${assetOrigin}${path}`, { signal: AbortSignal.timeout(4000) });
      if (res.ok) return await res.arrayBuffer();
    } catch { /* fall through */ }
  }

  // Fallback for standalone runtimes without bundled ASSETS (cached via Cloudflare Cache API when available).
  const remoteUrl = `${GITHUB_RELEASE_BASE}/${filename}`;
  try {
    const cache = (globalThis as any).caches?.default;
    if (cache) {
      const cacheReq = new Request(remoteUrl, { method: "GET" });
      const cached = await cache.match(cacheReq);
      if (cached?.ok) return await cached.arrayBuffer();
      const res = await fetch(remoteUrl, {
        headers: { "user-agent": "IPSpot/1.0 (+https://ipspot.org)" },
        signal: AbortSignal.timeout(8000),
      });
      if (res.ok) {
        const buf = await res.arrayBuffer();
        await cache.put(
          cacheReq,
          new Response(buf, {
            headers: {
              "content-type": "application/octet-stream",
              "cache-control": "public, max-age=86400",
            },
          }),
        );
        return buf;
      }
    }
  } catch { /* ignore */ }

  return null;
}

async function getOpenAsnData(
  af: 4 | 6,
  env?: Record<string, unknown>,
  assetOrigin?: string,
): Promise<ParsedOpenAsn | null> {
  if (af === 4) {
    if (v4Data) return v4Data;
    if (Date.now() < v4RetryAt) return null;
    if (v4Pending) return v4Pending;
    v4Pending = (async () => {
      const buf = await fetchAssetBuffer("openasn-ipv4.bin", env, assetOrigin);
      const parsed = buf ? parseOasnBuffer(buf, 4) : null;
      if (parsed) v4Data = parsed;
      else v4RetryAt = Date.now() + RETRY_COOLDOWN_MS;
      return parsed;
    })().finally(() => {
      v4Pending = null;
    });
    return v4Pending;
  }

  if (v6Data) return v6Data;
  if (Date.now() < v6RetryAt) return null;
  if (v6Pending) return v6Pending;
  v6Pending = (async () => {
    const buf = await fetchAssetBuffer("openasn-ipv6.bin", env, assetOrigin);
    const parsed = buf ? parseOasnBuffer(buf, 6) : null;
    if (parsed) v6Data = parsed;
    else v6RetryAt = Date.now() + RETRY_COOLDOWN_MS;
    return parsed;
  })().finally(() => {
    v6Pending = null;
  });
  return v6Pending;
}

function decodeFlags(asn: number, flags: number, inVpn: boolean, inDc: boolean): OpenAsnHit {
  return {
    asn,
    category: CATEGORIES[flags & 0xf] || "",
    role: ROLES[(flags >> 4) & 0xf] || "",
    badAsn: !!(flags & (1 << 8)),
    vpnProvider: !!(flags & (1 << 9)),
    mobileCarrier: !!(flags & (1 << 10)),
    enterpriseGw: !!(flags & (1 << 11)),
    cdn: !!(flags & (1 << 12)),
    hostingExtra: !!(flags & (1 << 13)),
    inVpn,
    inDc,
  };
}

function searchV4Range(dv: DataView, offset: number, count: number, recSize: number, target: number): boolean {
  let lo = 0;
  let hi = count - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const off = offset + mid * recSize;
    const start = dv.getUint32(off, false);
    const end = dv.getUint32(off + 4, false);
    if (target < start) hi = mid - 1;
    else if (target > end) lo = mid + 1;
    else return true;
  }
  return false;
}

function searchV4Base(dv: DataView, offset: number, count: number, target: number): { asn: number; flags: number } | null {
  let lo = 0;
  let hi = count - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const off = offset + mid * 14;
    const start = dv.getUint32(off, false);
    const end = dv.getUint32(off + 4, false);
    if (target < start) hi = mid - 1;
    else if (target > end) lo = mid + 1;
    else {
      return {
        asn: dv.getUint32(off + 8, false),
        flags: dv.getUint16(off + 12, false),
      };
    }
  }
  return null;
}

function cmpQuad(target: [number, number, number, number], dv: DataView, off: number): number {
  for (let i = 0; i < 4; i++) {
    const b = dv.getUint32(off + i * 4, false);
    if (target[i] < b) return -1;
    if (target[i] > b) return 1;
  }
  return 0;
}

function searchV6Range(
  dv: DataView,
  offset: number,
  count: number,
  recSize: number,
  target: [number, number, number, number],
): boolean {
  let lo = 0;
  let hi = count - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const off = offset + mid * recSize;
    if (cmpQuad(target, dv, off) < 0) hi = mid - 1;
    else if (cmpQuad(target, dv, off + 16) > 0) lo = mid + 1;
    else return true;
  }
  return false;
}

function searchV6Base(
  dv: DataView,
  offset: number,
  count: number,
  target: [number, number, number, number],
): { asn: number; flags: number } | null {
  let lo = 0;
  let hi = count - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const off = offset + mid * 38;
    if (cmpQuad(target, dv, off) < 0) hi = mid - 1;
    else if (cmpQuad(target, dv, off + 16) > 0) lo = mid + 1;
    else {
      return {
        asn: dv.getUint32(off + 32, false),
        flags: dv.getUint16(off + 36, false),
      };
    }
  }
  return null;
}

/** Query the zero-limit OpenASN static dataset for IPv4 or IPv6 origin/network flags. */
export async function lookupOpenAsn(
  ip: string,
  env?: Record<string, unknown>,
  assetOrigin?: string,
): Promise<OpenAsnHit | null> {
  const v4 = parseIpv4(ip);
  if (v4 !== null) {
    const data = await getOpenAsnData(4, env, assetOrigin);
    if (!data) return null;
    const base = searchV4Base(data.dv, data.baseOffset, data.baseCount, v4);
    const inVpn = searchV4Range(data.dv, data.vpnOffset, data.vpnCount, 8, v4);
    const inDc = searchV4Range(data.dv, data.dcOffset, data.dcCount, 8, v4);
    if (!base && !inVpn && !inDc) return null;
    return decodeFlags(base?.asn || 0, base?.flags || 0, inVpn, inDc);
  }

  const v6 = parseIpv6(ip);
  if (v6 !== null) {
    const data = await getOpenAsnData(6, env, assetOrigin);
    if (!data) return null;
    const base = searchV6Base(data.dv, data.baseOffset, data.baseCount, v6);
    const inVpn = searchV6Range(data.dv, data.vpnOffset, data.vpnCount, 32, v6);
    const inDc = searchV6Range(data.dv, data.dcOffset, data.dcCount, 32, v6);
    if (!base && !inVpn && !inDc) return null;
    return decodeFlags(base?.asn || 0, base?.flags || 0, inVpn, inDc);
  }

  return null;
}
