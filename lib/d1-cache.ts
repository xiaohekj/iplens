export type D1PreparedStatement = {
  bind: (...values: unknown[]) => D1PreparedStatement;
  first: <T = Record<string, unknown>>() => Promise<T | null>;
  run: () => Promise<unknown>;
};

export type D1DatabaseLike = {
  prepare: (query: string) => D1PreparedStatement;
  exec?: (query: string) => Promise<unknown>;
};

export type D1IpCacheEntry = {
  report: any | null;
  net: Record<string, any> | null;
  risk: Record<string, any> | null;
};

export type D1IpCachePatch = {
  report?: { value: unknown; ttlSec: number };
  net?: { value: Record<string, unknown>; ttlSec: number };
  risk?: { value: Record<string, unknown>; ttlSec: number };
};

const SCHEMA_READY = new WeakSet<object>();
const SCHEMA_PENDING = new WeakMap<object, Promise<boolean>>();

const memCooldown = new Map<string, { at: number; blockedUntil: number }>();
const COOLDOWN_MEM_TTL_MS = 30 * 1000;

export function getD1(env?: Record<string, unknown>): D1DatabaseLike | null {
  const candidate = (env?.DB ?? env?.IPLENS_DB) as D1DatabaseLike | undefined;
  if (candidate && typeof candidate.prepare === "function") return candidate;
  return null;
}

async function ensureSchema(db: D1DatabaseLike): Promise<boolean> {
  if (SCHEMA_READY.has(db)) return true;
  const inflight = SCHEMA_PENDING.get(db);
  if (inflight) return inflight;

  const job = (async () => {
    const ddl = [
      `CREATE TABLE IF NOT EXISTS ip_intel_cache (
        ip TEXT PRIMARY KEY,
        report_json TEXT,
        report_exp INTEGER NOT NULL DEFAULT 0,
        net_json TEXT,
        net_exp INTEGER NOT NULL DEFAULT 0,
        risk_json TEXT,
        risk_exp INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL
      )`,
      `CREATE TABLE IF NOT EXISTS provider_cooldown (
        provider TEXT PRIMARY KEY,
        blocked_until INTEGER NOT NULL
      )`,
    ];
    try {
      for (const stmt of ddl) {
        await db.prepare(stmt).run();
      }
      SCHEMA_READY.add(db);
      return true;
    } catch {
      return false;
    } finally {
      SCHEMA_PENDING.delete(db);
    }
  })();

  SCHEMA_PENDING.set(db, job);
  return job;
}

function safeJsonParse<T>(raw: unknown): T | null {
  if (typeof raw !== "string" || !raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

/** Read unexpired report, network-type, and risk snapshots for a single key from D1. */
export async function readD1Cache(
  db: D1DatabaseLike | null,
  key: string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<D1IpCacheEntry | null> {
  if (!db) return null;
  if (!(await ensureSchema(db))) return null;
  try {
    const row = await db
      .prepare(
        "SELECT report_json, report_exp, net_json, net_exp, risk_json, risk_exp FROM ip_intel_cache WHERE ip = ?",
      )
      .bind(key)
      .first<Record<string, unknown>>();
    if (!row) return null;

    const reportExp = Number(row.report_exp) || 0;
    const netExp = Number(row.net_exp) || 0;
    const riskExp = Number(row.risk_exp) || 0;
    const report = reportExp > nowSec ? safeJsonParse<any>(row.report_json) : null;
    const net = netExp > nowSec ? safeJsonParse<Record<string, any>>(row.net_json) : null;
    const risk = riskExp > nowSec ? safeJsonParse<Record<string, any>>(row.risk_json) : null;

    if (!report && !net && !risk) return null;
    return { report, net, risk };
  } catch {
    return null;
  }
}

/** Upsert report/network/risk blobs for one key in a single D1 write, pruning expired rows occasionally. */
export async function writeD1Cache(
  db: D1DatabaseLike | null,
  key: string,
  patch: D1IpCachePatch,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<void> {
  if (!db) return;
  if (!patch.report && !patch.net && !patch.risk) return;
  if (!(await ensureSchema(db))) return;

  const repJson = patch.report ? JSON.stringify(patch.report.value) : null;
  const repExp = patch.report ? nowSec + Math.max(60, Math.round(patch.report.ttlSec)) : 0;
  const netJson = patch.net ? JSON.stringify(patch.net.value) : null;
  const netExp = patch.net ? nowSec + Math.max(60, Math.round(patch.net.ttlSec)) : 0;
  const riskJson = patch.risk ? JSON.stringify(patch.risk.value) : null;
  const riskExp = patch.risk ? nowSec + Math.max(60, Math.round(patch.risk.ttlSec)) : 0;

  try {
    await db
      .prepare(
        `INSERT INTO ip_intel_cache (ip, report_json, report_exp, net_json, net_exp, risk_json, risk_exp, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(ip) DO UPDATE SET
           report_json = CASE WHEN excluded.report_exp > 0 THEN excluded.report_json ELSE ip_intel_cache.report_json END,
           report_exp  = CASE WHEN excluded.report_exp > 0 THEN excluded.report_exp  ELSE ip_intel_cache.report_exp  END,
           net_json    = CASE WHEN excluded.net_exp > 0    THEN excluded.net_json    ELSE ip_intel_cache.net_json    END,
           net_exp     = CASE WHEN excluded.net_exp > 0    THEN excluded.net_exp     ELSE ip_intel_cache.net_exp     END,
           risk_json   = CASE WHEN excluded.risk_exp > 0   THEN excluded.risk_json   ELSE ip_intel_cache.risk_json   END,
           risk_exp    = CASE WHEN excluded.risk_exp > 0   THEN excluded.risk_exp    ELSE ip_intel_cache.risk_exp    END,
           updated_at  = excluded.updated_at`,
      )
      .bind(key, repJson, repExp, netJson, netExp, riskJson, riskExp, nowSec)
      .run();

    // Opportunistic bounded GC (~1% of writes) to prevent stale row accumulation.
    if (Math.random() < 0.01) {
      await db
        .prepare(
          `DELETE FROM ip_intel_cache
           WHERE ip IN (
             SELECT ip FROM ip_intel_cache
             WHERE report_exp < ? AND net_exp < ? AND risk_exp < ?
             LIMIT 200
           )`,
        )
        .bind(nowSec, nowSec, nowSec)
        .run();
    }
  } catch { /* non-fatal */ }
}

/** Check whether a rate-limited provider key is in cross-PoP cooldown. */
export async function isProviderBlocked(db: D1DatabaseLike | null, provider: string): Promise<boolean> {
  const nowMs = Date.now();
  const cached = memCooldown.get(provider);
  if (cached) {
    if (nowMs < cached.blockedUntil) return true;
    if (nowMs - cached.at < COOLDOWN_MEM_TTL_MS) return false;
  }
  if (!db) return false;
  if (!(await ensureSchema(db))) return false;

  try {
    const row = await db
      .prepare("SELECT blocked_until FROM provider_cooldown WHERE provider = ?")
      .bind(provider)
      .first<{ blocked_until?: number }>();
    const blockedUntil = Number(row?.blocked_until) || 0;
    memCooldown.set(provider, { at: nowMs, blockedUntil });
    return nowMs < blockedUntil;
  } catch {
    return false;
  }
}

/** Persist a provider cooldown timestamp across all Cloudflare PoPs. */
export async function markProviderBlocked(
  db: D1DatabaseLike | null,
  provider: string,
  delayMs: number,
): Promise<void> {
  const blockedUntil = Date.now() + Math.max(5000, delayMs);
  memCooldown.set(provider, { at: Date.now(), blockedUntil });
  if (!db) return;
  if (!(await ensureSchema(db))) return;
  try {
    await db
      .prepare(
        `INSERT INTO provider_cooldown (provider, blocked_until) VALUES (?, ?)
         ON CONFLICT(provider) DO UPDATE SET blocked_until = MAX(provider_cooldown.blocked_until, excluded.blocked_until)`,
      )
      .bind(provider, blockedUntil)
      .run();
  } catch { /* non-fatal */ }
}
