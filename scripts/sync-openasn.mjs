import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const BASE_URL = "https://github.com/openasn/openasn/releases/download/latest";
const __dirname = dirname(fileURLToPath(import.meta.url));
const DATA_DIR = join(__dirname, "..", "web", "data");
const FILES = ["openasn-ipv4.bin", "openasn-ipv6.bin"];

function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function parseChecksums(raw) {
  const map = new Map();
  for (const line of raw.split(/\r?\n/)) {
    const m = line.trim().match(/^([0-9a-fA-F]{64})\s+\*?(.+)$/);
    if (m) map.set(m[2].trim(), m[1].toLowerCase());
  }
  return map;
}

async function fetchBuffer(url) {
  const res = await fetch(url, {
    headers: { "user-agent": "ipspot-openasn-sync/1.0" },
    signal: AbortSignal.timeout(60000),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status} fetching ${url}`);
  return Buffer.from(await res.arrayBuffer());
}

async function main() {
  const force = process.argv.includes("--force");
  await mkdir(DATA_DIR, { recursive: true });

  const sumsRaw = (await fetchBuffer(`${BASE_URL}/SHA256SUMS`)).toString("utf8");
  const expected = parseChecksums(sumsRaw);

  let prevMeta = null;
  try {
    prevMeta = JSON.parse(await readFile(join(DATA_DIR, "openasn-meta.json"), "utf8"));
  } catch {
    // First sync
  }

  let updated = 0;
  const hashes = {};

  for (const name of FILES) {
    const wantHash = expected.get(name);
    if (!wantHash) throw new Error(`Missing SHA256SUMS entry for ${name}`);
    const outPath = join(DATA_DIR, name);

    if (!force && prevMeta?.files?.[name]?.sha256 === wantHash) {
      try {
        const cur = await readFile(outPath);
        if (sha256(cur) === wantHash) {
          hashes[name] = { sha256: wantHash, bytes: cur.length };
          console.log(`[skip] ${name} already up to date (${wantHash.slice(0, 12)})`);
          continue;
        }
      } catch {
        // Re-download if file missing
      }
    }

    console.log(`[fetch] ${BASE_URL}/${name}`);
    const buf = await fetchBuffer(`${BASE_URL}/${name}`);
    const gotHash = sha256(buf);
    if (gotHash !== wantHash) {
      throw new Error(`Checksum mismatch for ${name}: expected ${wantHash}, got ${gotHash}`);
    }
    if (buf.subarray(0, 4).toString("ascii") !== "OASN") {
      throw new Error(`Invalid OASN header in ${name}`);
    }
    await writeFile(outPath, buf);
    hashes[name] = { sha256: gotHash, bytes: buf.length };
    updated++;
    console.log(`[ok] ${name}: ${buf.length} bytes (${gotHash.slice(0, 12)})`);
  }

  let manifestInfo = {};
  try {
    const manifest = JSON.parse((await fetchBuffer(`${BASE_URL}/manifest.json`)).toString("utf8"));
    manifestInfo = {
      buildId: manifest.build_id || manifest.version || "",
      builtAt: manifest.built_at || manifest.timestamp || "",
    };
  } catch {
    // Optional manifest metadata
  }

  if (updated > 0 || !prevMeta) {
    const meta = {
      source: "openasn/openasn",
      license: "CC0-1.0",
      syncedAt: new Date().toISOString(),
      ...manifestInfo,
      files: hashes,
    };
    await writeFile(join(DATA_DIR, "openasn-meta.json"), `${JSON.stringify(meta, null, 2)}\n`);
    console.log(`[meta] updated openasn-meta.json (updated=${updated})`);
  } else {
    console.log("[done] All OpenASN binaries already current.");
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
