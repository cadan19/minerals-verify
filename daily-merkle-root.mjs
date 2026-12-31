import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const FEED_URLS = [
  process.env.MINERALS_MERKLE_FEED_URL || "https://mineralsledger.org/api/v1/merkle-feed.json",
  "https://minerals-proxy.ops-64b.workers.dev/api/v1/merkle-feed.json",
];

function sha256(buf) {
  return crypto.createHash("sha256").update(buf).digest();
}

function computeMerkleRoot(hashes) {
  const cleaned = [...new Set(hashes.map((h) => String(h || "").trim().toLowerCase()).filter((h) => /^[0-9a-f]{64}$/.test(h)))].sort();
  if (cleaned.length === 0) return sha256(Buffer.alloc(0)).toString("hex");
  let level = cleaned.map((h) => sha256(Buffer.concat([Buffer.from([0x00]), Buffer.from(h, "ascii")])));
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      next.push(sha256(Buffer.concat([Buffer.from([0x01]), left, right])));
    }
    level = next;
  }
  return level[0].toString("hex");
}

async function fetchFeed() {
  let lastErr = null;
  for (const url of FEED_URLS) {
    try {
      const res = await fetch(url, {
        headers: { Accept: "application/json", "User-Agent": "minerals-verify-merkle-bot/1.0 (+https://mineralsledger.org)" },
      });
      if (res.ok && (res.headers.get("content-type") || "").toLowerCase().includes("json")) {
        return await res.json();
      }
      lastErr = new Error(`HTTP ${res.status} from ${url}`);
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr || new Error("Failed to fetch Minerals Merkle feed");
}

async function main() {
  const feed = await fetchFeed();
  const leaves = Array.isArray(feed.leaves) ? feed.leaves : [];
  if (leaves.length === 0) throw new Error("Merkle feed returned 0 leaves — aborting commit.");

  const allHashes = leaves.map((l) => String(l.row_hash || "").trim().toLowerCase()).filter((h) => /^[0-9a-f]{64}$/.test(h)).sort();
  const smrHashes = leaves.filter((l) => l.site_code === "smr").map((l) => l.row_hash);
  const bmrHashes = leaves.filter((l) => l.site_code === "bmr").map((l) => l.row_hash);

  const today = new Date().toISOString().slice(0, 10);
  const outDir = path.join(process.cwd(), "merkle-roots");
  fs.mkdirSync(outDir, { recursive: true });

  const payload = {
    schema_version: "minerals-merkle-root/1.0",
    suite: "Minerals Ledger Suite (mineralsledger.org · strategicmaterials.report · batterymaterials.report)",
    date_utc: today,
    generated_utc: new Date().toISOString(),
    feed_source: "https://mineralsledger.org/api/v1/merkle-feed.json",
    algorithm: "RFC-6962 SHA-256 (0x00 leaf prefix, 0x01 interior prefix, sorted unique row_hash)",
    source_counts: {
      total: Number(feed.smr_sources || 0) + Number(feed.bmr_sources || 0),
      smr: Number(feed.smr_sources || 0),
      bmr: Number(feed.bmr_sources || 0),
    },
    leaf_count: allHashes.length,
    chain_integrity: feed.chain_integrity || null,
    merkle_root_sha256: computeMerkleRoot(allHashes),
    sub_roots: {
      smr_sha256: computeMerkleRoot(smrHashes),
      bmr_sha256: computeMerkleRoot(bmrHashes),
    },
    leaf_hashes: allHashes,
  };

  fs.writeFileSync(path.join(outDir, `${today}.json`), JSON.stringify(payload, null, 2) + "\n", "utf8");
  fs.writeFileSync(path.join(outDir, "latest.json"), JSON.stringify(payload, null, 2) + "\n", "utf8");
  console.log(`Published Minerals Merkle Root (${today}): ${payload.merkle_root_sha256} (${payload.leaf_count} leaves across ${payload.source_counts.total} sources)`);
}

main().catch((err) => { console.error(err); process.exit(1); });
