const API_URL = "https://api.tweetfeed.live/v1/week/sha256";
const STATUS_URL = "https://api.tweetfeed.live/v1/status";
const DAY = 86400;
const MAX_ENTRIES = 16000;
const KEY_ID = "alai-release-2026b";
const SOURCE = "TWEETFEED";
const FAMILY = "TWEETFEED.MALWARE_OSINT";
const VALID_TAG = /(?:^|[\s,#])#?(?:malware|ransomware|trojan|virus|infostealer|stealer|backdoor|rat|cobaltstrike|c2|botnet|loader|dropper|spyware|keylogger|rootkit|cryptominer|agenttesla|asyncrat|njrat|remcos|redline|vidar|formbook|xworm|qakbot|icedid|trickbot|emotet|gootloader|clickfix|darkgate|lumma|stealc|lockbit|ransomhub)(?:$|[\s,#])/i;

function toBase64(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}
function derInteger(bytes) {
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0) start++;
  let value = bytes.slice(start);
  if (value[0] & 0x80) {
    const padded = new Uint8Array(value.length + 1);
    padded.set(value, 1);
    value = padded;
  }
  const out = new Uint8Array(value.length + 2);
  out[0] = 2; out[1] = value.length; out.set(value, 2);
  return out;
}
function toDerSignature(raw) {
  const r = derInteger(raw.slice(0, 32));
  const s = derInteger(raw.slice(32));
  const body = new Uint8Array(r.length + s.length);
  body.set(r); body.set(s, r.length);
  const out = new Uint8Array(body.length + 2);
  out[0] = 0x30; out[1] = body.length; out.set(body, 2);
  return out;
}
function extractRows(root) {
  if (Array.isArray(root)) return root;
  if (root && typeof root === "object") {
    for (const key of ["data", "iocs", "results", "items", "indicators"]) {
      if (Array.isArray(root[key])) return root[key];
    }
  }
  throw new Error("TweetFeed API response shape is unsupported");
}
function timestampSeconds(value) {
  if (typeof value === "number" && Number.isFinite(value)) {
    return Math.floor(value > 1000000000000 ? value / 1000 : value);
  }
  if (typeof value === "string" && value.trim()) {
    const n = Number(value);
    if (Number.isFinite(n) && n > 0) return Math.floor(n > 1000000000000 ? n / 1000 : n);
    const parsed = Date.parse(value);
    if (Number.isFinite(parsed)) return Math.floor(parsed / 1000);
  }
  return 0;
}
async function checkSourceFreshness() {
  const response = await fetch(STATUS_URL, {
    headers: { "accept": "application/json", "user-agent": "ANTIVIRUS-AL-AI-threat-feed/1.0" },
    cf: { cacheTtl: 0 }
  });
  if (!response.ok) throw new Error("TweetFeed status endpoint returned HTTP " + response.status);
  const status = await response.json();
  if (!status || status.stale !== false) throw new Error("TweetFeed source pipeline is stale or its status is invalid");
  const age = Number(status.age_seconds);
  const staleAfter = Number(status.pipeline && status.pipeline.stale_after_seconds || 1800);
  if (!Number.isFinite(age) || age < 0 || age > staleAfter) {
    throw new Error("TweetFeed source status is too old (" + age + " seconds)");
  }
  const generated = Date.parse(status.generated_at || "");
  if (!Number.isFinite(generated) || Math.floor(generated / 1000) > Math.floor(Date.now() / 1000) + 300) {
    throw new Error("TweetFeed status generation time is invalid");
  }
  return { generatedAt: status.generated_at, ageSeconds: age, staleAfterSeconds: staleAfter };
}
async function loadSource(env) {
  const cached = await env.DB.prepare(
    "SELECT etag, last_modified, body FROM threat_feed_source_state WHERE id = 1"
  ).first();
  const headers = new Headers({
    "accept": "application/json",
    "user-agent": "ANTIVIRUS-AL-AI-threat-feed/1.0"
  });
  if (cached && cached.etag) headers.set("if-none-match", cached.etag);
  if (cached && cached.last_modified) headers.set("if-modified-since", cached.last_modified);
  const response = await fetch(API_URL, { headers, cf: { cacheTtl: 0 } });
  let bodyText;
  if (response.status === 304) {
    if (!cached || typeof cached.body !== "string") {
      throw new Error("TweetFeed returned 304 without a cached body");
    }
    bodyText = cached.body;
  } else {
    if (!response.ok) throw new Error("TweetFeed API returned HTTP " + response.status);
    if (response.headers.has("x-result-truncated")) {
      throw new Error("TweetFeed API result is truncated; refusing incomplete feed publication");
    }
    bodyText = await response.text();
    if (!bodyText || bodyText.length > 4 * 1024 * 1024) {
      throw new Error("TweetFeed API response size is invalid");
    }
    JSON.parse(bodyText);
    const etag = response.headers.get("etag");
    const lastModified = response.headers.get("last-modified");
    const saved = await env.DB.prepare(
      "INSERT OR REPLACE INTO threat_feed_source_state(id, etag, last_modified, body, updated_at) VALUES(1, ?, ?, ?, ?)"
    ).bind(etag, lastModified, bodyText, Math.floor(Date.now() / 1000)).run();
    if (!saved.success) throw new Error("Could not persist TweetFeed API cache");
  }
  return extractRows(JSON.parse(bodyText));
}
async function collect(env, now) {
  const freshness = await checkSourceFreshness();
  const rows = await loadSource(env);
  const byHash = new Map();
  for (const row of rows) {
    if (!row || typeof row !== "object") continue;
    if (String(row.type || row.ioc_type || "").toLowerCase() !== "sha256") continue;
    const value = String(row.value || row.ioc || row.sha256 || "").toLowerCase();
    if (!/^[a-f0-9]{64}$/.test(value)) continue;
    const rawTags = row.tags || row.tag || row.labels || "";
    const tags = Array.isArray(rawTags) ? rawTags.join(" ") : String(rawTags);
    if (!VALID_TAG.test(tags)) continue;
    const seen = timestampSeconds(row.date || row.first_seen || row.firstSeen || row.timestamp);
    if (!seen || seen > now + 300 || now - seen > 7 * DAY) continue;
    const old = byHash.get(value);
    if (!old) byHash.set(value, { hash: value, firstSeen: seen, lastSeen: seen });
    else {
      old.firstSeen = Math.min(old.firstSeen, seen);
      old.lastSeen = Math.max(old.lastSeen, seen);
    }
  }
  if (!byHash.size) {
    throw new Error("TweetFeed API returned no eligible current malware SHA-256 indicators; refusing empty publication");
  }
  let list = [...byHash.values()].sort((a, b) => a.hash.localeCompare(b.hash));
  const truncated = list.length > MAX_ENTRIES;
  list = list.slice(0, MAX_ENTRIES);
  return { list, truncated, sourceFreshness: freshness };
}
async function publish(env) {
  const now = Math.floor(Date.now() / 1000);
  const expires = now + 48 * 3600;
  const { list, truncated, sourceFreshness } = await collect(env, now);
  const previous = await env.DB.prepare("SELECT MAX(version) AS version FROM signed_feeds").first();
  const version = Math.max(now, Number(previous && previous.version || 0) + 1);
  const lines = [
    "ALAI-THREAT-FEED/2",
    "key_id=" + KEY_ID,
    "version=" + version,
    "issued_at=" + now,
    "expires_at=" + expires,
    "source_count=" + SOURCE + "|" + list.length,
    "feed_truncated=" + (truncated ? "1" : "0")
  ];
  for (const item of list) {
    const encoded = btoa(item.hash).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
    const itemExpiry = Math.min(item.lastSeen + 7 * DAY, expires);
    lines.push([
      "entry=SHA256", encoded, FAMILY, "SUSPICIOUS",
      SOURCE, "60", item.firstSeen, itemExpiry
    ].join("|"));
  }
  const signedPayload = lines.join("\n") + "\n";
  const privateBytes = Uint8Array.from(atob(env.FEED_SIGNING_KEY_PKCS8_B64), c => c.charCodeAt(0));
  const privateKey = await crypto.subtle.importKey("pkcs8", privateBytes, {
    name: "ECDSA", namedCurve: "P-256"
  }, false, ["sign"]);
  const rawSignature = new Uint8Array(await crypto.subtle.sign({
    name: "ECDSA", hash: "SHA-256"
  }, privateKey, new TextEncoder().encode(signedPayload)));
  const payload = signedPayload + "signature=" + toBase64(toDerSignature(rawSignature)) + "\n";
  if (new TextEncoder().encode(payload).byteLength > 4 * 1024 * 1024) {
    throw new Error("Generated feed exceeds 4 MiB");
  }
  const inserted = await env.DB.prepare(
    "INSERT INTO signed_feeds(version, issued_at, expires_at, payload) VALUES(?, ?, ?, ?)"
  ).bind(version, now, expires, payload).run();
  if (!inserted.success) throw new Error("D1 publication failed");
  await env.DB.prepare("DELETE FROM signed_feeds WHERE version < ?").bind(Math.max(0, version - 10)).run();
  return {
    version, entries: list.length, expiresAt: expires, truncated,
    sourceGeneratedAt: sourceFreshness.generatedAt,
    sourceAgeSeconds: sourceFreshness.ageSeconds
  };
}
export default {
  async scheduled(_controller, env, ctx) {
    ctx.waitUntil(publish(env)
      .then(result => console.log("THREAT_FEED_PUBLISHED", JSON.stringify(result)))
      .catch(error => console.error("THREAT_FEED_PUBLISH_FAILED", error.message)));
  },
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/health") {
      const current = await env.DB.prepare(
        "SELECT version, issued_at, expires_at FROM signed_feeds ORDER BY version DESC LIMIT 1"
      ).first();
      const source = await env.DB.prepare(
        "SELECT etag, last_modified, updated_at FROM threat_feed_source_state WHERE id = 1"
      ).first();
      return Response.json({
        service: "ANTIVIRUS-AL-AI threat publisher",
        schedule: "every 15 minutes",
        source: API_URL,
        sourceStatusUrl: STATUS_URL,
        conditionalRequests: true,
        lastFeedVersion: current && current.version,
        lastFeedIssuedAt: current && current.issued_at,
        lastFeedExpiresAt: current && current.expires_at,
        lastSourceFetchAt: source && source.updated_at
      });
    }
    return new Response("Not found", { status: 404 });
  }
};