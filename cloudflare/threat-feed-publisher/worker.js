const SOURCE = "https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/";
const DAY = 86400;
const MAX_ENTRIES = 16000;
const VALID_TAG = /(^|\s)#(malware|ransomware|trojan|virus|infostealer|backdoor)(\s|$)/i;
const KEY_ID = "alai-release-2026b";

function csvRow(line) {
  const fields = [];
  let value = "";
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (c === '"') {
      if (quoted && line[i + 1] === '"') { value += '"'; i++; }
      else quoted = !quoted;
    } else if (c === "," && !quoted) {
      fields.push(value); value = "";
    } else value += c;
  }
  fields.push(value);
  return fields;
}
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
async function collect(now) {
  const byHash = new Map();
  for (let age = 0; age < 7; age++) {
    const date = new Date((now - age * DAY) * 1000);
    const y = date.getUTCFullYear();
    const m = String(date.getUTCMonth() + 1).padStart(2, "0");
    const d = String(date.getUTCDate()).padStart(2, "0");
    const path = y + "/" + y + m + "/" + y + m + d + ".csv";
    const response = await fetch(SOURCE + path, {
      headers: { "accept": "text/csv", "user-agent": "ANTIVIRUS-AL-AI-threat-feed/1.0" },
      cf: { cacheTtl: 0 }
    });
    if (!response.ok) throw new Error("TweetFeed source unavailable for " + path + ": HTTP " + response.status);
    const text = await response.text();
    if (!text || text.length > 4 * 1024 * 1024) throw new Error("TweetFeed source size invalid for " + path);
    const lines = text.split(/\r?\n/).filter(Boolean);
    if (lines.length < 2) throw new Error("TweetFeed source file incomplete: " + path);
    for (const line of lines) {
      const row = csvRow(line);
      if ((row[2] || "").toLowerCase() !== "sha256" || !/^[a-f0-9]{64}$/i.test(row[3] || "")) continue;
      if (!VALID_TAG.test(row[4] || "")) continue;
      const seen = Math.floor(Date.parse((row[0] || "").replace(" ", "T") + "Z") / 1000);
      if (!Number.isFinite(seen) || seen <= 0 || seen > now + 300 || now - seen > 7 * DAY) continue;
      const hash = row[3].toLowerCase();
      const old = byHash.get(hash);
      if (!old) byHash.set(hash, { hash, firstSeen: seen, lastSeen: seen });
      else {
        old.firstSeen = Math.min(old.firstSeen, seen);
        old.lastSeen = Math.max(old.lastSeen, seen);
      }
    }
  }
  if (!byHash.size) throw new Error("No eligible current malware SHA-256 indicators; refusing empty publication");
  let list = [...byHash.values()].sort((a, b) => a.hash.localeCompare(b.hash));
  const truncated = list.length > MAX_ENTRIES;
  list = list.slice(0, MAX_ENTRIES);
  return { list, truncated };
}
async function publish(env) {
  const now = Math.floor(Date.now() / 1000);
  const expires = now + 48 * 3600;
  const { list, truncated } = await collect(now);
  const previous = await env.DB.prepare("SELECT MAX(version) AS version FROM signed_feeds").first();
  const version = Math.max(now, Number(previous && previous.version || 0) + 1);
  const lines = [
    "ALAI-THREAT-FEED/2",
    "key_id=" + KEY_ID,
    "version=" + version,
    "issued_at=" + now,
    "expires_at=" + expires,
    "source_count=TWEETFEED|" + list.length,
    "feed_truncated=" + (truncated ? "1" : "0")
  ];
  for (const item of list) {
    const encoded = btoa(item.hash).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
    const itemExpiry = Math.min(item.lastSeen + 7 * DAY, expires);
    lines.push([
      "entry=SHA256", encoded, "TWEETFEED.MALWARE_OSINT", "SUSPICIOUS",
      "TWEETFEED", "60", item.firstSeen, itemExpiry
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
  if (new TextEncoder().encode(payload).byteLength > 4 * 1024 * 1024) throw new Error("Generated feed exceeds 4 MiB");
  const inserted = await env.DB.prepare(
    "INSERT INTO signed_feeds(version, issued_at, expires_at, payload) VALUES(?, ?, ?, ?)"
  ).bind(version, now, expires, payload).run();
  if (!inserted.success) throw new Error("D1 publication failed");
  await env.DB.prepare("DELETE FROM signed_feeds WHERE version < ?").bind(Math.max(0, version - 10)).run();
  return { version, entries: list.length, expiresAt: expires, truncated };
}
export default {
  async scheduled(_controller, env, ctx) {
    ctx.waitUntil(publish(env)
      .then(result => console.log("THREAT_FEED_PUBLISHED", JSON.stringify(result)))
      .catch(error => console.error("THREAT_FEED_PUBLISH_FAILED", error.message)));
  },
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/health") {
      return Response.json({
        service: "ANTIVIRUS-AL-AI threat publisher",
        schedule: "hourly",
        source: "TweetFeed daily CC0 CSV",
        classification: "SUSPICIOUS"
      });
    }
    return new Response("Not found", { status: 404 });
  }
};