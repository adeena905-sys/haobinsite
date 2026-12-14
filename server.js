const express = require("express");
const http = require("http");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { Server } = require("socket.io");

const app = express();
app.set("trust proxy", true); // behind Render's proxy: use the real client IP
const server = http.createServer(app);
const io = new Server(server, { maxHttpBufferSize: 1e4 });

app.use(express.json({ limit: "4kb" }));
app.use(express.static(path.join(__dirname, "public")));

const hid = (s) => crypto.createHash("sha256").update(String(s)).digest("hex").slice(0, 10);
// The visitor's real IP. Cloudflare/Render send it in these headers.
const realIp = (headers, fallback) => {
  const h = (n) => String(headers[n] || "").split(",")[0].trim();
  return h("cf-connecting-ip") || h("true-client-ip") || h("x-forwarded-for") || fallback || "unknown";
};
const clientIp = (socket) => realIp(socket.handshake.headers, socket.handshake.address);
const reqIp = (req) => realIp(req.headers, req.socket && req.socket.remoteAddress);
// Never ban shared/internal addresses (that could lock out everybody).
function isPublicIp(ip) {
  if (!ip || ip === "unknown") return false;
  ip = String(ip).replace(/^::ffff:/i, "");
  if (/^(10\.|127\.|192\.168\.|169\.254\.|0\.)/.test(ip)) return false;
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(ip)) return false;
  if (/^(::1$|fc|fd|fe80)/i.test(ip)) return false;
  return true;
}

// ---------- Fan verification ----------
// Question: "what are hao & hanbin's representative emojis?" There are two boxes.
// Each box must be hamster or panda (the emoji or the word, any combination).
const clean = (s) =>
  String(s || "").normalize("NFKC").toLowerCase().replace(/[\uFE0E\uFE0F\u200D\s]/g, "");
const ANSWERS = new Set(
  [
    "🐹", "hamster", "햄스터", "ハムスター", "はむすたー", "仓鼠", "倉鼠",
    "🐼", "panda", "판다", "パンダ", "ぱんだ", "熊猫", "熊貓", "大熊猫",
  ].map(clean)
);
const validAnswer = (x) => typeof x === "string" && x.length <= 40 && ANSWERS.has(clean(x));

// ---------- Verification ----------
const tokens = new Map(); // token -> { exp, ip }
const TOKEN_TTL = 1000 * 60 * 60 * 6;
const attempts = new Map(); // ip -> { count, resetAt }

// Bans: "t:<token>" or "ip:<ip>" -> expiry (ms). Permanent bans use PERMANENT.
// Bans are also saved to BANS_FILE so they survive a restart (not a full redeploy on Render's free tier).
const PERMANENT = Number.MAX_SAFE_INTEGER;
const BANS_FILE = process.env.BANS_FILE || path.join(__dirname, "bans.json");
const bans = new Map();
try {
  const saved = JSON.parse(fs.readFileSync(BANS_FILE, "utf8"));
  for (const [k, until] of Object.entries(saved)) if (Number(until) > Date.now()) bans.set(k, Number(until));
} catch (e) {}
// Permanent bans you set on Render (comma-separated, e.g. BANNED_IPS=203.0.113.5,198.51.100.7).
// Render's free disk is wiped on restart, so this is the way to keep bans for good.
(process.env.BANNED_IPS || "").split(",").map((x) => x.trim()).filter(Boolean)
  .forEach((ip) => bans.set("ip:" + ip, PERMANENT));
function saveBans() {
  const o = {};
  for (const [k, until] of bans) if (until > Date.now()) o[k] = until;
  fs.writeFile(BANS_FILE, JSON.stringify(o), () => {});
}
const BAN_MS = 60 * 60 * 1000; // automatic ban after enough reports
const REPORTS_TO_BAN = 3; // distinct reporters
const isBanned = (token, ip) => {
  const now = Date.now();
  return (bans.get("t:" + token) || 0) > now || (bans.get("ip:" + ip) || 0) > now;
};

function tooManyAttempts(ip) {
  const now = Date.now();
  let a = attempts.get(ip);
  if (!a || a.resetAt < now) a = { count: 0, resetAt: now + 10 * 60 * 1000 };
  a.count++;
  attempts.set(ip, a);
  return a.count > 8;
}

app.post("/verify", (req, res) => {
  const ip = reqIp(req);
  if ((bans.get("ip:" + ip) || 0) > Date.now()) {
    return res.status(403).json({ ok: false, code: "banned", error: "Temporarily restricted." });
  }
  if (tooManyAttempts(ip)) {
    return res.status(429).json({ ok: false, code: "rate", error: "Too many tries. Wait a few minutes." });
  }
  const answers = req.body && req.body.answers;
  if (Array.isArray(answers) && answers.length === 2 && answers.every(validAnswer)) {
    const token = crypto.randomBytes(24).toString("hex");
    tokens.set(token, { exp: Date.now() + TOKEN_TTL, ip });
    return res.json({ ok: true, token });
  }
  res.status(401).json({ ok: false, code: "wrong", error: "Wrong answer." });
});

// ---------- Blocks & reports ----------
const blocks = new Map(); // token -> Set(tokens it blocked)
const reportedBy = new Map(); // reported token -> Set(reporter tokens)
const REASONS = new Set(["harassment", "sexual", "personal", "spam", "other"]);
const REPORTS_FILE = process.env.REPORTS_FILE || path.join(__dirname, "reports.jsonl");

const isBlocked = (a, b) =>
  (blocks.get(a) && blocks.get(a).has(b)) || (blocks.get(b) && blocks.get(b).has(a));
function blockToken(by, target) {
  if (!blocks.has(by)) blocks.set(by, new Set());
  blocks.get(by).add(target);
}

// Ban an IP and/or a session, sign them out and disconnect them right away.
function applyBan({ ip, token }, ms) {
  const until = ms === PERMANENT ? PERMANENT : Date.now() + ms;
  const banIp = ip && isPublicIp(ip) ? ip : null;
  if (banIp) bans.set("ip:" + banIp, until);
  if (token) bans.set("t:" + token, until);
  saveBans();
  for (const [t, rec] of tokens) if (t === token || (banIp && rec.ip === banIp)) tokens.delete(t);
  for (const s of io.sockets.sockets.values()) {
    if ((token && s.data.token === token) || (banIp && s.data.ip === banIp)) {
      s.emit("banned");
      s.disconnect(true);
    }
  }
}

// ---------- Owner notifications ----------
// Set DISCORD_WEBHOOK_URL (a Discord channel webhook) and/or NTFY_TOPIC (free push
// notifications to your phone via the ntfy app) on Render to get a message for every report.
const PUBLIC_URL = (process.env.PUBLIC_URL || process.env.RENDER_EXTERNAL_URL || "").replace(/\/$/, "");
const notifyConfigured = () => ({ discord: !!process.env.DISCORD_WEBHOOK_URL, ntfy: !!process.env.NTFY_TOPIC });
async function notifyOwner(text) {
  const link = (PUBLIC_URL || "") + "/admin";
  const msg = (text + "\nreview / ban: " + link).slice(0, 1800);
  const jobs = [];
  if (process.env.DISCORD_WEBHOOK_URL) {
    jobs.push(fetch(process.env.DISCORD_WEBHOOK_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content: msg, text: msg, allowed_mentions: { parse: [] } }),
      signal: AbortSignal.timeout(5000),
    }));
  }
  if (process.env.NTFY_TOPIC) {
    const headers = { Title: "haobinist chat: new report", Priority: "high", Tags: "triangular_flag_on_post" };
    if (PUBLIC_URL) headers.Click = link;
    jobs.push(fetch("https://ntfy.sh/" + encodeURIComponent(process.env.NTFY_TOPIC), {
      method: "POST", headers, body: msg, signal: AbortSignal.timeout(5000),
    }));
  }
  if (!jobs.length) return;
  const results = await Promise.allSettled(jobs);
  results.forEach((r) => { if (r.status === "rejected") console.log("[notify failed]", String(r.reason && r.reason.message)); });
}

// ---------- Reports log ----------
const reportLog = []; // newest last; the reported person's session token is kept in memory only
try {
  fs.readFileSync(REPORTS_FILE, "utf8").trim().split("\n").filter(Boolean).slice(-200).forEach((l) => {
    try { const e = JSON.parse(l); if (e && e.id) reportLog.push(e); } catch (x) {}
  });
} catch (e) {}

const ADMIN_HTML = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>moderation</title>
<style>
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:#ffc2dd;color:#4a2c47;padding:14px}
.wrap{max-width:720px;margin:0 auto}h1{font-size:24px;margin:6px 0 2px}h2{font-size:16px;margin:24px 0 8px}
.card{background:#fff;border-radius:20px;padding:14px;margin:10px 0;box-shadow:0 4px 0 #f08dba}
input,select{font:inherit;padding:10px 14px;border-radius:999px;border:2px solid #ffd0e2;background:#fffafd;color:inherit;max-width:100%}
button{font:inherit;font-weight:700;cursor:pointer;border:none;border-radius:999px;padding:9px 14px;background:#e6f3ff;color:#2f7fd0;margin:4px 4px 0 0}
button.danger{background:#ffe0ec;color:#c2336f}button.main{background:#f0679a;color:#fff}
.meta{font-size:13px;color:#8a6a85;margin:4px 0}.tag{display:inline-block;font-size:12px;font-weight:700;background:#ffe6f0;color:#c2336f;padding:3px 10px;border-radius:999px}
.warn{background:#fff3c9;border-radius:16px;padding:12px;font-size:14px;margin:10px 0}
details{margin:8px 0;font-size:14px}summary{cursor:pointer;font-weight:700}.ev{background:#f6f1ff;border-radius:12px;padding:8px 10px;margin:6px 0;white-space:pre-wrap;word-break:break-word}
.big{font-weight:700}.ok{color:#2f9e6b}.bad{color:#c2336f}
</style></head><body><div class="wrap">
<h1>moderation &#9825;</h1><div class="meta">reports from chatters, and who is banned</div>
<div id="login" class="card"><div class="big">sign in</div><p class="meta">use the ADMIN_KEY you set on Render</p>
<input id="key" type="password" placeholder="admin key" autocomplete="off"> <button class="main" id="go">sign in</button><div id="msg" class="meta bad"></div></div>
<div id="app" hidden><div id="notice"></div>
<h2>reports</h2><div id="reports"></div>
<h2>banned ip addresses</h2><div id="bans"></div>
<h2>ban an ip manually</h2><div class="card"><input id="mip" placeholder="ip address"> <select id="mdur"><option value="1h">1 hour</option><option value="24h">24 hours</option><option value="7d">7 days</option><option value="perm" selected>permanent</option></select> <button class="danger" id="mban">ban</button><div id="mmsg" class="meta"></div></div>
</div></div>
<script>
(function(){
var $=function(i){return document.getElementById(i)};
var key="";try{key=sessionStorage.getItem("k")||""}catch(e){}
function api(path,body){return fetch(path,{method:body?"POST":"GET",headers:{"x-admin-key":key,"Content-Type":"application/json"},body:body?JSON.stringify(body):undefined}).then(function(r){return r.json().then(function(j){j._status=r.status;return j})})}
function el(tag,cls,text){var e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined)e.textContent=text;return e}
function fmt(ts){return new Date(ts).toLocaleString()}
var PERM=9e15;
function until(u){return u>=PERM?"permanently":"until "+fmt(u)}
function btn(label,cls,fn){var b=el("button",cls,label);b.onclick=fn;return b}
function doBan(body,out){api("/admin/api/ban",body).then(function(j){if(j.ok){load()}else if(out){out.textContent=j.error||"could not ban"}else{alert(j.error||"could not ban")}})}
function render(d){
 var n=$("notice");n.innerHTML="";
 if(!d.notify.discord&&!d.notify.ntfy){n.appendChild(el("div","warn","You are not being notified yet. Add DISCORD_WEBHOOK_URL (a Discord channel webhook) or NTFY_TOPIC on Render to get a message for every new report."))}
 var rp=$("reports");rp.innerHTML="";
 if(!d.reports.length)rp.appendChild(el("div","card meta","no reports yet"));
 d.reports.forEach(function(r){
  var c=el("div","card");
  var top=el("div");top.appendChild(el("span","tag",r.reason));top.appendChild(el("span","meta","  "+fmt(r.ts)));c.appendChild(top);
  if(r.note)c.appendChild(el("div",null,"note: "+r.note));
  c.appendChild(el("div","meta","person: "+r.reported+(r.count?"  -  "+r.count+" report(s) against them":"")+"  -  ip: "+(r.ip||"not saved")));
  if(r.evidence&&r.evidence.length){var dt=el("details");dt.appendChild(el("summary",null,"last messages they sent ("+r.evidence.length+")"));r.evidence.forEach(function(m){dt.appendChild(el("div","ev",m))});c.appendChild(dt)}
  if(r.bannedUntil){c.appendChild(el("div","big bad","banned "+until(r.bannedUntil)))}
  if(r.canBan){
   [["1 hour","1h"],["24 hours","24h"],["7 days","7d"],["permanent","perm"]].forEach(function(o){c.appendChild(btn("ban "+o[0],o[1]==="perm"?"danger":"",function(){if(confirm("Ban this person ("+o[0]+")?"))doBan({reportId:r.id,duration:o[1]})}))});
  }else{c.appendChild(el("div","meta","can't ban: no usable ip address saved for this report"))}
  rp.appendChild(c)});
 var bs=$("bans");bs.innerHTML="";
 if(!d.bans.length)bs.appendChild(el("div","card meta","nobody is banned"));
 d.bans.forEach(function(b){var c=el("div","card");c.appendChild(el("div","big",b.ip));c.appendChild(el("div","meta","banned "+until(b.until)));
  c.appendChild(btn("unban","main",function(){api("/admin/api/unban",{ip:b.ip}).then(load)}));bs.appendChild(c)});
}
function load(){api("/admin/api/reports").then(function(d){
 if(d._status===401||d._status===404||d._status===429){try{sessionStorage.removeItem("k")}catch(e){};$("app").hidden=true;$("login").hidden=false;$("msg").textContent=d._status===429?"too many tries, wait a few minutes":"wrong key";return}
 $("login").hidden=true;$("app").hidden=false;render(d)}).catch(function(){$("msg").textContent="network error"})}
$("go").onclick=function(){key=$("key").value;try{sessionStorage.setItem("k",key)}catch(e){};$("msg").textContent="";load()};
$("key").addEventListener("keydown",function(e){if(e.key==="Enter")$("go").click()});
$("mban").onclick=function(){var ip=$("mip").value.trim();if(!ip)return;doBan({ip:ip,duration:$("mdur").value},$("mmsg"));$("mip").value=""};
if(key)load();
setInterval(function(){if(!$("app").hidden)load()},20000);
})();
</script></body></html>`;

// ---------- Admin (moderation) ----------
// Open https://YOUR-SITE/admin and sign in with ADMIN_KEY (set it on Render; use something long).
const adminFails = new Map();
function adminAuth(req, res, next) {
  const key = process.env.ADMIN_KEY;
  if (!key) return res.status(404).end();
  const ip = reqIp(req);
  const now = Date.now();
  let f = adminFails.get(ip);
  if (!f || f.resetAt < now) f = { count: 0, resetAt: now + 10 * 60 * 1000 };
  if (f.count >= 10) return res.status(429).json({ ok: false });
  const given = Buffer.from(String(req.headers["x-admin-key"] || ""));
  const real = Buffer.from(key);
  if (given.length !== real.length || !crypto.timingSafeEqual(given, real)) {
    f.count++;
    adminFails.set(ip, f);
    return res.status(401).json({ ok: false });
  }
  next();
}
const DURATIONS = { "1h": 3600e3, "24h": 86400e3, "7d": 7 * 86400e3, perm: PERMANENT };

app.get("/admin", (req, res) => {
  if (!process.env.ADMIN_KEY) return res.status(404).end();
  res.set("Cache-Control", "no-store").type("html").send(ADMIN_HTML);
});

app.get("/admin/api/reports", adminAuth, (req, res) => {
  const now = Date.now();
  const reports = reportLog.slice(-100).reverse().map((r) => ({
    id: r.id, ts: r.ts, reason: r.reason, note: r.note, evidence: r.evidence,
    reported: r.reported, reporter: r.reporter, count: r.count || null, ip: r.ip || null,
    canBan: isPublicIp(r.ip),
    bannedUntil: r.ip && (bans.get("ip:" + r.ip) || 0) > now ? bans.get("ip:" + r.ip) : null,
  }));
  const ipBans = [];
  for (const [k, until] of bans) if (k.startsWith("ip:") && until > now) ipBans.push({ ip: k.slice(3), until });
  res.json({ ok: true, reports, bans: ipBans, notify: notifyConfigured(), permanent: PERMANENT });
});

app.post("/admin/api/ban", adminAuth, (req, res) => {
  const b = req.body || {};
  const ms = DURATIONS[b.duration];
  if (!ms) return res.status(400).json({ ok: false, error: "bad duration" });
  let ip = null, token = null;
  if (b.reportId) {
    const r = reportLog.find((x) => x.id === b.reportId);
    if (!r || !r.ip) return res.status(404).json({ ok: false, error: "no ip saved for that report" });
    ip = r.ip; token = r.token || null;
  } else if (typeof b.ip === "string" && /^[0-9a-fA-F:.]{2,64}$/.test(b.ip.trim())) {
    ip = b.ip.trim();
  } else {
    return res.status(400).json({ ok: false, error: "bad ip" });
  }
  if (!isPublicIp(ip)) return res.status(400).json({ ok: false, error: "that looks like a shared/internal address, not banning it" });
  applyBan({ ip, token }, ms);
  res.json({ ok: true });
});

app.post("/admin/api/unban", adminAuth, (req, res) => {
  const ip = req.body && req.body.ip;
  if (typeof ip !== "string") return res.status(400).json({ ok: false });
  bans.delete("ip:" + ip);
  saveBans();
  res.json({ ok: true });
});

// ---------- Translation ----------
// Uses Google Cloud Translation if GOOGLE_TRANSLATE_KEY is set,
// otherwise the free MyMemory API (set MYMEMORY_EMAIL for a higher daily limit).
const LANGS = { en: "en", ja: "ja", zh: "zh-CN", ko: "ko" };
const TARGETS = new Set(["en", "ja", "zh", "ko"]);
const trCache = new Map();
const trLimits = new Map(); // token -> { count, resetAt }

const decodeEntities = (s) =>
  s.replace(/&#39;/g, "'").replace(/&quot;/g, '"').replace(/&lt;/g, "<")
   .replace(/&gt;/g, ">").replace(/&amp;/g, "&");

// MyMemory accepts at most ~500 bytes per request, so split long text.
function chunkText(text, maxBytes = 450) {
  const parts = text.split(/(?<=[.!?。！？\n])/);
  const chunks = [];
  let cur = "";
  const push = (p) => {
    if (Buffer.byteLength(cur + p) <= maxBytes) { cur += p; return; }
    if (cur) chunks.push(cur);
    cur = "";
    if (Buffer.byteLength(p) <= maxBytes) { cur = p; return; }
    for (const ch of Array.from(p)) {
      if (Buffer.byteLength(cur + ch) > maxBytes) { chunks.push(cur); cur = ""; }
      cur += ch;
    }
  };
  parts.forEach(push);
  if (cur) chunks.push(cur);
  return chunks;
}

async function myMemory(text, from, to) {
  const u = new URL("https://api.mymemory.translated.net/get");
  u.searchParams.set("q", text);
  u.searchParams.set("langpair", LANGS[from] + "|" + LANGS[to]);
  if (process.env.MYMEMORY_EMAIL) u.searchParams.set("de", process.env.MYMEMORY_EMAIL);
  const r = await fetch(u, { signal: AbortSignal.timeout(6000) });
  const j = await r.json();
  if (Number(j.responseStatus) !== 200 || !j.responseData || !j.responseData.translatedText) {
    throw new Error("mymemory failed");
  }
  return decodeEntities(j.responseData.translatedText);
}

async function translateText(text, from, to) {
  const key = from + "|" + to + "|" + text;
  if (trCache.has(key)) return trCache.get(key);
  let out;
  if (process.env.GOOGLE_TRANSLATE_KEY) {
    const r = await fetch(
      "https://translation.googleapis.com/language/translate/v2?key=" +
        encodeURIComponent(process.env.GOOGLE_TRANSLATE_KEY),
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ q: text, source: LANGS[from], target: LANGS[to], format: "text" }),
        signal: AbortSignal.timeout(6000),
      }
    );
    const j = await r.json();
    out = j.data && j.data.translations && j.data.translations[0] && j.data.translations[0].translatedText;
  } else {
    const pieces = [];
    for (const c of chunkText(text)) pieces.push(await myMemory(c, from, to));
    out = pieces.join(to === "en" ? " " : "");
  }
  if (!out) throw new Error("no translation");
  if (trCache.size > 500) trCache.delete(trCache.keys().next().value);
  trCache.set(key, out);
  return out;
}

app.post("/translate", async (req, res) => {
  const { token, text, from, to } = req.body || {};
  const rec = typeof token === "string" && tokens.get(token);
  if (!rec || rec.exp < Date.now()) return res.status(401).json({ ok: false });
  if (
    typeof text !== "string" || !text.trim() || text.length > 500 ||
    !LANGS[from] || !TARGETS.has(to) || from === to
  ) return res.status(400).json({ ok: false });

  const now = Date.now();
  let l = trLimits.get(token);
  if (!l || l.resetAt < now) l = { count: 0, resetAt: now + 60 * 1000 };
  l.count++;
  trLimits.set(token, l);
  if (l.count > 40) return res.status(429).json({ ok: false });

  try {
    res.json({ ok: true, text: await translateText(text.trim(), from, to) });
  } catch (e) {
    res.status(502).json({ ok: false });
  }
});

setInterval(() => {
  const now = Date.now();
  for (const [t, rec] of tokens) if (rec.exp < now) { tokens.delete(t); blocks.delete(t); reportedBy.delete(t); }
  for (const [ip, a] of attempts) if (a.resetAt < now) attempts.delete(ip);
  for (const [k, exp] of bans) if (exp < now) bans.delete(k);
  for (const [t, l] of trLimits) if (l.resetAt < now) trLimits.delete(t);
  for (const [ip, f] of adminFails) if (f.resetAt < now) adminFails.delete(ip);
}, 60 * 1000);

// ---------- Matching ----------
const SIDES = new Set(["neulbinist", "binneulist", "any"]);
let waiting = []; // [{ socket, side }]
const partners = new Map(); // socket.id -> partner socket

// Users are ONLY matched with someone who picked the exact same preference
// ("neulbinist" with "neulbinist", "binneulist" with "binneulist",
// "any" (no preference) with "any"). Enforced here, not just in the page.
const compatible = (a, b) => a === b;

// How long to look for a same-preference person before giving up.
const MATCH_TIMEOUT_MS = (Number(process.env.MATCH_TIMEOUT_SECONDS) || 25) * 1000;

function removeFromQueue(socket) {
  clearTimeout(socket.data.searchTimer);
  socket.data.searchTimer = null;
  waiting = waiting.filter((w) => w.socket.id !== socket.id);
}

function endChat(socket, notify = true) {
  const partner = partners.get(socket.id);
  if (partner) {
    partners.delete(socket.id);
    partners.delete(partner.id);
    if (notify) partner.emit("partner_left");
  }
}

function broadcastCount() {
  io.emit("online", io.engine.clientsCount);
}

function enqueue(socket, side) {
  removeFromQueue(socket);
  const allowed = (w) => !isBlocked(w.socket.data.token, socket.data.token);
  const idx = waiting.findIndex((w) => compatible(w.side, side) && allowed(w));
  if (idx === -1) {
    // Nobody with the same preference is available: wait for a while, then
    // tell the client there's no match. Never fall back to a different preference.
    waiting.push({ socket, side });
    socket.emit("waiting");
    socket.data.searchTimer = setTimeout(() => {
      socket.data.searchTimer = null;
      if (waiting.some((w) => w.socket.id === socket.id)) {
        waiting = waiting.filter((w) => w.socket.id !== socket.id);
        socket.emit("no_match");
      }
    }, MATCH_TIMEOUT_MS);
    return;
  }
  const [other] = waiting.splice(idx, 1);
  clearTimeout(other.socket.data.searchTimer);
  other.socket.data.searchTimer = null;
  partners.set(socket.id, other.socket);
  partners.set(other.socket.id, socket);
  socket.data.partner = { token: other.socket.data.token, ip: other.socket.data.ip };
  other.socket.data.partner = { token: socket.data.token, ip: socket.data.ip };
  socket.emit("matched", { partnerSide: other.side });
  other.socket.emit("matched", { partnerSide: side });
}

io.use((socket, next) => {
  const token = socket.handshake.auth && socket.handshake.auth.token;
  const rec = token && tokens.get(token);
  if (!rec || rec.exp < Date.now()) return next(new Error("unverified"));
  const ip = clientIp(socket);
  if (isBanned(token, ip)) return next(new Error("banned"));
  socket.data.token = token;
  socket.data.ip = ip;
  next();
});

io.on("connection", (socket) => {
  socket.data.lastMsg = 0;
  socket.data.partner = null;
  socket.data.reports = [];
  broadcastCount();

  socket.on("find", (side) => {
    if (!SIDES.has(side)) return;
    endChat(socket);
    enqueue(socket, side);
  });

  socket.on("message", (text) => {
    const partner = partners.get(socket.id);
    if (!partner || typeof text !== "string") return;
    const now = Date.now();
    if (now - socket.data.lastMsg < 300) return; // basic flood control
    socket.data.lastMsg = now;
    const clean = text.trim().slice(0, 500);
    if (clean) partner.emit("message", clean);
  });

  socket.on("typing", (on) => {
    const partner = partners.get(socket.id);
    if (partner) partner.emit("typing", !!on);
  });

  socket.on("leave", () => {
    removeFromQueue(socket);
    endChat(socket);
  });

  // Block: never match with this person again (until your session expires).
  socket.on("block", () => {
    const p = socket.data.partner;
    if (!p) return;
    blockToken(socket.data.token, p.token);
    socket.data.partner = null;
    endChat(socket);
  });

  // Report: logs the report (with recent messages the reporter received),
  // blocks the person, and temporarily bans them after enough reports.
  socket.on("report", (r) => {
    const p = socket.data.partner;
    if (!p || !r || !REASONS.has(r.reason)) return;
    const now = Date.now();
    socket.data.reports = socket.data.reports.filter((t) => now - t < 3600e3);
    if (socket.data.reports.length >= 5) return;
    socket.data.reports.push(now);

    blockToken(socket.data.token, p.token);
    let set = reportedBy.get(p.token);
    if (!set) reportedBy.set(p.token, (set = new Set()));
    set.add(socket.data.token);

    const entry = {
      id: crypto.randomBytes(4).toString("hex"),
      ts: new Date(now).toISOString(),
      reason: r.reason,
      note: String(r.note || "").slice(0, 300),
      evidence: (Array.isArray(r.evidence) ? r.evidence : []).slice(-10).map((x) => String(x).slice(0, 500)),
      reporter: hid(socket.data.token),
      reported: hid(p.token),
      count: set.size,
      ip: p.ip,
    };
    reportLog.push({ ...entry, token: p.token });
    if (reportLog.length > 300) reportLog.shift();
    fs.appendFile(REPORTS_FILE, JSON.stringify(entry) + "\n", () => {});
    console.log("[report]", entry.id, entry.reason, "reported:", entry.reported, "reports against them:", entry.count);

    socket.data.partner = null;
    endChat(socket);

    const autoBan = set.size >= REPORTS_TO_BAN;
    notifyOwner(
      "new report: " + entry.reason + " (report " + entry.id + ")\n" +
      "reports against this person: " + entry.count + (autoBan ? " - auto-banned for 1 hour" : "") +
      (entry.note ? "\nnote: " + entry.note.slice(0, 200) : "")
    ).catch(() => {});
    if (autoBan) applyBan({ ip: p.ip, token: p.token }, BAN_MS);
  });

  socket.on("disconnect", () => {
    removeFromQueue(socket);
    endChat(socket);
    broadcastCount();
  });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`Listening on :${PORT}`));
