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
const clientIp = (socket) =>
  String(socket.handshake.headers["x-forwarded-for"] || "").split(",")[0].trim() ||
  socket.handshake.address;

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

// Temporary bans (from repeated reports): "t:<token>" or "ip:<ip>" -> expiry ms
const bans = new Map();
const BAN_MS = 60 * 60 * 1000;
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
  const ip = req.ip;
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

function kick(token) {
  for (const s of io.sockets.sockets.values()) {
    if (s.data.token === token) {
      s.emit("banned");
      s.disconnect(true);
    }
  }
}

// Review reports: GET /admin/reports?key=<ADMIN_KEY>  (disabled unless ADMIN_KEY is set)
app.get("/admin/reports", (req, res) => {
  const key = process.env.ADMIN_KEY;
  const given = Buffer.from(String(req.query.key || ""));
  const real = Buffer.from(key || "");
  if (!key || given.length !== real.length || !crypto.timingSafeEqual(given, real)) {
    return res.status(404).end();
  }
  fs.readFile(REPORTS_FILE, "utf8", (err, data) => {
    const rows = (data || "").trim().split("\n").filter(Boolean).slice(-200)
      .map((l) => { try { return JSON.parse(l); } catch (e) { return null; } })
      .filter(Boolean).reverse();
    res.json(rows);
  });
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

    const entry = {
      ts: new Date(now).toISOString(),
      reason: r.reason,
      note: String(r.note || "").slice(0, 300),
      evidence: (Array.isArray(r.evidence) ? r.evidence : []).slice(-10).map((x) => String(x).slice(0, 500)),
      reporter: hid(socket.data.token),
      reported: hid(p.token),
    };
    console.log("[report]", JSON.stringify(entry));
    fs.appendFile(REPORTS_FILE, JSON.stringify(entry) + "\n", () => {});

    blockToken(socket.data.token, p.token);
    let set = reportedBy.get(p.token);
    if (!set) reportedBy.set(p.token, (set = new Set()));
    set.add(socket.data.token);
    socket.data.partner = null;
    endChat(socket);
    if (set.size >= REPORTS_TO_BAN) {
      bans.set("t:" + p.token, now + BAN_MS);
      bans.set("ip:" + p.ip, now + BAN_MS);
      kick(p.token);
    }
  });

  socket.on("disconnect", () => {
    removeFromQueue(socket);
    endChat(socket);
    broadcastCount();
  });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`Listening on :${PORT}`));
