const express = require("express");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;

const ACCESS_PASSWORD = process.env.NEURA_ACCESS_PASSWORD || "NEURA2026";
const CREATOR_PIN = process.env.NEURA_CREATOR_PIN || "9090";
const SESSION_SECRET = process.env.NEURA_SESSION_SECRET || "change-this-on-render";
const WA_CHANNEL =
  process.env.NEURA_WA_CHANNEL ||
  "https://whatsapp.com/channel/0029Vb9N0Mf1CYoK2pgwVY1D";

const DB_PATH = path.join(__dirname, "drops.json");

app.use(express.json({ limit: "256kb" }));

function ensureDb() {
  if (!fs.existsSync(DB_PATH)) {
    fs.writeFileSync(
      DB_PATH,
      JSON.stringify(
        { channel: WA_CHANNEL, updated: new Date().toISOString().slice(0, 10), drops: [] },
        null,
        2
      )
    );
  }
}

function readDb() {
  ensureDb();
  return JSON.parse(fs.readFileSync(DB_PATH, "utf8"));
}

function writeDb(payload) {
  fs.writeFileSync(DB_PATH, JSON.stringify(payload, null, 2));
}

function signToken(payloadObj) {
  const body = Buffer.from(JSON.stringify(payloadObj)).toString("base64url");
  const sig = crypto.createHmac("sha256", SESSION_SECRET).update(body).digest("base64url");
  return `${body}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes(".")) return null;
  const [body, sig] = token.split(".");
  const expected = crypto.createHmac("sha256", SESSION_SECRET).update(body).digest("base64url");
  if (sig.length !== expected.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    const data = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    if (data.exp && Date.now() > data.exp) return null;
    return data;
  } catch {
    return null;
  }
}

function parseCookies(req) {
  const header = req.headers.cookie || "";
  return Object.fromEntries(
    header
      .split(";")
      .map((p) => p.trim())
      .filter(Boolean)
      .map((p) => {
        const i = p.indexOf("=");
        return [p.slice(0, i), decodeURIComponent(p.slice(i + 1))];
      })
  );
}

function getSession(req) {
  return verifyToken(parseCookies(req).neura_session);
}

function requireAuthApi(req, res, next) {
  const session = getSession(req);
  if (!session) return res.status(401).json({ error: "Unauthorized" });
  req.session = session;
  next();
}

function requireAuthPage(req, res, next) {
  const session = getSession(req);
  if (!session) return res.redirect("/login");
  req.session = session;
  next();
}

// Static assets
app.get("/style.css", (req, res) => {
  res.sendFile(path.join(__dirname, "style.css"));
});

// Page routes
app.get("/", (req, res) => {
  return res.redirect(getSession(req) ? "/tools" : "/login");
});

app.get("/login", (req, res) => {
  if (getSession(req)) return res.redirect("/tools");
  res.sendFile(path.join(__dirname, "login.html"));
});

app.get("/tools", requireAuthPage, (req, res) => {
  res.sendFile(path.join(__dirname, "tools.html"));
});

app.get("/skins", requireAuthPage, (req, res) => {
  res.sendFile(path.join(__dirname, "skins.html"));
});

app.get("/drops", requireAuthPage, (req, res) => {
  res.sendFile(path.join(__dirname, "drops.html"));
});

app.get("/creator", requireAuthPage, (req, res) => {
  if (!req.session.isCreator) return res.redirect("/tools");
  res.sendFile(path.join(__dirname, "creator.html"));
});

// API routes
app.post("/api/login", (req, res) => {
  const { codename, password, creatorPin } = req.body || {};
  if (password !== ACCESS_PASSWORD) {
    return res.status(401).json({ error: "Invalid NEURA access password." });
  }
  const isCreator = Boolean(creatorPin && creatorPin === CREATOR_PIN);
  const user = String(codename || "Operator").trim().slice(0, 24) || "Operator";
  const token = signToken({ user, isCreator, exp: Date.now() + 1000 * 60 * 60 * 24 * 3 });

  res.setHeader(
    "Set-Cookie",
    `neura_session=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=259200`
  );
  res.json({ ok: true, user, isCreator, channel: WA_CHANNEL });
});

app.post("/api/logout", (req, res) => {
  res.setHeader("Set-Cookie", "neura_session=; HttpOnly; Path=/; Max-Age=0");
  res.json({ ok: true });
});

app.get("/api/session", (req, res) => {
  const session = getSession(req);
  if (!session) return res.json({ authenticated: false, channel: WA_CHANNEL });
  res.json({
    authenticated: true,
    user: session.user,
    isCreator: session.isCreator,
    channel: WA_CHANNEL,
  });
});

app.get("/api/drops", requireAuthApi, (req, res) => {
  const db = readDb();
  const safeDrops = (db.drops || []).map(({ id, title, tag, size, note }) => ({
    id,
    title,
    tag,
    size,
    note: note || "",
  }));
  res.json({ channel: WA_CHANNEL, updated: db.updated, drops: safeDrops });
});

app.post("/api/drops", requireAuthApi, (req, res) => {
  if (!req.session.isCreator) {
    return res.status(403).json({ error: "Creator PIN required." });
  }
  const { title, tag, size, url, note } = req.body || {};
  if (!title || !url || !/^https?:\/\//i.test(url)) {
    return res.status(400).json({ error: "Provide a title and a valid http(s) URL." });
  }
  const db = readDb();
  const entry = {
    id: `drop-${Date.now()}`,
    title: String(title).trim().slice(0, 90),
    tag: String(tag || "DROP").trim().toUpperCase().slice(0, 16),
    size: String(size || "—").trim().slice(0, 20),
    note: String(note || "").trim().slice(0, 140),
    url: String(url).trim(),
  };
  db.drops = [entry, ...(db.drops || [])];
  db.updated = new Date().toISOString().slice(0, 10);
  writeDb(db);
  res.status(201).json({ ok: true, drop: entry });
});

app.post("/api/drops/:id/share-proof", requireAuthApi, (req, res) => {
  const db = readDb();
  const drop = (db.drops || []).find((d) => d.id === req.params.id);
  if (!drop) return res.status(404).json({ error: "Drop not found." });
  const proof = signToken({
    dropId: drop.id,
    user: req.session.user,
    exp: Date.now() + 1000 * 60 * 5,
  });
  res.json({ ok: true, proof, waitSeconds: 8 });
});

app.post("/api/drops/:id/unlock", requireAuthApi, (req, res) => {
  const { proof } = req.body || {};
  const verified = verifyToken(proof);
  if (!verified || verified.dropId !== req.params.id) {
    return res.status(403).json({ error: "Share the WhatsApp Channel first." });
  }
  const db = readDb();
  const drop = (db.drops || []).find((d) => d.id === req.params.id);
  if (!drop) return res.status(404).json({ error: "Drop not found." });
  res.json({ ok: true, title: drop.title, url: drop.url });
});

app.listen(PORT, () => console.log(`NEURA TOOL listening on ${PORT}`));
