/**
 * Murshid Store backend — all Supabase access lives here.
 *
 * The public website (senori.web.app) must NEVER contain a Supabase key.
 * The frontend talks only to this API; this server talks to Supabase with
 * credentials that exist only as Render environment variables.
 *
 * Env vars (Render dashboard — never in code):
 *   SUPABASE_URL        e.g. https://<project-ref>.supabase.co
 *   SUPABASE_ANON_KEY   Supabase anon key (RLS still applies)
 *   FIREBASE_API_KEY    Firebase web API key (murshid-store project)
 *   FIREBASE_PROJECT_ID murshid-store
 *   OWNER_EMAIL         dbibi698@gmail.com (only this account may read visits)
 *   HMS_ACCESS_KEY      100ms App Access Key (Developer section, dashboard.100ms.live)
 *   HMS_SECRET          100ms App Secret — never in code, Render env only
 *   HMS_TEMPLATE_ID     100ms Live Streaming template ID (dashboard Templates)
 *   HMS_ROOM_ID         optional: reuse one 100ms room; empty = create on demand
 *   ALLOWED_ORIGINS     comma-separated, e.g. https://senori.web.app,https://senori.isroot.in
 *   GITHUB_TOKEN        GitHub token with contents write on the APK repo
 *                       (developer file uploads; Render env only, never code)
 *   GITHUB_OWNER        default dbibi698-commits
 *   GITHUB_APK_REPO     default murshid-store-apks-2
 *   OWNER_ADMIN_KEY     private owner key for Murshid's own Admin APK
 *                       (no-login owner access; Render env only)
 *   PORT                set by Render
 */
"use strict";

const express = require("express");
const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");

const PORT = Number(process.env.PORT || 3000);
const SUPABASE_URL = (process.env.SUPABASE_URL || "").replace(/\/$/, "");
const SUPABASE_ANON_KEY = process.env.SUPABASE_ANON_KEY || "";
const FIREBASE_API_KEY = process.env.FIREBASE_API_KEY || "";
const FIREBASE_PROJECT_ID = process.env.FIREBASE_PROJECT_ID || "murshid-store";
const OWNER_EMAIL = (process.env.OWNER_EMAIL || "dbibi698@gmail.com").toLowerCase();
const HMS_ACCESS_KEY = process.env.HMS_ACCESS_KEY || "";
const HMS_SECRET = process.env.HMS_SECRET || "";
const HMS_TEMPLATE_ID = process.env.HMS_TEMPLATE_ID || "";
const HMS_ROOM_ID_ENV = process.env.HMS_ROOM_ID || "";
const GITHUB_TOKEN = process.env.GITHUB_TOKEN || "";
const GITHUB_OWNER = process.env.GITHUB_OWNER || "dbibi698-commits";
const GITHUB_APK_REPO = process.env.GITHUB_APK_REPO || "murshid-store-apks-2";
const OWNER_ADMIN_KEY = process.env.OWNER_ADMIN_KEY || "";
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || "https://senori.web.app,https://senori.isroot.in")
  .split(",").map((s) => s.trim()).filter(Boolean);

if (!SUPABASE_URL || !SUPABASE_ANON_KEY) {
  console.error("FATAL: SUPABASE_URL and SUPABASE_ANON_KEY env vars are required.");
  process.exit(1);
}

const app = express();
app.disable("x-powered-by");
app.use(express.json({ limit: "64kb" }));

/* ---------- CORS: only the store's own origins ---------- */
app.use((req, res, next) => {
  const origin = req.headers.origin || "";
  if (ALLOWED_ORIGINS.includes(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
  }
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Owner-Key");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

/* ---------- tiny in-memory rate limit (per IP) ---------- */
const buckets = new Map();
function rateLimit(maxPerMin) {
  return (req, res, next) => {
    const now = Date.now();
    const key = req.ip || "unknown";
    let b = buckets.get(key);
    if (!b || now - b.windowStart > 60000) { b = { windowStart: now, count: 0 }; buckets.set(key, b); }
    b.count++;
    if (b.count > maxPerMin) return res.status(429).json({ error: "Too many requests. Please try again later." });
    next();
  };
}

/* ---------- Supabase REST helper (key never leaves the server) ---------- */
const SB_HEADERS = {
  apikey: SUPABASE_ANON_KEY,
  Authorization: "Bearer " + SUPABASE_ANON_KEY,
  "Content-Type": "application/json",
};
async function sb(path, { method = "GET", body } = {}) {
  const res = await fetch(SUPABASE_URL + "/rest/v1/" + path, {
    method,
    headers: body !== undefined
      ? { ...SB_HEADERS, Prefer: "return=minimal" }
      : SB_HEADERS,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    const err = new Error("Database error (HTTP " + res.status + ")");
    err.status = res.status;
    err.detail = text.slice(0, 200);
    throw err;
  }
  const t = await res.text();
  return t ? JSON.parse(t) : null;
}

/* ---------- small validators ---------- */
function str(v, max = 500) {
  if (typeof v !== "string") return "";
  return v.trim().slice(0, max);
}
function dbError(res, e) {
  console.error("supabase error:", e.message, e.detail || "");
  return res.status(502).json({ error: "The store database is unavailable right now. Please try again." });
}

/* ---------- Firebase ID-token check (admin only) ---------- */
async function verifyOwnerToken(req) {
  const ownerKey = req.headers["x-owner-key"] || "";
  if (OWNER_ADMIN_KEY && ownerKey) {
    const a = Buffer.from(String(ownerKey));
    const b = Buffer.from(OWNER_ADMIN_KEY);
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) return { ok: true, email: OWNER_EMAIL };
    return { ok: false, status: 401, error: "Owner key is wrong." };
  }
  const auth = req.headers.authorization || "";
  const m = auth.match(/^Bearer\s+(.+)$/);
  if (!m) return { ok: false, status: 401, error: "Sign-in required." };
  if (!FIREBASE_API_KEY) return { ok: false, status: 503, error: "Admin verification is not configured." };
  try {
    const res = await fetch(
      "https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=" + FIREBASE_API_KEY,
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ idToken: m[1] }) },
    );
    if (!res.ok) return { ok: false, status: 401, error: "Sign-in expired. Please sign in again." };
    const data = await res.json();
    const user = Array.isArray(data.users) ? data.users[0] : null;
    if (!user || !user.email) return { ok: false, status: 401, error: "Sign-in expired. Please sign in again." };
    if (user.email.toLowerCase() !== OWNER_EMAIL) return { ok: false, status: 403, error: "Access denied — owner only." };
    return { ok: true, email: user.email };
  } catch (e) {
    console.error("token verify error:", e.message);
    return { ok: false, status: 502, error: "Could not verify sign-in. Please try again." };
  }
}

/* ---------- health ---------- */
app.get("/health", (req, res) => res.json({ ok: true, service: "murshid-store-backend" }));

/* ---------- apps (public read) ---------- */
app.get("/api/apps", rateLimit(120), async (req, res) => {
  try {
    const id = str(req.query.id, 40);
    const path = id
      ? "store_apps?select=*&id=eq." + encodeURIComponent(id) + "&published=eq.true&limit=1"
      : "store_apps?select=*&published=eq.true&order=created_at.desc";
    const rows = await sb(path);
    res.json(Array.isArray(rows) ? rows : []);
  } catch (e) { return dbError(res, e); }
});

/* ---------- reviews ---------- */
app.get("/api/reviews", rateLimit(120), async (req, res) => {
  try {
    const pkg = str(req.query.app_package, 200);
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 200, 1), 5000);
    let path;
    if (pkg) path = "store_reviews?select=*&app_package=eq." + encodeURIComponent(pkg) + "&order=created_at.desc&limit=" + limit;
    else if (req.query.full === "1") path = "store_reviews?select=*&order=created_at.desc&limit=" + Math.min(limit, 500);
    else path = "store_reviews?select=app_package,rating&limit=" + limit;
    const rows = await sb(path);
    res.json(Array.isArray(rows) ? rows : []);
  } catch (e) { return dbError(res, e); }
});

app.post("/api/reviews", rateLimit(30), async (req, res) => {
  const b = req.body || {};
  const rating = Number(b.rating);
  const row = {
    app_package: str(b.app_package, 200),
    user_name: str(b.user_name, 100),
    user_email: str(b.user_email, 200),
    user_photo: str(b.user_photo, 500),
    rating: Number.isInteger(rating) ? rating : 0,
    review_text: str(b.review_text, 2000),
  };
  if (!row.app_package) return res.status(400).json({ error: "Missing app." });
  if (!row.user_name) return res.status(400).json({ error: "Please write your name first." });
  if (row.rating < 1 || row.rating > 5) return res.status(400).json({ error: "Please tap a star rating first." });
  if (!row.review_text) return res.status(400).json({ error: "Please write your review first." });
  try {
    await sb("store_reviews", { method: "POST", body: row });
    res.status(201).json({ ok: true });
  } catch (e) { return dbError(res, e); }
});

/* ---------- reports ---------- */
app.post("/api/reports", rateLimit(30), async (req, res) => {
  const b = req.body || {};
  const row = {
    app_package: str(b.app_package, 200),
    app_name: str(b.app_name, 200),
    user_email: str(b.user_email, 200),
    user_name: str(b.user_name, 100),
    reason: str(b.reason, 200),
    details: str(b.details, 2000),
  };
  if (!row.app_package || !row.reason) return res.status(400).json({ error: "Missing app or reason." });
  try {
    await sb("store_reports", { method: "POST", body: row });
    res.status(201).json({ ok: true });
  } catch (e) { return dbError(res, e); }
});

/* ---------- downloads ---------- */
app.get("/api/downloads", rateLimit(120), async (req, res) => {
  try {
    if (req.query.mode === "count") {
      const rows = await sb("store_downloads?select=app_package&limit=5000");
      return res.json(Array.isArray(rows) ? rows : []);
    }
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 200, 1), 500);
    const rows = await sb("store_downloads?select=*&order=downloaded_at.desc&limit=" + limit);
    res.json(Array.isArray(rows) ? rows : []);
  } catch (e) { return dbError(res, e); }
});

app.post("/api/downloads", rateLimit(60), async (req, res) => {
  const b = req.body || {};
  const row = {
    app_package: str(b.app_package, 200),
    app_name: str(b.app_name, 200),
    user_email: str(b.user_email, 200),
    user_name: str(b.user_name, 100),
  };
  if (!row.app_package) return res.status(400).json({ error: "Missing app." });
  try {
    await sb("store_downloads", { method: "POST", body: row });
    res.status(201).json({ ok: true });
  } catch (e) { return dbError(res, e); }
});

/* ---------- visits ---------- */
app.post("/api/visits", rateLimit(60), async (req, res) => {
  const b = req.body || {};
  const row = {
    page: str(b.page, 500),
    device: str(b.device, 50),
    browser: str(b.browser, 50),
    referrer: str(b.referrer, 1000),
  };
  if (!row.page) return res.status(400).json({ error: "Missing page." });
  try {
    await sb("store_visits", { method: "POST", body: row });
    res.status(201).json({ ok: true });
  } catch (e) { return dbError(res, e); }
});

/* Admin only: Firebase ID token + owner email. */
app.get("/api/visits", rateLimit(60), async (req, res) => {
  const auth = await verifyOwnerToken(req);
  if (!auth.ok) return res.status(auth.status).json({ error: auth.error });
  try {
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 200, 1), 500);
    const rows = await sb("store_visits?select=*&order=created_at.desc&limit=" + limit);
    res.json(Array.isArray(rows) ? rows : []);
  } catch (e) { return dbError(res, e); }
});


/* ---------- 100ms live streaming (keys in Render env vars only) ----------
   The website's Live section talks to 100ms through these two endpoints.
   The App Access Key + App Secret never leave this server: the server
   mints a short-lived management token (JWT, HS256) and uses it to create
   the room and fetch per-role room codes. The browser only ever receives
   a room code, which it exchanges for a join token via the 100ms SDK.
   Env vars (Render dashboard — never in code):
     HMS_ACCESS_KEY   100ms App Access Key
     HMS_SECRET       100ms App Secret
     HMS_TEMPLATE_ID  100ms "Live Streaming" template ID (broadcaster + hls-viewer roles)
     HMS_ROOM_ID      optional: pin one room; empty = create "senori-live" on demand
   Free plan (100ms, no card): 10,000 live streaming minutes/month. */
const HMS_API = "https://api.100ms.live/v2";
const HMS_ROLE_NAMES = { broadcaster: ["broadcaster", "host"], viewer: ["hls-viewer", "viewer", "guest"] };
let hmsRoomIdCache = HMS_ROOM_ID_ENV || null;
let hmsCodesCache = null; /* { roomId, codes, at } */
function b64url(buf) { return Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }
function hmsManagementToken() {
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = b64url(JSON.stringify({
    access_key: HMS_ACCESS_KEY, type: "management", version: 2,
    jti: "senori-" + now + "-" + Math.random().toString(36).slice(2, 10),
    iat: now, exp: now + 86400, nbf: now,
  }));
  const sig = crypto.createHmac("sha256", HMS_SECRET).update(header + "." + payload).digest();
  return header + "." + payload + "." + b64url(sig);
}
async function hmsFetch(path, { method = "GET", body } = {}) {
  const res = await fetch(HMS_API + path, {
    method,
    headers: { Authorization: "Bearer " + hmsManagementToken(), "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let j = null;
  try { j = JSON.parse(text); } catch (e) {}
  if (!res.ok) {
    const err = new Error("100ms error (HTTP " + res.status + ")");
    err.status = res.status;
    err.detail = (j && j.message) || text.slice(0, 200);
    throw err;
  }
  return j;
}
async function ensureHmsRoom() {
  if (hmsRoomIdCache) return hmsRoomIdCache;
  const body = { name: "senori-live", description: "Senori (Murshid Store) live room", region: "in" };
  if (HMS_TEMPLATE_ID) body.template_id = HMS_TEMPLATE_ID;
  const room = await hmsFetch("/rooms", { method: "POST", body });
  hmsRoomIdCache = room.id;
  return room.id;
}
async function hmsRoomCode(roomId, role) {
  const now = Date.now();
  if (hmsCodesCache && hmsCodesCache.roomId === roomId && now - hmsCodesCache.at < 3600000) {
    const hit = hmsCodesCache.codes.find((c) => c.role === role && c.enabled !== false);
    if (hit) return hit.code;
  }
  let data = await hmsFetch("/room-codes/room/" + encodeURIComponent(roomId));
  let codes = Array.isArray(data) ? data : (Array.isArray(data && data.data) ? data.data : []);
  if (!codes.length) {
    await hmsFetch("/room-codes/room/" + encodeURIComponent(roomId), { method: "POST", body: {} });
    data = await hmsFetch("/room-codes/room/" + encodeURIComponent(roomId));
    codes = Array.isArray(data) ? data : (Array.isArray(data && data.data) ? data.data : []);
  }
  hmsCodesCache = { roomId, codes, at: now };
  const hit = codes.find((c) => c.role === role && c.enabled !== false);
  return hit ? hit.code : null;
}

/* Is live streaming configured, and is a stream live right now? */
app.get("/api/live/status", rateLimit(60), async (req, res) => {
  const configured = !!(HMS_ACCESS_KEY && HMS_SECRET);
  if (!configured) return res.json({ configured: false, live: false, roomId: null });
  let live = false;
  const roomId = HMS_ROOM_ID_ENV || hmsRoomIdCache;
  try {
    if (roomId) {
      const s = await hmsFetch("/sessions?room_id=" + encodeURIComponent(roomId) + "&active=true");
      const list = Array.isArray(s) ? s : (Array.isArray(s && s.data) ? s.data : []);
      live = list.length > 0;
    }
  } catch (e) { /* status degrades to "not live" rather than failing */ }
  res.json({ configured: true, live, roomId: roomId || null });
});

/* Join code for the live room. Viewers: anyone. Broadcaster: owner only. */
app.post("/api/live/token", rateLimit(30), async (req, res) => {
  const b = req.body || {};
  const role = str(b.role, 20) === "broadcaster" ? "broadcaster" : "viewer";
  const userName = str(b.user_name || b.userName, 100) || (role === "broadcaster" ? "AIGALAXY" : "Guest");
  if (!(HMS_ACCESS_KEY && HMS_SECRET)) {
    return res.status(503).json({ error: "Live streaming is not set up yet. The owner needs to add the 100ms keys (HMS_ACCESS_KEY, HMS_SECRET, HMS_TEMPLATE_ID) to the backend." });
  }
  if (role === "broadcaster") {
    const auth = await verifyOwnerToken(req);
    if (!auth.ok) return res.status(auth.status).json({ error: auth.error });
  }
  try {
    const roomId = await ensureHmsRoom();
    let code = null, usedRole = null;
    for (const r of HMS_ROLE_NAMES[role]) {
      code = await hmsRoomCode(roomId, r);
      if (code) { usedRole = r; break; }
    }
    if (!code) return res.status(502).json({ error: "No join code found for this live room. Check the 100ms template roles." });
    res.json({ roomCode: code, roomId, role: usedRole });
  } catch (e) {
    console.error("live token error:", e.message, e.detail || "");
    return res.status(502).json({ error: "Could not start the live room. Please try again." });
  }
});


/* ---------- fingerprint login (WebAuthn / passkey) ----------
   Real biometric auth: the phone's own fingerprint sensor verifies the
   user (platform authenticator, userVerification required); only a public
   key is stored server-side, biometric data never leaves the device.
   Approach follows ez-fingerprint (@simplewebauthn/server).
   UX: register = email + fingerprint (discoverable credential);
       login = fingerprint only, no email — account auto-detected from
       the credential the device returns.
   Credential storage: insert-only rows in the existing store_reports
   table (reason=fingerprint_credential, details=JSON public key data);
   latest row per credential wins (counter updates). No new table needed. */
const {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} = require("@simplewebauthn/server");

const FP_RP_NAME = "Senori";
const FP_RP_ID = "senori.web.app";
const FP_ORIGIN = "https://senori.web.app";
const fpChallenges = new Map(); // challenge -> {email, userHandle, expires}
function fpSaveChallenge(challenge, data) {
  const now = Date.now();
  for (const [k, v] of fpChallenges) if (v.expires < now) fpChallenges.delete(k);
  fpChallenges.set(challenge, { ...data, expires: now + 5 * 60 * 1000 });
}
function fpTakeChallenge(challenge) {
  const v = fpChallenges.get(challenge);
  if (v) fpChallenges.delete(challenge);
  return v && v.expires > Date.now() ? v : null;
}
async function fpLoadCredentials() {
  const rows = await sb(
    "store_reports?select=*&reason=eq.fingerprint_credential&order=created_at.desc&limit=1000",
  );
  const byId = new Map();
  for (const r of Array.isArray(rows) ? rows : []) {
    try {
      const d = JSON.parse(r.details || "{}");
      if (d.credentialId && !byId.has(d.credentialId)) {
        byId.set(d.credentialId, { email: (r.user_email || "").toLowerCase(), ...d });
      }
    } catch (e) { /* skip malformed row */ }
  }
  return [...byId.values()];
}
async function fpSaveCredential(email, cred) {
  await sb("store_reports", {
    method: "POST",
    body: {
      app_package: "senori.fingerprint",
      app_name: "Fingerprint credential",
      user_email: email,
      user_name: "",
      reason: "fingerprint_credential",
      details: JSON.stringify(cred),
    },
  });
}
function fpSessionToken(email) {
  const payload = b64url(JSON.stringify({ email, exp: Math.floor(Date.now() / 1000) + 30 * 86400 }));
  const sig = crypto.createHmac("sha256", SUPABASE_ANON_KEY).update("fp." + payload).digest();
  return payload + "." + b64url(sig);
}
function fpEmail(v) {
  const e = str(v, 200).toLowerCase();
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e) ? e : "";
}

/* Register step 1: email in, challenge options out.
   If the email already has a fingerprint account, say so. */
app.post("/api/fingerprint/register/start", rateLimit(30), async (req, res) => {
  const email = fpEmail((req.body || {}).email);
  if (!email) return res.status(400).json({ error: "Please enter a valid email first." });
  try {
    const creds = await fpLoadCredentials();
    if (creds.some((c) => c.email === email)) {
      return res.status(409).json({ error: "Already account ache — this email is already registered with fingerprint. Please login with your fingerprint." });
    }
    const userHandle = crypto.randomBytes(32);
    const options = await generateRegistrationOptions({
      rpName: FP_RP_NAME,
      rpID: FP_RP_ID,
      userName: email,
      userDisplayName: email,
      userID: userHandle,
      attestationType: "none",
      authenticatorSelection: {
        authenticatorAttachment: "platform",
        residentKey: "required",
        userVerification: "required",
      },
    });
    fpSaveChallenge(options.challenge, { email, userHandle: b64url(userHandle) });
    res.json(options);
  } catch (e) {
    console.error("fp register/start error:", e.message);
    return res.status(502).json({ error: "Fingerprint register could not start. Please try again." });
  }
});

/* Register step 2: verify the device attestation, store public key. */
app.post("/api/fingerprint/register/finish", rateLimit(30), async (req, res) => {
  const response = (req.body || {}).response;
  if (!response || !response.response || !response.response.clientDataJSON) {
    return res.status(400).json({ error: "Missing fingerprint response." });
  }
  let challenge = "";
  try {
    challenge = JSON.parse(Buffer.from(response.response.clientDataJSON, "base64url").toString()).challenge || "";
  } catch (e) { /* handled below */ }
  const pending = fpTakeChallenge(challenge);
  if (!pending || !pending.email) {
    return res.status(400).json({ error: "Fingerprint session expired. Please try again." });
  }
  try {
    const creds = await fpLoadCredentials();
    if (creds.some((c) => c.email === pending.email)) {
      return res.status(409).json({ error: "Already account ache — this email is already registered with fingerprint. Please login with your fingerprint." });
    }
    const verification = await verifyRegistrationResponse({
      response,
      expectedChallenge: challenge,
      expectedOrigin: FP_ORIGIN,
      expectedRPID: FP_RP_ID,
      requireUserVerification: true,
    });
    if (!verification.verified || !verification.registrationInfo) {
      return res.status(400).json({ error: "Fingerprint could not be verified. Please try again." });
    }
    const cred = verification.registrationInfo.credential;
    await fpSaveCredential(pending.email, {
      credentialId: cred.id,
      publicKey: b64url(cred.publicKey),
      counter: cred.counter,
      transports: cred.transports || response.response.transports || [],
      userHandle: pending.userHandle,
    });
    res.json({ ok: true, email: pending.email, token: fpSessionToken(pending.email) });
  } catch (e) {
    console.error("fp register/finish error:", e.message);
    return res.status(400).json({ error: "Fingerprint register failed. Please try again." });
  }
});

/* Login step 1: NO email — discoverable credential, device picks account. */
app.post("/api/fingerprint/login/start", rateLimit(30), async (req, res) => {
  try {
    const options = await generateAuthenticationOptions({
      rpID: FP_RP_ID,
      userVerification: "required",
      allowCredentials: [],
    });
    fpSaveChallenge(options.challenge, {});
    res.json(options);
  } catch (e) {
    console.error("fp login/start error:", e.message);
    return res.status(502).json({ error: "Fingerprint login could not start. Please try again." });
  }
});

/* Login step 2: resolve account from credential ID, verify signature. */
app.post("/api/fingerprint/login/finish", rateLimit(30), async (req, res) => {
  const response = (req.body || {}).response;
  if (!response || !response.id || !response.response || !response.response.clientDataJSON) {
    return res.status(400).json({ error: "Missing fingerprint response." });
  }
  let challenge = "";
  try {
    challenge = JSON.parse(Buffer.from(response.response.clientDataJSON, "base64url").toString()).challenge || "";
  } catch (e) { /* handled below */ }
  if (!fpTakeChallenge(challenge)) {
    return res.status(400).json({ error: "Fingerprint session expired. Please try again." });
  }
  try {
    const creds = await fpLoadCredentials();
    const cred = creds.find((c) => c.credentialId === response.id);
    if (!cred) {
      return res.status(404).json({ error: "No fingerprint account found on this device. Please register first." });
    }
    const verification = await verifyAuthenticationResponse({
      response,
      expectedChallenge: challenge,
      expectedOrigin: FP_ORIGIN,
      expectedRPID: FP_RP_ID,
      requireUserVerification: true,
      credential: {
        id: cred.credentialId,
        publicKey: Buffer.from(cred.publicKey, "base64url"),
        counter: cred.counter || 0,
        transports: cred.transports || [],
      },
    });
    if (!verification.verified) {
      return res.status(401).json({ error: "Fingerprint could not be verified. Please try again." });
    }
    /* Persist the new signature counter (insert-only, latest row wins). */
    fpSaveCredential(cred.email, {
      credentialId: cred.credentialId,
      publicKey: cred.publicKey,
      counter: verification.authenticationInfo.newCounter,
      transports: cred.transports || [],
      userHandle: cred.userHandle || "",
    }).catch((e) => console.error("fp counter save error:", e.message));
    res.json({ ok: true, email: cred.email, token: fpSessionToken(cred.email) });
  } catch (e) {
    console.error("fp login/finish error:", e.message);
    return res.status(401).json({ error: "Fingerprint login failed. Please try again." });
  }
});


/* ---------- developer system ----------
   Developers sign in (Firebase email/Google, or fingerprint session),
   submit an app for review, and the owner approves/rejects from the
   admin panel. Storage reuses the insert-only store_reports table
   (reason=developer_submission / developer_status, details=JSON),
   same pattern as fingerprint credentials — no new table needed.
   Approve INSERTs a new store_apps row; nothing is ever PATCHed. */
function b64urlDecode(v){ return Buffer.from(String(v).replace(/-/g,"+").replace(/_/g,"/"),"base64"); }
function verifyFpToken(token){
  try{
    const parts=String(token).split("."); if(parts.length!==2) return null;
    const sig=crypto.createHmac("sha256",SUPABASE_ANON_KEY).update("fp."+parts[0]).digest();
    const given=b64urlDecode(parts[1]);
    if(given.length!==sig.length || !crypto.timingSafeEqual(given,sig)) return null;
    const data=JSON.parse(b64urlDecode(parts[0]).toString("utf8"));
    if(!data.email || data.exp < Math.floor(Date.now()/1000)) return null;
    return { email:String(data.email).toLowerCase(), name:"" };
  }catch(e){ return null; }
}
async function verifyAnyUser(req){
  const m=(req.headers.authorization||"").match(/^Bearer\s+(.+)$/);
  if(!m) return {ok:false,status:401,error:"Sign-in required."};
  const fp=verifyFpToken(m[1]);
  if(fp) return {ok:true,...fp};
  if(!FIREBASE_API_KEY) return {ok:false,status:503,error:"Sign-in verification is not configured."};
  try{
    const res=await fetch("https://identitytoolkit.googleapis.com/v1/accounts:lookup?key="+FIREBASE_API_KEY,
      {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({idToken:m[1]})});
    if(!res.ok) return {ok:false,status:401,error:"Sign-in expired. Please sign in again."};
    const data=await res.json();
    const user=Array.isArray(data.users)?data.users[0]:null;
    if(!user||!user.email) return {ok:false,status:401,error:"Sign-in expired. Please sign in again."};
    return {ok:true,email:user.email.toLowerCase(),name:user.displayName||""};
  }catch(e){ return {ok:false,status:502,error:"Could not verify sign-in. Please try again."}; }
}
const DEV_CATEGORIES=["Games","Social","Tools","Video","Music","Education","Business","Health","Shopping","Apps","Other"];
function devUrl(v){ const u=str(v,500); return /^https?:\/\/[^\s]+$/i.test(u)?u:""; }
async function devLoadAll(){
  const rows=await sb("store_reports?select=*&reason=in.(developer_submission,developer_status)&order=created_at.desc&limit=1000");
  const subs=new Map(), status=new Map();
  for(const r of Array.isArray(rows)?rows:[]){
    try{
      const d=JSON.parse(r.details||"{}");
      if(r.reason==="developer_submission" && d.id && !subs.has(d.id))
        subs.set(d.id,{...d,developer_email:(r.user_email||"").toLowerCase(),developer_name:r.user_name||"",submitted_at:r.created_at,status:"pending"});
      if(r.reason==="developer_status" && d.submission_id && !status.has(d.submission_id))
        status.set(d.submission_id,d);
    }catch(e){}
  }
  for(const [id,st] of status){ const sub=subs.get(id); if(sub){ sub.status=st.status||sub.status; sub.status_note=st.note||""; if(st.app_id) sub.app_id=st.app_id; } }
  return [...subs.values()];
}
/* ---------- developer direct file upload ----------
   NO link-based submission: developers upload the actual files.
   Chunked upload (8 MB chunks) to a temp file, then the server —
   never the browser — pushes to GitHub with GITHUB_TOKEN from env:
   APK -> Release asset in GITHUB_APK_REPO (tag dev-uploads),
   icon/previews -> repo files under developer-uploads/.
   Limits: APK 200 MB, icon 5 MB, preview 10 MB each. */
const DEV_UPLOAD_LIMITS = { apk: 200 * 1024 * 1024, icon: 5 * 1024 * 1024, preview: 10 * 1024 * 1024 };
const DEV_CHUNK = 8 * 1024 * 1024;
const devUploads = new Map();
function devSanitizeName(n) {
  return String(n || "file").replace(/[^a-zA-Z0-9._-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 80) || "file";
}
async function ghApi(apiPath, opts = {}) {
  const res = await fetch("https://api.github.com" + apiPath, {
    method: opts.method || "GET",
    headers: {
      Authorization: "Bearer " + GITHUB_TOKEN,
      Accept: "application/vnd.github+json",
      "User-Agent": "murshid-store-backend",
      ...(opts.body ? { "Content-Type": "application/json" } : {}),
    },
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  const t = await res.text();
  let j = null; try { j = t ? JSON.parse(t) : null; } catch (e) {}
  return { status: res.status, ok: res.ok, json: j };
}
async function ghUploadToGitHub(kind, filePath, filename, size) {
  const uniq = crypto.randomBytes(6).toString("hex") + "-" + devSanitizeName(filename);
  if (kind === "apk") {
    let rel = await ghApi(`/repos/${GITHUB_OWNER}/${GITHUB_APK_REPO}/releases/tags/dev-uploads`);
    if (rel.status === 404) {
      rel = await ghApi(`/repos/${GITHUB_OWNER}/${GITHUB_APK_REPO}/releases`, {
        method: "POST",
        body: { tag_name: "dev-uploads", name: "Developer uploads", body: "APK files uploaded by Senori developers for review." },
      });
    }
    if (!rel.ok || !rel.json || !rel.json.id) throw new Error("GitHub release failed (HTTP " + rel.status + ")");
    const up = await fetch(
      `https://uploads.github.com/repos/${GITHUB_OWNER}/${GITHUB_APK_REPO}/releases/${rel.json.id}/assets?name=${encodeURIComponent(uniq)}`,
      {
        method: "POST",
        headers: {
          Authorization: "Bearer " + GITHUB_TOKEN,
          Accept: "application/vnd.github+json",
          "User-Agent": "murshid-store-backend",
          "Content-Type": "application/vnd.android.package-archive",
          "Content-Length": String(size),
        },
        body: fs.createReadStream(filePath),
        duplex: "half",
      },
    );
    const j = await up.json().catch(() => null);
    if (!up.ok || !j || !j.browser_download_url) throw new Error("GitHub asset upload failed (HTTP " + up.status + ")");
    return j.browser_download_url;
  }
  const repoPath = "developer-uploads/" + uniq;
  const content = fs.readFileSync(filePath).toString("base64");
  const put = await ghApi(`/repos/${GITHUB_OWNER}/${GITHUB_APK_REPO}/contents/${repoPath}`, {
    method: "PUT",
    body: { message: "Developer upload: " + uniq, content },
  });
  if (!put.ok) throw new Error("GitHub file upload failed (HTTP " + put.status + ")");
  return `https://raw.githubusercontent.com/${GITHUB_OWNER}/${GITHUB_APK_REPO}/main/${repoPath}`;
}
/* Token-free storage fallback: file bytes are kept as base64 chunks in
   insert-only store_reports rows (reason=developer_file_chunk) and served
   back by GET /api/developer/file/<id>/<filename>. Used automatically when
   no GITHUB_TOKEN is configured, so uploads work with zero owner setup. */
const DEV_STORE_CHUNK = 3 * 1024 * 1024;
async function devStoreInSupabase(kind, filePath, filename, size, email) {
  const fileId = crypto.randomUUID();
  const data = fs.readFileSync(filePath);
  const total = Math.max(1, Math.ceil(data.length / DEV_STORE_CHUNK));
  for (let i = 0; i < total; i++) {
    const slice = data.subarray(i * DEV_STORE_CHUNK, (i + 1) * DEV_STORE_CHUNK);
    await sb("store_reports", { method: "POST", body: {
      app_package: fileId, app_name: filename, user_email: email || "", user_name: "",
      reason: "developer_file_chunk",
      details: JSON.stringify({ file_id: fileId, kind, filename, size, idx: i, total, data: slice.toString("base64") }),
    }});
  }
  return "https://murshid-store-backend.onrender.com/api/developer/file/" + fileId + "/" + encodeURIComponent(filename);
}
app.get("/api/developer/file/:id/:filename", rateLimit(120), async (req, res) => {
  try {
    const id = str(req.params.id, 80);
    if (!/^[0-9a-f-]{36}$/i.test(id)) return res.status(404).json({ error: "File not found." });
    const rows = await sb("store_reports?select=details&reason=eq.developer_file_chunk&app_package=eq." +
      encodeURIComponent(id) + "&order=created_at.asc&limit=200");
    if (!Array.isArray(rows) || !rows.length) return res.status(404).json({ error: "File not found." });
    const chunks = rows.map((r) => { try { return JSON.parse(r.details || "{}"); } catch (e) { return null; } })
      .filter(Boolean).sort((a, b) => a.idx - b.idx);
    if (!chunks.length || chunks.length !== chunks[0].total)
      return res.status(404).json({ error: "File not found." });
    const filename = devSanitizeName(chunks[0].filename || "file");
    const ext = (filename.split(".").pop() || "").toLowerCase();
    const types = { apk: "application/vnd.android.package-archive", png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", webp: "image/webp" };
    res.setHeader("Content-Type", types[ext] || "application/octet-stream");
    res.setHeader("Content-Length", String(chunks[0].size));
    res.setHeader("Content-Disposition", (ext === "apk" ? "attachment" : "inline") + "; filename=\"" + filename + "\"");
    for (const c of chunks) res.write(Buffer.from(c.data, "base64"));
    res.end();
  } catch (e) { return dbError(res, e); }
});
app.get("/api/developer/upload-status", rateLimit(60), (req, res) => {
  res.json({ configured: true, storage: GITHUB_TOKEN ? "github" : "server", limits_mb: { apk: 200, icon: 5, preview: 10 }, chunk_mb: 8 });
});
app.post("/api/developer/upload/start", rateLimit(60), async (req, res) => {
  const auth = await verifyAnyUser(req);
  if (!auth.ok) return res.status(auth.status).json({ error: auth.error });
  const b = req.body || {};
  const kind = str(b.kind, 20);
  const size = Number(b.size) || 0;
  const filename = devSanitizeName(str(b.filename, 120));
  if (!DEV_UPLOAD_LIMITS[kind]) return res.status(400).json({ error: "Unknown file type." });
  if (!size || size > DEV_UPLOAD_LIMITS[kind])
    return res.status(400).json({ error: "File too large. Limit for " + kind + " is " + Math.round(DEV_UPLOAD_LIMITS[kind] / 1048576) + " MB." });
  if (kind === "apk" && !/\.apk$/i.test(filename)) return res.status(400).json({ error: "Please choose an .apk file." });
  if (kind !== "apk" && !/\.(png|jpe?g|webp)$/i.test(filename)) return res.status(400).json({ error: "Please choose a PNG, JPG or WebP image." });
  for (const [id, u] of devUploads) if (Date.now() - u.created > 3600000) { try { fs.unlinkSync(u.path); } catch (e) {} devUploads.delete(id); }
  const id = crypto.randomUUID();
  const tmp = path.join(os.tmpdir(), "devup-" + id);
  fs.writeFileSync(tmp, "");
  devUploads.set(id, { email: auth.email, kind, filename, size, received: 0, path: tmp, created: Date.now() });
  res.json({ ok: true, upload_id: id, chunk_size: DEV_CHUNK });
});
app.post("/api/developer/upload/chunk", rateLimit(900), express.raw({ type: "*/*", limit: "9mb" }), async (req, res) => {
  const auth = await verifyAnyUser(req);
  if (!auth.ok) return res.status(auth.status).json({ error: auth.error });
  const u = devUploads.get(str(req.query.id, 80));
  if (!u || u.email !== auth.email) return res.status(404).json({ error: "Upload session not found. Please start again." });
  const buf = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
  if (!buf.length) return res.status(400).json({ error: "Empty chunk." });
  if (u.received + buf.length > u.size) return res.status(400).json({ error: "File bigger than declared size." });
  fs.appendFileSync(u.path, buf);
  u.received += buf.length;
  res.json({ ok: true, received: u.received, size: u.size });
});
app.post("/api/developer/upload/finish", rateLimit(60), async (req, res) => {
  const auth = await verifyAnyUser(req);
  if (!auth.ok) return res.status(auth.status).json({ error: auth.error });
  const id = str((req.body || {}).upload_id, 80);
  const u = devUploads.get(id);
  if (!u || u.email !== auth.email) return res.status(404).json({ error: "Upload session not found. Please start again." });
  devUploads.delete(id);
  try {
    if (u.received !== u.size) return res.status(400).json({ error: "Upload incomplete (" + u.received + "/" + u.size + " bytes). Please try again." });
    const head = Buffer.alloc(12);
    const fd = fs.openSync(u.path, "r"); fs.readSync(fd, head, 0, 12, 0); fs.closeSync(fd);
    if (u.kind === "apk" && !(head[0] === 0x50 && head[1] === 0x4b))
      return res.status(400).json({ error: "That file is not a real APK." });
    if (u.kind !== "apk") {
      const png = head[0] === 0x89 && head[1] === 0x50;
      const jpg = head[0] === 0xff && head[1] === 0xd8;
      const webp = head.toString("ascii", 0, 4) === "RIFF" && head.toString("ascii", 8, 12) === "WEBP";
      if (!png && !jpg && !webp) return res.status(400).json({ error: "That file is not a real PNG/JPG/WebP image." });
    }
    const url = GITHUB_TOKEN
      ? await ghUploadToGitHub(u.kind, u.path, u.filename, u.size)
      : await devStoreInSupabase(u.kind, u.path, u.filename, u.size, auth.email);
    res.json({ ok: true, url, size: u.size });
  } catch (e) {
    console.error("dev upload finish error:", e.message);
    res.status(502).json({ error: "Upload to storage failed. Please try again." });
  } finally {
    try { fs.unlinkSync(u.path); } catch (e) {}
  }
});
function devUploadedUrl(v, kind) {
  const u = str(v, 600);
  if (/^https:\/\/murshid-store-backend\.onrender\.com\/api\/developer\/file\/[0-9a-f-]{36}\/[^\s]+$/i.test(u)) return u;
  const esc = (x) => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  if (kind === "apk")
    return new RegExp("^https://github\\.com/" + esc(GITHUB_OWNER) + "/" + esc(GITHUB_APK_REPO) + "/releases/download/dev-uploads/[^\\s]+$").test(u) ? u : "";
  return new RegExp("^https://raw\\.githubusercontent\\.com/" + esc(GITHUB_OWNER) + "/" + esc(GITHUB_APK_REPO) + "/main/developer-uploads/[^\\s]+$").test(u) ? u : "";
}
app.post("/api/developer/submit", rateLimit(20), async (req,res)=>{
  const auth=await verifyAnyUser(req);
  if(!auth.ok) return res.status(auth.status).json({error:auth.error});
  const b=req.body||{};
  const sub={
    id:crypto.randomUUID(),
    name:str(b.name,80), package_name:str(b.package_name,200), version:str(b.version,40),
    category:DEV_CATEGORIES.includes(str(b.category,40))?str(b.category,40):"Other",
    description:str(b.description,800), size_text:str(b.size_text,30),
    version_code:Math.max(0,Math.floor(Number(b.version_code)||0)),
    icon_url:devUploadedUrl(b.icon_url,"icon"), apk_url:devUploadedUrl(b.apk_url,"apk"),
    screenshots:Array.isArray(b.screenshots)?b.screenshots.map(x=>devUploadedUrl(x,"preview")).filter(Boolean).slice(0,5):[],
  };
  if(!sub.name) return res.status(400).json({error:"App name is required."});
  if(!/^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$/.test(sub.package_name))
    return res.status(400).json({error:"Package name looks wrong (example: com.yourname.app)."});
  if(!sub.version) return res.status(400).json({error:"Version is required."});
  if(!sub.apk_url) return res.status(400).json({error:"Please upload the APK file directly — download links are not accepted."});
  if(!sub.description) return res.status(400).json({error:"Description is required."});
  try{
    await sb("store_reports",{method:"POST",body:{
      app_package:sub.package_name, app_name:sub.name,
      user_email:auth.email, user_name:str(b.developer_name,100)||auth.name||"",
      reason:"developer_submission", details:JSON.stringify(sub),
    }});
    res.status(201).json({ok:true,id:sub.id,status:"pending"});
  }catch(e){ return dbError(res,e); }
});
app.get("/api/developer/my", rateLimit(60), async (req,res)=>{
  const auth=await verifyAnyUser(req);
  if(!auth.ok) return res.status(auth.status).json({error:auth.error});
  try{
    const all=await devLoadAll();
    res.json(all.filter(x=>x.developer_email===auth.email));
  }catch(e){ return dbError(res,e); }
});
app.get("/api/developer/requests", rateLimit(60), async (req,res)=>{
  const auth=await verifyOwnerToken(req);
  if(!auth.ok) return res.status(auth.status).json({error:auth.error});
  try{ res.json(await devLoadAll()); }catch(e){ return dbError(res,e); }
});
app.post("/api/developer/approve", rateLimit(30), async (req,res)=>{
  const auth=await verifyOwnerToken(req);
  if(!auth.ok) return res.status(auth.status).json({error:auth.error});
  const id=str((req.body||{}).id,80);
  try{
    const sub=(await devLoadAll()).find(x=>x.id===id);
    if(!sub) return res.status(404).json({error:"Submission not found."});
    if(sub.status==="approved") return res.json({ok:true,status:"approved",app_id:sub.app_id||null});
    if(sub.status==="rejected") return res.status(409).json({error:"This submission was already rejected."});
    await sb("store_apps",{method:"POST",body:{
      name:sub.name, package_name:sub.package_name, version:sub.version, version_code:sub.version_code||0,
      size_text:sub.size_text||"", category:sub.category, description:sub.description,
      policy_text:"", icon_url:sub.icon_url||"", apk_url:sub.apk_url, published:true,
    }});
    await sb("store_reports",{method:"POST",body:{
      app_package:sub.package_name, app_name:sub.name, user_email:sub.developer_email,
      user_name:sub.developer_name||"", reason:"developer_status",
      details:JSON.stringify({submission_id:id,status:"approved"}),
    }});
    res.json({ok:true,status:"approved"});
  }catch(e){ return dbError(res,e); }
});
app.post("/api/developer/reject", rateLimit(30), async (req,res)=>{
  const auth=await verifyOwnerToken(req);
  if(!auth.ok) return res.status(auth.status).json({error:auth.error});
  const id=str((req.body||{}).id,80);
  const note=str((req.body||{}).note,300);
  try{
    const sub=(await devLoadAll()).find(x=>x.id===id);
    if(!sub) return res.status(404).json({error:"Submission not found."});
    if(sub.status!=="pending") return res.status(409).json({error:"Already "+sub.status+"."});
    await sb("store_reports",{method:"POST",body:{
      app_package:sub.package_name, app_name:sub.name, user_email:sub.developer_email,
      user_name:sub.developer_name||"", reason:"developer_status",
      details:JSON.stringify({submission_id:id,status:"rejected",note}),
    }});
    res.json({ok:true,status:"rejected"});
  }catch(e){ return dbError(res,e); }
});

/* ---------- fallback ---------- */
app.use((req, res) => res.status(404).json({ error: "Not found." }));

app.listen(PORT, () => {
  console.log("murshid-store-backend listening on port " + PORT + " (project " + FIREBASE_PROJECT_ID + ")");
});

