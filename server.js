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
 *   PORT                set by Render
 */
"use strict";

const express = require("express");
const crypto = require("crypto");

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
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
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
app.post("/api/developer/submit", rateLimit(20), async (req,res)=>{
  const auth=await verifyAnyUser(req);
  if(!auth.ok) return res.status(auth.status).json({error:auth.error});
  const b=req.body||{};
  const sub={
    id:crypto.randomUUID(),
    name:str(b.name,80), package_name:str(b.package_name,200), version:str(b.version,40),
    category:DEV_CATEGORIES.includes(str(b.category,40))?str(b.category,40):"Other",
    description:str(b.description,800), size_text:str(b.size_text,30),
    icon_url:devUrl(b.icon_url), apk_url:devUrl(b.apk_url),
    screenshots:Array.isArray(b.screenshots)?b.screenshots.map(devUrl).filter(Boolean).slice(0,3):[],
  };
  if(!sub.name) return res.status(400).json({error:"App name is required."});
  if(!/^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$/.test(sub.package_name))
    return res.status(400).json({error:"Package name looks wrong (example: com.yourname.app)."});
  if(!sub.version) return res.status(400).json({error:"Version is required."});
  if(!sub.apk_url) return res.status(400).json({error:"APK download link (https) is required."});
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
      name:sub.name, package_name:sub.package_name, version:sub.version, version_code:0,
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

