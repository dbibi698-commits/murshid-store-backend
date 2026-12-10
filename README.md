# Murshid Store Backend

Backend API for the Murshid Store website (https://senori.web.app/).
All database access lives here so **no Supabase key ever ships in the
frontend**. The website calls only this API; this server talks to Supabase
with credentials that exist only as Render environment variables.

## Deploy

Render free tier, service `murshid-store-backend`:

- Build command: `npm install`
- Start command: `node server.js`
- Health check path: `/health`

## Environment variables (Render dashboard only — never in code)

| Variable | Purpose |
|---|---|
| `SUPABASE_URL` | Supabase project URL |
| `SUPABASE_ANON_KEY` | Supabase anon key (RLS still applies) |
| `FIREBASE_API_KEY` | Firebase web API key (project murshid-store) — used only to verify admin ID tokens |
| `FIREBASE_PROJECT_ID` | `murshid-store` |
| `OWNER_EMAIL` | `dbibi698@gmail.com` — the only account that may read visits |
| `HMS_ACCESS_KEY` | 100ms App Access Key (Developer section at dashboard.100ms.live) |
| `HMS_SECRET` | 100ms App Secret — used only to mint management tokens server-side |
| `HMS_TEMPLATE_ID` | 100ms Live Streaming template ID (has `broadcaster` + `hls-viewer` roles) |
| `HMS_ROOM_ID` | Optional: pin one 100ms room; empty = the server creates `senori-live` on demand |
| `ALLOWED_ORIGINS` | `https://senori.web.app,https://senori.isroot.in` |

## Endpoints

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/health` | — | liveness check |
| GET | `/api/apps` | — | published apps (optional `?id=`) |
| GET | `/api/reviews` | — | ratings aggregate, or full rows with `?app_package=` |
| POST | `/api/reviews` | — | submit a review (validated server-side) |
| POST | `/api/reports` | — | report an app |
| GET | `/api/downloads` | — | recent downloads, or `?mode=count` for per-app counts |
| POST | `/api/downloads` | — | record a download |
| POST | `/api/visits` | — | record a visit (frontend only sends this after cookie consent) |
| GET | `/api/visits` | Firebase ID token, owner only | visitor list for the admin panel |
| GET | `/api/live/status` | — | is live streaming configured, and is a stream live now? |
| POST | `/api/live/token` | viewer: —; broadcaster: Firebase ID token, owner only | room code to join the 100ms live room |

`GET /api/visits` verifies the caller's Firebase ID token with Google's
Identity Toolkit and allows only `OWNER_EMAIL`. The admin panel sends the
token from its Firebase Auth Google sign-in.

## Live streaming (100ms)

The website's YouTube page has a Live section. Real live video is delivered by [100ms](https://www.100ms.live/) (free plan, no card: 10,000 live streaming minutes/month). The broadcaster publishes camera + mic from the browser with the 100ms JS SDK; viewers watch the HLS stream in the site's own player.

Setup (parent/owner does this once in the 100ms dashboard + Render):

1. Create a free account at dashboard.100ms.live (no card needed).
2. Create a **Live Streaming** template (it has the `broadcaster` and `hls-viewer` roles).
3. Copy the **App Access Key**, **App Secret**, and **Template ID** from the Developer section.
4. Set `HMS_ACCESS_KEY`, `HMS_SECRET`, and `HMS_TEMPLATE_ID` as environment variables on the Render service and restart it.
5. Check `GET /api/live/status` — it reports `{"configured": true, ...}` once the keys are set.

How it works: the browser asks `POST /api/live/token` for a room code (broadcaster role requires the owner's Firebase ID token; viewer role is open). The server mints a short-lived 100ms management token (JWT, HS256, 24h) from the env keys, creates the `senori-live` room on demand (or reuses `HMS_ROOM_ID`), and returns the room code. The browser exchanges the code for a join token with the 100ms SDK and joins. No 100ms secret ever ships in frontend code or in this repo.

Honest limit: until the keys are set, `GET /api/live/status` reports `configured: false` and the site shows a setup notice instead of a fake LIVE badge. The owner can still record with the camera and publish the recording as a normal video — that is recorded-live, not real-time live.

## Notes

- The daily auto-publish pipeline writes directly to the same Supabase
  tables (insert-only, no-replace). This backend never PATCHes or DELETEs
  anything, so the pipeline is unaffected.
- Copy protection (right-click / text selection off) lives in the frontend.
  It stops casual copying only — DevTools can still read anything the
  browser receives. That is true for every website, including Google's.
  Real secrets are protected by keeping them on this server, not by
  hiding frontend code.
