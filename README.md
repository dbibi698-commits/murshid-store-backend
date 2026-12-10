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

`GET /api/visits` verifies the caller's Firebase ID token with Google's
Identity Toolkit and allows only `OWNER_EMAIL`. The admin panel sends the
token from its Firebase Auth Google sign-in.

## Notes

- The daily auto-publish pipeline writes directly to the same Supabase
  tables (insert-only, no-replace). This backend never PATCHes or DELETEs
  anything, so the pipeline is unaffected.
- Copy protection (right-click / text selection off) lives in the frontend.
  It stops casual copying only — DevTools can still read anything the
  browser receives. That is true for every website, including Google's.
  Real secrets are protected by keeping them on this server, not by
  hiding frontend code.
