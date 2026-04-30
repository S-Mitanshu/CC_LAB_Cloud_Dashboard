# 🔐 Cloud Dashboard — Secure Auth Platform

A full-stack authentication system with JWT, Google OAuth, SSO, cross-app session sync, and inactivity timeout.

## Architecture

```
Auth Server  → http://localhost:4000   (Node.js + Express + SQLite)
App 1        → http://localhost:3001   (Main Dashboard)
App 2        → http://localhost:3002   (SSO-synced Secondary App)
```

## Quick Start

### 1. Install Auth Server dependencies
```bash
cd auth-server
npm install
```

### 2. Configure environment
```bash
# auth-server/.env is pre-configured for local dev.
# For Google OAuth, add real credentials:
GOOGLE_CLIENT_ID=your_id_here
GOOGLE_CLIENT_SECRET=your_secret_here
```

### 3. Run all three services (separate terminals)

**Terminal 1 — Auth Server:**
```bash
cd auth-server
npm run dev
```

**Terminal 2 — App 1:**
```bash
npx serve app1 -p 3001
```

**Terminal 3 — App 2:**
```bash
npx serve app2 -p 3002
```

### 4. Open App 1
```
http://localhost:3001
```

## Features

| Feature | Implementation |
|---------|---------------|
| Email/Password Login | bcrypt (12 rounds) + JWT |
| Google OAuth | Passport.js Google Strategy |
| SSO | Shared HTTP-only refresh token cookie |
| JWT Access Token | 15 min expiry, HS256 signed |
| Refresh Token | 7 day expiry, rotated on each use |
| Session Timeout | 10 min inactivity → countdown modal → auto-logout |
| Cross-App Sync | App2 reads same cookie via `/session/verify` |
| Rate Limiting | 20 req/15min on auth, 10 req/hr on signup |
| Token Blacklist | Immediate revocation support |
| Audit Log | All auth events stored in SQLite |

## Google OAuth Setup

1. Go to [Google Cloud Console](https://console.developers.google.com)
2. Create a new project → Enable "Google+ API" / "Google Identity"
3. Create OAuth 2.0 credentials
4. Add `http://localhost:4000/auth/google/callback` to authorized redirect URIs
5. Copy Client ID and Secret into `auth-server/.env`

## API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/auth/signup` | Register |
| POST | `/auth/login` | Login (email/password) |
| POST | `/auth/logout` | Logout (revoke session) |
| POST | `/auth/logout-all` | Revoke all sessions |
| POST | `/auth/refresh` | Refresh access token |
| GET  | `/auth/google` | Start Google OAuth |
| GET  | `/session/verify` | SSO check (used by App2) |
| GET  | `/session/me` | Current user info |
| GET  | `/session/list` | List all sessions |
| DELETE | `/session/:id` | Revoke session |
| POST | `/session/heartbeat` | Keep session alive |
| GET  | `/health` | Server health check |

## Security Notes

- Refresh tokens are HTTP-only cookies (not accessible via JS)
- Access tokens stored in `sessionStorage` only (cleared on tab close)
- Tokens rotate on every refresh (prevents replay attacks)
- Passwords hashed with bcrypt (12 rounds)
- Rate limiting on all auth endpoints
- CORS restricted to known origins
