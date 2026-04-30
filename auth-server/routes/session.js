const express = require('express');
const router = express.Router();
const db = require('../db/database');
const { authenticateToken } = require('../middleware/jwtMiddleware');
const {
  verifyRefreshToken,
  generateAccessToken,
  generateRefreshToken,
  getExpiryDate,
} = require('../utils/jwt');
const { v4: uuidv4 } = require('uuid');

const REFRESH_EXPIRY = process.env.JWT_REFRESH_EXPIRY || '7d';
const IS_PROD = process.env.NODE_ENV === 'production';

// ─────────────────────────────────────────────────────────────────────────────
// GET /session/verify
// Called by App1 and App2 on load to check if a valid session exists (SSO)
// If refresh_token cookie is valid → returns new access token silently
// ─────────────────────────────────────────────────────────────────────────────
router.get('/verify', async (req, res) => {
  try {
    const refreshToken = req.cookies?.refresh_token;

    if (!refreshToken) {
      return res.json({ success: false, authenticated: false, reason: 'no_session' });
    }

    // Verify JWT
    let payload;
    try {
      payload = verifyRefreshToken(refreshToken);
    } catch {
      res.clearCookie('refresh_token');
      return res.json({ success: false, authenticated: false, reason: 'token_invalid' });
    }

    // Check DB session
    const session = db.prepare(`
      SELECT s.*, u.email, u.name, u.role, u.avatar, u.is_active
      FROM sessions s
      JOIN users u ON s.user_id = u.id
      WHERE s.refresh_token = ? AND s.expires_at > datetime('now')
    `).get(refreshToken);

    if (!session || !session.is_active) {
      res.clearCookie('refresh_token');
      return res.json({ success: false, authenticated: false, reason: 'session_expired' });
    }

    // Update last_active — do NOT rotate the refresh token here.
    // /session/verify is called by ALL apps for SSO checks; rotating would
    // invalidate the cookie for every other app that hasn't verified yet.
    // Token rotation only happens in /auth/refresh (proactive, every 12 min).
    db.prepare("UPDATE sessions SET last_active = datetime('now') WHERE id = ?")
      .run(session.id);

    // Issue a fresh SHORT-LIVED access token only (refresh token stays the same)
    const newAccessToken = generateAccessToken({
      id: session.user_id,
      email: session.email,
      name: session.name,
      role: session.role,
      avatar: session.avatar,
    });

    // Re-set the SAME cookie so the browser keeps it alive (extend maxAge)
    res.cookie('refresh_token', refreshToken, {
      httpOnly: true,
      secure: false,
      sameSite: 'Lax',
      maxAge: 7 * 24 * 60 * 60 * 1000,
      path: '/',
    });

    res.json({
      success: true,
      authenticated: true,
      accessToken: newAccessToken,
      user: {
        id: session.user_id,
        email: session.email,
        name: session.name,
        role: session.role,
        avatar: session.avatar,
      },
    });
  } catch (err) {
    console.error('Session verify error:', err);
    res.status(500).json({ success: false, error: 'Internal server error' });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// GET /session/me — get current user from access token
// ─────────────────────────────────────────────────────────────────────────────
router.get('/me', authenticateToken, (req, res) => {
  const user = db.prepare('SELECT id, email, name, role, avatar, created_at FROM users WHERE id = ?')
    .get(req.user.sub);

  if (!user) {
    return res.status(404).json({ success: false, error: 'User not found' });
  }

  // Count active sessions
  const sessionCount = db.prepare(
    "SELECT COUNT(*) as count FROM sessions WHERE user_id = ? AND expires_at > datetime('now')"
  ).get(user.id);

  res.json({
    success: true,
    user: { ...user, activeSessions: sessionCount.count },
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// GET /session/list — list all active sessions for current user
// ─────────────────────────────────────────────────────────────────────────────
router.get('/list', authenticateToken, (req, res) => {
  const sessions = db.prepare(`
    SELECT id, app_id, user_agent, ip_address, created_at, last_active, expires_at
    FROM sessions
    WHERE user_id = ? AND expires_at > datetime('now')
    ORDER BY last_active DESC
  `).all(req.user.sub);

  res.json({ success: true, sessions });
});

// ─────────────────────────────────────────────────────────────────────────────
// DELETE /session/:sessionId — revoke a specific session
// ─────────────────────────────────────────────────────────────────────────────
router.delete('/:sessionId', authenticateToken, (req, res) => {
  const result = db.prepare(
    'DELETE FROM sessions WHERE id = ? AND user_id = ?'
  ).run(req.params.sessionId, req.user.sub);

  if (result.changes === 0) {
    return res.status(404).json({ success: false, error: 'Session not found' });
  }

  res.json({ success: true, message: 'Session revoked' });
});

// ─────────────────────────────────────────────────────────────────────────────
// POST /session/heartbeat — update last_active to keep session alive
// ─────────────────────────────────────────────────────────────────────────────
router.post('/heartbeat', authenticateToken, (req, res) => {
  const refreshToken = req.cookies?.refresh_token;
  if (refreshToken) {
    db.prepare("UPDATE sessions SET last_active = datetime('now') WHERE refresh_token = ?")
      .run(refreshToken);
  }
  res.json({ success: true });
});

module.exports = router;
