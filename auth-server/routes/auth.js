const express = require('express');
const router = express.Router();
const { v4: uuidv4 } = require('uuid');
const db = require('../db/database');
const {
  generateAccessToken,
  generateRefreshToken,
  verifyRefreshToken,
  hashToken,
  getExpiryDate,
} = require('../utils/jwt');
const { hashPassword, comparePassword, validatePassword, validateEmail } = require('../utils/password');
const { authenticateToken } = require('../middleware/jwtMiddleware');
const { authLimiter, signupLimiter } = require('../middleware/rateLimiter');

const REFRESH_EXPIRY = process.env.JWT_REFRESH_EXPIRY || '7d';
const IS_PROD = process.env.NODE_ENV === 'production';

// ─── Helper: set refresh token cookie ───────────────────────────────────────
function setRefreshCookie(res, token) {
  res.cookie('refresh_token', token, {
    httpOnly: true,
    secure: false,            // false in dev so cookie works over http://localhost
    sameSite: 'Lax',         // Lax allows cross-port same-host cookie sending
    maxAge: 7 * 24 * 60 * 60 * 1000,
    path: '/',
  });
}

// ─── Helper: log audit event ─────────────────────────────────────────────────
function auditLog(userId, action, req, metadata = {}) {
  try {
    db.prepare(`
      INSERT INTO audit_log (id, user_id, action, ip_address, user_agent, metadata)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(
      uuidv4(),
      userId || null,
      action,
      req.ip,
      req.headers['user-agent'] || '',
      JSON.stringify(metadata)
    );
  } catch (e) { /* non-critical */ }
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /auth/signup
// ─────────────────────────────────────────────────────────────────────────────
router.post('/signup', signupLimiter, async (req, res) => {
  try {
    const { email, password, name } = req.body;

    if (!email || !password || !name) {
      return res.status(400).json({ success: false, error: 'Name, email, and password are required' });
    }

    if (!validateEmail(email)) {
      return res.status(400).json({ success: false, error: 'Invalid email format' });
    }

    const pwErrors = validatePassword(password);
    if (pwErrors.length > 0) {
      return res.status(400).json({ success: false, error: pwErrors.join('. ') });
    }

    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email.toLowerCase());
    if (existing) {
      return res.status(409).json({ success: false, error: 'Email already registered' });
    }

    const passwordHash = await hashPassword(password);
    const userId = uuidv4();

    db.prepare(`
      INSERT INTO users (id, email, name, password_hash)
      VALUES (?, ?, ?, ?)
    `).run(userId, email.toLowerCase(), name.trim(), passwordHash);

    const user = { id: userId, email: email.toLowerCase(), name: name.trim(), role: 'user', avatar: null };
    const accessToken = generateAccessToken(user);
    const refreshToken = generateRefreshToken(user);

    // Store session
    const sessionId = uuidv4();
    db.prepare(`
      INSERT INTO sessions (id, user_id, refresh_token, expires_at, user_agent, ip_address)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(
      sessionId,
      userId,
      refreshToken,
      getExpiryDate(REFRESH_EXPIRY).toISOString(),
      req.headers['user-agent'] || '',
      req.ip
    );

    setRefreshCookie(res, refreshToken);
    auditLog(userId, 'SIGNUP', req);

    res.status(201).json({
      success: true,
      message: 'Account created successfully',
      accessToken,
      user: { id: userId, email: user.email, name: user.name, role: 'user', avatar: null },
    });
  } catch (err) {
    console.error('Signup error:', err);
    res.status(500).json({ success: false, error: 'Internal server error' });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// POST /auth/login
// ─────────────────────────────────────────────────────────────────────────────
router.post('/login', authLimiter, async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ success: false, error: 'Email and password are required' });
    }

    const user = db.prepare('SELECT * FROM users WHERE email = ? AND is_active = 1').get(email.toLowerCase());

    if (!user || !user.password_hash) {
      return res.status(401).json({ success: false, error: 'Invalid email or password' });
    }

    const valid = await comparePassword(password, user.password_hash);
    if (!valid) {
      auditLog(user.id, 'LOGIN_FAILED', req);
      return res.status(401).json({ success: false, error: 'Invalid email or password' });
    }

    const accessToken = generateAccessToken(user);
    const refreshToken = generateRefreshToken(user);

    const sessionId = uuidv4();
    db.prepare(`
      INSERT INTO sessions (id, user_id, refresh_token, expires_at, user_agent, ip_address)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(
      sessionId,
      user.id,
      refreshToken,
      getExpiryDate(REFRESH_EXPIRY).toISOString(),
      req.headers['user-agent'] || '',
      req.ip
    );

    setRefreshCookie(res, refreshToken);
    auditLog(user.id, 'LOGIN', req);

    res.json({
      success: true,
      message: 'Logged in successfully',
      accessToken,
      user: { id: user.id, email: user.email, name: user.name, role: user.role, avatar: user.avatar },
    });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ success: false, error: 'Internal server error' });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// POST /auth/refresh  — silently refresh access token using cookie
// ─────────────────────────────────────────────────────────────────────────────
router.post('/refresh', async (req, res) => {
  try {
    const refreshToken = req.cookies?.refresh_token;
    if (!refreshToken) {
      return res.status(401).json({ success: false, error: 'No refresh token', code: 'NO_REFRESH_TOKEN' });
    }

    // Verify JWT signature first
    let payload;
    try {
      payload = verifyRefreshToken(refreshToken);
    } catch (err) {
      res.clearCookie('refresh_token');
      return res.status(401).json({ success: false, error: 'Invalid or expired refresh token', code: 'REFRESH_INVALID' });
    }

    // Verify in DB
    const session = db.prepare(`
      SELECT s.*, u.email, u.name, u.role, u.avatar, u.is_active
      FROM sessions s
      JOIN users u ON s.user_id = u.id
      WHERE s.refresh_token = ? AND s.expires_at > datetime('now')
    `).get(refreshToken);

    if (!session || !session.is_active) {
      res.clearCookie('refresh_token');
      return res.status(401).json({ success: false, error: 'Session expired or revoked', code: 'SESSION_INVALID' });
    }

    // Rotate refresh token
    const newRefreshToken = generateRefreshToken({ id: session.user_id });
    const newAccessToken = generateAccessToken({
      id: session.user_id,
      email: session.email,
      name: session.name,
      role: session.role,
      avatar: session.avatar,
    });

    db.prepare(`
      UPDATE sessions
      SET refresh_token = ?, expires_at = ?, last_active = datetime('now')
      WHERE id = ?
    `).run(newRefreshToken, getExpiryDate(REFRESH_EXPIRY).toISOString(), session.id);

    setRefreshCookie(res, newRefreshToken);

    res.json({
      success: true,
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
    console.error('Refresh error:', err);
    res.status(500).json({ success: false, error: 'Internal server error' });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// POST /auth/logout
// ─────────────────────────────────────────────────────────────────────────────
router.post('/logout', async (req, res) => {
  try {
    const refreshToken = req.cookies?.refresh_token;
    if (refreshToken) {
      db.prepare('DELETE FROM sessions WHERE refresh_token = ?').run(refreshToken);
    }
    res.clearCookie('refresh_token', { path: '/' });
    auditLog(null, 'LOGOUT', req);
    res.json({ success: true, message: 'Logged out successfully' });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Internal server error' });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// POST /auth/logout-all  — revoke ALL sessions for user
// ─────────────────────────────────────────────────────────────────────────────
router.post('/logout-all', authenticateToken, async (req, res) => {
  try {
    db.prepare('DELETE FROM sessions WHERE user_id = ?').run(req.user.sub);
    res.clearCookie('refresh_token', { path: '/' });
    auditLog(req.user.sub, 'LOGOUT_ALL', req);
    res.json({ success: true, message: 'All sessions revoked' });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Internal server error' });
  }
});

module.exports = router;
