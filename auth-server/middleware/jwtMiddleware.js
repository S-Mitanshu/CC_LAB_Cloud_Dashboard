const { verifyAccessToken } = require('../utils/jwt');
const db = require('../db/database');

/**
 * Middleware to verify JWT access token from Authorization header
 */
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.startsWith('Bearer ')
    ? authHeader.slice(7)
    : null;

  if (!token) {
    return res.status(401).json({ success: false, error: 'Access token required' });
  }

  try {
    const payload = verifyAccessToken(token);

    // Check blacklist
    const blacklisted = db.prepare(
      'SELECT id FROM token_blacklist WHERE token_hash = ?'
    ).get(require('crypto').createHash('sha256').update(token).digest('hex'));

    if (blacklisted) {
      return res.status(401).json({ success: false, error: 'Token has been revoked' });
    }

    req.user = payload;
    next();
  } catch (err) {
    if (err.name === 'TokenExpiredError') {
      return res.status(401).json({ success: false, error: 'Token expired', code: 'TOKEN_EXPIRED' });
    }
    return res.status(403).json({ success: false, error: 'Invalid token' });
  }
}

/**
 * Optional auth — attaches user if token present, continues either way
 */
function optionalAuth(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.startsWith('Bearer ')
    ? authHeader.slice(7)
    : null;

  if (token) {
    try {
      req.user = verifyAccessToken(token);
    } catch {
      req.user = null;
    }
  }
  next();
}

module.exports = { authenticateToken, optionalAuth };
