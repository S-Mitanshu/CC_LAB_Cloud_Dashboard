const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const crypto = require('crypto');

const ACCESS_SECRET = process.env.JWT_ACCESS_SECRET;
const REFRESH_SECRET = process.env.JWT_REFRESH_SECRET;
const ACCESS_EXPIRY = process.env.JWT_ACCESS_EXPIRY || '15m';
const REFRESH_EXPIRY = process.env.JWT_REFRESH_EXPIRY || '7d';

/**
 * Generate a short-lived access token
 */
function generateAccessToken(user) {
  return jwt.sign(
    {
      sub: user.id,
      email: user.email,
      name: user.name,
      avatar: user.avatar,
      role: user.role || 'user',
      type: 'access',
    },
    ACCESS_SECRET,
    {
      expiresIn: ACCESS_EXPIRY,
      issuer: 'cloud-auth-server',
      audience: 'cloud-dashboard',
      jwtid: uuidv4(),
    }
  );
}

/**
 * Generate a long-lived refresh token
 */
function generateRefreshToken(user) {
  return jwt.sign(
    {
      sub: user.id,
      type: 'refresh',
    },
    REFRESH_SECRET,
    {
      expiresIn: REFRESH_EXPIRY,
      issuer: 'cloud-auth-server',
      audience: 'cloud-dashboard',
      jwtid: uuidv4(),
    }
  );
}

/**
 * Verify an access token
 */
function verifyAccessToken(token) {
  return jwt.verify(token, ACCESS_SECRET, {
    issuer: 'cloud-auth-server',
    audience: 'cloud-dashboard',
  });
}

/**
 * Verify a refresh token
 */
function verifyRefreshToken(token) {
  return jwt.verify(token, REFRESH_SECRET, {
    issuer: 'cloud-auth-server',
    audience: 'cloud-dashboard',
  });
}

/**
 * Hash a token for storage/blacklist comparison
 */
function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

/**
 * Get expiry date from JWT expiry string
 */
function getExpiryDate(expiryStr) {
  const units = { s: 1, m: 60, h: 3600, d: 86400 };
  const match = expiryStr.match(/^(\d+)([smhd])$/);
  if (!match) return new Date(Date.now() + 7 * 86400 * 1000);
  const seconds = parseInt(match[1]) * (units[match[2]] || 1);
  return new Date(Date.now() + seconds * 1000);
}

module.exports = {
  generateAccessToken,
  generateRefreshToken,
  verifyAccessToken,
  verifyRefreshToken,
  hashToken,
  getExpiryDate,
};
