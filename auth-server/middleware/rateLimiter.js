const rateLimit = require('express-rate-limit');

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 200, // Relaxed from 20 to 200 for testing
  message: {
    success: false,
    error: 'Too many requests from this IP. Please try again after 15 minutes.',
    code: 'RATE_LIMITED',
  },
  standardHeaders: true,
  legacyHeaders: false,
});

const signupLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 100, // Relaxed from 10 to 100 for testing
  message: {
    success: false,
    error: 'Too many accounts created from this IP. Please try again after an hour.',
    code: 'RATE_LIMITED',
  },
});

const generalLimiter = rateLimit({
  windowMs: 1 * 60 * 1000,
  max: 500, // Relaxed from 100 to 500
  message: { success: false, error: 'Too many requests', code: 'RATE_LIMITED' },
});

module.exports = { authLimiter, signupLimiter, generalLimiter };
