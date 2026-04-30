const express = require('express');
const router = express.Router();
const passport = require('passport');
const GoogleStrategy = require('passport-google-oauth20').Strategy;
const { v4: uuidv4 } = require('uuid');
const db = require('../db/database');
const { generateAccessToken, generateRefreshToken, getExpiryDate } = require('../utils/jwt');

const REFRESH_EXPIRY = process.env.JWT_REFRESH_EXPIRY || '7d';
const IS_PROD = process.env.NODE_ENV === 'production';

// ─── Configure Google Strategy ────────────────────────────────────────────────
passport.use(new GoogleStrategy(
  {
    clientID: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    callbackURL: process.env.GOOGLE_CALLBACK_URL,
  },
  async (accessToken, refreshToken, profile, done) => {
    try {
      const email = profile.emails?.[0]?.value?.toLowerCase();
      const googleId = profile.id;
      const name = profile.displayName;
      const avatar = profile.photos?.[0]?.value;

      if (!email) return done(new Error('No email from Google profile'), null);

      // Upsert user
      let user = db.prepare('SELECT * FROM users WHERE google_id = ?').get(googleId);

      if (!user) {
        // Check if email already exists (link accounts)
        user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
        if (user) {
          // Link Google to existing account
          db.prepare('UPDATE users SET google_id = ?, avatar = ? WHERE id = ?')
            .run(googleId, avatar, user.id);
          user = db.prepare('SELECT * FROM users WHERE id = ?').get(user.id);
        } else {
          // Create new user
          const userId = uuidv4();
          db.prepare(`
            INSERT INTO users (id, email, name, google_id, avatar)
            VALUES (?, ?, ?, ?, ?)
          `).run(userId, email, name, googleId, avatar);
          user = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
        }
      } else {
        // Update avatar in case it changed
        db.prepare('UPDATE users SET avatar = ?, name = ? WHERE id = ?')
          .run(avatar, name, user.id);
        user.avatar = avatar;
        user.name = name;
      }

      return done(null, user);
    } catch (err) {
      return done(err, null);
    }
  }
));

passport.serializeUser((user, done) => done(null, user.id));
passport.deserializeUser((id, done) => {
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  done(null, user);
});

// ─── GET /auth/google ─────────────────────────────────────────────────────────
router.get('/google', (req, res, next) => {
  // Store the originating app for redirect after auth
  const appId = req.query.app || 'app1';
  req.session.oauthApp = appId;
  passport.authenticate('google', {
    scope: ['profile', 'email'],
    prompt: 'select_account',
  })(req, res, next);
});

// ─── GET /auth/google/callback ────────────────────────────────────────────────
router.get('/google/callback',
  passport.authenticate('google', { session: true, failureRedirect: '/auth/google/error' }),
  async (req, res) => {
    try {
      const user = req.user;
      const appId = req.session.oauthApp || 'app1';

      const accessToken = generateAccessToken(user);
      const refreshToken = generateRefreshToken(user);

      // Store session
      const sessionId = uuidv4();
      db.prepare(`
        INSERT INTO sessions (id, user_id, refresh_token, expires_at, user_agent, ip_address, app_id)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `).run(
        sessionId,
        user.id,
        refreshToken,
        getExpiryDate(REFRESH_EXPIRY).toISOString(),
        req.headers['user-agent'] || '',
        req.ip,
        appId
      );

      // Set HTTP-only refresh token cookie
      res.cookie('refresh_token', refreshToken, {
        httpOnly: true,
        secure: false,
        sameSite: 'Lax',
        maxAge: 7 * 24 * 60 * 60 * 1000,
        path: '/',
      });

      // Determine redirect URL based on which app initiated OAuth
      const APP_URLS = {
        app1: process.env.APP1_URL || 'http://localhost:3001',
        app2: process.env.APP2_URL || 'http://localhost:3002',
      };
      const redirectBase = APP_URLS[appId] || APP_URLS.app1;

      // Pass access token in URL fragment (never stored by server)
      res.redirect(`${redirectBase}/dashboard.html?token=${accessToken}&source=google`);
    } catch (err) {
      console.error('Google callback error:', err);
      res.redirect('/auth/google/error');
    }
  }
);

// ─── GET /auth/google/error ───────────────────────────────────────────────────
router.get('/google/error', (req, res) => {
  res.status(401).json({ success: false, error: 'Google authentication failed' });
});

module.exports = router;
