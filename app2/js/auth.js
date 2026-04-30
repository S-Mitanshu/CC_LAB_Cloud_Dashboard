/**
 * App2 auth.js — Cookie-first SSO with login/logout
 *
 * Session strategy (mirror of App1 dashboard.js):
 *  - Always call /session/verify first (HTTP-only cookie = cross-app source of truth)
 *  - If valid → auto-login (SSO), no password prompt
 *  - If not → show "Go to App 1 to login" + direct login options
 *  - Logout revokes the shared cookie → logs out of ALL apps
 */

const AUTH_SERVER   = 'http://56.228.30.146:4000';
const APP1_URL      = 'http://56.228.30.146:3001';
const REFRESH_MS    = 12 * 60 * 1000;
const INACTIVITY_MS = 10 * 60 * 1000;
const WARNING_MS    =  2 * 60 * 1000;

let accessToken     = null;
let currentUser     = null;
let inactivityTimer = null;
let warningTimer    = null;
let displayInterval = null;
let refreshInterval = null;
let lastResetTime   = null;

// ── Boot ─────────────────────────────────────────────────────────────────────
window.addEventListener('DOMContentLoaded', async () => {
  // Check URL token (if user was redirected here after Google OAuth for app2)
  const urlParams = new URLSearchParams(window.location.search);
  const urlToken  = urlParams.get('token');
  if (urlToken) {
    localStorage.setItem('access_token', urlToken);
    window.history.replaceState({}, '', window.location.pathname);
  }

  await runSSOFlow();
});

// ── Main SSO flow ─────────────────────────────────────────────────────────────
async function runSSOFlow() {
  await advanceStep(1, 'Checking session cookie...', 350);
  await advanceStep(2, 'Validating with auth server...', 550);

  // Cookie-first — the only cross-app reliable check
  const result = await verifySSOSession();

  if (!result.authenticated) {
    showFallback(result.reason || 'no_session');
    return;
  }

  await advanceStep(3, 'Session verified ✓', 400);

  accessToken   = result.accessToken;
  currentUser   = result.user;
  lastResetTime = Date.now();

  await advanceStep(4, 'Loading your dashboard...', 350);

  renderDashboard(currentUser);
  startInactivityWatcher();
  startTokenRefresh();
  startSessionTimer();
}

// ── Cookie-based SSO verify ───────────────────────────────────────────────────
async function verifySSOSession() {
  try {
    const res = await fetch(`${AUTH_SERVER}/session/verify`, {
      method: 'GET',
      credentials: 'include',
    });
    return await res.json();
  } catch {
    return { authenticated: false, reason: 'network_error' };
  }
}

// ── Animated step advance ─────────────────────────────────────────────────────
function advanceStep(stepNum, statusText, delayMs) {
  return new Promise(resolve => {
    setTimeout(() => {
      for (let i = 1; i < stepNum; i++) {
        const el = document.getElementById(`step-${i}`);
        if (el) el.className = 'sso-step done';
      }
      const current = document.getElementById(`step-${stepNum}`);
      if (current) current.className = 'sso-step active';
      const statusEl = document.getElementById('sso-status-text');
      if (statusEl) statusEl.textContent = statusText;
      resolve();
    }, delayMs);
  });
}

// ── Render dashboard ──────────────────────────────────────────────────────────
function renderDashboard(user) {
  [1,2,3,4].forEach(i => {
    const el = document.getElementById(`step-${i}`);
    if (el) el.className = 'sso-step done';
  });

  setTimeout(() => {
    document.getElementById('sso-gate').classList.add('hidden');
    document.getElementById('app2-dashboard').classList.remove('hidden');

    const initials   = (user.name || user.email || '?').split(' ').map(w => w[0]).join('').toUpperCase().slice(0, 2);
    const avatarHTML = user.avatar ? `<img src="${user.avatar}" alt="${user.name}" />` : initials;

    document.getElementById('app2-avatar').innerHTML    = avatarHTML;
    document.getElementById('app2-username').textContent = (user.name || user.email || '').split(' ')[0];
    document.getElementById('app2-fullname').textContent = user.name  || '—';
    document.getElementById('app2-email').textContent    = user.email || '—';
    document.getElementById('app2-role').textContent     = user.role  || 'user';
  }, 300);
}

// ── Live session timer ────────────────────────────────────────────────────────
function startSessionTimer() {
  clearInterval(displayInterval);
  displayInterval = setInterval(() => {
    if (!lastResetTime) return;
    const remaining = Math.max(0, INACTIVITY_MS - (Date.now() - lastResetTime));
    const mins = Math.floor(remaining / 60000);
    const secs = Math.floor((remaining % 60000) / 1000);
    const el = document.getElementById('app2-timer');
    if (el) el.textContent = `${mins}m ${secs.toString().padStart(2,'0')}s`;
  }, 1000);
}

// ── Inactivity watcher ────────────────────────────────────────────────────────
function startInactivityWatcher() {
  const events = ['mousemove','keydown','click','scroll','touchstart'];
  events.forEach(e => document.addEventListener(e, resetInactivityTimer, { passive: true }));
  resetInactivityTimer();
}

function resetInactivityTimer() {
  lastResetTime = Date.now();
  clearTimeout(inactivityTimer);
  clearTimeout(warningTimer);

  if (accessToken) {
    fetch(`${AUTH_SERVER}/session/heartbeat`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${accessToken}` },
      credentials: 'include',
    }).catch(() => {});
  }

  warningTimer = setTimeout(() => {
    if (confirm('Your App 2 session is about to expire. Stay logged in?')) {
      resetInactivityTimer();
    } else { logoutApp2(); }
  }, INACTIVITY_MS - WARNING_MS);

  inactivityTimer = setTimeout(logoutApp2, INACTIVITY_MS);
}

// ── Proactive token refresh ───────────────────────────────────────────────────
function startTokenRefresh() {
  clearInterval(refreshInterval);
  refreshInterval = setInterval(async () => {
    try {
      const res  = await fetch(`${AUTH_SERVER}/auth/refresh`, { method: 'POST', credentials: 'include' });
      const data = await res.json();
      if (data.success && data.accessToken) {
        accessToken = data.accessToken;
        localStorage.setItem('access_token', data.accessToken);
      } else {
        logoutApp2();
      }
    } catch { /* retry next cycle */ }
  }, REFRESH_MS);
}

// ── Global logout (revokes shared cookie → logs out App1 too) ─────────────────
async function logoutApp2() {
  clearInterval(displayInterval);
  clearInterval(refreshInterval);
  clearTimeout(inactivityTimer);
  clearTimeout(warningTimer);

  try {
    await fetch(`${AUTH_SERVER}/auth/logout`, { method: 'POST', credentials: 'include' });
  } catch { /* ignore */ }

  localStorage.removeItem('access_token');
  // Redirect back to App1 login
  window.location.href = APP1_URL;
}

// ── Login from App2 (redirect to App1 login, come back after) ─────────────────
function loginFromApp2() {
  // Pass a redirect hint so App1 can send back to App2 after login (future enhancement)
  window.location.href = `${APP1_URL}?redirect=app2`;
}

// ── Retry SSO ─────────────────────────────────────────────────────────────────
async function retrySSO() {
  document.getElementById('login-fallback').classList.add('hidden');
  document.getElementById('sso-status-box').classList.remove('hidden');
  [1,2,3,4].forEach(i => {
    const el = document.getElementById(`step-${i}`);
    if (el) el.className = 'sso-step' + (i === 1 ? ' active' : '');
  });
  await runSSOFlow();
}

// ── Show fallback ─────────────────────────────────────────────────────────────
function showFallback(reason) {
  const reasonMap = {
    no_session:    'No active session found.',
    token_invalid: 'Your session token is invalid.',
    session_expired: 'Your session has expired.',
    network_error: 'Could not reach the auth server. Is it running?',
  };
  document.getElementById('sso-status-box').classList.add('hidden');
  const reasonEl = document.getElementById('fallback-reason');
  if (reasonEl) reasonEl.textContent = reasonMap[reason] || reason;
  document.getElementById('login-fallback').classList.remove('hidden');
  console.log('[App2] SSO failed. Reason:', reason);
}
