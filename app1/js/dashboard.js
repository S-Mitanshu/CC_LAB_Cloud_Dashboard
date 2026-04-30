/**
 * dashboard.js — App1 Protected Dashboard
 *
 * Session strategy (cross-app safe):
 *  1. On every load, call /session/verify first (uses HTTP-only cookie).
 *     The cookie is shared with the auth server and works from ANY app/tab.
 *  2. If verify succeeds, store the fresh access token in localStorage as
 *     a fast-path cache for /session/me calls (avoids a round-trip).
 *  3. If verify fails (no cookie / expired) → redirect to login.
 *  4. localStorage is NEVER used as the primary auth check — only the cookie is.
 *
 * This ensures App1 and App2 always share the same session state via the
 * auth server cookie, regardless of which app the user opened first.
 */

const AUTH_SERVER   = 'http://56.228.30.146:4000';
const INACTIVITY_MS = 10 * 60 * 1000;  // 10 min
const WARNING_MS    =  2 * 60 * 1000;  // warn 2 min before logout
const REFRESH_MS    = 12 * 60 * 1000;  // proactive token refresh interval

let accessToken     = null;
let currentUser     = null;
let inactivityTimer = null;
let warningTimer    = null;
let countdownTimer  = null;
let displayInterval = null;
let refreshInterval = null;
let remainingSeconds = 120;
let lastResetTime   = null;

// ─────────────────────────────────────────────────────────────────────────────
// Boot — cookie-first session check on every load/refresh
// ─────────────────────────────────────────────────────────────────────────────
window.addEventListener('DOMContentLoaded', async () => {
  // Step 1: capture token from URL (Google OAuth / first login redirect)
  const urlParams = new URLSearchParams(window.location.search);
  const urlToken  = urlParams.get('token');
  if (urlToken) {
    accessToken = urlToken;
    localStorage.setItem('access_token', urlToken);
    window.history.replaceState({}, '', 'dashboard.html');
  }

  // Step 2: ALWAYS verify the cookie with the auth server (cross-app source of truth)
  // Even if we have a localStorage token, verify it server-side via the cookie.
  const sso = await verifySSOSession();

  if (sso.authenticated) {
    // Cookie is valid — use the fresh access token from the server
    accessToken = sso.accessToken;
    localStorage.setItem('access_token', sso.accessToken);
  } else if (accessToken) {
    // Had a URL token but no cookie yet (rare) — try /session/me directly
    const ok = await tryAccessToken(accessToken);
    if (!ok) { redirectToLogin(); return; }
  } else {
    // No cookie, no URL token → must log in
    redirectToLogin();
    return;
  }

  await loadUserProfile();
  startInactivityWatcher();
  startTokenRefresh();
  loadSessions();
});

// ─────────────────────────────────────────────────────────────────────────────
// Cookie-based SSO verify (the cross-app source of truth)
// ─────────────────────────────────────────────────────────────────────────────
async function verifySSOSession() {
  try {
    const res = await fetch(`${AUTH_SERVER}/session/verify`, {
      method: 'GET',
      credentials: 'include',  // always send the HTTP-only cookie
    });
    return await res.json();
  } catch {
    return { authenticated: false, reason: 'network_error' };
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// Quick check — validate a token directly via /session/me
// ─────────────────────────────────────────────────────────────────────────────
async function tryAccessToken(token) {
  try {
    const res = await fetch(`${AUTH_SERVER}/session/me`, {
      headers: { Authorization: `Bearer ${token}` },
      credentials: 'include',
    });
    return res.ok;
  } catch { return false; }
}

// ─────────────────────────────────────────────────────────────────────────────
// Load & render user profile
// ─────────────────────────────────────────────────────────────────────────────
async function loadUserProfile() {
  try {
    const res = await fetch(`${AUTH_SERVER}/session/me`, {
      headers: { Authorization: `Bearer ${accessToken}` },
      credentials: 'include',
    });

    if (!res.ok) {
      // Fallback: decode JWT locally for display (token might be valid but server offline)
      try {
        const payload = JSON.parse(atob(accessToken.split('.')[1]));
        currentUser = { id: payload.sub, email: payload.email, name: payload.name, role: payload.role, avatar: payload.avatar };
        renderUser(currentUser);
      } catch { redirectToLogin(); }
      return;
    }

    const data = await res.json();
    if (!data.success) { redirectToLogin(); return; }
    currentUser = data.user;
    renderUser(data.user);
  } catch {
    try {
      const payload = JSON.parse(atob(accessToken.split('.')[1]));
      currentUser = { id: payload.sub, email: payload.email, name: payload.name, role: payload.role, avatar: payload.avatar };
      renderUser(currentUser);
    } catch { redirectToLogin(); }
  }
}

function renderUser(user) {
  const initials  = (user.name || user.email || '?').split(' ').map(w => w[0]).join('').toUpperCase().slice(0, 2);
  const avatarHTML = user.avatar ? `<img src="${user.avatar}" alt="${user.name}" />` : initials;

  document.getElementById('sidebar-name').textContent  = user.name  || 'User';
  document.getElementById('sidebar-email').textContent = user.email || '';
  document.getElementById('sidebar-avatar').innerHTML  = avatarHTML;
  document.getElementById('welcome-name').textContent  = (user.name || 'User').split(' ')[0];
  document.getElementById('stat-sessions').textContent = user.activeSessions || '1';

  document.getElementById('profile-avatar').innerHTML  = avatarHTML;
  document.getElementById('profile-name').textContent  = user.name  || '';
  document.getElementById('profile-email').textContent = user.email || '';
  document.getElementById('profile-id').textContent    = user.id    || '';
  document.getElementById('profile-role').textContent  = user.role  || 'user';
  document.getElementById('profile-since').textContent = user.created_at
    ? new Date(user.created_at).toLocaleDateString('en-US', { year:'numeric', month:'long', day:'numeric' })
    : 'Unknown';
}

// ─────────────────────────────────────────────────────────────────────────────
// Sessions
// ─────────────────────────────────────────────────────────────────────────────
async function loadSessions() {
  try {
    const res  = await fetch(`${AUTH_SERVER}/session/list`, {
      headers: { Authorization: `Bearer ${accessToken}` },
      credentials: 'include',
    });
    const data = await res.json();
    if (!data.success) return;

    const list = document.getElementById('sessions-list');
    if (!data.sessions.length) {
      list.innerHTML = '<p style="color:var(--text-muted);font-size:0.875rem;">No active sessions found.</p>';
      return;
    }

    list.innerHTML = data.sessions.map((s, i) => `
      <div class="session-row">
        <span class="session-row-icon">${s.user_agent?.includes('Mobile') ? '📱' : '💻'}</span>
        <div class="session-row-info">
          <strong>${s.app_id === 'app2' ? 'App 2' : 'App 1'} — ${s.ip_address || 'Unknown IP'}</strong>
          <span>Last active: ${timeAgo(s.last_active)} · Created: ${new Date(s.created_at).toLocaleDateString()}</span>
        </div>
        ${i === 0
          ? '<span class="current-badge">Current</span>'
          : `<button class="btn btn-danger" onclick="revokeSession('${s.id}')">Revoke</button>`}
      </div>
    `).join('');

    document.getElementById('stat-sessions').textContent = data.sessions.length;
  } catch { /* silently fail */ }
}

async function revokeSession(sessionId) {
  try {
    await fetch(`${AUTH_SERVER}/session/${sessionId}`, {
      method: 'DELETE', headers: { Authorization: `Bearer ${accessToken}` }, credentials: 'include',
    });
    loadSessions();
  } catch { /* ignore */ }
}

async function revokeAllSessions() {
  if (!confirm('Revoke all other sessions? You will remain logged in on this device.')) return;
  try {
    await fetch(`${AUTH_SERVER}/auth/logout-all`, {
      method: 'POST', headers: { Authorization: `Bearer ${accessToken}` }, credentials: 'include',
    });
    loadSessions();
  } catch { /* ignore */ }
}

// ─────────────────────────────────────────────────────────────────────────────
// Section navigation
// ─────────────────────────────────────────────────────────────────────────────
const sections = ['overview', 'sessions', 'security', 'profile'];
const titles   = { overview: 'Overview', sessions: 'Active Sessions', security: 'Security', profile: 'Profile' };

function showSection(name) {
  sections.forEach(s => {
    document.getElementById(`section-${s}`).classList.toggle('hidden', s !== name);
    const nav = document.getElementById(`nav-${s}`);
    if (nav) nav.classList.toggle('active', s === name);
  });
  document.getElementById('topbar-title').textContent = titles[name] || name;
  if (name === 'sessions') loadSessions();
}

// ─────────────────────────────────────────────────────────────────────────────
// Inactivity timeout with live countdown ticker
// ─────────────────────────────────────────────────────────────────────────────
function startInactivityWatcher() {
  const events = ['mousemove','keydown','click','scroll','touchstart'];
  events.forEach(e => document.addEventListener(e, resetInactivityTimer, { passive: true }));

  // Live ticker — updates topbar every second from lastResetTime
  clearInterval(displayInterval);
  displayInterval = setInterval(() => {
    if (!lastResetTime) return;
    const remaining = Math.max(0, INACTIVITY_MS - (Date.now() - lastResetTime));
    updateTimerDisplay(remaining);
  }, 1000);

  resetInactivityTimer();
}

function resetInactivityTimer() {
  lastResetTime = Date.now();
  clearTimeout(inactivityTimer);
  clearTimeout(warningTimer);
  hideTimeoutModal();

  if (accessToken) {
    fetch(`${AUTH_SERVER}/session/heartbeat`, {
      method: 'POST', headers: { Authorization: `Bearer ${accessToken}` }, credentials: 'include',
    }).catch(() => {});
  }

  warningTimer    = setTimeout(showTimeoutWarning, INACTIVITY_MS - WARNING_MS);
  inactivityTimer = setTimeout(logoutNow, INACTIVITY_MS);
  updateTimerDisplay(INACTIVITY_MS);
}

function updateTimerDisplay(remainingMs) {
  const timer = document.getElementById('session-timer');
  const text  = document.getElementById('timer-text');
  if (!text || !timer) return;
  const mins = Math.floor(remainingMs / 60000);
  const secs = Math.floor((remainingMs % 60000) / 1000);
  text.textContent = `${mins}m ${secs.toString().padStart(2,'0')}s remaining`;
  timer.classList.toggle('warning', remainingMs < WARNING_MS);
}

function showTimeoutWarning() {
  document.getElementById('timeout-modal').classList.remove('hidden');
  remainingSeconds = Math.floor(WARNING_MS / 1000);
  document.getElementById('countdown-display').textContent = remainingSeconds;
  clearInterval(countdownTimer);
  countdownTimer = setInterval(() => {
    remainingSeconds--;
    document.getElementById('countdown-display').textContent = remainingSeconds;
    if (remainingSeconds <= 0) { clearInterval(countdownTimer); logoutNow(); }
  }, 1000);
}

function hideTimeoutModal() {
  document.getElementById('timeout-modal').classList.add('hidden');
  clearInterval(countdownTimer);
}

function extendSession() { hideTimeoutModal(); resetInactivityTimer(); }

// ─────────────────────────────────────────────────────────────────────────────
// Proactive token refresh (every 12 min — rotates the refresh token properly)
// ─────────────────────────────────────────────────────────────────────────────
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
        redirectToLogin();
      }
    } catch { /* keep trying on transient network error */ }
  }, REFRESH_MS);
}

// ─────────────────────────────────────────────────────────────────────────────
// Logout
// ─────────────────────────────────────────────────────────────────────────────
async function logoutNow() {
  clearInterval(displayInterval);
  clearInterval(refreshInterval);
  clearTimeout(inactivityTimer);
  clearTimeout(warningTimer);
  clearInterval(countdownTimer);

  try { await fetch(`${AUTH_SERVER}/auth/logout`, { method: 'POST', credentials: 'include' }); }
  catch { /* ignore */ }

  localStorage.removeItem('access_token');
  window.location.href = 'index.html';
}

function redirectToLogin() {
  localStorage.removeItem('access_token');
  window.location.href = 'index.html';
}

function timeAgo(dateStr) {
  const diff = Date.now() - new Date(dateStr).getTime();
  const mins = Math.floor(diff / 60000);
  if (mins < 1)  return 'just now';
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24)  return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}
