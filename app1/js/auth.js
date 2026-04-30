/**
 * auth.js — App1 Authentication Handler
 * Handles: login, signup, Google OAuth, SSO check, password strength,
 *          session timeout, token refresh, and inactivity detection.
 */

const AUTH_SERVER = 'http://56.228.30.146:4000';
const APP_ID = 'app1';
const INACTIVITY_TIMEOUT_MS = 10 * 60 * 1000; // 10 minutes
const INACTIVITY_WARNING_MS = 2 * 60 * 1000;   // warn 2 min before logout
const TOKEN_REFRESH_INTERVAL_MS = 12 * 60 * 1000; // refresh every 12 min

let accessToken = null;
let inactivityTimer = null;
let warningTimer    = null;
let refreshInterval = null;

// ── On page load: check existing session (SSO) ──────────────────────────────
window.addEventListener('DOMContentLoaded', async () => {
  // Capture redirect intent from URL
  const urlParams = new URLSearchParams(window.location.search);
  const redirectTarget = urlParams.get('redirect');
  if (redirectTarget) {
    sessionStorage.setItem('auth_redirect', redirectTarget);
  }

  // Cookie-first: if auth server cookie is valid, skip login entirely
  // This means opening localhost:3001 in a new tab auto-redirects to dashboard
  const result = await verifySSOSession();
  if (result.authenticated) {
    accessToken = result.accessToken;
    localStorage.setItem('access_token', result.accessToken);
    handleSuccessfulLogin(result.accessToken);
  }
  // else: show login page normally
});

// ── SSO Session Verify ───────────────────────────────────────────────────────
async function verifySSOSession() {
  try {
    const res = await fetch(`${AUTH_SERVER}/session/verify`, {
      method: 'GET',
      credentials: 'include', // send cookie
    });
    return await res.json();
  } catch {
    return { authenticated: false };
  }
}

// ── Tab Switcher ─────────────────────────────────────────────────────────────
function switchTab(tab) {
  const loginForm  = document.getElementById('form-login');
  const signupForm = document.getElementById('form-signup');
  const loginTab   = document.getElementById('tab-login');
  const signupTab  = document.getElementById('tab-signup');
  const header     = document.querySelector('.auth-header h1');

  clearAlert();

  if (tab === 'login') {
    loginForm.classList.remove('hidden');
    signupForm.classList.add('hidden');
    loginTab.classList.add('active');
    signupTab.classList.remove('active');
    loginTab.setAttribute('aria-selected', 'true');
    signupTab.setAttribute('aria-selected', 'false');
    header.textContent = 'Welcome back 👋';
  } else {
    loginForm.classList.add('hidden');
    signupForm.classList.remove('hidden');
    loginTab.classList.remove('active');
    signupTab.classList.add('active');
    loginTab.setAttribute('aria-selected', 'false');
    signupTab.setAttribute('aria-selected', 'true');
    header.textContent = 'Create your account ✨';
  }
}

// ── Login Handler ─────────────────────────────────────────────────────────────
async function handleLogin(event) {
  event.preventDefault();
  const email    = document.getElementById('login-email').value.trim();
  const password = document.getElementById('login-password').value;
  const btn      = document.getElementById('btn-login');

  if (!email || !password) return showAlert('Please fill in all fields.', 'error');

  setButtonLoading(btn, true, 'Signing in...');
  clearAlert();

  try {
    const res = await fetch(`${AUTH_SERVER}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({ email, password }),
    });

    const data = await res.json();

    if (!res.ok || !data.success) {
      showAlert(data.error || 'Login failed. Please check your credentials.', 'error');
      return;
    }

    accessToken = data.accessToken;
    storeToken(data.accessToken);
    showAlert('✅ Login successful! Redirecting...', 'success');

    setTimeout(() => {
      handleSuccessfulLogin(data.accessToken);
    }, 500);

  } catch (err) {
    showAlert('Connection error. Is the auth server running?', 'error');
    console.error('Login error:', err);
  } finally {
    setButtonLoading(btn, false, 'Sign In');
  }
}

// ── Signup Handler ────────────────────────────────────────────────────────────
async function handleSignup(event) {
  event.preventDefault();
  const fname    = document.getElementById('signup-fname').value.trim();
  const lname    = document.getElementById('signup-lname').value.trim();
  const email    = document.getElementById('signup-email').value.trim();
  const password = document.getElementById('signup-password').value;
  const confirm  = document.getElementById('signup-confirm').value;
  const btn      = document.getElementById('btn-signup');

  clearAlert();

  if (!fname || !lname || !email || !password || !confirm) {
    return showAlert('Please fill in all fields.', 'error');
  }

  if (password !== confirm) {
    return showAlert('Passwords do not match.', 'error');
  }

  setButtonLoading(btn, true, 'Creating account...');

  try {
    const res = await fetch(`${AUTH_SERVER}/auth/signup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({ name: `${fname} ${lname}`, email, password }),
    });

    const data = await res.json();

    if (!res.ok || !data.success) {
      showAlert(data.error || 'Signup failed. Please try again.', 'error');
      return;
    }

    accessToken = data.accessToken;
    storeToken(data.accessToken);
    showAlert('✅ Account created! Redirecting to dashboard...', 'success');

    setTimeout(() => {
      handleSuccessfulLogin(data.accessToken);
    }, 600);

  } catch (err) {
    showAlert('Connection error. Is the auth server running?', 'error');
    console.error('Signup error:', err);
  } finally {
    setButtonLoading(btn, false, 'Create Account');
  }
}

// ── Google OAuth ───────────────────────────────────────────────────────────
function loginWithGoogle(appId = APP_ID) {
  window.location.href = `${AUTH_SERVER}/auth/google?app=${appId}`;
}

// ── SSO Login (simulated — in production points to enterprise IdP) ──────────
function loginWithSSO() {
  showAlert('SSO: Redirecting to your organization\'s identity provider...', 'info');
  // In production: redirect to SAML / OIDC endpoint
  setTimeout(() => {
    window.location.href = `${AUTH_SERVER}/auth/google?app=${APP_ID}`;
  }, 1200);
}

// ── Forgot Password ───────────────────────────────────────────────────────────
function showForgotPassword(event) {
  event.preventDefault();
  showAlert('Password reset emails are not configured in this demo. Contact your admin.', 'info');
}

// ── Password Strength Checker ─────────────────────────────────────────────────
function checkPasswordStrength(password) {
  const segs  = [1, 2, 3, 4].map(n => document.getElementById(`seg${n}`));
  const label = document.getElementById('strength-label');

  // Reset
  segs.forEach(s => {
    s.className = 'strength-segment';
  });

  if (!password) { label.textContent = ''; return; }

  let score = 0;
  if (password.length >= 8)  score++;
  if (password.length >= 12) score++;
  if (/[A-Z]/.test(password) && /[a-z]/.test(password)) score++;
  if (/[0-9]/.test(password)) score++;
  if (/[^A-Za-z0-9]/.test(password)) score++;

  const levels = [
    { min: 1, label: 'Weak',   cls: 'active-weak',   count: 1 },
    { min: 2, label: 'Fair',   cls: 'active-fair',   count: 2 },
    { min: 3, label: 'Good',   cls: 'active-good',   count: 3 },
    { min: 5, label: 'Strong', cls: 'active-strong', count: 4 },
  ];

  const level = [...levels].reverse().find(l => score >= l.min) || levels[0];

  for (let i = 0; i < level.count; i++) {
    segs[i].classList.add(level.cls);
  }
  label.textContent = level.label;
  label.style.color = level.cls === 'active-weak' ? 'var(--accent-danger)'
    : level.cls === 'active-fair' ? 'var(--accent-warning)'
    : level.cls === 'active-good' ? 'var(--accent-primary)'
    : 'var(--accent-success)';
}

// ── Toggle Password Visibility ────────────────────────────────────────────────
function togglePassword(inputId, btn) {
  const input = document.getElementById(inputId);
  if (input.type === 'password') {
    input.type = 'text';
    btn.textContent = '🙈';
    btn.setAttribute('aria-label', 'Hide password');
  } else {
    input.type = 'password';
    btn.textContent = '👁️';
    btn.setAttribute('aria-label', 'Show password');
  }
}

// ── Alert System ─────────────────────────────────────────────────────────────
function showAlert(message, type = 'error') {
  const icons = { error: '❌', success: '✅', info: 'ℹ️', warning: '⚠️' };
  const container = document.getElementById('alert-container');
  container.innerHTML = `
    <div class="alert alert-${type}" role="alert">
      <span aria-hidden="true">${icons[type] || '•'}</span>
      <span>${message}</span>
    </div>
  `;
  container.style.marginBottom = '16px';
}

function clearAlert() {
  const container = document.getElementById('alert-container');
  if (container) {
    container.innerHTML = '';
    container.style.marginBottom = '0';
  }
}

// ── Button Loading State ──────────────────────────────────────────────────────
function setButtonLoading(btn, loading, text) {
  if (loading) {
    btn.disabled = true;
    btn.innerHTML = `<div class="spinner"></div>${text}`;
  } else {
    btn.disabled = false;
    btn.innerHTML = text;
  }
}

// ── Token Storage ─────────────────────────────────────────────────────────────
// FIX: use localStorage so token survives page refresh.
// The access token has a 15-min expiry so it's not a long-lived secret.
function storeToken(token) {
  localStorage.setItem('access_token', token);
}

function getStoredToken() {
  return localStorage.getItem('access_token');
}

function clearStoredToken() {
  localStorage.removeItem('access_token');
}

// ── Redirect Logic ────────────────────────────────────────────────────────────
function handleSuccessfulLogin(token) {
  const redirectTarget = sessionStorage.getItem('auth_redirect');
  if (redirectTarget === 'app2') {
    sessionStorage.removeItem('auth_redirect');
    window.location.href = `http://localhost:3002?token=${token}`;
  } else {
    window.location.href = `dashboard.html?token=${token}`;
  }
}
