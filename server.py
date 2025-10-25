"""
Minimal Flask server to serve the login page and authenticate against SQLite.
This file expects a `hids.db` SQLite database with a `users` table created by init_db.py.
"""
from flask import Flask, request, jsonify, send_from_directory, abort, make_response
import sqlite3
import os
import secrets
import time
from passlib.hash import pbkdf2_sha256

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, 'hids.db')

app = Flask(__name__, static_folder='')

# Secret key should come from environment in real deployments; python-dotenv can load a .env in dev
app.secret_key = os.environ.get('HIDS_SECRET_KEY') or secrets.token_urlsafe(32)

# Cookie settings - enforce where appropriate
# Allow toggling secure cookie behavior via env var for local testing.
# Set SESSION_COOKIE_SECURE=1 in env for production (recommended). For local HTTP testing set to 0.
secure_cookie_flag = os.environ.get('SESSION_COOKIE_SECURE', '1') == '1'
app.config.update(
    SESSION_COOKIE_SECURE=secure_cookie_flag,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax'
)

# Simple in-memory failed-attempts tracking (demo only). For production use a persistent store.
failed_attempts = {}
LOCKOUT_THRESHOLD = 5  # attempts
LOCKOUT_WINDOW = 300   # seconds (5 minutes)

# Serve index.html
@app.route('/')
def index():
    # Generate a CSRF token and set as cookie (double-submit). Cookie must be readable by JS (so not HttpOnly).
    csrf_token = secrets.token_urlsafe(24)
    resp = make_response(send_from_directory(BASE_DIR, 'index.html'))
    # Secure flag set according to env; when testing locally without TLS set SESSION_COOKIE_SECURE=0
    resp.set_cookie('csrf_token', csrf_token, secure=secure_cookie_flag, httponly=False, samesite='Lax')
    return resp

# Optional home route after login (placeholder)
@app.route('/home')
def home():
    return '<h2>HIDS Dashboard (placeholder)</h2><p>Implement dashboard separately.</p>'

@app.route('/login', methods=['POST'])
def login():
    data = request.get_json(silent=True)
    if not data:
        return jsonify(success=False, message='Invalid request'), 400
    username = data.get('username','').strip()
    password = data.get('password','')
    # CSRF protection (double-submit): token must be present both in cookie and header
    header_csrf = request.headers.get('X-CSRF-Token', '')
    cookie_csrf = request.cookies.get('csrf_token', '')
    if not header_csrf or not cookie_csrf or header_csrf != cookie_csrf:
        return jsonify(success=False, message='CSRF token missing or invalid'), 400
    if not username or not password:
        return jsonify(success=False, message='Username and password required'), 400

    # Simple rate-limiting / lockout per remote address (demo). Use IP or username depending on policy.
    remote = request.remote_addr or 'unknown'
    key = f"login:{remote}"
    now = time.time()
    entry = failed_attempts.get(key, (0, 0))
    count, first_ts = entry
    # Slide window
    if first_ts and now - first_ts > LOCKOUT_WINDOW:
        count, first_ts = 0, now
    if count >= LOCKOUT_THRESHOLD:
        return jsonify(success=False, message='Too many attempts, try later'), 429

    try:
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        cur.execute('SELECT password_hash FROM users WHERE username = ?', (username,))
        row = cur.fetchone()
        conn.close()
        if not row:
            # increment failure counter
            failed_attempts[key] = (count + 1, first_ts or now)
            return jsonify(success=False, message='Invalid credentials'), 401
        stored_hash = row[0]
        # Verify entered password using PBKDF2-SHA256
        ok = pbkdf2_sha256.verify(password, stored_hash)
        if ok:
            # Reset failure counter on success
            failed_attempts.pop(key, None)
            return jsonify(success=True, message='Authenticated')
        else:
            failed_attempts[key] = (count + 1, first_ts or now)
            return jsonify(success=False, message='Invalid credentials'), 401
    except Exception:
        return jsonify(success=False, message='Server error'), 500

if __name__ == '__main__':
    # Development server; set debug=False for production. When deploying, run behind a TLS-terminating proxy.
    app.run(debug=True)


@app.after_request
def set_security_headers(response):
    # Content Security Policy - restrict sources. Adjust as needed for your app.
    csp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline';"
    response.headers['Content-Security-Policy'] = csp
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'no-referrer'
    # HSTS only if running over HTTPS in production
    if os.environ.get('ENFORCE_HTTPS') == '1':
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    return response
