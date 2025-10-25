HIDS — Minimal Login Page (HTML/CSS/JS) with SQLite backend

Overview

This small example provides a login page for a Host Intrusion Detection System (HIDS). It includes:

- `index.html` — simple login UI
- `css/styles.css` — styling
- `js/app.js` — client-side JS that POSTs credentials to `/login`
- `init_db.py` — initializes `hids.db` and creates a default `admin` user
- `server.py` — minimal Flask app that authenticates against `hids.db`

Quick start (Windows PowerShell)

1. (Optional) Create and activate a virtual environment:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

2. Install requirements:

```powershell
pip install -r requirements.txt
```

3. Initialize the database:

```powershell
python init_db.py
```

4. Run the server:

```powershell
python server.py
```

5. Open the browser to http://127.0.0.1:5000

Default test credentials

- username: admin
- password: password123

Notes & next steps

- This is a minimal example for demo purposes only. Do NOT use the default password in production.
- Security improvements added in this update:
	- Passwords are stored using bcrypt (passlib).
	- CSRF double-submit token is issued on page load and validated on login requests.
	- Basic rate-limiting / account lockout per-IP is implemented (in-memory demo).
	- HTTP security headers (CSP, X-Frame-Options, etc.) are sent with responses.
	- Session cookie config updated for Secure, HttpOnly, and SameSite.

Recommendations to follow DevSecOps best-practices:

- Use a proper secrets manager or environment variables for `HIDS_SECRET_KEY` rather than committing secrets.
- Deploy behind a TLS-terminating reverse proxy (nginx, Caddy, AWS ALB) and set `ENFORCE_HTTPS=1` in environment to enable HSTS.
- Replace in-memory rate-limiting/lockout with a central store (Redis) for horizontal scaling.
- Add monitoring/audit logging and integrate into your CI/CD pipeline to scan container images and run SCA/DAST.
- Add tests for authentication flows and run them as part of CI.

Limitations / Notes

- The in-memory lockout storage will reset when the server restarts; production must use persistent stores.
- The development server sets cookies with Secure=True by default in code; when testing locally without TLS you may need to set `SESSION_COOKIE_SECURE=False` in `server.py` or run the app behind TLS.
- Add HTTPS, rate limiting, account lockouts, CSRF protection and real session management before using in production.
- Replace PBKDF2 parameters and salt storage with a vetted library if you expand this project.
