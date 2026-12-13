# TrustVault

A Flask starter project for secure document sharing. It includes registration/login, private uploads, per-user view/download permissions, immediate server-side revocation, an audit page, and a SHA-256 hash-chained audit log.

## Requirements

- Python 3.10 or newer
- VS Code (recommended) and its Python extension

## Run in VS Code (Windows)

1. Extract `TrustVault.zip`.
2. Open the extracted `TrustVault` folder in VS Code.
3. Open **Terminal → New Terminal**.
4. Create and activate a virtual environment:

   ```powershell
   py -m venv .venv
   .venv\Scripts\Activate.ps1
   ```

   If PowerShell blocks activation, run:

   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   .venv\Scripts\Activate.ps1
   ```

5. Install dependencies:

   ```powershell
   python -m pip install -r requirements.txt
   ```

6. Start the app:

   ```powershell
   python app.py
   ```

7. Open `http://127.0.0.1:5000` in your browser and create two accounts to test sharing.

The SQLite database is created automatically as `trustvault.db`. Uploaded files are stored in the private `storage/` directory under random server-generated names.

## Test the permissions

1. Register account A and account B in separate browser profiles (or use a private/incognito window for B).
2. Log in as A, upload a test file, and verify it appears under **Owned by me**.
3. As A, choose **Manage access**, select B, and grant **View only**.
4. Log in as B. B should be able to open the file, but a direct request to `/document/ID/download` must return HTTP 403.
5. As A, revoke B. Refresh B's old document URL; it must return HTTP 403.
6. Grant **View and download** and verify B can download.
7. Try changing the document ID to a different user's private document; the server should return 403 (or 404 if the ID does not exist).

## Audit integrity

Every successful login, upload, share, revoke, view, and download adds an audit record. Each record contains the previous record's hash and its own SHA-256 hash. Verify the chain:

```powershell
flask --app app verify-audit
```

The application does not expose edit/delete routes for audit records.

## Important security notes before production

This is a runnable educational starter, not a production security certification.

- Set a strong, unique `TRUSTVAULT_SECRET` environment variable. Never deploy with the development fallback.
- Deploy behind HTTPS and set `COOKIE_SECURE=1`.
- Use PostgreSQL (or another production database) for concurrent users. SQLite is for local development.
- Store uploaded files in private object storage or a separately permissioned volume; add malware scanning, content-type validation, quotas, backups, and retention policies.
- For a stronger tamper-evident audit guarantee, use database permissions/triggers to deny UPDATE/DELETE, serialize writes safely, and periodically anchor signed chain hashes to an external immutable/WORM store. A hash chain alone detects many edits but is not proof against an administrator who can rewrite the entire database and recompute hashes.
- A browser that has already received or cached a file cannot be made to “unsee” it. Revocation blocks every subsequent server request immediately; it cannot retract a copy already downloaded or data already displayed.
- Add rate limiting, password reset, email verification, MFA, security monitoring, and automated tests before real confidential documents are used.
- The app currently limits uploads to 25 MB. Adjust `MAX_CONTENT_LENGTH` if needed.

## Main screens

- Login
- Create account
- My documents (owned and shared)
- Upload document
- Manage access (grant/revoke)
- Audit trail
- Admin user list (admin role only)

## Admin account for local demo

For safety, public registration always creates ordinary users. To make a local admin, open a Python shell in the activated environment:

```powershell
python
```

```python
from app import app, db, User
with app.app_context():
    user = User.query.filter_by(email="admin@example.com").first()
    user.role = "admin"
    db.session.commit()
```

Only run this against your own local demo database. Replace the email with an account you registered first.


## Run in VS Code (Windows PowerShell)

Open the `TrustVault` folder in VS Code, then run:

```powershell
py -m venv .venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.venv\\Scripts\\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000` in your browser. Keep the terminal running while using the app.

The refreshed interface uses a responsive dark glass theme, gradient accents, subtle 3D card treatments, and Google Fonts. The existing Flask routes, forms, permission checks, and database logic are retained.
