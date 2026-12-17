# PrivacyLens

A web app that finds personal data, limits who can see it, fixes leaks and answers customer
privacy requests. Every access is recorded.
It uses Indian data types (Aadhaar, PAN, phone) and ideas from the Digital Personal Data
Protection (DPDP) Act 2023 and ISO/IEC 27001:2022.

All data is synthetic. This is a learning project, not a compliance product.

## What it does

| Feature | How it works |
|---|---|
| Data discovery | Regex plus Verhoeff (Aadhaar) and Luhn (card) checksums, on the database or an uploaded CSV |
| Risk scoring | Impact x likelihood, with a suggested fix and an ISO 27001 control |
| One-click fixes | Redacts personal data in notes, or deletes an old export, and the risk score drops |
| Customer requests | Support logs a request to see or erase data; only the privacy officer completes it; 30-day target |
| Overview | Risk by location, consent by purpose, overdue requests, audit log health |
| Role-based masking | Support, analyst and privacy officer each see different fields; unknown fields are hidden |
| Purpose and consent | Support and analyst views leave out customers who have not consented to that purpose |
| Erasure | Clears the main record and deletes copies in notes and exports, in one transaction |
| Encryption | Aadhaar and PAN are encrypted in the main table |
| Audit log | Each entry's SHA-256 hash covers the previous one, so an edited entry is detected |
| Login | scrypt password hashes, server-side sessions, lockout after 5 failures |

## Run it

Use a short folder path on Windows. Very deep folders can break the install.

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\python -m app.seed
.venv\Scripts\python -m uvicorn app.main:app --port 8017
```

Open http://localhost:8017 and choose a role. Password logins are in `app/demo.py`.
Without `DATABASE_URL` the app uses a local SQLite file.

Run the tests with `.venv\Scripts\python -m pytest`. Set `TEST_DATABASE_URL` to an empty,
disposable Postgres database to run them there instead. The tests drop its tables.

## Deploy on Vercel

Vercel has no permanent disk, so the app needs Postgres there.

1. Push this folder to a GitHub repository.
2. On Vercel, choose **Add New > Project** and import the repository. Keep the default settings.
3. In the project, open **Storage** and create a Neon Postgres database. This sets `DATABASE_URL`.
4. Create an encryption key on your computer:

   ```powershell
   .venv\Scripts\python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
   ```

5. In **Settings > Environment Variables**, add it as `PRIVACYLENS_KEY`. Never commit it.
6. Redeploy. The first visit creates the tables and the demo data.

| Variable | Meaning |
|---|---|
| `DATABASE_URL` | Postgres connection string |
| `PRIVACYLENS_KEY` | Encrypts Aadhaar and PAN. If you change it, use "Reset demo data" afterwards |
| `PRIVACYLENS_DEMO` | `1` (default) allows logins without a password and resets data daily. Set `0` to turn off |

**Keep demo mode for synthetic data only.** Anyone with the link can enter as any role.

## Code map

- `app/detectors.py`: patterns and checksums
- `app/masking.py`: the role policy
- `app/requests_desk.py`: customer requests and erasure
- `app/db.py`: SQLite and Postgres access
- `app/demo.py`: demo data
- `app/risk.py`: scanning and scoring
- `app/audit.py`: the hash chain
- `app/security.py`: passwords, sessions, encryption
- `app/main.py`: the API
- `tests/test_privacy.py`: 44 tests

## Related rules

| Feature | DPDP Act 2023 | ISO/IEC 27001:2022 Annex A |
|---|---|---|
| Consent and withdrawal | Section 6 | A.5.34 Privacy and protection of PII |
| Summary of data held | Section 11 | A.5.34 Privacy and protection of PII |
| Erasure | Section 12 | A.8.10 Information deletion |
| Encryption, access control | Section 8 (security safeguards) | A.8.24, A.5.15 |
| Masking | Section 8 (security safeguards) | A.8.11 Data masking |
| Audit log | Section 8 (security safeguards) | A.8.15 Logging |

## Known limits

- The database in this demo still holds phone and email in plain text. The scan reports this.
- The hash chain catches edited entries. Someone with full database access could rebuild the
  whole chain or cut off its end. Storing the latest hash elsewhere would fix this.
- The encryption key is a local file by default. Production needs a key management service.
- Erasure covers live tables only. Backups and Postgres restore history can still hold old data.
- Staff must verify a customer's identity outside the app before completing a request.
- Detection misses names, addresses and unusual formats.
- Lockout can be abused to block a real user. Production also needs per-IP limits and MFA.
- The cookie's `secure` flag is set on Vercel only. Set it on any other HTTPS host.
