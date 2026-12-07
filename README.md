# Security Monitoring System
## developed for EVloader during my Cybersecurity internship

A full-stack web application for SSL/TLS certificate monitoring, web security analysis, and API penetration testing. Enter one or more domains and the system automatically discovers their subdomains, checks certificate validity, analyzes security headers, scans open ports, and produces a per-domain security score with a full breakdown. Operators can also run an automated unprotected-endpoint scan against any target API, based on the OWASP API Security Top 10 (API2:2023 Broken Authentication).

---

## Tech Stack

| Layer    | Technology |
|----------|------------|
| Frontend | React 19, Material UI (MUI v9), Vite 8 |
| Backend  | Python 3.10+, FastAPI, Uvicorn |

---

## Project Structure

```
evloader_monitor_web/
├── backend/
│   ├── main.py            # FastAPI server — all scanning logic
│   └── requirements.txt   # Python dependencies
└── frontend/
    ├── public/
    │   ├── favicon.svg
    │   └── icons.svg
    ├── src/
    │   ├── App.jsx        # Main React component — entire UI
    │   ├── App.css
    │   ├── index.css
    │   └── main.jsx
    ├── index.html
    ├── package.json
    └── vite.config.js
```

---

## Requirements

- Python 3.10 or higher
- Node.js 18 or higher
- npm

---

## Setup and Run

### 1. Backend

```bash
cd backend

# Create a virtual environment
python -m venv .venv

# Activate it
# Windows:
.venv\Scripts\activate
# macOS / Linux:
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Start the server (listens on http://localhost:8000)
uvicorn main:app --reload
```

### 2. Frontend

Open a second terminal:

```bash
cd frontend

# Install dependencies
npm install

# Start the dev server (listens on http://localhost:5173)
npm run dev
```

Open your browser at **http://localhost:5173**.

Both the backend and frontend must be running at the same time.

---

## How to Use

### Step 1 — Add domains

Type a domain (e.g. `example.com`) in the input field and press **Enter** or click **ADD**. Repeat for every domain you want to monitor. Each domain appears as a removable chip. A counter chip shows how many domains are queued. You can remove individual domains by clicking the X on their chip, or clear everything with **Clear all**.

### Step 2 — Choose scan mode

Toggle **QUICK SCAN** before scanning:

- **Off (default):** The system first discovers all live subdomains for each domain, then scans everything. More thorough but slower.
- **On:** Skips subdomain discovery and scans only the domains you entered directly. Much faster.

### Step 3 — Scan

Click **SCAN**. A loading animation with a pulsing spinner plays while the scan is running. Depending on the number of domains and subdomain count, this can take from a few seconds to a couple of minutes.

### Step 4 — Read the results

Results are organized into a summary section and two tabs.

---

## Results Explained

### Summary Cards

Three clickable cards appear at the top after a scan:

| Card | Color | Meaning |
|------|-------|---------|
| EXPIRED / ERROR | Red | Certificate has expired (0 or fewer days left), or SSL connection failed entirely |
| EXPIRING SOON | Orange | Certificate expires within 30 days |
| SECURE | Green | Certificate is valid with more than 30 days remaining |

Clicking any card opens a popup listing all domains in that category with their expiry date and exact days remaining.

### SSL Monitor Tab

A table showing for each scanned domain:

- **Domain** — the full domain or subdomain name
- **Expiry Date** — the certificate expiration date (YYYY-MM-DD)
- **TLS Version** — the TLS protocol version negotiated (TLSv1.3, TLSv1.2, etc.)
- **Certificate Issuer** — the Certificate Authority that issued the certificate

### Security Controller Tab

**System Health Bar** — a progress bar at the top showing the average security score across all scanned domains (0–100%). Color is red below 50%, orange below 85%, green at 85% and above.

Below it, a table shows each domain with its **Security Score** (0–100). Each row has two actions:

- **Click the row** to open the Deep Dive modal for that domain.
- **Click the red PEN TEST button** on the row to immediately launch the API pen test scanner against that subdomain. The scanner pre-fills the target URL so no manual input is needed.

---

## Deep Dive Modal

Clicking a row in the Security Controller tab opens a detailed per-domain popup. Every field is color-coded:

| Field | What it shows |
|-------|--------------|
| Expiry Date | Certificate expiration date |
| TLS Version | Green = TLSv1.3, Yellow = TLSv1.2, Red = anything older |
| HSTS | Whether the Strict-Transport-Security header is present. Green = Enabled, Red = Disabled |
| CSP | Whether a Content-Security-Policy header is present. Green = Enabled, Yellow = Disabled |
| X-Frame-Options | Clickjacking protection header. Green = present, Yellow = missing |
| X-Content-Type | X-Content-Type-Options header. Green = present, Yellow = missing |
| Chain Trust | Whether the full certificate chain is trusted. Green = Trusted, Red = Untrusted |
| Chain Depth | Number of certificates in the chain |
| DNSSEC | Whether DNSSEC is enabled on the domain or any parent zone. Green = Enabled, Yellow = Disabled |
| CAA Status | Whether Certification Authority Authorization DNS records are configured. Green = Configured, Yellow = Missing |
| CAA Records | The actual CAA record values if present |
| Open Ports | Ports found open during the scan (see list below) |
| Security Score | A visual bar showing the 0–100 score for this domain |

---

## API Penetration Test Scanner

Based on **OWASP API Security Top 10 — API2:2023 Broken Authentication**. The scanner probes a target base URL with a wordlist of common API paths, sending plain HTTP requests with no Authorization header. Any endpoint that responds HTTP 200 OK (instead of 401 Unauthorized or 403 Forbidden) is flagged as a critical vulnerability.

> **For authorized use only.** Only test systems you own or have explicit written permission to assess.

### How to launch

There are two ways to open the pen test dialog:

| Method | How |
|--------|-----|
| **From the header** | Click the red **PEN TEST** button next to the SCAN button. Type the target base URL and click **RUN TEST**. |
| **From a Security Controller row** | Click the red **PEN TEST** button at the end of any scanned subdomain row. The target URL is pre-filled automatically — the warning dialog appears and you click **START SCAN** to confirm. |

### Dialog flow

1. A warning banner reminds you to only scan authorized targets.
2. The target URL is shown (pre-filled from the row, or manually entered).
3. Click **START SCAN** / **RUN TEST** to begin. An animated scan beam plays while the probe is running.
4. Results appear in the same dialog.

### Results display

| Outcome | Display |
|---------|---------|
| No vulnerabilities found | Green confirmation: "ALL ENDPOINTS RETURNED 401/403" |
| Vulnerabilities found | Summary cards (Probed / Vulnerable / Duration) followed by a red findings table |

Each finding in the table shows:

| Column | Meaning |
|--------|---------|
| Path | The API path that was probed (e.g. `/api/v1/users`) |
| Status | HTTP response code — always 200 OK for a critical finding |
| Content-Type | Response content type (e.g. `application/json`) |
| Resp. Time | Round-trip time in milliseconds |
| Finding | Human-readable description of the vulnerability |

### Wordlist categories

The scanner probes 75 paths grouped into these categories:

| Category | Examples |
|----------|---------|
| Core versioned API paths | `/api/v1/users`, `/api/v1/admin`, `/api/v2/config` |
| Unversioned API paths | `/api/admin`, `/api/keys`, `/api/debug` |
| Admin panels | `/admin`, `/admin/users`, `/admin/dashboard` |
| Common resource roots | `/users`, `/accounts`, `/settings` |
| Auth-adjacent endpoints | `/auth/users`, `/auth/tokens`, `/auth/keys` |
| Sensitive file exposure | `/.env`, `/.git/config`, `/swagger.json`, `/openapi.json` |
| Short versioned roots | `/v1/users`, `/v2/admin` |
| Internal namespaces | `/internal/config`, `/private/users`, `/management/config` |
| Spring Boot Actuator | `/actuator`, `/actuator/env`, `/actuator/beans` |
| Health and debug surfaces | `/health`, `/healthz`, `/metrics`, `/debug/vars` |
| GraphQL | `/graphql`, `/graphiql`, `/api/graphql` |
| CMS / legacy | `/wp-admin`, `/wp-json/wp/v2/users` |

### Backend behavior

- Runs up to **20 concurrent workers** (capped to avoid overwhelming the target).
- **Redirects are not followed** — a 301/302 is not a finding.
- **Loopback and RFC-1918 addresses are blocked** on the backend to prevent server-side request forgery.
- All blocking I/O runs in a thread pool via `asyncio.to_thread()` so the FastAPI event loop stays responsive.

---

## Security Score Calculation

Each domain starts at 100 and loses points based on what is found:

| Finding | Deduction |
|---------|-----------|
| TLS 1.2 | −10 |
| TLS 1.1, 1.0, SSLv3, or SSLv2 | −50 |
| Unknown or missing TLS | −100 |
| HSTS not present | −20 |
| CSP not present | −15 |
| X-Frame-Options missing or error | −15 |
| X-Content-Type-Options missing or error | −10 |
| Certificate chain untrusted | −20 |
| DNSSEC not enabled | −5 |
| CAA records missing | −5 |
| Each dangerous open port (21, 22, 3306, 8080, 5432, 6379, 27017, 9200) | −20 each |

The minimum score is 0. TLS 1.3 has no deduction.

---

## Port Scanning

The backend checks the following ports on each live domain:

| Port | Service |
|------|---------|
| 21 | FTP |
| 22 | SSH |
| 80 | HTTP |
| 443 | HTTPS |
| 3306 | MySQL |
| 5432 | PostgreSQL |
| 6379 | Redis |
| 8080 | HTTP alternate |
| 8443 | HTTPS alternate |
| 9200 | Elasticsearch |
| 27017 | MongoDB |

Ports 80 and 443 are expected and do not affect the score. All others are considered potentially dangerous and each deduct 20 points from the security score.

---

## Subdomain Discovery

When Quick Scan is off, the backend queries four public sources to find subdomains before scanning:

- **crt.sh** — Certificate Transparency logs
- **HackerTarget** — passive DNS data
- **AlienVault OTX** — passive DNS from threat intelligence feeds
- **urlscan.io** — historical scan results

Only subdomains that resolve via DNS (A, AAAA, or CNAME records) and have at least one reachable port are included in the final scan. All discovery and scanning runs concurrently with up to 50 parallel workers for speed.

---

## RESCAN

After a scan completes, a **RESCAN** button appears at the bottom. It re-runs the full scan against the same domain list without having to re-enter anything.

---

## Error Handling

If the backend is unreachable or returns an error, a red notification bar appears at the bottom of the screen with the error message. It disappears automatically after 6 seconds or can be dismissed manually.

---

## Production Build

```bash
cd frontend
npm run build
```

The compiled static output is placed in `frontend/dist/`. You can serve it with any static file server (Nginx, Caddy, etc.) while keeping the backend running separately.

---

## Notes

- If you change the backend port from 8000, update the fetch URL in `frontend/src/App.jsx` inside the `scanDomains` function.
- The CORS policy in `main.py` allows requests only from `http://localhost:5173`. If you deploy the frontend to a different origin, update the `allow_origins` list in `main.py` accordingly.
- Subdomain discovery depends on third-party public APIs. Results vary by domain and may be rate-limited for very frequent scans.
- The API pen test scanner only flags HTTP 200 responses. Endpoints behind rate limiting or WAFs that return 200 with an error body may produce false positives — always verify findings manually.
- The pen test wordlist and concurrency settings (20 workers, 5 s timeout per request) are defined in `backend/main.py` under `API_PENTEST_WORDLIST` and `_run_pentest_scan()`. Adjust them to suit your assessment scope.
- If you change the backend port from 8000, also update the `fetch` URLs in `frontend/src/App.jsx` inside both `scanDomains` and `runPentest`.
