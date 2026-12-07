# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  EV Loader — Security Monitoring Platform                                  ║
# ║  Backend API · FastAPI / Python                                            ║
# ╠══════════════════════════════════════════════════════════════════════════════╣
# ║  Author  : Panagiotis Nikologiannis                                        ║
# ║  Team    : Cybersecurity · Parity Platform P.C.                            ║
# ║  Purpose : Subdomain discovery, SSL/TLS inspection, DNS security checks,   ║
# ║            port scanning, and per-domain security scoring exposed as a      ║
# ║            single REST endpoint consumed by the React frontend.             ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

import ssl
import socket
import html
import time
import ipaddress
import asyncio
import dns.resolver
from datetime import datetime
from urllib.parse import urlparse
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from concurrent.futures import ThreadPoolExecutor
import requests
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI()

# Allow the Vite dev server (localhost:5173) to call this API during development.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Utility ───────────────────────────────────────────────────────────────────

def escape_js_str(value):
    """Escape a value for safe use as a single-quoted JS string inside an HTML onclick attribute."""
    # Two-step: backslash first (order matters), then single-quote, then html.escape
    # to neutralise any remaining HTML-special characters in the attribute context.
    return html.escape(str(value).replace("\\", "\\\\").replace("'", "\\'"), quote=True)


def _pentest_btn(site: str) -> str:
    """
    Return the HTML for the per-row PEN TEST button injected into the Security
    Controller table. stopPropagation() prevents the row's openSecurityModal()
    onclick from firing at the same time.
    """
    escaped = escape_js_str(site)
    return (
        f"<td style='text-align:right;padding:6px 14px;border-bottom:1px solid #1c1c2c;'>"
        f"<button onclick=\"event.stopPropagation();openPentestForDomain('{escaped}')\" "
        f"style='background:transparent;border:1px solid #ff3447;color:#ff3447;"
        f"padding:3px 10px;font-size:0.65em;font-family:Rajdhani,sans-serif;"
        f"font-weight:700;letter-spacing:0.12em;cursor:pointer;border-radius:2px;' "
        f"onmouseover=\"this.style.background='rgba(255,52,71,0.12)'\" "
        f"onmouseout=\"this.style.background='transparent'\">PEN TEST</button></td>"
    )


# ── Liveness check ────────────────────────────────────────────────────────────

def is_alive(subdomain):
    """
    Determine whether a subdomain is reachable.

    Step 1 — DNS: tries A, AAAA, then CNAME records using Google/Cloudflare
              resolvers to confirm the name actually resolves.
    Step 2 — Port knock: iterates common service ports and returns the
              subdomain on the first successful TCP connection.
    Returns None if DNS fails or no port responds within the timeout.
    """
    try:
        resolver = dns.resolver.Resolver()
        resolver.nameservers = ['8.8.8.8', '1.1.1.1']
        resolver.timeout = 3
        resolver.lifetime = 3
        resolved = False
        for record_type in ['A', 'AAAA', 'CNAME']:
            try:
                resolver.resolve(subdomain, record_type)
                resolved = True
                break
            except:
                continue
        if not resolved:
            return None
    except:
        return None

    # Knock on the most common ports; first response wins.
    ports = [80, 443, 22, 21, 3306, 8080, 8443, 5432, 6379, 27017, 9200]
    for port in ports:
        try:
            with socket.create_connection((subdomain, port), timeout=2.0):
                return subdomain
        except:
            continue

    return None


# ── Subdomain discovery — one function per data source ────────────────────────
# Each helper queries a different passive-DNS / certificate-transparency source
# and returns a plain set of hostnames so results can be safely merged.

def _fetch_crtsh(domain):
    """Query crt.sh for all certificates ever issued under this domain."""
    subs = set()
    try:
        r = requests.get(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=10)
        if r.status_code == 200:
            # Each entry may contain multiple newline-delimited names (SANs).
            for entry in r.json():
                for name in entry.get('name_value', '').split('\n'):
                    subs.add(name.strip().lower())
        else:
            print(f"[!] crt.sh returned {r.status_code} for {domain}")
    except Exception as e:
        print(f"[!] crt.sh failed for {domain}: {e}")
    return subs


def _fetch_hackertarget(domain):
    """Query HackerTarget's host-search API (returns CSV: hostname,ip)."""
    subs = set()
    try:
        r = requests.get(f"https://api.hackertarget.com/hostsearch/?q={domain}", timeout=10)
        if r.status_code == 200:
            for line in r.text.split('\n'):
                if ',' in line:
                    subs.add(line.split(',')[0].strip().lower())
        else:
            print(f"[!] hackertarget returned {r.status_code} for {domain}")
    except Exception as e:
        print(f"[!] hackertarget failed for {domain}: {e}")
    return subs


def _fetch_otx(domain):
    """Query AlienVault OTX passive-DNS for historically observed hostnames."""
    subs = set()
    try:
        r = requests.get(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
            timeout=10,
            headers={"User-Agent": "Mozilla/5.0"}
        )
        if r.status_code == 200:
            for entry in r.json().get("passive_dns", []):
                hostname = entry.get("hostname", "").strip().lower()
                if hostname:
                    subs.add(hostname)
        else:
            print(f"[!] OTX returned {r.status_code} for {domain}")
    except Exception as e:
        print(f"[!] OTX failed for {domain}: {e}")
    return subs


def _fetch_urlscan(domain):
    """Query urlscan.io for pages scanned under this domain (last 100 results)."""
    subs = set()
    try:
        r = requests.get(
            f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=100",
            timeout=10,
            headers={"User-Agent": "Mozilla/5.0"}
        )
        if r.status_code == 200:
            for result in r.json().get("results", []):
                page = result.get("page", {})
                domain_found = page.get("domain", "").strip().lower()
                if domain_found:
                    subs.add(domain_found)
        else:
            print(f"[!] urlscan returned {r.status_code} for {domain}")
    except Exception as e:
        print(f"[!] urlscan failed for {domain}: {e}")
    return subs


def _fetch_domain_subs(domain):
    """
    Run all four passive-DNS sources in parallel for a single domain.
    Each source runs in its own thread; results are union-merged into one set.
    """
    fetchers = [_fetch_crtsh, _fetch_hackertarget, _fetch_otx, _fetch_urlscan]
    combined = set()
    with ThreadPoolExecutor(max_workers=4) as executor:
        for result in executor.map(lambda f: f(domain), fetchers):
            combined |= result
    return combined


def find_subdomains(domains_list):
    """
    Discover all subdomains for every domain in domains_list.

    Each domain is processed in its own thread (up to 10 concurrent) so that
    multi-domain scans don't run sequentially. After collection, results are
    filtered to keep only names that truly belong to the input domains and
    to discard wildcard entries (e.g. *.example.com).
    """
    print(f"[*] Εναρξη αναζήτησης subdomains για: {domains_list}")
    all_subs = set()

    workers = max(1, min(len(domains_list), 10))
    with ThreadPoolExecutor(max_workers=workers) as executor:
        for domain_subs in executor.map(_fetch_domain_subs, domains_list):
            all_subs |= domain_subs

    # Keep only hostnames that are the domain itself or a proper subdomain of it.
    valid_subs = [s for s in all_subs if any(s == d or s.endswith('.' + d) for d in domains_list) and '*' not in s]
    print(f"[*] Βρέθηκαν συνολικά {len(valid_subs)} subdomains")
    return valid_subs


# ── Port scanner ──────────────────────────────────────────────────────────────

def check_dom_ports(site_address):
    """
    Scan a predefined list of sensitive ports in parallel.
    Uses connect_ex (non-exception) for speed; a 0.2s timeout keeps each
    thread snappy. Returns the list of ports that accepted a connection.
    """
    ports = [21, 22, 80, 443, 3306, 8080, 8443, 5432, 6379, 27017, 9200]
    def check_port(port):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.2)
        result = sock.connect_ex((site_address, port))
        sock.close()
        return port if result == 0 else None
    with ThreadPoolExecutor(max_workers=len(ports)) as executor:
        results = list(executor.map(check_port, ports))
    return [r for r in results if r is not None]


# ── SSL / TLS helpers ─────────────────────────────────────────────────────────

def check_cert_chain(ssock):
    """
    Retrieve chain depth from the established TLS socket.
    get_verified_chain() was introduced in Python 3.10; older runtimes
    fall back gracefully to 'N/A' without failing the whole check.
    """
    try:
        chain = ssock.get_verified_chain()
        return {"chain_trusted": True, "chain_depth": len(chain)}
    except AttributeError:
        # get_verified_chain() requires Python 3.10+
        return {"chain_trusted": True, "chain_depth": "N/A"}
    except Exception:
        return {"chain_trusted": True, "chain_depth": "N/A"}


def check_dnssec(domain):
    """
    Walk up the domain hierarchy (e.g. sub.example.com -> example.com -> com)
    and look for a DNSKEY record at each level. Returns True on the first hit,
    meaning DNSSEC is signed somewhere in the chain.
    """
    resolver = dns.resolver.Resolver()
    resolver.nameservers = ['8.8.8.8', '1.1.1.1']
    resolver.timeout = 3
    resolver.lifetime = 3
    parts = domain.split('.')
    for i in range(len(parts) - 1):
        check_domain = '.'.join(parts[i:])
        try:
            resolver.resolve(check_domain, 'DNSKEY')
            return True
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            continue
        except Exception:
            continue
    return False


def check_caa_records(domain):
    """
    Walk up the domain hierarchy looking for CAA (Certification Authority
    Authorization) records. CAA records restrict which CAs can issue
    certificates for the domain, reducing mis-issuance risk.
    Returns the first set of CAA records found, or an empty result.
    """
    resolver = dns.resolver.Resolver()
    resolver.nameservers = ['8.8.8.8', '1.1.1.1']
    resolver.timeout = 3
    resolver.lifetime = 3
    parts = domain.split('.')
    for i in range(len(parts) - 1):
        check_domain = '.'.join(parts[i:])
        try:
            answers = resolver.resolve(check_domain, 'CAA')
            return {"has_caa": True, "records": [str(r) for r in answers]}
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            continue
        except Exception:
            continue
    return {"has_caa": False, "records": []}


def check_ssl_expiry(site_address):
    """
    Perform a full security inspection of a single site.

    Phase 1 (sequential — must finish first):
        Open a TLS connection on port 443, extract certificate metadata
        (expiry, issuer, TLS version, chain depth).

    Phase 2 (parallel — all independent of each other):
        - HTTP HEAD request to collect security response headers
          (HSTS, CSP, X-Frame-Options, X-Content-Type-Options).
        - Port scan for exposed sensitive services.
        - DNSSEC status check.
        - CAA record lookup.

    Returns a dict with all collected fields, or None if the TLS
    handshake itself fails (e.g. expired / self-signed certificate).
    """
    try:
        context = ssl.create_default_context()
        with socket.create_connection((site_address, 443), timeout=3) as sock:
            with context.wrap_socket(sock, server_hostname=site_address) as ssock:
                cert = ssock.getpeercert()
                tls_version = ssock.version()
                chain_data = check_cert_chain(ssock)
                issuer_dict = {k: v for sub in cert.get('issuer', ()) for k, v in sub}
                issuer_name = issuer_dict.get('organizationName', issuer_dict.get('commonName', 'Unknown'))

        expiry_date = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
        days_left = (expiry_date - datetime.utcnow()).days

        def fetch_headers():
            """Probe HTTP response headers for security-relevant fields."""
            try:
                response = requests.head(f"https://{site_address}", timeout=3, allow_redirects=True)
                hsts_status = "Strict-Transport-Security" in response.headers
                csp_status = "Content-Security-Policy" in response.headers
                # Take only the first directive token to avoid multi-value noise.
                x_frame_raw = response.headers.get("X-Frame-Options", "Missing")
                x_frame_status = x_frame_raw.split(',')[0].strip() if x_frame_raw != "Missing" else "Missing"
                x_content_raw = response.headers.get("X-Content-Type-Options", "Missing")
                x_content_status = x_content_raw.split(',')[0].strip() if x_content_raw != "Missing" else "Missing"
                return hsts_status, csp_status, x_frame_status, x_content_status
            except requests.RequestException:
                return False, False, "Error", "Error"

        # Phase 2: submit all four independent checks simultaneously.
        with ThreadPoolExecutor(max_workers=4) as executor:
            f_headers = executor.submit(fetch_headers)
            f_ports   = executor.submit(check_dom_ports, site_address)
            f_dnssec  = executor.submit(check_dnssec, site_address)
            f_caa     = executor.submit(check_caa_records, site_address)

            hsts_status, csp_status, x_frame_status, x_content_status = f_headers.result()
            open_ports     = f_ports.result()
            dnssec_enabled = f_dnssec.result()
            caa_data       = f_caa.result()

        return {
            "days":         days_left,
            "expiry_date":  expiry_date.strftime('%Y-%m-%d'),
            "tls_version":  tls_version,
            "issuer":       issuer_name,
            "hsts":         hsts_status,
            "csp":          csp_status,
            "x_frame":      x_frame_status,
            "x_content":    x_content_status,
            "open_ports":   open_ports,
            "chain_trusted": chain_data.get("chain_trusted"),
            "chain_depth":  chain_data.get("chain_depth", "N/A"),
            "dnssec":       dnssec_enabled,
            "has_caa":      caa_data.get("has_caa"),
            "caa_records":  caa_data.get("records", [])
        }
    except Exception as e:
        print(f"[!] SSL check failed for {site_address}: {e}")
        return None


# ── Security scoring ──────────────────────────────────────────────────────────

def calculate_security_score(tls, hsts, csp, x_frame, x_content, ports, chain_trusted=True, dnssec=False, has_caa=False):
    """
    Compute a 0-100 security score for a domain based on the following rubric:

        TLS version          TLSv1.3 = 0pts off, TLSv1.2 = -10, older = -50, unknown = -100
        HSTS missing         -20
        CSP missing          -15
        X-Frame-Options miss -15
        X-Content-Type miss  -10
        Each dangerous port  -20  (FTP, SSH, MySQL, 8080, Postgres, Redis, Mongo, ES)
        Untrusted chain      -20
        No DNSSEC            -5
        No CAA               -5

    Score is clamped to [0, 100].
    """
    score = 100

    # TLS version — TLSv1.3 is ideal; older protocols carry known weaknesses.
    if tls == "TLSv1.2":
        score -= 10
    elif tls in ["TLSv1.1", "TLSv1.0", "SSLv3", "SSLv2"]:
        score -= 50
    elif tls != "TLSv1.3":
        score -= 100

    if not hsts:
        score -= 20     # No HSTS means the browser can be downgraded to HTTP.
    if not csp:
        score -= 15     # No CSP leaves the page open to XSS injection.
    if x_frame in ("Missing", "Error"):
        score -= 15     # Missing X-Frame-Options enables clickjacking attacks.
    if x_content in ("Missing", "Error"):
        score -= 10     # Missing X-Content-Type-Options enables MIME sniffing.

    # Dangerous ports — services that should not be publicly reachable.
    dangerous_ports = {21, 22, 3306, 8080, 5432, 6379, 27017, 9200}
    for port in ports:
        if port in dangerous_ports:
            score -= 20

    if chain_trusted is False:
        score -= 20     # Untrusted chain means the cert cannot be verified.
    if not dnssec:
        score -= 5      # No DNSSEC leaves DNS responses open to spoofing.
    if not has_caa:
        score -= 5      # No CAA means any CA can issue certs for this domain.

    return max(0, score)


# ── Thread-pool wrappers for async offload ────────────────────────────────────
# FastAPI runs on an async event loop. Blocking calls must be pushed to a
# thread pool via asyncio.to_thread() so the event loop stays responsive.

def _run_alive_checks(raw_sites_list):
    """Run is_alive() for every site concurrently and return only live ones."""
    with ThreadPoolExecutor(max_workers=50) as executor:
        return [site for site in executor.map(is_alive, raw_sites_list) if site is not None]


def _run_ssl_checks(sites_list):
    """Run check_ssl_expiry() for every live site concurrently."""
    with ThreadPoolExecutor(max_workers=50) as executor:
        return list(executor.map(check_ssl_expiry, sites_list))


# ── Main API endpoint ─────────────────────────────────────────────────────────

@app.get("/scan")
async def dashboard_web(domains: str, skip_discovery: bool = False):
    """
    GET /scan?domains=example.com,other.com&skip_discovery=false

    Full pipeline:
        1. Parse the comma-separated domain list.
        2. (Unless skip_discovery) Discover subdomains via four passive-DNS
           sources in parallel.
        3. Deduplicate the combined list (input + discovered).
        4. Filter to only live/reachable hosts.
        5. Run full SSL + security inspection on every live host.
        6. Aggregate results and build the HTML table fragments consumed
           by the React frontend.

    All blocking I/O is offloaded with asyncio.to_thread() to avoid
    stalling the FastAPI event loop.

    Returns a JSON object containing:
        - Counters (expired, expiring, active, DNSSEC, CAA, chain-trusted)
        - The overall system health score (average across all sites)
        - Pre-rendered HTML table rows for each dashboard view
        - The full list of discovered live domains
    """
    main_domains = [d.strip() for d in domains.split(",") if d.strip()]

    # Step 1-2: subdomain discovery (skipped in Quick Scan mode).
    if skip_discovery:
        raw_sites_list = list(set(main_domains))
    else:
        subdomains = await asyncio.to_thread(find_subdomains, main_domains)
        raw_sites_list = list(set(main_domains + subdomains))

    print(f"[*] Ελεγχος διαθεσιμότητας για {len(raw_sites_list)} domains")

    # Step 3: keep only hosts that respond on at least one port.
    sites_list = await asyncio.to_thread(_run_alive_checks, raw_sites_list)

    print(f"[*] Ενεργά domains: {len(sites_list)}. Εναρξη ελέγχου SSL")

    # Step 4: full SSL + security inspection for each live host.
    results = await asyncio.to_thread(_run_ssl_checks, sites_list)

    # Step 5: aggregate counters and build HTML table rows.
    # Using lists + join is O(n) vs the O(n²) of repeated += string concatenation.
    active_count = expiring_count = expired_count = 0
    dnssec_count = caa_count = chain_trusted_count = 0
    all_scores = []

    ssl_table_rows      = []
    security_table_rows = []
    dns_table_rows      = []
    expired_list_rows   = []
    expiring_list_rows  = []
    active_list_rows    = []

    for site, site_data in zip(sites_list, results):
        site_h = html.escape(site)

        # Sites where check_ssl_expiry returned None failed the TLS handshake entirely.
        if site_data is None:
            expired_count += 1
            all_scores.append(0)
            expired_list_rows.append(f"<tr><td>{site_h}</td><td>SSL Error</td><td>N/A</td></tr>")
            ssl_table_rows.append(f"<tr><td>{site_h}</td><td>SSL Error</td><td>N/A</td><td>Error</td></tr>")
            dns_table_rows.append(f"<tr><td>{site_h}</td><td>N/A</td><td>N/A</td><td>N/A</td></tr>")
            security_table_rows.append(
                f"<tr onclick=\"openSecurityModal('{escape_js_str(site)}', 'SSL Error', 'N/A', "
                f"'N/A', 'N/A', 'N/A', 'N/A', 'N/A', 0, 'Unknown', 'N/A', 'N/A', 'N/A', 'N/A')\" style=\"cursor: pointer;\">"
                f"<td>{site_h}</td><td>SSL Error</td><td>0</td>"
                + _pentest_btn(site) +
                f"</tr>"
            )
            continue

        # Unpack the per-site result dict.
        days          = site_data["days"]
        tls_version   = site_data["tls_version"]
        hsts_status   = site_data["hsts"]
        expiry_date   = site_data["expiry_date"]
        issuer        = site_data["issuer"]
        csp           = site_data["csp"]
        x_frame       = site_data["x_frame"]
        x_content     = site_data["x_content"]
        ports_list    = site_data["open_ports"]
        chain_trusted = site_data.get("chain_trusted")
        chain_depth   = site_data.get("chain_depth", "N/A")
        dnssec        = site_data.get("dnssec", False)
        has_caa       = site_data.get("has_caa", False)
        caa_records   = site_data.get("caa_records", [])

        # Human-readable labels for boolean/enum fields.
        hsts_text      = "Enabled" if hsts_status else "Disabled"
        csp_text       = "Enabled" if csp else "Disabled"
        ports_text     = ", ".join(map(str, ports_list)) if ports_list else "None"
        chain_text     = "Trusted" if chain_trusted is True else ("Untrusted" if chain_trusted is False else "Unknown")
        dnssec_text    = "Enabled" if dnssec else "Disabled"
        caa_text       = "Configured" if has_caa else "Missing"
        caa_records_text = ", ".join(caa_records) if caa_records else "None"

        secure_score = calculate_security_score(
            tls_version, hsts_status, csp, x_frame, x_content, ports_list,
            chain_trusted, dnssec, has_caa
        )
        all_scores.append(secure_score)

        # Update aggregate counters.
        if dnssec:
            dnssec_count += 1
        if has_caa:
            caa_count += 1
        if chain_trusted is True:
            chain_trusted_count += 1

        # HTML-escape all values going into table cells (prevents XSS in cell content).
        expiry_h      = html.escape(expiry_date)
        tls_h         = html.escape(tls_version)
        issuer_h      = html.escape(issuer)
        x_frame_h     = html.escape(x_frame)
        x_content_h   = html.escape(x_content)
        ports_h       = html.escape(ports_text)
        chain_text_h  = html.escape(chain_text)
        chain_depth_h = html.escape(str(chain_depth))
        dnssec_text_h = html.escape(dnssec_text)
        caa_text_h    = html.escape(caa_text)
        caa_records_h = html.escape(caa_records_text)

        ssl_table_rows.append(
            f"<tr><td>{site_h}</td><td>{expiry_h}</td>"
            f"<td>{tls_h}</td><td>{issuer_h}</td></tr>"
        )

        dns_table_rows.append(
            f"<tr><td>{site_h}</td><td>{dnssec_text_h}</td>"
            f"<td>{caa_text_h}</td><td>{caa_records_h}</td></tr>"
        )

        # JS-escape all string arguments passed into the onclick handler so that
        # special characters in domain names / issuer strings cannot break out
        # of the JS string context within the HTML attribute.
        security_table_rows.append(
            f"<tr onclick=\"openSecurityModal('{escape_js_str(site)}', '{escape_js_str(expiry_date)}', "
            f"'{escape_js_str(tls_version)}', '{escape_js_str(hsts_text)}', '{escape_js_str(csp_text)}', "
            f"'{escape_js_str(x_frame)}', '{escape_js_str(x_content)}', '{escape_js_str(ports_text)}', "
            f"{secure_score}, '{escape_js_str(chain_text)}', '{escape_js_str(str(chain_depth))}', "
            f"'{escape_js_str(dnssec_text)}', '{escape_js_str(caa_text)}', '{escape_js_str(caa_records_text)}')\" style=\"cursor: pointer;\">"
            f"<td>{site_h}</td><td>{expiry_h}</td><td>{secure_score}</td>"
            + _pentest_btn(site) +
            f"</tr>"
        )

        # Bucket the domain into the correct expiry category.
        if days <= 0:
            expired_count += 1
            expired_list_rows.append(f"<tr><td>{site_h}</td><td>{expiry_h}</td><td>{days}</td></tr>")
        elif 0 < days <= 30:
            expiring_count += 1
            expiring_list_rows.append(f"<tr><td>{site_h}</td><td>{expiry_h}</td><td>{days}</td></tr>")
        else:
            active_count += 1
            active_list_rows.append(f"<tr><td>{site_h}</td><td>{expiry_h}</td><td>{days}</td></tr>")

    # Average score across all sites; 0 if no sites were found.
    total_sites = len(all_scores)
    system_secure_score = sum(all_scores) / total_sites if total_sites > 0 else 0

    print("[*] Τέλος ελέγχων. Αποστολή δεδομένων")

    return JSONResponse({
        "found_domains":       sites_list,
        "unsafe_total":        expired_count,
        "expired_count":       expired_count,
        "expiring_count":      expiring_count,
        "active_count":        active_count,
        "dnssec_count":        dnssec_count,
        "caa_count":           caa_count,
        "chain_trusted_count": chain_trusted_count,
        "success_rate":        round(system_secure_score, 1),
        "ssl_table_html":      "".join(ssl_table_rows),
        "security_table_html": "".join(security_table_rows),
        "dns_table_html":      "".join(dns_table_rows),
        "expired_list_html":   "".join(expired_list_rows),
        "expiring_list_html":  "".join(expiring_list_rows),
        "active_list_html":    "".join(active_list_rows),
    })


# ── API Pen Test — Unprotected Endpoint Scanner ───────────────────────────────
# OWASP API Security Top 10 — API2:2023 Broken Authentication.
# Probes a standard wordlist of common API paths without any Authorization
# header. Any endpoint that responds HTTP 200 (instead of 401/403) is a
# critical finding: the resource is publicly accessible without credentials.
#
# FOR AUTHORIZED USE ONLY. Only test systems you own or have explicit
# written permission to assess.

API_PENTEST_WORDLIST = [
    # ── Core versioned API paths ──────────────────────────────────────────────
    "/api/v1/users", "/api/v1/user", "/api/v1/admin", "/api/v1/config",
    "/api/v1/settings", "/api/v1/profile", "/api/v1/account",
    "/api/v1/accounts", "/api/v1/keys", "/api/v1/tokens",
    "/api/v1/secrets", "/api/v1/credentials", "/api/v1/password",
    "/api/v1/passwords", "/api/v1/logs", "/api/v1/health",
    "/api/v1/metrics", "/api/v1/debug", "/api/v1/status",
    "/api/v1/info", "/api/v1/version", "/api/v1/export",
    "/api/v2/users", "/api/v2/admin", "/api/v2/config",
    "/api/v2/settings", "/api/v2/profile", "/api/v2/accounts",
    # ── Unversioned API paths ─────────────────────────────────────────────────
    "/api/admin", "/api/users", "/api/config",
    "/api/settings", "/api/keys", "/api/tokens",
    "/api/logs", "/api/debug", "/api/status",
    # ── Admin panels ──────────────────────────────────────────────────────────
    "/admin", "/admin/users", "/admin/config", "/admin/settings",
    "/admin/api", "/admin/dashboard", "/admin/login",
    # ── Common resource roots ─────────────────────────────────────────────────
    "/users", "/user", "/accounts", "/account",
    "/config", "/configuration", "/settings",
    # ── Auth-adjacent endpoints ───────────────────────────────────────────────
    "/auth/users", "/auth/tokens", "/auth/keys", "/auth/profile",
    # ── Sensitive file exposure ───────────────────────────────────────────────
    "/.env", "/.git/config", "/config.json", "/settings.json",
    "/swagger.json", "/openapi.json", "/api-docs", "/swagger-ui.html",
    # ── Short versioned roots ─────────────────────────────────────────────────
    "/v1/users", "/v1/admin", "/v1/config",
    "/v2/users", "/v2/admin",
    # ── Internal / private namespaces ─────────────────────────────────────────
    "/internal/users", "/internal/config", "/internal/admin",
    "/private/users", "/private/config",
    "/management/users", "/management/config",
    # ── Spring Boot Actuator (common Java API stack) ───────────────────────────
    "/actuator", "/actuator/env", "/actuator/health", "/actuator/beans",
    # ── Health / observability probes ─────────────────────────────────────────
    "/metrics", "/health", "/healthz", "/readyz", "/livez",
    # ── Debug surfaces ────────────────────────────────────────────────────────
    "/debug", "/debug/vars",
    # ── GraphQL ───────────────────────────────────────────────────────────────
    "/graphql", "/graphiql", "/api/graphql",
    # ── CMS / legacy ─────────────────────────────────────────────────────────
    "/wp-admin", "/wp-json/wp/v2/users",
]


class PentestRequest(BaseModel):
    target_url: str


def _is_safe_target(url: str) -> bool:
    """
    Reject loopback and RFC-1918 addresses to prevent server-side request
    forgery. Hostnames are passed through (DNS resolution is not performed
    here); only raw IP literals are blocked.
    """
    try:
        host = urlparse(url).hostname
        if not host:
            return False
        if host.lower() == "localhost":
            return False
        try:
            addr = ipaddress.ip_address(host)
            if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
                return False
        except ValueError:
            pass  # hostname string — not a raw IP, allow through
        return True
    except Exception:
        return False


def _probe_endpoint(args: tuple) -> dict | None:
    """
    Send a single unauthenticated GET to base_url + path and return a
    structured finding if the server responds HTTP 200.

    Redirects are not followed: a 301/302 away from the path is not a
    vulnerability. Connection errors and timeouts are silently swallowed
    so one unresponsive host does not stall the whole scan.
    """
    base_url, path = args
    full_url = base_url.rstrip("/") + path
    try:
        t0 = time.time()
        resp = requests.get(
            full_url,
            timeout=5,
            allow_redirects=False,
            headers={
                "User-Agent": "EVLoader-SecurityScanner/1.0 (Authorized Penetration Test)",
                "Accept":     "application/json, text/html, */*",
            },
        )
        elapsed_ms = int((time.time() - t0) * 1000)
        if resp.status_code == 200:
            content_type = resp.headers.get("Content-Type", "unknown").split(";")[0].strip()
            print(f"[!] CRITICAL — unprotected endpoint: {full_url}")
            return {
                "path":            path,
                "full_url":        full_url,
                "status_code":     resp.status_code,
                "content_type":    content_type,
                "response_time_ms": elapsed_ms,
                "severity":        "CRITICAL",
                "finding":         "Endpoint accessible without authentication (HTTP 200 OK)",
            }
    except Exception:
        pass
    return None


def _run_pentest_scan(target_url: str) -> dict:
    """
    Drive the full wordlist scan concurrently (20 workers) and collect all
    findings. Workers are capped at 20 to avoid overwhelming the target with
    a sudden burst of connections that could look like a DoS.
    """
    t_start = time.time()
    args_list = [(target_url, path) for path in API_PENTEST_WORDLIST]
    vulnerabilities = []
    with ThreadPoolExecutor(max_workers=20) as executor:
        for finding in executor.map(_probe_endpoint, args_list):
            if finding is not None:
                vulnerabilities.append(finding)
    return {
        "target":                 target_url,
        "vulnerabilities":        sorted(vulnerabilities, key=lambda x: x["path"]),
        "total_probed":           len(API_PENTEST_WORDLIST),
        "total_vulnerable":       len(vulnerabilities),
        "scan_duration_seconds":  round(time.time() - t_start, 2),
    }


@app.post("/api-pentest")
async def run_api_pentest(body: PentestRequest):
    """
    POST /api-pentest
    Body: { "target_url": "https://api.example.com" }

    Probes the standard OWASP-derived wordlist against target_url without
    any Authorization header. Each path that returns HTTP 200 is logged as a
    critical vulnerability (the expected responses are 401 Unauthorized or
    403 Forbidden).

    All blocking I/O is offloaded via asyncio.to_thread() so the event loop
    remains responsive during the scan.

    FOR AUTHORIZED USE ONLY. Only test systems you own or have explicit
    written permission to assess.
    """
    target = body.target_url.strip()
    if not target.startswith(("http://", "https://")):
        return JSONResponse(
            {"error": "target_url must begin with http:// or https://"},
            status_code=400,
        )
    if not _is_safe_target(target):
        return JSONResponse(
            {"error": "target_url must point to a public, non-loopback host"},
            status_code=400,
        )
    result = await asyncio.to_thread(_run_pentest_scan, target)
    return JSONResponse(result)
