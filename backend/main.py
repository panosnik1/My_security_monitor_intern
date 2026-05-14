import ssl
import socket
import html
import dns.resolver
from datetime import datetime
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from concurrent.futures import ThreadPoolExecutor
import requests
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def escape_js_str(value):
    """Escape a value for safe use as a single-quoted JS string inside an HTML onclick attribute."""
    return html.escape(str(value).replace("\\", "\\\\").replace("'", "\\'"), quote=True)


def is_alive(subdomain):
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

    ports = [80, 443, 22, 21, 3306, 8080, 8443, 5432, 6379, 27017, 9200]
    for port in ports:
        try:
            with socket.create_connection((subdomain, port), timeout=2.0):
                return subdomain
        except:
            continue

    return None


def find_subdomains(domains_list):
    print(f"[*] Εναρξη αναζήτησης subdomains για: {domains_list}")
    all_subs = set()

    def fetch_data(domain):
        try:
            r = requests.get(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=10)
            if r.status_code == 200:
                for entry in r.json():
                    for name in entry.get('name_value', '').split('\n'):
                        all_subs.add(name.strip().lower())
            else:
                print(f"[!] crt.sh returned {r.status_code} for {domain}")
        except Exception as e:
            print(f"[!] crt.sh failed for {domain}: {e}")

        try:
            r = requests.get(f"https://api.hackertarget.com/hostsearch/?q={domain}", timeout=10)
            if r.status_code == 200:
                for line in r.text.split('\n'):
                    if ',' in line:
                        all_subs.add(line.split(',')[0].strip().lower())
            else:
                print(f"[!] hackertarget returned {r.status_code} for {domain}")
        except Exception as e:
            print(f"[!] hackertarget failed for {domain}: {e}")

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
                        all_subs.add(hostname)
            else:
                print(f"[!] OTX returned {r.status_code} for {domain}")
        except Exception as e:
            print(f"[!] OTX failed for {domain}: {e}")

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
                        all_subs.add(domain_found)
            else:
                print(f"[!] urlscan returned {r.status_code} for {domain}")
        except Exception as e:
            print(f"[!] urlscan failed for {domain}: {e}")

    for d in domains_list:
        fetch_data(d)

    valid_subs = [s for s in all_subs if any(s == d or s.endswith('.' + d) for d in domains_list) and '*' not in s]
    print(f"[*] Βρέθηκαν συνολικά {len(valid_subs)} subdomains")
    return valid_subs


def check_dom_ports(site_address):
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


def check_cert_chain(ssock):
    try:
        chain = ssock.get_verified_chain()
        return {"chain_trusted": True, "chain_depth": len(chain)}
    except AttributeError:
        # get_verified_chain() requires Python 3.10+
        return {"chain_trusted": True, "chain_depth": "N/A"}
    except Exception:
        return {"chain_trusted": True, "chain_depth": "N/A"}


def check_dnssec(domain):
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

        try:
            response = requests.head(f"https://{site_address}", timeout=3, allow_redirects=True)
            hsts_status = "Strict-Transport-Security" in response.headers
            csp_status = "Content-Security-Policy" in response.headers
            x_frame_raw = response.headers.get("X-Frame-Options", "Missing")
            x_frame_status = x_frame_raw.split(',')[0].strip() if x_frame_raw != "Missing" else "Missing"
            x_content_raw = response.headers.get("X-Content-Type-Options", "Missing")
            x_content_status = x_content_raw.split(',')[0].strip() if x_content_raw != "Missing" else "Missing"
        except requests.RequestException:
            hsts_status = False
            csp_status = False
            x_frame_status = "Error"
            x_content_status = "Error"

        open_ports = check_dom_ports(site_address)
        dnssec_enabled = check_dnssec(site_address)
        caa_data = check_caa_records(site_address)

        return {
            "days": days_left,
            "expiry_date": expiry_date.strftime('%Y-%m-%d'),
            "tls_version": tls_version,
            "issuer": issuer_name,
            "hsts": hsts_status,
            "csp": csp_status,
            "x_frame": x_frame_status,
            "x_content": x_content_status,
            "open_ports": open_ports,
            "chain_trusted": chain_data.get("chain_trusted"),
            "chain_depth": chain_data.get("chain_depth", "N/A"),
            "dnssec": dnssec_enabled,
            "has_caa": caa_data.get("has_caa"),
            "caa_records": caa_data.get("records", [])
        }
    except Exception as e:
        print(f"[!] SSL check failed for {site_address}: {e}")
        return None


def calculate_security_score(tls, hsts, csp, x_frame, x_content, ports, chain_trusted=True, dnssec=False, has_caa=False):
    score = 100
    if tls == "TLSv1.3":
        score -= 0
    elif tls == "TLSv1.2":
        score -= 10
    elif tls in ["TLSv1.1", "TLSv1.0", "SSLv3", "SSLv2"]:
        score -= 50
    else:
        score -= 100
    if not hsts:
        score -= 20
    if not csp:
        score -= 15
    if x_frame == "Missing" or x_frame == "Error":
        score -= 15
    if x_content == "Missing" or x_content == "Error":
        score -= 10
    dangerous_ports = [21, 22, 3306, 8080, 5432, 6379, 27017, 9200]
    for port in ports:
        if port in dangerous_ports:
            score -= 20
    if chain_trusted is False:
        score -= 20
    if not dnssec:
        score -= 5
    if not has_caa:
        score -= 5
    return max(0, score)


@app.get("/scan")
async def dashboard_web(domains: str, skip_discovery: bool = False):
    main_domains = [d.strip() for d in domains.split(",") if d.strip()]
    raw_sites_list = []

    if skip_discovery:
        raw_sites_list = main_domains
    else:
        subdomains = find_subdomains(main_domains)
        raw_sites_list = main_domains + subdomains

    raw_sites_list = list(set(raw_sites_list))

    print(f"[*] Ελεγχος διαθεσιμότητας για {len(raw_sites_list)} domains")

    with ThreadPoolExecutor(max_workers=50) as executor:
        alive_sites = list(executor.map(is_alive, raw_sites_list))

    sites_list = [site for site in alive_sites if site is not None]

    print(f"[*] Ενεργά domains: {len(sites_list)}. Εναρξη ελέγχου SSL")

    with ThreadPoolExecutor(max_workers=50) as executor:
        results = list(executor.map(check_ssl_expiry, sites_list))

    active_count = 0
    expiring_count = 0
    expired_count = 0
    dnssec_count = 0
    caa_count = 0
    chain_trusted_count = 0
    all_scores = []
    ssl_table_html = ""
    security_table_html = ""
    dns_table_html = ""
    expired_list_html = ""
    expiring_list_html = ""
    active_list_html = ""

    for site, site_data in zip(sites_list, results):
        site_h = html.escape(site)

        if site_data is None:
            expired_count += 1
            all_scores.append(0)
            expired_list_html += f"<tr><td>{site_h}</td><td>SSL Error</td><td>N/A</td></tr>"
            ssl_table_html += f"<tr><td>{site_h}</td><td>SSL Error</td><td>N/A</td><td>Error</td></tr>"
            dns_table_html += f"<tr><td>{site_h}</td><td>N/A</td><td>N/A</td><td>N/A</td></tr>"
            security_table_html += (
                f"<tr onclick=\"openSecurityModal('{escape_js_str(site)}', 'SSL Error', 'N/A', "
                f"'N/A', 'N/A', 'N/A', 'N/A', 'N/A', 0, 'Unknown', 'N/A', 'N/A', 'N/A', 'N/A')\" style=\"cursor: pointer;\">"
                f"<td>{site_h}</td><td>SSL Error</td><td>0</td></tr>"
            )
            continue

        days = site_data["days"]
        tls_version = site_data["tls_version"]
        hsts_status = site_data["hsts"]
        expiry_date = site_data["expiry_date"]
        issuer = site_data["issuer"]
        csp = site_data["csp"]
        x_frame = site_data["x_frame"]
        x_content = site_data["x_content"]
        ports_list = site_data["open_ports"]
        chain_trusted = site_data.get("chain_trusted")
        chain_depth = site_data.get("chain_depth", "N/A")
        dnssec = site_data.get("dnssec", False)
        has_caa = site_data.get("has_caa", False)
        caa_records = site_data.get("caa_records", [])

        hsts_text = "Enabled" if hsts_status else "Disabled"
        csp_text = "Enabled" if csp else "Disabled"
        ports_text = ", ".join(map(str, ports_list)) if ports_list else "None"
        chain_text = "Trusted" if chain_trusted is True else ("Untrusted" if chain_trusted is False else "Unknown")
        dnssec_text = "Enabled" if dnssec else "Disabled"
        caa_text = "Configured" if has_caa else "Missing"
        caa_records_text = ", ".join(caa_records) if caa_records else "None"

        secure_score = calculate_security_score(
            tls_version, hsts_status, csp, x_frame, x_content, ports_list,
            chain_trusted, dnssec, has_caa
        )
        all_scores.append(secure_score)

        if dnssec:
            dnssec_count += 1
        if has_caa:
            caa_count += 1
        if chain_trusted is True:
            chain_trusted_count += 1

        # HTML-escape all values going into table cells
        expiry_h = html.escape(expiry_date)
        tls_h = html.escape(tls_version)
        issuer_h = html.escape(issuer)
        x_frame_h = html.escape(x_frame)
        x_content_h = html.escape(x_content)
        ports_h = html.escape(ports_text)
        chain_text_h = html.escape(chain_text)
        chain_depth_h = html.escape(str(chain_depth))
        dnssec_text_h = html.escape(dnssec_text)
        caa_text_h = html.escape(caa_text)
        caa_records_h = html.escape(caa_records_text)

        ssl_table_html += (
            f"<tr><td>{site_h}</td><td>{expiry_h}</td>"
            f"<td>{tls_h}</td><td>{issuer_h}</td></tr>"
        )

        dns_table_html += (
            f"<tr><td>{site_h}</td><td>{dnssec_text_h}</td>"
            f"<td>{caa_text_h}</td><td>{caa_records_h}</td></tr>"
        )

        # JS-escape all string arguments in the onclick handler
        security_table_html += (
            f"<tr onclick=\"openSecurityModal('{escape_js_str(site)}', '{escape_js_str(expiry_date)}', "
            f"'{escape_js_str(tls_version)}', '{escape_js_str(hsts_text)}', '{escape_js_str(csp_text)}', "
            f"'{escape_js_str(x_frame)}', '{escape_js_str(x_content)}', '{escape_js_str(ports_text)}', "
            f"{secure_score}, '{escape_js_str(chain_text)}', '{escape_js_str(str(chain_depth))}', "
            f"'{escape_js_str(dnssec_text)}', '{escape_js_str(caa_text)}', '{escape_js_str(caa_records_text)}')\" style=\"cursor: pointer;\">"
            f"<td>{site_h}</td><td>{expiry_h}</td><td>{secure_score}</td></tr>"
        )

        if days <= 0:
            expired_count += 1
            expired_list_html += f"<tr><td>{site_h}</td><td>{expiry_h}</td><td>{days}</td></tr>"
        elif 0 < days <= 30:
            expiring_count += 1
            expiring_list_html += f"<tr><td>{site_h}</td><td>{expiry_h}</td><td>{days}</td></tr>"
        else:
            active_count += 1
            active_list_html += f"<tr><td>{site_h}</td><td>{expiry_h}</td><td>{days}</td></tr>"

    total_sites = len(all_scores)
    system_secure_score = sum(all_scores) / total_sites if total_sites > 0 else 0

    print("[*] Τέλος ελέγχων. Αποστολή δεδομένων")

    return JSONResponse({
        "found_domains": sites_list,
        "unsafe_total": expired_count,
        "expired_count": expired_count,
        "expiring_count": expiring_count,
        "active_count": active_count,
        "dnssec_count": dnssec_count,
        "caa_count": caa_count,
        "chain_trusted_count": chain_trusted_count,
        "success_rate": round(system_secure_score, 1),
        "ssl_table_html": ssl_table_html,
        "security_table_html": security_table_html,
        "dns_table_html": dns_table_html,
        "expired_list_html": expired_list_html,
        "expiring_list_html": expiring_list_html,
        "active_list_html": active_list_html
    })
