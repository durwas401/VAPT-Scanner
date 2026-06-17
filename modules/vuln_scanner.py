import requests
from urllib.parse import urlparse, urljoin, parse_qs, urlencode
from rich.console import Console
from rich.table import Table

console = Console()

# Payloads for various vulnerabilities
XSS_PAYLOADS = ["<script>alert('XSS')</script>", "<img src=x onerror=alert('XSS')>"]
SQLI_PAYLOADS = ["' OR '1'='1", "' OR 1=1 --", "admin' --"]
LFI_PAYLOADS = ["../../../../etc/passwd", "..\\..\\..\\..\\windows\\win.ini"]
REDIRECT_PAYLOADS = ["https://google.com", "//google.com"]
CMD_PAYLOADS = ["; ls", "| dir", "& whoami", "; id"]

def check_security_headers(url):
    console.print(f"[yellow][*] Checking Security Headers for: {url}[/yellow]")
    vulnerabilities = []
    try:
        response = requests.head(url, timeout=5)
        headers = response.headers
        
        security_headers = {
            "Content-Security-Policy": "Missing CSP (helps prevent XSS)",
            "X-Frame-Options": "Missing X-Frame-Options (vulnerable to Clickjacking)",
            "X-Content-Type-Options": "Missing X-Content-Type-Options",
            "Strict-Transport-Security": "Missing HSTS (no forced HTTPS)"
        }
        
        for header, description in security_headers.items():
            if header not in headers:
                vulnerabilities.append(("Header", header, description))
    except:
        pass
    return vulnerabilities

def scan_params(url, payloads, vuln_name, success_condition):
    parsed_url = urlparse(url)
    params = parse_qs(parsed_url.query)
    
    if not params:
        return []

    vulnerabilities = []
    for param in params:
        for payload in payloads:
            test_params = params.copy()
            test_params[param] = payload
            test_url = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}?{urlencode(test_params, doseq=True)}"
            
            try:
                response = requests.get(test_url, timeout=5)
                if success_condition(payload, response):
                    console.print(f"[bold red][!] Possible {vuln_name} found in parameter: {param}[/bold red]")
                    vulnerabilities.append((vuln_name, param, payload))
                    break # Move to next parameter
            except:
                continue
    return vulnerabilities

def run_vuln_scanner(target_url):
    if not target_url.startswith('http'):
        target_url = f"http://{target_url}"
        
    console.print(f"\n[bold red][*] Starting Advanced Vulnerability Scan on: {target_url}[/bold red]\n")
    
    all_vulns = []
    
    # 1. Check Security Headers
    all_vulns.extend(check_security_headers(target_url))

    # 2. XSS Scan
    all_vulns.extend(scan_params(target_url, XSS_PAYLOADS, "XSS", 
                                 lambda payload, resp: payload in resp.text))
    
    # 3. SQLi Scan
    errors = ["mysql_fetch_array()", "sql syntax", "warning: mysql", "unclosed quotation mark"]
    all_vulns.extend(scan_params(target_url, SQLI_PAYLOADS, "SQLi", 
                                 lambda payload, resp: any(err in resp.text.lower() for err in errors)))
    
    # 4. LFI Scan
    all_vulns.extend(scan_params(target_url, LFI_PAYLOADS, "LFI", 
                                 lambda payload, resp: "root:x:0:0" in resp.text or "[extensions]" in resp.text))
    
    # 5. Open Redirect
    all_vulns.extend(scan_params(target_url, REDIRECT_PAYLOADS, "Open Redirect", 
                                 lambda payload, resp: resp.status_code in [301, 302] and "google.com" in resp.headers.get('Location', '')))

    # 6. Command Injection
    all_vulns.extend(scan_params(target_url, CMD_PAYLOADS, "Command Injection", 
                                 lambda payload, resp: "uid=" in resp.text or "total " in resp.text or "Volume in drive" in resp.text))

    if all_vulns:
        table = Table(title="Vulnerabilities & Security Issues Found")
        table.add_column("Type", style="bold red")
        table.add_column("Parameter/Header", style="cyan")
        table.add_column("Details/Payload", style="magenta")
        
        for v_type, param, payload in all_vulns:
            table.add_row(v_type, param, str(payload))
        
        console.print(table)
    else:
        console.print("[green][+] No common vulnerabilities detected.[/green]")
