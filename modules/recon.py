import socket
import whois
import dns.resolver
import requests
from rich.console import Console
from rich.table import Table

console = Console()

def get_ip_info(domain):
    try:
        ip = socket.gethostbyname(domain)
        return ip
    except Exception as e:
        return f"Error: {e}"

def get_whois_info(domain):
    try:
        w = whois.whois(domain)
        return {
            "registrar": w.registrar,
            "creation_date": w.creation_date,
            "expiration_date": w.expiration_date,
            "emails": w.emails
        }
    except Exception as e:
        return f"Error: {e}"

def get_dns_records(domain):
    records = {}
    types = ['A', 'MX', 'TXT', 'NS']
    for r_type in types:
        try:
            answers = dns.resolver.resolve(domain, r_type)
            records[r_type] = [str(rdata) for rdata in answers]
        except:
            records[r_type] = "Not Found"
    return records

def get_http_headers(domain):
    try:
        if not domain.startswith('http'):
            url = f"http://{domain}"
        else:
            url = domain
        response = requests.get(url, timeout=5)
        return dict(response.headers)
    except Exception as e:
        return f"Error: {e}"

def get_subdomains(domain):
    try:
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        response = requests.get(url, timeout=30) # Increased timeout
        if response.status_code == 200:
            data = response.json()
            subdomains = set()
            for entry in data:
                name = entry['name_value']
                # Multiple subdomains can be in one entry separated by \n
                for sub in name.split('\n'):
                    if sub.endswith(domain) and not sub.startswith('*'):
                        subdomains.add(sub)
            return sorted(list(subdomains))
        return []
    except Exception as e:
        return f"Error: {e}"

def run_recon(domain):
    console.print(f"\n[bold cyan][*] Running Reconnaissance on: {domain}[/bold cyan]\n")
    
    # 1. IP Info
    ip = get_ip_info(domain)
    console.print(f"[green][+] IP Address:[/green] {ip}")
    
    # 2. WHOIS
    console.print("[yellow][*] Fetching WHOIS data...[/yellow]")
    w_info = get_whois_info(domain)
    if isinstance(w_info, dict):
        table = Table(title="WHOIS Information")
        table.add_column("Key", style="cyan")
        table.add_column("Value", style="magenta")
        for key, val in w_info.items():
            table.add_row(key, str(val))
        console.print(table)
    
    # 3. DNS
    console.print("[yellow][*] Fetching DNS Records...[/yellow]")
    dns_info = get_dns_records(domain)
    dns_table = Table(title="DNS Records")
    dns_table.add_column("Type", style="cyan")
    dns_table.add_column("Data", style="green")
    for r_type, data in dns_info.items():
        dns_table.add_row(r_type, str(data))
    console.print(dns_table)
    
    # 4. HTTP Headers
    console.print("[yellow][*] Analyzing HTTP Headers...[/yellow]")
    headers = get_http_headers(domain)
    if isinstance(headers, dict):
        h_table = Table(title="HTTP Headers")
        h_table.add_column("Header", style="cyan")
        h_table.add_column("Value", style="white")
        # Sirf important headers dikhate hain context ke liye
        important = ['Server', 'X-Powered-By', 'Content-Type', 'Strict-Transport-Security']
        for h in important:
            if h in headers:
                h_table.add_row(h, headers[h])
        console.print(h_table)
    else:
        console.print(f"[red][!] Headers Error: {headers}[/red]")

    # 5. Subdomains
    console.print("[yellow][*] Searching for Subdomains (via crt.sh)...[/yellow]")
    subdomains = get_subdomains(domain)
    if isinstance(subdomains, list) and subdomains:
        sub_table = Table(title=f"Subdomains Found ({len(subdomains)})")
        sub_table.add_column("Count", style="cyan")
        sub_table.add_column("Subdomain", style="green")
        for i, sub in enumerate(subdomains[:20], 1): # Pehle 20 dikhate hain
            sub_table.add_row(str(i), sub)
        console.print(sub_table)
        if len(subdomains) > 20:
            console.print(f"[italic]... and {len(subdomains)-20} more.[/italic]")
    elif not subdomains:
        console.print("[red][!] No subdomains found.[/red]")
    else:
        console.print(f"[red][!] Subdomain Error: {subdomains}[/red]")
