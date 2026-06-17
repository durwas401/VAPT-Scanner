import socket
import ftplib
import dns.query
import dns.zone
import dns.resolver
from rich.console import Console
from rich.table import Table

console = Console()

def get_banner(ip, port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3)
        s.connect((ip, port))
        banner = s.recv(1024).decode().strip()
        s.close()
        return banner
    except:
        return None

def enum_ftp(ip):
    console.print("[yellow][*] Enumerating FTP (21)...[/yellow]")
    try:
        ftp = ftplib.FTP(ip, timeout=5)
        ftp.login() 
        return [("FTP", "Anonymous Login", "SUCCESS")]
    except:
        return []

def enum_ssh(ip):
    console.print("[yellow][*] Enumerating SSH (22)...[/yellow]")
    banner = get_banner(ip, 22)
    if banner:
        return [("SSH", "Banner", banner)]
    return []

def enum_smtp(ip):
    console.print("[yellow][*] Enumerating SMTP (25)...[/yellow]")
    results = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect((ip, 25))
        banner = s.recv(1024).decode().strip()
        results.append(("SMTP", "Banner", banner))
        s.send(b"VRFY root\r\n")
        resp = s.recv(1024).decode().strip()
        if "250" in resp or "252" in resp:
            results.append(("SMTP", "VRFY", "Enabled"))
        s.close()
    except: pass
    return results

def enum_dns(domain):
    console.print("[yellow][*] Enumerating DNS (53)...[/yellow]")
    results = []
    try:
        ns_answers = dns.resolver.resolve(domain, 'NS')
        for ns in ns_answers:
            ns_ip = socket.gethostbyname(str(ns))
            try:
                zone = dns.zone.from_xfr(dns.query.xfr(ns_ip, domain, timeout=5))
                if zone:
                    results.append(("DNS", "Zone Transfer", f"Success on {ns}"))
            except: continue
    except: pass
    return results

def enum_smb(ip):
    console.print("[yellow][*] Enumerating SMB/NetBIOS (139/445)...[/yellow]")
    # Basic check for SMB Null Session (Simplified)
    return [("SMB", "Status", "Port Open - Check for Null Sessions manually")]

def enum_snmp(ip):
    console.print("[yellow][*] Enumerating SNMP (161)...[/yellow]")
    # SNMP is UDP, so we'd need a different approach, but we can flag it
    return [("SNMP", "Community String", "Try 'public' or 'private'")]

def enum_rpc(ip):
    console.print("[yellow][*] Enumerating RPC (111)...[/yellow]")
    return [("RPC", "Status", "Port Open - Use 'rpcinfo -p' for details")]

def enum_ldap(ip):
    console.print("[yellow][*] Enumerating LDAP (389)...[/yellow]")
    return [("LDAP", "Status", "Check for Anonymous Bind")]

def enum_ntp(ip):
    console.print("[yellow][*] Enumerating NTP (123)...[/yellow]")
    return [("NTP", "Check", "Check for 'monlist' vulnerability")]

def run_enumeration(target, open_ports):
    console.print(f"\n[bold blue][*] Starting Deep Service Enumeration...[/bold blue]\n")
    enum_results = []
    
    is_ip = True
    try: socket.inet_aton(target)
    except: is_ip = False

    ip = target if is_ip else socket.gethostbyname(target)
    domain = target if not is_ip else None

    # Map ports to functions
    port_map = {
        21: enum_ftp,
        22: enum_ssh,
        25: enum_smtp,
        53: lambda x: enum_dns(domain) if domain else [],
        111: enum_rpc,
        123: enum_ntp,
        137: enum_smb,
        138: enum_smb,
        139: enum_smb,
        445: enum_smb,
        161: enum_snmp,
        389: enum_ldap,
        2049: lambda x: [("NFS", "Status", "Port Open - Check exports")]
    }

    for port, service, _ in open_ports:
        if port in port_map:
            enum_results.extend(port_map[port](ip))

    if enum_results:
        table = Table(title="Deep Enumeration Findings")
        table.add_column("Service", style="cyan")
        table.add_column("Audit Type", style="magenta")
        table.add_column("Result/Note", style="green")
        for svc, method, res in enum_results:
            table.add_row(svc, method, res)
        console.print(table)
    else:
        console.print("[dim]No deep enumeration data found.[/dim]")
