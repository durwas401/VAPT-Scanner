import socket
from concurrent.futures import ThreadPoolExecutor
from rich.console import Console
from rich.table import Table

console = Console()

# Expanded Common ports
COMMON_PORTS = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 111: "RPCBind", 135: "MSRPC",
    139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS",
    995: "POP3S", 1723: "PPTP", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 8000: "HTTP-Alt", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt"
}

def get_banner(s):
    try:
        # Try to receive some data to identify the service
        return s.recv(1024).decode().strip()
    except:
        return "N/A"

def scan_port(ip, port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1.5)
            result = s.connect_ex((ip, port))
            if result == 0:
                banner = "N/A"
                # Simple banner grabbing for common services
                if port in [21, 22, 25, 80, 443]:
                    try:
                        if port == 80:
                            s.send(b"HEAD / HTTP/1.1\r\nHost: google.com\r\n\r\n")
                        banner = get_banner(s)
                    except:
                        pass
                return port, "Open", banner
            return port, "Closed", ""
    except:
        return port, "Error", ""

def run_port_scan(target_ip, port_range=None):
    if port_range:
        try:
            start, end = map(int, port_range.split('-'))
            ports_to_scan = range(start, end + 1)
            console.print(f"\n[bold magenta][*] Starting Pro Port Scan ({start}-{end}) on: {target_ip}[/bold magenta]")
        except:
            console.print("[red][!] Invalid port range. Scanning common ports instead.[/red]")
            ports_to_scan = COMMON_PORTS.keys()
    else:
        ports_to_scan = COMMON_PORTS.keys()
        console.print(f"\n[bold magenta][*] Starting Pro Port Scan (Common Ports) on: {target_ip}[/bold magenta]")
    
    open_ports = []
    
    with ThreadPoolExecutor(max_workers=50) as executor:
        futures = [executor.submit(scan_port, target_ip, port) for port in ports_to_scan]
        for future in futures:
            port, status, banner = future.result()
            if status == "Open":
                service = COMMON_PORTS.get(port, "Unknown")
                open_ports.append((port, service, banner))

    if open_ports:
        table = Table(title=f"Pro Scan Results: {target_ip}")
        table.add_column("Port", style="cyan")
        table.add_column("Service", style="green")
        table.add_column("Banner/Version", style="yellow")
        table.add_column("Status", style="bold green")
        
        for port, service, banner in open_ports:
            # Clean banner string
            clean_banner = "".join(c for c in banner if c.isprintable())[:50]
            table.add_row(str(port), service, clean_banner if clean_banner else "No banner", "OPEN")
        
        console.print(table)
    else:
        console.print("[red][!] No open ports found.[/red]")

    return open_ports
