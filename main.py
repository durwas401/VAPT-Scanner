import sys
import argparse
import socket
from modules.recon import run_recon
from modules.scanner import run_port_scan
from modules.fuzzer import run_fuzzer
from modules.vuln_scanner import run_vuln_scanner
from modules.enumeration import run_enumeration
from rich.console import Console

console = Console()

def main():
    parser = argparse.ArgumentParser(description="MyVAPT - Modular Security Scanner")
    parser.add_argument("-t", "--target", help="Target domain, IP, or URL")
    
    # Independent Module Flags
    parser.add_argument("-r", "--recon", action="store_true", help="Run Reconnaissance & Subdomain Finder")
    parser.add_argument("-s", "--scan", action="store_true", help="Run Port Scan (Common Ports)")
    parser.add_argument("-p", "--ports", help="Run Port Scan on custom range (e.g., 1-1000)")
    parser.add_argument("-e", "--enum", action="store_true", help="Run Deep Service Enumeration (Requires open ports)")
    parser.add_argument("-d", "--dir", action="store_true", help="Run Directory Fuzzer (Requires URL)")
    parser.add_argument("-v", "--vuln", action="store_true", help="Run Vulnerability Scanner (XSS/SQLi/etc.)")
    parser.add_argument("-A", "--all", action="store_true", help="Run all modules together")
    
    args = parser.parse_args()
    
    if not args.target:
        console.print("[red][!] Please specify a target using -t or --target[/red]")
        sys.exit(1)
        
    target = args.target
    
    # Basic Parsing
    if target.startswith('http'):
        domain = target.split('//')[1].split('/')[0]
        full_url = target
    else:
        domain = target
        full_url = f"http://{target}"

    # Execution Logic - Har module ko alag se control kiya ja sakta hai
    
    # 1. Recon
    if args.recon or args.all:
        run_recon(domain)
    
    # 2. Port Scanning
    open_ports = []
    if args.scan or args.ports or args.enum or args.all:
        try:
            target_ip = socket.gethostbyname(domain)
            # If user didn't specify ports but asked for enum or all, use common ports
            p_range = args.ports if args.ports else None
            open_ports = run_port_scan(target_ip, p_range)
        except Exception as e:
            console.print(f"[red][!] Port Scan Error: {e}[/red]")

    # 3. Enumeration (Requires open ports from the scan step)
    if args.enum or args.all:
        if open_ports:
            run_enumeration(domain, open_ports)
        else:
            console.print("[yellow][!] Enumeration skipped: No open ports found or scan not performed.[/yellow]")

    # 4. Directory Fuzzing
    if args.dir or args.all:
        run_fuzzer(full_url)

    # 5. Vulnerability Scanning
    if args.vuln or args.all:
        run_vuln_scanner(full_url)

if __name__ == "__main__":
    main()
