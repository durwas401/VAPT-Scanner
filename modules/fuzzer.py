import requests
from concurrent.futures import ThreadPoolExecutor
from rich.console import Console
from rich.table import Table

console = Console()

def check_path(base_url, path):
    try:
        url = f"{base_url}/{path}"
        # headers to look like a real browser
        headers = {'User-Agent': 'Mozilla/5.0 (VAPT-Tool-Scanner)'}
        response = requests.get(url, headers=headers, timeout=5, allow_redirects=False)
        
        # 200 is OK, 301/302/307 are redirects (still interesting)
        if response.status_code in [200, 301, 302, 307]:
            return path, response.status_code
        return None
    except:
        return None

def run_fuzzer(target_url, wordlist_path="vapt-tool/wordlists/common.txt"):
    if not target_url.startswith('http'):
        target_url = f"http://{target_url}"
    
    console.print(f"\n[bold yellow][*] Starting Directory Fuzzing on: {target_url}[/bold yellow]")
    console.print(f"[*] Using wordlist: {wordlist_path}\n")
    
    try:
        with open(wordlist_path, 'r') as f:
            paths = [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        console.print(f"[red][!] Wordlist not found at {wordlist_path}[/red]")
        return

    found_paths = []
    
    with ThreadPoolExecutor(max_workers=10) as executor:
        futures = [executor.submit(check_path, target_url, path) for path in paths]
        for future in futures:
            result = future.result()
            if result:
                found_paths.append(result)

    if found_paths:
        table = Table(title="Hidden Paths / Directories Found")
        table.add_column("Path", style="cyan")
        table.add_column("Status Code", style="green")
        
        for path, code in found_paths:
            table.add_row(f"/{path}", str(code))
        
        console.print(table)
    else:
        console.print("[red][!] No interesting paths found with the current wordlist.[/red]")

    return found_paths
