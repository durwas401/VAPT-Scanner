# 🛡️ MyVAPT - Modular Security Scanner

**MyVAPT** is a professional, lightweight, and modular Vulnerability Assessment and Penetration Testing (VAPT) tool.

---

## 🚀 Features
- **🔍 Reconnaissance**: IP info, WHOIS, DNS Records & Subdomains.
- **🔌 Pro Port Scanner**: Banner grabbing & custom port ranges.
- **🔍 Service Enumeration**: Targeted audits for FTP, SSH, SMTP, DNS, SMB, LDAP, etc.
- **📂 Directory Fuzzer**: Discovery of hidden files/folders.
- **⚡ Advanced Vulnerability Scanner**: XSS, SQLi, LFI, Open Redirect, Command Injection, and Security Headers.

---

## 🛠️ Installation
```bash
git clone https://github.com/your-username/vapt-tool.git
cd vapt-tool
pip install -r requirements.txt
```

---

## 📖 Usage Guide

You can run modules independently or all at once.

### 1. Reconnaissance Only
```bash
python main.py -t example.com -r
```

### 2. Port Scanning Only
- **Common Ports:** `python main.py -t example.com -s`
- **Custom Range:** `python main.py -t example.com -p 1-1000`

### 3. Service Enumeration Only
*(Note: This will first scan ports to find services to enumerate)*
```bash
python main.py -t example.com -e
```

### 4. Directory Fuzzing Only
```bash
python main.py -t http://example.com -d
```

### 5. Vulnerability Scanning Only
```bash
python main.py -t "http://example.com/page.php?id=1" -v
```

### 6. Full Automated Pentest (The "Pro" way)
```bash
python main.py -t "http://example.com/page.php?id=1" -A
```

---

## 🚩 All Flags
| Flag | Description |
| :--- | :--- |
| `-t` | **Target** (Domain, IP, or URL) |
| `-r` | Run **Recon** & Subdomain discovery |
| `-s` | Run **Port Scan** (Common ports) |
| `-p` | Run **Port Scan** (Custom range e.g., `1-65535`) |
| `-e` | Run **Deep Enumeration** (FTP, SMTP, DNS, etc.) |
| `-d` | Run **Directory Fuzzer** |
| `-v` | Run **Vulnerability Scanner** (XSS/SQLi/LFI/etc.) |
| `-A` | Run **ALL** modules together |

---

## ⚠️ Disclaimer
**Educational Purposes Only.** Testing targets without prior mutual consent is illegal. The developer is not responsible for any misuse.

---
⭐ **Star this repo if you like it!**
