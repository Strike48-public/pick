# Pick Tool Catalog

Complete reference of the penetration testing tools registered by Pick.

**Total tools:** 115 registered in a default build, plus `traffic_capture` when
packet capture (libpcap/Npcap) is available and `inject_test_evidence` in
dev/test builds. This catalog is the exact set returned by
`create_tool_registry()` and is verified against it in CI by the
`tools_doc_sync` integration test (`crates/tools/tests/tools_doc_sync_test.rs`),
so it cannot silently drift. Each row's name is the exact string the tool
reports from `name()` - the string an operator or the model invokes. See
[Totals](#totals) for the ground-truth command.

---

## Table of Contents

- [Network Scanning](#network-scanning)
- [WiFi Tools](#wifi-tools)
- [Web Vulnerability Scanning](#web-vulnerability-scanning)
- [Credential Testing](#credential-testing)
- [Enumeration](#enumeration)
- [Active Directory](#active-directory)
- [Exploitation](#exploitation)
- [Post-Exploitation](#post-exploitation)
- [Evidence & Reporting](#evidence--reporting)
- [Specialized Tools](#specialized-tools)
- [Totals](#totals)

---

## Network Scanning

### Port Scanning

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `port_scan` | Native | TCP port scanning with concurrent connections | No |
| `nmap` | External | Comprehensive network scanner (service detection, OS fingerprinting) | Yes (some features) |
| `rustscan` | External | Ultra-fast port scanner (faster than nmap for initial discovery) | No |
| `masscan` | External | Internet-scale port scanner (1000+ ports/sec) | Yes |
| `masscan_fast` | External | Masscan in fast mode (optimized for speed) | Yes |
| `unicornscan` | External | Asynchronous stateless TCP/UDP scanner | Yes |
| `hping3` | External | Network probing and packet crafting | Yes |

### Network Discovery

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `arp_table` | Native | Read local ARP cache | No |
| `network_discover` | Native | mDNS service discovery (Bonjour, Avahi) | No |
| `ssdp_discover` | Native | UPnP device discovery via SSDP | No |
| `netdiscover` | External | Active/passive ARP reconnaissance | Yes |
| `arp_scan` | External | ARP scanning and fingerprinting | Yes |
| `arping` | External | Send ARP REQUEST packets | Yes |

### Service Enumeration

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `service_banner` | Native | Grab service banners | No |
| `nmap_vuln` | External | Nmap with vulnerability scripts | Yes |

---

## WiFi Tools

### WiFi Scanning

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `wifi_scan` | Native | Basic WiFi network scanning | Yes |
| `wifi_scan_detailed` | Native | Detailed WiFi info (channels, signal strength, encryption) | Yes |

### WiFi Penetration Testing (Autopwn Suite)

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `autopwn_detect` | Native | Detect available hardware and recommend the best autopwn strategy (WiFi vs Network) | No |
| `autopwn_plan` | Native | Generate attack plan for WiFi target | Yes |
| `autopwn_capture` | Native | Capture WPA handshakes | Yes |
| `autopwn_crack` | Native | Crack captured handshakes | Yes |
| `autopwn_network_plan` | Native | Plan a network-based penetration test attack sequence (discovery, scanning, exploitation) | No |
| `aircrack-ng` | External | WEP/WPA/WPA2 cracking suite | Yes |
| `bettercap` | External | Man-in-the-middle attack framework | Yes |
| `responder` | External | LLMNR/NBT-NS/MDNS poisoning | Yes |

---

## Web Vulnerability Scanning

### Web Application Testing

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `web_vuln_scan` | Native | Generic web vulnerability scanner | No |
| `http_request` | Native | Direct HTTP/HTTPS request (all platforms, including iOS) | No |
| `nikto` | External | Web server vulnerability scanner | No |
| `nikto_ng` | External | Next-generation Nikto | No |
| `sqlmap` | External | Automatic SQL injection exploitation | No |
| `xsstrike` | External | XSS vulnerability detection | No |
| `dalfox` | External | Fast parameter analysis and XSS scanning | No |
| `nuclei` | External | Template-based vulnerability scanner | No |
| `wpscan` | External | WordPress security scanner | No |
| `joomscan` | External | Joomla vulnerability scanner | No |
| `droopescan` | External | Drupal/Joomla/Moodle scanner | No |
| `wafw00f` | External | Web application firewall detection | No |
| `zap` | External | OWASP ZAP headless DAST engine | No |
| `burpsuite` | External | Burp Suite manual proxy (informational integration) | No |

### Automated Toolchains

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `autopwn_webapp` | Native | Automated web-application attack toolchain (orchestrates web tools) | No |

### Content Discovery

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `ffuf` | External | Fast web fuzzer | No |
| `ffuf_dns` | External | DNS subdomain fuzzing | No |
| `feroxbuster` | External | Fast content discovery (Rust) | No |
| `gobuster` | External | Directory/file/DNS busting | No |
| `dirb` | External | Web content scanner | No |
| `dirsearch` | External | Web path scanner | No |
| `wfuzz` | External | Web application fuzzer | No |

### Parameter Discovery

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `arjun` | External | HTTP parameter discovery | No |
| `paramspider` | External | Parameter mining from web archives | No |

### Reconnaissance

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `katana` | External | Next-gen web crawler | No |
| `gospider` | External | Fast web spider (Go) | No |
| `hakrawler` | External | Web crawler for wayback/robots/sitemap | No |
| `gau` | External | Fetch known URLs from AlienVault, Common Crawl, URLScan | No |
| `waybackurls` | External | Fetch URLs from Wayback Machine | No |
| `whatweb` | External | Web scanner and fingerprinting | No |

---

## Credential Testing

### Default Credentials

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `default_creds_test` | Native | Test default credentials | No |

### Password Cracking

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `john` | External | John the Ripper password cracker | No |
| `hashcat` | External | Advanced password recovery | No |
| `crunch` | External | Wordlist generator | No |

### Authentication Testing

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `hydra` | External | Network logon cracker (SSH, FTP, HTTP, etc.) | No |
| `changeme` | External | Default credential scanner | No |

---

## Enumeration

### DNS Enumeration

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `subfinder` | External | Subdomain discovery | No |
| `sublist3r` | External | Subdomain enumeration | No |
| `assetfinder` | External | Find domains and subdomains | No |
| `amass` | External | In-depth DNS enumeration | No |
| `dnsenum` | External | DNS enumeration | No |
| `dnsrecon` | External | DNS reconnaissance | No |
| `fierce` | External | DNS reconnaissance and subdomain brute-forcing | No |

### SMB/NetBIOS Enumeration

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `smb_enum` | Native | SMB share enumeration | No |
| `smbmap` | External | SMB share enumeration and exploitation | No |
| `enum4linux` | External | Windows/Samba enumeration | No |
| `enum4linux_ng` | External | Next-gen enum4linux | No |
| `nbtscan` | External | NetBIOS name scanner | No |

### SNMP Enumeration

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `snmpwalk` | External | SNMP MIB tree walker | No |
| `onesixtyone` | External | Fast SNMP scanner | No |

### LDAP Enumeration

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `ldapsearch_tool` | External | LDAP search utility | No |

---

## Active Directory

### AD Enumeration & Attacks

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `bloodhound` | External | AD attack-path data collection | No |
| `netexec` | External | Network execution over SMB/WinRM/LDAP (nxc, successor to CrackMapExec) | No |
| `certipy` | External | AD Certificate Services (ESC1-8) attacks | No |
| `kerbrute` | External | Kerberos user enumeration and password spraying | No |

---

## Exploitation

### Exploit Frameworks

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `searchsploit` | External | Exploit-DB search | No |
| `metasploit` | External | Metasploit batch runner (msfvenom + resource scripts) | No |

### Command Injection

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `commix` | External | Command injection exploitation | No |

---

## Post-Exploitation

### Lateral Movement

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `impacket-psexec` | External | PsExec via Impacket | No |
| `impacket-wmiexec` | External | WMI execution via Impacket | No |
| `impacket-secretsdump` | External | Dump secrets via DCSync | No |
| `impacket-getuserspns` | External | Kerberoasting via Impacket | No |
| `evil-winrm` | External | WinRM shell | No |
| `crackmapexec` | External | Swiss army knife for pentesting networks | No |

### Privilege Escalation

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `linpeas` | External | Linux privilege escalation enumeration | No |

---

## Evidence & Reporting

### Evidence Collection

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `screenshot` | Native | Screen capture (base64 PNG) | No |
| `traffic_capture` | Native | Network packet capture (PCAP); registered only when packet capture (libpcap/Npcap) is available | Yes |
| `inject_test_evidence` | Native | Test tool for the three-agent pipeline (dev/test only, requires the `inject-test-evidence` build feature; never registered in release, pick#184) | No |
| `tshark` | External | Network protocol analyzer: reads a saved pcap or captures live; returns packets, chosen fields or statistics. A pcap has to be in the workspace when the sandbox is on. With the sandbox off it uses the `tshark` on the `PATH`, or else the one Wireshark installed on macOS or Windows | Live capture only |

### Session Management

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `export_session` | Native | Export session data | No |
| `begin_scan` | Native | Initialize scan session | No |

### File Operations

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `list_files` | Native | List files in directory | No |
| `read_file` | Native | Read file contents | No |
| `write_file` | Native | Write file contents | No |

---

## Specialized Tools

### System Information

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `device_info` | Native | System/device information gathering | No |
| `execute_command` | Native | Shell command execution | Depends |

### Tool Installation

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `install_tool` | Native | Install a missing external tool from the connector's catalog; takes a catalog key (`binary_name`), resolves the install method itself (sandbox pacman / host package manager / bespoke installer), refuses manual-only entries with operator instructions | Depends |

### OSINT & Reconnaissance

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `whois_tool` | External | Domain WHOIS lookup | No |
| `theharvester` | External | OSINT and email harvesting | No |
| `spiderfoot` | External | Automated OSINT intelligence gathering | No |
| `recon_ng` | External | Full-featured reconnaissance framework | No |

### Metadata Analysis

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `exiftool` | External | Read/write metadata | No |
| `cewl` | External | Custom wordlist generator from websites | No |

### Network Utilities

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `ncat` | External | Netcat replacement | No |
| `socat` | External | Multipurpose relay | No |
| `httprobe` | External | HTTP/HTTPS probe | No |

### SSL/TLS Testing

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `sslscan` | External | SSL/TLS scanner | No |
| `testssl` | External | Testing TLS/SSL encryption | No |

### Screenshot & Reporting

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `eyewitness` | External | Screenshot web applications | No |
| `skipfish` | External | Web application security scanner | No |

### CVE & Vulnerability Lookup

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `cve_lookup` | Native | CVE database lookup | No |

### Data Transformation

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `cyberchef` | Native | Data transformation and analysis (CyberChef operations) | No |

### Network Safety

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `safety_check` | Native | Operator-protection network safety validation | No |

### Browser Automation

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `webwright` | Native | AI-driven browser automation | No |

### Three-Agent Pipeline

| Tool | Type | Description | Requires Root |
|------|------|-------------|---------------|
| `spawn_specialist` | Native | Spawn specialized validation agent | No |

---

## Tool Dependencies

### External Dependencies

Most external tools require installation of the BlackArch repository or manual installation:

```bash
# Install BlackArch repository (Arch Linux)
curl -O https://blackarch.org/strap.sh
chmod +x strap.sh
sudo ./strap.sh

# Install specific tools
sudo pacman -S nmap masscan rustscan nikto sqlmap hydra
```

### Platform-Specific Notes

- **Linux:** Full tool support (all tools available)
- **macOS:** Limited tool support (no BlackArch, manual install required)
- **Android:** Very limited tool support (no root-requiring tools without root)
- **iOS:** Extremely limited (sandbox restrictions)
- **Windows:** Via WSL2 (full Linux tool support)

---

## Totals

There is no hand-maintained total here on purpose: a fixed number drifts the
moment a tool is added or removed. The catalog above is the authoritative list,
and CI keeps it equal to the registry (see the header note).

To reproduce the registered count for your build:

```bash
# Print the tools create_tool_registry() actually registers, and their count
cargo test -p pentest-tools --test external_tools_test \
  test_external_tools_registered -- --nocapture | grep -E '^\s+- '
```

The count varies by build: `traffic_capture` is added only when packet capture
is available, and `inject_test_evidence` only in builds with the
`inject-test-evidence` feature. The `#[cfg(test)]` fixtures in the codebase
(`StubTool`, `UbiquitousTool`, `LinuxOnlyTool`, `NowhereTool`) are not tools and
are never registered. A raw `grep` of `impl PentestTool` therefore over-counts
the shipped catalog; the registry is the only correct source.

---

## Adding New Tools

See [CONTRIBUTING.md](../CONTRIBUTING.md) for guidelines on adding new tools.

**Quick reference:**

1. Create the tool file in `crates/tools/src/`
2. Implement the `PentestTool` trait
3. Register it in `create_tool_registry()` in `crates/tools/src/lib.rs`
4. Implement platform-specific functionality in `crates/platform/`
5. Add tests
6. Add a catalog row here using the exact string returned by the tool's
   `name()`. The `tools_doc_sync` test fails if a registered tool has no row, or
   a row names a tool that is not registered.

---

**Last updated:** 2026-08-26
