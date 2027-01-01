---
scope: "198.51.100.0/24"
source: "demo-laptop"
hosts: 15
services: 11
severity:
  critical: 1
  high: 2
  medium: 1
  low: 1
---
## 🔴 Not safe

### Your network at a glance

```mermaid
graph TD
    SCANNER["demo-laptop (Linux)<br/>198.51.100.23"] -->|scanned| LAN
    subgraph LAN["Guest Wi-Fi 198.51.100.0/24"]
        GW["198.51.100.1<br/>Gateway / DNS Server"]
        H10["198.51.100.10<br/>File server"]
        H12["198.51.100.12<br/>Web server"]
        REST["12 other hosts — nothing exposed"]
        H10 --> S10
        subgraph S10["Services on 198.51.100.10"]
            FTP["FTP :21<br/>ExampleFTP 1.3.5<br/>CVE-2099-0001"]
            SMB["SMB :445<br/>Guest access"]
            SSH["SSH :22<br/>OpenSSH 9.6"]
        end
        H12 --> S12
        subgraph S12["Services on 198.51.100.12"]
            WEB["HTTP :80<br/>NO AUTH - 200 OK"]
            DB["Database :5432<br/>Default password"]
        end
    end
    classDef critical fill:#d93025,color:#fff
    classDef high fill:#e8710a,color:#fff
    classDef medium fill:#f9ab00,color:#000
    classDef low fill:#fde293,color:#000
    class DB critical
    class FTP,WEB high
    class SMB medium
    class SSH low
```

### The verdict: is anything malicious?

Probably not malicious in the sense of an attacker implant — DNS answers were not hijacked and no device was impersonating the gateway. There were no signs of an active intruder, but several hosts are configured in ways that make an attack easy.

### How this could impact you

| Scenario | Risk to you |
|---|---|
| Someone logs in to the database with its default password | **High direct risk** — whatever you enter on the web server's site ends up there |
| Someone uses the open FTP server to plant files | **High direct risk** — a file you download from it may not be what it says |
| Someone opens the web server's admin page | **Medium risk** — they can change pages you visit |
| A guest reads the shared folders | **Medium risk** — anything you put there is public |

**The network's vulnerabilities are the attack surface. You are one of the targets on that surface.** A weakness in a device your traffic passes through is a weakness in your connection.

### What we recommend

Don't use this network for anything sensitive until the database password and the FTP server are fixed.

### Details

#### Hosts

| IP | Role | Open services | Highest severity |
|---|---|---|---|
| `198.51.100.1` | Gateway / DNS Server | DNS :53 | none |
| `198.51.100.10` | File server | FTP :21, SSH :22, SMB :445 | high |
| `198.51.100.12` | Web server | HTTP :80, Database :5432 | critical |

#### Findings

| # | Severity | Finding | Target | Evidence | Fix |
|---|---|---|---|---|---|
| 1 | 🔴 Critical | Database accepts its default password | 198.51.100.12:5432 | Login as `admin` succeeded | Change the password; allow only the web server |
| 2 | 🟠 High | FTP server with a known flaw | 198.51.100.10:21 | Banner `ExampleFTP 1.3.5` (&lt; 1.3.6) | Update to 1.3.6 or turn it off |
| 3 | 🟠 High | Admin page without a login | 198.51.100.12:80 | `GET /admin` → 200 OK | Require a login |
| 4 | 🟡 Medium | Shared folders open to guests | 198.51.100.10:445 | Guest session listed 2 shares | Turn off guest access |
| 5 | 🟢 Low | SSH allows passwords | 198.51.100.10:22 | `password` offered as method | Use keys |

#### Checks

- ✅ DNS answers match a trusted resolver
- ✅ One gateway, no duplicate addresses
- ⚠️ 2 devices did not answer every probe
- ❌ Two services answered without a password

See [the advisory](https://advisories.example.test/CVE-2099-0001) for the FTP flaw.

#### Method

The subnet was swept with ARP and ICMP. Every host that answered was scanned on the 1000 most common TCP ports, and banners were read from open ones. Default passwords were tried once on the database; nothing was changed on any device.
