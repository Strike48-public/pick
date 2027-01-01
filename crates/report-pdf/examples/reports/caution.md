---
scope: "192.168.1.0/24"
source: "demo-laptop"
hosts: 12
services: 9
severity:
  medium: 1
  low: 2
---
## 🟡 Use with caution

### Your network at a glance

```mermaid
graph TD
    YOU["This computer<br/>192.168.1.20"] --> GW["Router<br/>192.168.1.1"]
    GW --- NAS["Storage box<br/>No password"]
    GW --- PRN["Printer<br/>Open admin page"]
    GW --- REST["9 other devices<br/>Nothing found"]
    classDef medium fill:#f9ab00,color:#000
    classDef low fill:#fde293,color:#000
    class NAS medium
    class PRN low
```

### The verdict: is anything malicious?

Probably not. We saw no sign of an attacker, but one device shares files with anyone on your Wi-Fi.

### How this could impact you

| Scenario | Risk to you |
|---|---|
| A guest opens the files on your storage box | **Medium risk** — anything you store there can be read |
| Someone changes the printer's settings | **Low direct risk** — annoying, but your own computer is not touched |

**The network's vulnerabilities are the attack surface. You are one of the targets on that surface.** A weakness in a device your traffic passes through is a weakness in your connection.

### What we recommend

Set a password on the storage box today.

### Details

#### Scope and method

- Subnet `192.168.1.0/24`, ARP sweep, then the 1000 most common TCP ports
- Service banners were read; no passwords were guessed
- Started 11:42, finished 11:49

#### Devices

| IP | Name | Vendor | Open services |
|---|---|---|---|
| `192.168.1.1` | router | Example Networks | DNS :53, HTTPS :443 |
| `192.168.1.5` | storage-box | Example Storage | SMB :445, HTTP :80 |
| `192.168.1.9` | printer | Example Print | HTTP :80, IPP :631 |
| `192.168.1.20` | demo-laptop | | this computer |

#### Findings

1. **Storage box shares files without a password** (medium)
   - Evidence: a guest session listed 3 shares: `photos`, `backup`, `scans`
   - Fix: turn off guest access in the box's settings
2. **Printer admin page has no login** (low)
   - Evidence: `GET /admin` answered `200 OK`
   - Fix: set an admin password

```
$ smbclient -N -L //192.168.1.5
  Sharename   Type   Comment
  photos      Disk   Family photos
  backup      Disk   Nightly backup
```

> Not tested: devices that were switched off during the scan.
