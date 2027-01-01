---
scope: "192.0.2.0/24"
source: "demo-laptop"
hosts: 4
services: 2
---
## 🟢 Looks safe

### Your network at a glance

```mermaid
graph TD
    ME["demo-laptop<br/>192.0.2.20"] -->|scanned| LAN
    subgraph LAN["Home network 192.0.2.0/24"]
        GW["Router<br/>192.0.2.1"] --- TV["Living room TV<br/>192.0.2.31"]
        GW --- REST["2 other devices — nothing exposed"]
    end
```

### The verdict: is anything malicious?

Probably not: DNS answers were not hijacked and no device was impersonating the router. We also saw no weakness that would make an attack easy.

### How this could impact you

Nothing we found gives someone a way in.

### What we recommend

You can use this network; scan it again if new devices join.

### Details

#### Devices that answered

| Device | IP | Open services |
|---|---|---|
| Router | `192.0.2.1` | HTTPS :443 |
| Living room TV | `192.0.2.31` | Cast :8009 |

Scope: `192.0.2.0/24`, the 1000 most common TCP ports.
