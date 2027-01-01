## [!] Use with caution

This network has the normal unknowns of a public network. Take basic precautions like using a VPN and avoiding sensitive logins.

### Your network at a glance

```mermaid
graph TD
    YOU["Your device<br/>192.0.2.20"]
    GW["Gateway / Router<br/>192.0.2.1"]
    YOU --> GW
    D0["kitchen-tablet<br/>192.0.2.44<br/>SUSPICIOUS"]
    GW --- D0
    class D0 suspicious
    D1["printer<br/>192.0.2.9"]
    GW --- D1
    D2["02:00:00:aa:bb:01<br/>192.0.2.12"]
    GW --- D2
    D3["Example Phones Inc.<br/>192.0.2.13"]
    GW --- D3
    D4["192.0.2.14"]
    GW --- D4
    D5["office-nas-with-a-rather-long-hostname<br/>192.0.2.15"]
    GW --- D5
    D6["lamp<br/>192.0.2.16"]
    GW --- D6
    D7["doorbell<br/>192.0.2.17"]
    GW --- D7
    D8["speaker<br/>192.0.2.18"]
    GW --- D8
    D9["tv<br/>192.0.2.19"]
    GW --- D9
    D10["laptop-2<br/>192.0.2.21"]
    GW --- D10
    D11["laptop-3<br/>192.0.2.22"]
    GW --- D11
    MORE["+8 more device(s)"]
    GW --- MORE
    classDef you fill:#1e40af,stroke:#1e3a8a,color:#fff
    classDef gw fill:#374151,stroke:#1f2937,color:#fff
    classDef suspicious fill:#e8710a,stroke:#b45309,color:#fff
    classDef malicious fill:#d93025,stroke:#7f1d1d,color:#fff
    class YOU you
    class GW gw
```

### The verdict: is anything malicious?

Probably not malicious: DNS answers were not changed and the router has no bad reputation. One device (kitchen-tablet at 192.0.2.44) behaves in a way worth a look.

### How this could impact you

| Scenario | Risk to you |
|----------|-------------|
| A suspicious device on this network tries to reach yours | **Medium risk** — devices here can talk to each other |

### What we recommend

Use a VPN and avoid sensitive logins here.

### Details

| Check | Result | Details |
|-------|--------|--------|
| DNS Integrity | Passed | Answers match a trusted resolver |
| Router Threat Intelligence | Passed | No reports for 192.0.2.1 |
| Devices | Warning | 1 of 20 devices is worth a look |

*Your device `192.0.2.20` connects through gateway `192.0.2.1`. 20 other device(s) seen on this network.*

**All recommendations**

- **Use a VPN (High)** - Your traffic passes through equipment you do not control. _Turn on a VPN before you log in anywhere._

<sub>Checked 2027-01-01 12:00:00 UTC</sub>
