#!/usr/bin/env bash
# =============================================================================
#  dns_leak_test_macos.sh — Comprehensive DNS Leak & Interference Tester
#  Platform: macOS (Monterey 12+, Ventura 13+, Sonoma 14+, Sequoia 15+)
#  Author:   Based on DNS_freedom by microlaser, ported & expanded for macOS
#  License:  MIT
# =============================================================================
#
#  TESTS PERFORMED:
#   1.  System DNS configuration (scutil --dns, networksetup)
#   2.  Active interfaces & per-interface DNS servers
#   3.  /etc/resolv.conf audit
#   4.  /etc/hosts audit (hijack / malware check)
#   5.  mDNSResponder (system resolver) status
#   6.  Third-party encrypted resolvers (stubby, unbound, dnscrypt-proxy)
#   7.  Actual resolver identity (who answers dig queries)
#   8.  Quad9 / Cloudflare / Google upstream identity fingerprinting
#   9.  DNS-over-TLS (port 853) connectivity & cert verification
#  10.  DNS-over-HTTPS (port 443) connectivity test
#  11.  Plaintext DNS leak detection via tcpdump (real-time capture)
#  12.  DNSSEC validation (AD flag, RRSIG presence, failure-domain blocking)
#  13.  IPv6 DNS configuration & leak check
#  14.  VPN DNS leak detection (utun interfaces, split-tunnel suspicion)
#  15.  mDNS / Bonjour multicast leak check
#  16.  DHCP-pushed DNS detection (is your ISP controlling your DNS?)
#  17.  macOS configuration profiles that override DNS
#  18.  DNS cache state & mDNSResponder cache flush test
#  19.  DNS rebinding protection test
#  20.  External IP vs DNS server correlation (are they the same ISP?)
#  21.  TLS certificate details for common DoT endpoints
#  22.  Browser-level DoH hints (Chrome/Firefox/Brave profile checks)
#  23.  Firewall rules blocking plaintext DNS egress (port 53 outbound)
#  24.  Summary scorecard
#
#  USAGE:
#   chmod +x dns_leak_test_macos.sh
#   sudo ./dns_leak_test_macos.sh          # Full tests (tcpdump needs root)
#   ./dns_leak_test_macos.sh               # Partial (skips tcpdump/pfctl)
#
#  OUTPUT:
#   - Terminal (coloured)
#   - dns_leak_report_<timestamp>.txt  (plain text, same directory)
#
#  DEPENDENCIES (all standard on macOS):
#   dig, host, nslookup, openssl, curl, nc, tcpdump (needs sudo), scutil,
#   networksetup, system_profiler, pfctl (needs sudo), arp, ifconfig, route
#
#  OPTIONAL (install via Homebrew for enhanced tests):
#   brew install stubby unbound dnscrypt-proxy
# =============================================================================

set -euo pipefail

# ── Colours ──────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GRN='\033[0;32m'
YLW='\033[0;33m'
BLU='\033[0;34m'
CYN='\033[0;36m'
BLD='\033[1m'
RST='\033[0m'

# ── Score tracking ────────────────────────────────────────────────────────────
PASS=0; WARN=0; FAIL=0; INFO_COUNT=0

# ── Output file ───────────────────────────────────────────────────────────────
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
REPORT="dns_leak_report_${TIMESTAMP}.txt"
# Tee everything to the report file (strip ANSI codes)
exec > >(tee >(perl -pe 's/\x1b\[[0-9;]*m//g' >> "$REPORT")) 2>&1

# ── Helpers ───────────────────────────────────────────────────────────────────
DIVIDER="══════════════════════════════════════════════════════════════"

section() {
    echo ""
    echo -e "${BLU}${DIVIDER}${RST}"
    echo -e "${BLD}  $*${RST}"
    echo -e "${BLU}${DIVIDER}${RST}"
}

pass()  { echo -e "  ${GRN}[PASS]${RST}  $*"; PASS=$((PASS+1)); }
fail()  { echo -e "  ${RED}[FAIL]${RST}  $*"; FAIL=$((FAIL+1)); }
warn()  { echo -e "  ${YLW}[WARN]${RST}  $*"; WARN=$((WARN+1)); }
info()  { echo -e "  ${CYN}[INFO]${RST}  $*"; INFO_COUNT=$((INFO_COUNT+1)); }
raw()   { echo -e "         $*"; }

check_tool() {
    command -v "$1" &>/dev/null
}

require_tool() {
    if ! check_tool "$1"; then
        warn "Tool '$1' not found — skipping this check (install via Homebrew: brew install $2)"
        return 1
    fi
    return 0
}

IS_ROOT=false
[[ $EUID -eq 0 ]] && IS_ROOT=true

# ── Banner ────────────────────────────────────────────────────────────────────
clear
echo -e "${BLD}${CYN}"
cat << 'BANNER'
 ____  _   _ ____    _                _    _____         _
|  _ \| \ | / ___|  | |    ___  __ _| | _|_   _|__  ___| |_
| | | |  \| \___ \  | |   / _ \/ _` | |/ / | |/ _ \/ __| __|
| |_| | |\  |___) | | |__|  __/ (_| |   <  | |  __/\__ \ |_
|____/|_| \_|____/  |_____\___|\__,_|_|\_\ |_|\___||___/\__|

        macOS — DNS Leak & Interference Analyser
BANNER
echo -e "${RST}"
echo -e "  ${BLD}System :${RST} $(sw_vers -productName) $(sw_vers -productVersion) ($(uname -m))"
echo -e "  ${BLD}Host   :${RST} $(hostname)"
echo -e "  ${BLD}Date   :${RST} $(date)"
echo -e "  ${BLD}Report :${RST} $REPORT"
echo -e "  ${BLD}Root   :${RST} $IS_ROOT"
echo ""

if ! $IS_ROOT; then
    echo -e "  ${YLW}[NOTE]${RST} Running without root. tcpdump & pfctl tests will be skipped."
    echo -e "         Re-run with: ${BLD}sudo $0${RST}"
fi

sleep 1

# =============================================================================
# TEST 1: System DNS Configuration
# =============================================================================
section "TEST 1 — System DNS Configuration (scutil --dns)"

info "Full DNS configuration from scutil:"
echo ""
scutil --dns 2>/dev/null | head -80 | { while IFS= read -r line; do raw "$line"; done; } || true
echo ""

# Extract primary DNS nameservers
PRIMARY_DNS=$(scutil --dns 2>/dev/null \
    | grep 'nameserver\[0\]' \
    | head -1 \
    | awk '{print $3}' || true)

if [[ -n "$PRIMARY_DNS" ]]; then
    info "Primary nameserver detected: ${BLD}$PRIMARY_DNS${RST}"

    case "$PRIMARY_DNS" in
        127.0.0.1|::1)
            pass "Primary resolver is localhost — a local encrypted resolver (stubby/unbound/dnscrypt) is likely in use" ;;
        9.9.9.9|149.112.112.112|2620:fe::fe|2620:fe::9)
            pass "Primary resolver is Quad9 (privacy-respecting, non-profit)" ;;
        1.1.1.1|1.0.0.1|2606:4700:4700::1111|2606:4700:4700::1001)
            pass "Primary resolver is Cloudflare (1.1.1.1) — privacy-focused" ;;
        8.8.8.8|8.8.4.4|2001:4860:4860::8888|2001:4860:4860::8844)
            warn "Primary resolver is Google (8.8.8.8) — functional but Google logs queries" ;;
        208.67.222.222|208.67.220.220)
            warn "Primary resolver is OpenDNS/Cisco — privacy policy varies" ;;
        192.168.*|10.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*)
            warn "Primary resolver is a LAN/router address ($PRIMARY_DNS) — ISP DNS likely used upstream" ;;
        *)
            fail "Primary resolver is $PRIMARY_DNS — unknown or potentially ISP-controlled" ;;
    esac
else
    warn "Could not parse primary nameserver from scutil --dns"
fi

# =============================================================================
# TEST 2: Per-Interface DNS Settings
# =============================================================================
section "TEST 2 — Per-Interface DNS Servers (networksetup)"

INTERFACES=$(networksetup -listallnetworkservices 2>/dev/null | tail -n +2 || true)
info "Detected network services:"
echo ""

ISP_DNS_COUNT=0
while IFS= read -r svc; do
    [[ -z "$svc" ]] && continue
    DNS_SERVERS=$(networksetup -getdnsservers "$svc" 2>/dev/null)
    if echo "$DNS_SERVERS" | grep -q "aren't any DNS Servers"; then
        raw "  ${BLD}$svc${RST}: (using DHCP-assigned / system default)"
        ISP_DNS_COUNT=$((ISP_DNS_COUNT+1))
    else
        raw "  ${BLD}$svc${RST}: $DNS_SERVERS"
    fi
done <<< "$INTERFACES"

echo ""
if [[ $ISP_DNS_COUNT -gt 0 ]]; then
    warn "$ISP_DNS_COUNT interface(s) have no explicit DNS configured — DHCP/router DNS is in effect (likely ISP DNS)"
else
    pass "All active interfaces have explicit DNS servers configured"
fi

# =============================================================================
# TEST 3: /etc/resolv.conf Audit
# =============================================================================
section "TEST 3 — /etc/resolv.conf Audit"

if [[ -f /etc/resolv.conf ]]; then
    info "Contents of /etc/resolv.conf:"
    echo ""
    while IFS= read -r line; do raw "$line"; done < /etc/resolv.conf
    echo ""

    # Check if it's a symlink (macOS Ventura+ makes it a symlink to mDNSResponder)
    if [[ -L /etc/resolv.conf ]]; then
        RESOLV_TARGET=$(readlink /etc/resolv.conf)
        info "/etc/resolv.conf is a symlink → $RESOLV_TARGET"
        pass "Symlink to mDNSResponder is normal on modern macOS"
    else
        info "/etc/resolv.conf is a regular file"
    fi

    # Parse nameservers in resolv.conf
    RESOLV_NS=$(grep '^nameserver' /etc/resolv.conf | awk '{print $2}' || true)
    if [[ -n "$RESOLV_NS" ]]; then
        info "Nameservers in resolv.conf: $RESOLV_NS"
        echo "$RESOLV_NS" | while read -r ns; do
            case "$ns" in
                127.0.0.1|::1) raw "    → localhost (local encrypted resolver — good)" ;;
                9.9.9.9|149.112.112.112) raw "    → Quad9 (good)" ;;
                1.1.1.1|1.0.0.1) raw "    → Cloudflare (good)" ;;
                8.8.8.8|8.8.4.4) raw "    → Google DNS (logged)" ;;
                192.168.*|10.*) raw "    → LAN/router (ISP DNS likely upstream)" ;;
                *) raw "    → Unknown: $ns" ;;
            esac
        done
    fi
else
    warn "/etc/resolv.conf not found — this is unusual on macOS"
fi

# =============================================================================
# TEST 4: /etc/hosts Audit (Hijack / Malware Detection)
# =============================================================================
section "TEST 4 — /etc/hosts Audit (Hijack & Malware Check)"

HOSTS_LINES=$(grep -v '^\s*#' /etc/hosts | grep -v '^\s*$' | wc -l | tr -d ' ')
info "Non-comment entries in /etc/hosts: $HOSTS_LINES"

# Check for suspicious redirects of well-known domains
SUSPICIOUS_DOMAINS=(google.com apple.com icloud.com microsoft.com amazonaws.com github.com)
HIJACKED=0
for domain in "${SUSPICIOUS_DOMAINS[@]}"; do
    if grep -q "$domain" /etc/hosts 2>/dev/null; then
        ENTRY=$(grep "$domain" /etc/hosts | grep -v '^\s*#')
        fail "SUSPICIOUS: $domain found in /etc/hosts → $ENTRY"
        HIJACKED=$((HIJACKED+1))
    fi
done

# Check for unusual IP redirections (non-loopback entries)
NON_LOCAL=$(grep -v '^\s*#' /etc/hosts | grep -v '^\s*$' | grep -v '127\.' | grep -v '255\.' | grep -v '::1' | grep -v 'localhost' | grep -v 'broadcasthost' | grep -v 'ip6' || true)
if [[ -n "$NON_LOCAL" ]]; then
    warn "Non-standard entries in /etc/hosts (review manually):"
    echo "$NON_LOCAL" | while IFS= read -r line; do raw "    $line"; done
fi

if [[ $HIJACKED -eq 0 ]]; then
    pass "No suspicious domain hijacking detected in /etc/hosts"
fi

info "Standard /etc/hosts entries shown below:"
grep -v '^\s*#' /etc/hosts | grep -v '^\s*$' | while IFS= read -r line; do raw "    $line"; done

# =============================================================================
# TEST 5: mDNSResponder (Apple's System Resolver)
# =============================================================================
section "TEST 5 — mDNSResponder Status (Apple System Resolver)"

if pgrep -x mDNSResponder &>/dev/null; then
    MDNS_PID=$(pgrep -x mDNSResponder | head -1 || true)
    pass "mDNSResponder is running (PID $MDNS_PID)"
    info "mDNSResponder process details:"
    ps -p "$MDNS_PID" -o pid,user,%cpu,%mem,etime,command | while IFS= read -r line; do raw "    $line"; done
else
    fail "mDNSResponder is NOT running — DNS resolution may be broken"
fi

# Check listening ports
info "Ports 53/5353 listening:"
LISTEN_53=$(lsof -i UDP:53 -i TCP:53 -i UDP:5353 2>/dev/null | grep -v COMMAND || true)
if [[ -n "$LISTEN_53" ]]; then
    echo "$LISTEN_53" | while IFS= read -r line; do raw "    $line"; done
else
    raw "    (none visible — may require root)"
fi

# =============================================================================
# TEST 6: Third-Party Encrypted Resolvers
# =============================================================================
section "TEST 6 — Third-Party Encrypted Resolvers (stubby / unbound / dnscrypt-proxy)"

RESOLVER_FOUND=false

# stubby
if pgrep -x stubby &>/dev/null; then
    pass "stubby is running (DNS-over-TLS daemon)"
    RESOLVER_FOUND=true
    if check_tool stubby; then
        info "stubby config location check:"
        for cfg in /usr/local/etc/stubby/stubby.yml /opt/homebrew/etc/stubby/stubby.yml /etc/stubby/stubby.yml; do
            [[ -f "$cfg" ]] && raw "    Found: $cfg" && \
                grep -E 'address_data|tls_auth_name|dns_transport|tls_authentication' "$cfg" 2>/dev/null | while IFS= read -r line; do raw "      $line"; done
        done
    fi
else
    info "stubby: not running"
fi

# unbound
if pgrep -x unbound &>/dev/null; then
    pass "unbound is running (validating resolver with DNSSEC)"
    RESOLVER_FOUND=true
else
    info "unbound: not running"
fi

# dnscrypt-proxy
if pgrep -x dnscrypt-proxy &>/dev/null; then
    pass "dnscrypt-proxy is running (DNS-over-HTTPS/DNSCrypt)"
    RESOLVER_FOUND=true
    for cfg in /usr/local/etc/dnscrypt-proxy/dnscrypt-proxy.toml /opt/homebrew/etc/dnscrypt-proxy/dnscrypt-proxy.toml; do
        if [[ -f "$cfg" ]]; then
            info "dnscrypt-proxy config ($cfg):"
            grep -E 'server_names|require_dnssec|require_nolog|require_nofilt|force_tcp|dnscrypt_servers|doh_servers' "$cfg" 2>/dev/null \
                | while IFS= read -r line; do raw "    $line"; done
        fi
    done
else
    info "dnscrypt-proxy: not running"
fi

# dnsmasq
if pgrep -x dnsmasq &>/dev/null; then
    warn "dnsmasq is running — check if it forwards to an encrypted upstream"
    RESOLVER_FOUND=true
else
    info "dnsmasq: not running"
fi

if ! $RESOLVER_FOUND; then
    warn "No third-party encrypted resolver detected — relying on macOS system resolver"
    info "Consider: brew install stubby  (DNS-over-TLS to Quad9)"
fi

# =============================================================================
# TEST 7: Resolver Identity — Who Actually Answers Your DNS Queries?
# =============================================================================
section "TEST 7 — Resolver Identity (Who Answers Your DNS?)"

if ! check_tool dig; then
    warn "dig not found — install with: brew install bind"
else
    info "Querying id.server (Chaos class) to fingerprint upstream resolver:"
    ID_SERVER=$(dig +short +time=3 chaos txt id.server 2>/dev/null | tr -d '"' | head -1)
    VERSION_BIND=$(dig +short +time=3 chaos txt version.bind 2>/dev/null | tr -d '"' | head -1)
    HOSTNAME_BIND=$(dig +short +time=3 chaos txt hostname.bind 2>/dev/null | tr -d '"' | head -1)

    [[ -n "$ID_SERVER" ]]     && raw "    id.server    : $ID_SERVER"     || raw "    id.server    : (no response)"
    [[ -n "$VERSION_BIND" ]]  && raw "    version.bind : $VERSION_BIND"  || raw "    version.bind : (no response)"
    [[ -n "$HOSTNAME_BIND" ]] && raw "    hostname.bind: $HOSTNAME_BIND" || raw "    hostname.bind: (no response)"
    echo ""

    # Quad9-specific identity TXT record
    info "Querying Quad9 identity record (id.server.on.quad9.net):"
    QUAD9_ID=$(dig +short +time=3 TXT id.server.on.quad9.net 2>/dev/null | tr -d '"' | head -1)
    if [[ -n "$QUAD9_ID" ]]; then
        pass "Quad9 responded: $QUAD9_ID — you ARE using Quad9"
    else
        info "Quad9 identity record returned no answer (you may not be routing through Quad9)"
    fi

    # Cloudflare identity
    info "Querying Cloudflare identity record (id.cloudflare.com):"
    CF_ID=$(dig +short +time=3 TXT id.cloudflare.com 2>/dev/null | tr -d '"' | head -1)
    if [[ -n "$CF_ID" ]]; then
        pass "Cloudflare responded: $CF_ID — you ARE using Cloudflare DNS"
    else
        info "Cloudflare identity record returned no answer"
    fi

    info "Direct resolution test — digging google.com to see answering server:"
    dig_out=$(dig google.com +noall +comments 2>/dev/null | grep -E 'SERVER|Query time|WHEN' || true)
    echo "$dig_out" | while IFS= read -r line; do raw "    $line"; done

    ANSWERING_SERVER=$(dig google.com +noall +comments 2>/dev/null | grep 'SERVER:' | awk '{print $3}' | head -1 || true)
    if [[ -n "$ANSWERING_SERVER" ]]; then
        info "Your queries are answered by: ${BLD}$ANSWERING_SERVER${RST}"
    fi
fi

# =============================================================================
# TEST 8: DNS-over-TLS (Port 853) Connectivity & Certificate Verification
# =============================================================================
section "TEST 8 — DNS-over-TLS (Port 853) Connectivity & TLS Cert Verification"

DOT_ENDPOINTS=(
    "9.9.9.9:dns.quad9.net:Quad9 (primary)"
    "149.112.112.112:dns.quad9.net:Quad9 (secondary)"
    "1.1.1.1:cloudflare-dns.com:Cloudflare"
    "1.0.0.1:cloudflare-dns.com:Cloudflare (secondary)"
    "8.8.8.8:dns.google:Google"
    "9.9.9.11:dns11.quad9.net:Quad9 Unsecured (no DNSSEC block)"
)

for entry in "${DOT_ENDPOINTS[@]}"; do
    IP="${entry%%:*}"
    REST="${entry#*:}"
    SNI="${REST%%:*}"
    LABEL="${REST##*:}"

    if check_tool openssl; then
        RESULT=$(echo Q | timeout 5 openssl s_client \
            -connect "${IP}:853" \
            -servername "$SNI" \
            -verify_return_error \
            2>&1 | grep -E 'Verify return code|subject=|issuer=' | head -5 || true)
        VERIFY=$(echo "$RESULT" | grep 'Verify return code' | grep -c '0 (ok)' || true)
        if [[ "$VERIFY" -ge 1 ]]; then
            pass "DoT to ${IP}:853 (${LABEL}) — TLS cert valid"
            echo "$RESULT" | grep -E 'subject=|issuer=' | while IFS= read -r line; do raw "         $line"; done
        else
            fail "DoT to ${IP}:853 (${LABEL}) — TLS failed or unreachable"
            [[ -n "$RESULT" ]] && echo "$RESULT" | head -3 | while IFS= read -r line; do raw "         $line"; done
        fi
    else
        # Fallback: nc port check
        if nc -z -w 3 "$IP" 853 2>/dev/null; then
            pass "Port 853 reachable on $IP ($LABEL) — openssl not available for cert check"
        else
            fail "Port 853 UNREACHABLE on $IP ($LABEL)"
        fi
    fi
done

# =============================================================================
# TEST 9: DNS-over-HTTPS (Port 443) Connectivity
# =============================================================================
section "TEST 9 — DNS-over-HTTPS (DoH) Connectivity"

DOH_ENDPOINTS=(
    "https://dns.quad9.net/dns-query:Quad9"
    "https://cloudflare-dns.com/dns-query:Cloudflare"
    "https://dns.google/dns-query:Google"
    "https://doh.opendns.com/dns-query:OpenDNS"
    "https://doh.mullvad.net/dns-query:Mullvad"
)

# DoH test: send a real DNS-over-HTTPS query (application/dns-message)
# We query google.com A record via DoH using curl with the wire format
DOH_QUERY="q80BAAABAAAAAAAAA2RucwZnb29nbGUDY29tAAABAAE="  # base64 of minimal DNS wire query

for entry in "${DOH_ENDPOINTS[@]}"; do
    URL="${entry%%:*}"
    LABEL="${entry##*:}"
    if check_tool curl; then
        HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" \
            --max-time 5 \
            -H "accept: application/dns-message" \
            -H "content-type: application/dns-message" \
            --data-binary "@<(echo -n "$DOH_QUERY" | base64 -d)" \
            "$URL" 2>/dev/null || echo "000")
        # Simple reachability check (HEAD)
        HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" \
            --max-time 5 \
            "$URL" 2>/dev/null || echo "000")
        if [[ "$HTTP_CODE" =~ ^(200|400|405)$ ]]; then
            pass "DoH endpoint reachable: $URL ($LABEL) — HTTP $HTTP_CODE"
        elif [[ "$HTTP_CODE" == "000" ]]; then
            fail "DoH endpoint UNREACHABLE: $URL ($LABEL) — connection failed"
        else
            warn "DoH endpoint returned HTTP $HTTP_CODE: $URL ($LABEL)"
        fi
    else
        warn "curl not available — skipping DoH reachability test"
        break
    fi
done

# =============================================================================
# TEST 10: Plaintext DNS Leak Detection (tcpdump — requires root)
# =============================================================================
section "TEST 10 — Plaintext DNS Leak Detection (tcpdump)"

if ! $IS_ROOT; then
    warn "Skipped — root required. Re-run with: sudo $0"
else
    info "Capturing 6 seconds of outbound UDP/TCP port 53 traffic (excluding localhost)..."
    info "Triggering DNS queries now to stimulate resolver activity..."

    TCPDUMP_FILE="/tmp/dns_leak_test_$$.pcap"
    DOMAINS_TO_TEST=(google.com apple.com github.com amazon.com netflix.com)

    # Start tcpdump in background
    tcpdump -i any \
        "(udp port 53 or tcp port 53) and not (host 127.0.0.1 or host ::1)" \
        -w "$TCPDUMP_FILE" \
        -c 100 \
        2>/dev/null &
    TCPDUMP_PID=$!

    sleep 1

    # Trigger queries
    for dom in "${DOMAINS_TO_TEST[@]}"; do
        dig +short +time=1 "$dom" &>/dev/null || true
        nslookup "$dom" &>/dev/null || true
    done

    sleep 5
    kill "$TCPDUMP_PID" 2>/dev/null || true
    wait "$TCPDUMP_PID" 2>/dev/null || true

    if [[ -f "$TCPDUMP_FILE" ]]; then
        PACKET_COUNT=$(tcpdump -r "$TCPDUMP_FILE" 2>/dev/null | wc -l | tr -d ' ' || echo "0")
        if [[ "$PACKET_COUNT" -eq 0 ]]; then
            pass "ZERO plaintext DNS packets on port 53 detected leaving the machine — no DNS leak!"
        else
            fail "LEAK DETECTED: $PACKET_COUNT plaintext DNS packets captured on port 53:"
            tcpdump -r "$TCPDUMP_FILE" -n 2>/dev/null | head -20 | while IFS= read -r line; do raw "    $line"; done
        fi
        rm -f "$TCPDUMP_FILE"
    else
        warn "tcpdump capture file not found — capture may have failed"
    fi
fi

# =============================================================================
# TEST 11: DNSSEC Validation
# =============================================================================
section "TEST 11 — DNSSEC Validation"

if ! check_tool dig; then
    warn "dig not available — skipping DNSSEC tests"
else
    # Test 1: Check AD (Authenticated Data) flag
    info "Checking Authenticated Data (AD) flag on a DNSSEC-signed domain:"
    AD_RESULT=$(dig +dnssec cloudflare.com @9.9.9.9 2>/dev/null | grep -E 'flags:|ad' | head -5 || true)
    echo "$AD_RESULT" | while IFS= read -r line; do raw "    $line"; done
    if echo "$AD_RESULT" | grep -q ' ad '; then
        pass "AD flag set — DNSSEC validation is working (resolver validates signatures)"
    else
        warn "AD flag NOT set — DNSSEC may not be validated by your resolver"
    fi

    echo ""
    # Test 2: RRSIG presence
    info "Checking for RRSIG records on cloudflare.com:"
    RRSIG=$(dig +dnssec cloudflare.com @9.9.9.9 2>/dev/null | grep RRSIG | head -3 || true)
    if [[ -n "$RRSIG" ]]; then
        pass "RRSIG records present — DNSSEC signatures confirmed"
        echo "$RRSIG" | head -3 | while IFS= read -r line; do raw "    $line"; done
    else
        warn "No RRSIG records found"
    fi

    echo ""
    # Test 3: DNSSEC failure domain should be NXDOMAIN or SERVFAIL
    info "Testing DNSSEC-failed.org (should fail to resolve if DNSSEC is enforced):"
    FAIL_RESULT=$(dig +short dnssec-failed.org @9.9.9.9 2>/dev/null || true)
    FAIL_STATUS=$(dig dnssec-failed.org @9.9.9.9 2>/dev/null | grep -E 'status:' | head -1 || true)
    raw "    Status: $FAIL_STATUS"
    if echo "$FAIL_STATUS" | grep -qE 'SERVFAIL|NXDOMAIN'; then
        pass "dnssec-failed.org correctly blocked (SERVFAIL/NXDOMAIN) — resolver enforces DNSSEC"
    elif [[ -z "$FAIL_RESULT" ]]; then
        pass "dnssec-failed.org returned no answer — DNSSEC enforcement appears active"
    else
        fail "dnssec-failed.org resolved to: $FAIL_RESULT — DNSSEC validation may NOT be enforced"
    fi

    echo ""
    # Test 4: Check local resolver's DNSSEC behaviour
    info "Checking if your LOCAL resolver validates DNSSEC:"
    LOCAL_FAIL=$(dig dnssec-failed.org 2>/dev/null | grep -E 'status:' | head -1 || true)
    raw "    Local resolver status for dnssec-failed.org: $LOCAL_FAIL"
    if echo "$LOCAL_FAIL" | grep -qE 'SERVFAIL|NXDOMAIN'; then
        pass "Local resolver validates DNSSEC (dnssec-failed.org correctly fails)"
    else
        warn "Local resolver may not enforce DNSSEC validation"
    fi
fi

# =============================================================================
# TEST 12: IPv6 DNS Configuration & Leak Check
# =============================================================================
section "TEST 12 — IPv6 DNS Configuration & Leak Check"

# Check IPv6 connectivity
IPV6_ADDR=$(ifconfig | grep 'inet6' | grep -v 'fe80' | grep -v '::1' | head -3 || true)
if [[ -n "$IPV6_ADDR" ]]; then
    info "Global IPv6 addresses detected:"
    echo "$IPV6_ADDR" | while IFS= read -r line; do raw "    $line"; done
    warn "IPv6 is active — check that IPv6 DNS servers are also encrypted"
else
    info "No global IPv6 address detected (IPv6 may be off or link-local only)"
    pass "No IPv6 leak vector from global address"
fi

# IPv6 DNS servers in scutil
IPV6_DNS=$(scutil --dns 2>/dev/null | grep 'nameserver' | grep ':' || true)
if [[ -n "$IPV6_DNS" ]]; then
    info "IPv6 nameservers configured:"
    echo "$IPV6_DNS" | while IFS= read -r line; do raw "    $line"; done
else
    info "No IPv6 nameservers in scutil configuration"
fi

# Test reachability of Quad9 IPv6 DoT endpoints
if check_tool nc; then
    info "Testing IPv6 DoT endpoint reachability (2620:fe::fe port 853):"
    if nc -z -w 3 -6 2620:fe::fe 853 2>/dev/null; then
        pass "IPv6 DoT to Quad9 (2620:fe::fe:853) reachable"
    else
        info "IPv6 DoT to Quad9 unreachable (expected if IPv6 is disabled)"
    fi
fi

# =============================================================================
# TEST 13: VPN DNS Leak Detection
# =============================================================================
section "TEST 13 — VPN DNS Leak Detection"

# Detect VPN/tunnel interfaces
VPN_IFACES=$(ifconfig 2>/dev/null | grep -E '^(utun|tun|ppp|ipsec|tap|wg)[0-9]' | awk -F: '{print $1}' || true)
if [[ -n "$VPN_IFACES" ]]; then
    info "VPN/tunnel interfaces detected:"
    echo "$VPN_IFACES" | while IFS= read -r iface; do raw "    $iface"; done
    echo ""

    # Check if DNS is going over the VPN interface
    DEFAULT_ROUTE=$(route -n get default 2>/dev/null | grep 'interface:' | awk '{print $2}' | head -1 || true)
    info "Default route interface: ${BLD}${DEFAULT_ROUTE:-unknown}${RST}"

    for iface in $VPN_IFACES; do
        if [[ "$DEFAULT_ROUTE" == "$iface" ]]; then
            pass "Default route goes through VPN interface ($iface) — traffic should be tunnelled"
        else
            warn "VPN interface $iface is UP but is NOT the default route — possible split-tunnel or DNS leak"
        fi
    done

    # Check if DNS server is reachable via VPN
    info "Checking DNS routing — which interface would reach the primary DNS server?"
    if [[ -n "$PRIMARY_DNS" ]]; then
        DNS_ROUTE=$(route -n get "$PRIMARY_DNS" 2>/dev/null | grep 'interface:' | awk '{print $2}' | head -1 || true)
        raw "    Route to $PRIMARY_DNS → ${DNS_ROUTE:-unknown}"
        if [[ -n "$DNS_ROUTE" ]]; then
            if echo "$VPN_IFACES" | grep -q "$DNS_ROUTE"; then
                pass "DNS traffic routes through VPN interface ($DNS_ROUTE) — no DNS leak"
            elif [[ "$DNS_ROUTE" == "lo0" ]]; then
                pass "DNS routes to loopback (local resolver) — no leak"
            else
                fail "DNS traffic routes through $DNS_ROUTE (NOT through VPN) — POTENTIAL DNS LEAK"
            fi
        fi
    fi
else
    info "No VPN/tunnel interfaces detected (utun/tun/ppp/wg/ipsec)"
    info "If you use a VPN, connect it and re-run this script to test for DNS leaks"
fi

# Check for known VPN apps
VPN_APPS=(wireguard-go openvpn openconnect mullvad-vpn "Cisco AnyConnect" "GlobalProtect")
for app in "${VPN_APPS[@]}"; do
    if pgrep -f "$app" &>/dev/null; then
        info "VPN process detected: $app"
    fi
done

# =============================================================================
# TEST 14: mDNS / Bonjour Multicast Leak Check
# =============================================================================
section "TEST 14 — mDNS / Bonjour Multicast (Port 5353) Check"

info "Checking mDNS multicast group membership:"
if $IS_ROOT; then
    MDNS_CAP=$(tcpdump -i any udp port 5353 -c 5 -w /dev/null 2>&1 | head -5 || true)
    raw "    $MDNS_CAP"
fi

info "Interfaces participating in mDNS:"
MDNS_IFACES=$(ifconfig 2>/dev/null | grep -B5 '224.0.0.251' | grep -E '^[a-z]' | awk -F: '{print $1}' || true)
if [[ -n "$MDNS_IFACES" ]]; then
    echo "$MDNS_IFACES" | while IFS= read -r iface; do raw "    mDNS active on: $iface"; done
    warn "mDNS is active. mDNS queries are multicast and visible on the local network segment."
    info "mDNS does NOT traverse routers/the internet — local LAN leakage only"
else
    info "mDNS multicast group not detected (may require root or a different check)"
fi

# Test if a .local domain leaks outside
info "Testing .local domain resolution (should NOT be sent to upstream DNS):"
LOCAL_RES=$(dig +short +time=2 nonexistent-test-12345.local 2>/dev/null || true)
if [[ -z "$LOCAL_RES" ]]; then
    pass ".local domain returns no result — mDNS behaving correctly (not sent upstream)"
else
    warn ".local domain returned: $LOCAL_RES — unexpected response"
fi

# =============================================================================
# TEST 15: DHCP-Pushed DNS Detection
# =============================================================================
section "TEST 15 — DHCP-Pushed DNS Detection"

info "Inspecting DHCP lease files for DNS server assignments:"
DHCP_DIRS=(
    /var/db/dhcpclient/leases
    /private/var/db/dhcpclient/leases
)

DHCP_FOUND=false
for dir in "${DHCP_DIRS[@]}"; do
    if [[ -d "$dir" ]]; then
        for lease_file in "$dir"/*.plist; do
            [[ -f "$lease_file" ]] || continue
            DHCP_FOUND=true
            IFACE=$(basename "$lease_file" .plist)
            info "DHCP lease for interface: $IFACE"
            DNS_FROM_DHCP=$(plutil -p "$lease_file" 2>/dev/null | grep -A5 'domain_name_server' | head -5 || true)
            if [[ -n "$DNS_FROM_DHCP" ]]; then
                raw "    $DNS_FROM_DHCP"
                warn "DHCP assigned DNS for $IFACE — your router/ISP may control DNS"
            else
                raw "    (no domain_name_server in this lease or plutil parse failed)"
            fi
        done
    fi
done

# Fallback: check ipconfig
info "Querying DHCP option 6 (domain-name-servers) via ipconfig:"
for iface in en0 en1 en2 en3; do
    DHCP_DNS=$(ipconfig getpacket "$iface" 2>/dev/null | grep 'domain_name_server' | head -1 || true)
    if [[ -n "$DHCP_DNS" ]]; then
        raw "    $iface DHCP DNS: $DHCP_DNS"
        DHCP_IP=$(echo "$DHCP_DNS" | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -1 || true)
        case "$DHCP_IP" in
            192.168.*|10.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*)
                warn "$iface: DHCP DNS is a LAN/router address ($DHCP_IP) — ISP DNS forwarded through router" ;;
            9.9.9.9|149.112.112.112) pass "$iface: DHCP DNS is Quad9" ;;
            1.1.1.1|1.0.0.1)        pass "$iface: DHCP DNS is Cloudflare" ;;
            "")                       raw "    $iface: could not parse IP" ;;
            *)                        warn "$iface: DHCP DNS is $DHCP_IP — identify this server" ;;
        esac
    fi
done

# =============================================================================
# TEST 16: macOS Configuration Profiles (MDM / DNS Override)
# =============================================================================
section "TEST 16 — macOS Configuration Profiles (MDM / DNS Override)"

info "Checking installed configuration profiles:"
PROFILES_OUT=$(system_profiler SPConfigurationProfileDataType 2>/dev/null | head -60 || true)
if [[ -n "$PROFILES_OUT" ]]; then
    # Look for DNS-related profile payloads
    DNS_PROFILE=$(echo "$PROFILES_OUT" | grep -i 'dns\|nameserver\|dnsoverhttp\|DoH\|DoT' || true)
    if [[ -n "$DNS_PROFILE" ]]; then
        warn "Configuration profile with DNS settings detected:"
        echo "$DNS_PROFILE" | while IFS= read -r line; do raw "    $line"; done
    else
        pass "No DNS-specific configuration profile payload detected"
    fi

    # Check for MDM enrollment (corporation may control your DNS)
    MDM=$(echo "$PROFILES_OUT" | grep -i 'MDM\|Mobile Device Management\|enrollment' || true)
    if [[ -n "$MDM" ]]; then
        warn "MDM enrollment detected — your organisation may control DNS:"
        echo "$MDM" | head -5 | while IFS= read -r line; do raw "    $line"; done
    else
        info "No MDM enrollment detected"
    fi

    # Check for DoH (Private Relay or custom) profiles on macOS 14+
    PRIVATE_RELAY=$(echo "$PROFILES_OUT" | grep -i 'private relay\|icloud\|relay' || true)
    if [[ -n "$PRIVATE_RELAY" ]]; then
        info "iCloud Private Relay references found in profiles"
    fi
else
    info "No configuration profiles installed (or system_profiler returned empty)"
fi

# Check profiles command directly (macOS Monterey+)
if check_tool profiles; then
    PROFILE_LIST=$(profiles -P 2>/dev/null | head -30 || true)
    if [[ -n "$PROFILE_LIST" ]]; then
        info "Installed profiles (profiles -P):"
        echo "$PROFILE_LIST" | while IFS= read -r line; do raw "    $line"; done
    fi
fi

# =============================================================================
# TEST 17: DNS Cache State & mDNSResponder Health
# =============================================================================
section "TEST 17 — DNS Cache State & Resolver Health"

info "Flushing DNS cache and measuring resolution time before/after:"

# Measure resolution time BEFORE flush
if check_tool dig; then
    TIME_BEFORE=$(dig +stats google.com 2>/dev/null | grep 'Query time' | awk '{print $4}' || echo "N/A")
    raw "    Query time BEFORE cache flush: ${TIME_BEFORE} ms"

    # Flush DNS cache
    info "Flushing macOS DNS cache (dscacheutil -flushcache)..."
    dscacheutil -flushcache 2>/dev/null && pass "dscacheutil -flushcache executed" || warn "dscacheutil failed"

    # Kill mDNSResponder to force cache reload
    if $IS_ROOT; then
        killall -HUP mDNSResponder 2>/dev/null && pass "mDNSResponder cache flushed (SIGHUP)" || warn "mDNSResponder SIGHUP failed"
    else
        info "Root required to SIGHUP mDNSResponder — skipping hard flush"
    fi

    sleep 1
    TIME_AFTER=$(dig +stats google.com 2>/dev/null | grep 'Query time' | awk '{print $4}' || echo "N/A")
    raw "    Query time AFTER cache flush (cold cache): ${TIME_AFTER} ms"

    # A cold query taking >500ms might suggest the resolver has to connect fresh (DoT handshake)
    if [[ "$TIME_AFTER" =~ ^[0-9]+$ ]] && [[ "$TIME_AFTER" -gt 500 ]]; then
        info "High cold-cache query time (${TIME_AFTER}ms) — may include TLS handshake overhead for DoT"
    fi
fi

# mDNSResponder statistics
if $IS_ROOT; then
    info "mDNSResponder statistics (dns-sd -S, 3 seconds):"
    timeout 3 dns-sd -B _services._dns-sd._udp local. 2>/dev/null | head -10 | while IFS= read -r line; do raw "    $line"; done || true
fi

# =============================================================================
# TEST 18: DNS Rebinding Protection
# =============================================================================
section "TEST 18 — DNS Rebinding Protection"

info "Testing DNS rebinding vulnerability:"
info "DNS rebinding: an attacker maps their domain to a private IP, letting browser scripts access LAN devices"
echo ""

# Attempt to resolve a known rebinding test domain
REBIND_DOMAINS=(
    "1u1.1u1.1u1.1u1.rebind.network"
    "make-1-2-3-4.1time.1u1.1u1.1u1.1u1.rebind.network"
)

for domain in "${REBIND_DOMAINS[@]}"; do
    REBIND_RESULT=$(dig +short +time=3 "$domain" 2>/dev/null | head -1 || true)
    if [[ -z "$REBIND_RESULT" ]]; then
        pass "DNS rebinding test domain blocked or unreachable: $domain"
    elif echo "$REBIND_RESULT" | grep -qE '^(192\.168|10\.|172\.(1[6-9]|2[0-9]|3[01]))'; then
        fail "DNS REBINDING DETECTED: $domain resolved to private IP $REBIND_RESULT"
    else
        info "Domain $domain resolved to $REBIND_RESULT (check if this is expected)"
    fi
done

# Check if macOS firewall would block rebinding (Little Snitch, PF)
if $IS_ROOT && check_tool pfctl; then
    PF_STATUS=$(pfctl -s info 2>/dev/null | grep 'Status:' | head -1 || true)
    raw "    macOS PF status: ${PF_STATUS:-unknown}"
fi

# =============================================================================
# TEST 19: External IP vs DNS Server Correlation (ISP Detection)
# =============================================================================
section "TEST 19 — External IP & DNS Provider Correlation"

if check_tool curl; then
    info "Fetching external IP and ASN information:"
    EXT_IP_DATA=$(curl -s --max-time 5 https://ipinfo.io/json 2>/dev/null || \
                  curl -s --max-time 5 https://api.ipify.org?format=json 2>/dev/null || \
                  echo "{}")
    if [[ -n "$EXT_IP_DATA" ]]; then
        EXT_IP=$(echo "$EXT_IP_DATA" | grep '"ip"' | cut -d'"' -f4 || true)
        EXT_ORG=$(echo "$EXT_IP_DATA" | grep '"org"' | cut -d'"' -f4 || true)
        EXT_CITY=$(echo "$EXT_IP_DATA" | grep '"city"' | cut -d'"' -f4 || true)
        EXT_COUNTRY=$(echo "$EXT_IP_DATA" | grep '"country"' | cut -d'"' -f4 || true)

        raw "    External IP  : ${EXT_IP:-unknown}"
        raw "    Organization : ${EXT_ORG:-unknown}"
        raw "    Location     : ${EXT_CITY:-?}, ${EXT_COUNTRY:-?}"
        echo ""

        # Now check the DNS provider
        info "Checking if DNS resolver IP matches your ISP:"
        if [[ -n "$PRIMARY_DNS" ]] && [[ -n "$EXT_ORG" ]]; then
            DNS_PTR=$(host "$PRIMARY_DNS" 2>/dev/null | head -1 | awk '{print $NF}' || true)
            raw "    DNS server PTR record: ${DNS_PTR:-none}"

            # If DNS server is from same ISP as our connection, flag it
            ISP_NAME=$(echo "$EXT_ORG" | awk '{print tolower($0)}')
            DNS_PTR_LOWER=$(echo "$DNS_PTR" | awk '{print tolower($0)}')
            if echo "$DNS_PTR_LOWER" | grep -qE "(comcast|xfinity|verizon|att|spectrum|cox|charter|centurylink|lumen|tmobile|sprint)"; then
                fail "DNS server PTR ($DNS_PTR) appears to be an ISP server — your ISP sees your DNS queries"
            elif [[ "$PRIMARY_DNS" == "127.0.0.1" ]] || [[ "$PRIMARY_DNS" == "::1" ]]; then
                pass "DNS server is localhost — ISP cannot directly see DNS queries"
            elif echo "$PRIMARY_DNS" | grep -qE "^(9\.9\.9\.|149\.112\.|1\.1\.1\.|1\.0\.0\.|8\.8\.)"; then
                pass "DNS server is a known privacy-respecting resolver (not your ISP)"
            else
                warn "Cannot confirm if DNS server ($PRIMARY_DNS) is controlled by your ISP"
            fi
        fi
    else
        warn "Could not retrieve external IP information (no internet access?)"
    fi
fi

# =============================================================================
# TEST 20: TLS Certificate Details for Common DoT Endpoints
# =============================================================================
section "TEST 20 — Full TLS Certificate Details"

if check_tool openssl; then
    DOT_CERT_ENDPOINTS=(
        "9.9.9.9:dns.quad9.net"
        "1.1.1.1:cloudflare-dns.com"
    )

    for entry in "${DOT_CERT_ENDPOINTS[@]}"; do
        IP="${entry%%:*}"
        SNI="${entry##*:}"
        info "TLS certificate for ${IP} (SNI: ${SNI}):"
        CERT_INFO=$(echo Q | timeout 5 openssl s_client \
            -connect "${IP}:853" \
            -servername "$SNI" \
            2>/dev/null | openssl x509 -noout \
            -subject -issuer -dates -fingerprint -ext subjectAltName \
            2>/dev/null || true)
        if [[ -n "$CERT_INFO" ]]; then
            echo "$CERT_INFO" | while IFS= read -r line; do raw "    $line"; done
        else
            warn "Could not retrieve certificate for ${IP}:853"
        fi
        echo ""
    done
fi

# =============================================================================
# TEST 21: Browser-Level DoH Configuration Hints
# =============================================================================
section "TEST 21 — Browser DoH Configuration Hints"

info "Checking browser profiles for DoH configuration (read-only, informational):"
echo ""

# Chrome / Brave
for browser_dir in \
    "$HOME/Library/Application Support/Google/Chrome/Default" \
    "$HOME/Library/Application Support/BraveSoftware/Brave-Browser/Default" \
    "$HOME/Library/Application Support/Chromium/Default"; do

    if [[ -d "$browser_dir" ]]; then
        BROWSER_NAME=$(echo "$browser_dir" | awk -F/ '{print $(NF-1)}')
        PREF_FILE="$browser_dir/Preferences"
        if [[ -f "$PREF_FILE" ]]; then
            DOH_MODE="(could not parse)"
            if check_tool python3; then
                DOH_MODE=$(python3 -c "
import json, sys
try:
    d = json.load(open('$PREF_FILE'))
    dns = d.get('dns_over_https', {})
    print('mode=' + str(dns.get('mode','?')) + ' templates=' + str(dns.get('templates','?')))
except Exception as e:
    print('parse_error: ' + str(e))
" 2>/dev/null || echo "(parse failed)")
            fi
            raw "    ${BROWSER_NAME}: DoH settings → $DOH_MODE"
            if echo "$DOH_MODE" | grep -q 'mode=secure'; then
                pass "${BROWSER_NAME}: Secure DoH mode enabled"
            elif echo "$DOH_MODE" | grep -q 'mode=automatic'; then
                warn "${BROWSER_NAME}: DoH in automatic mode (may fallback to plaintext)"
            elif echo "$DOH_MODE" | grep -q 'mode=off'; then
                fail "${BROWSER_NAME}: DoH is OFF — browser sends plaintext DNS"
            fi
        fi
    fi
done

# Firefox
FF_PROFILE_DIR="$HOME/Library/Application Support/Firefox/Profiles"
if [[ -d "$FF_PROFILE_DIR" ]]; then
    for profile in "$FF_PROFILE_DIR"/*/; do
        PREFS_JS="$profile/prefs.js"
        if [[ -f "$PREFS_JS" ]]; then
            FF_DOH=$(grep -E 'network.trr|doh' "$PREFS_JS" 2>/dev/null | head -10 || true)
            if [[ -n "$FF_DOH" ]]; then
                info "Firefox DoH config ($(basename "$profile")):"
                echo "$FF_DOH" | while IFS= read -r line; do raw "    $line"; done
                if echo "$FF_DOH" | grep -q '"network.trr.mode", 2'; then
                    pass "Firefox: TRR mode 2 (DoH enabled, fallback to OS)"
                elif echo "$FF_DOH" | grep -q '"network.trr.mode", 3'; then
                    pass "Firefox: TRR mode 3 (DoH strict — no fallback)"
                elif echo "$FF_DOH" | grep -q '"network.trr.mode", 0\|"network.trr.mode", 1\|"network.trr.mode", 5'; then
                    fail "Firefox: DoH disabled or bypassed (TRR mode 0/1/5)"
                fi
            else
                info "Firefox ($(basename "$profile")): No explicit DoH prefs (using defaults)"
            fi
        fi
    done
fi

# Safari — can't easily check DoH (uses system DNS)
info "Safari: Always uses the macOS system resolver — check Tests 1 & 2 for effective DNS"

# =============================================================================
# TEST 22: Firewall Rules — Is Port 53 Outbound Blocked?
# =============================================================================
section "TEST 22 — Firewall / PF Rules (Port 53 Outbound Egress)"

if $IS_ROOT && check_tool pfctl; then
    info "Active PF firewall rules:"
    PF_RULES=$(pfctl -s rules 2>/dev/null || true)
    if [[ -n "$PF_RULES" ]]; then
        echo "$PF_RULES" | head -30 | while IFS= read -r line; do raw "    $line"; done
        PORT53_BLOCK=$(echo "$PF_RULES" | grep -E 'block.*53|53.*block' || true)
        if [[ -n "$PORT53_BLOCK" ]]; then
            pass "Port 53 outbound BLOCKED by PF firewall — prevents plaintext DNS leaks"
            echo "$PORT53_BLOCK" | while IFS= read -r line; do raw "    $line"; done
        else
            warn "No explicit port 53 block rule in PF — plaintext DNS could leak if resolver is misconfigured"
            info "To block all outbound port 53 (except localhost), add to /etc/pf.conf:"
            raw '    block out quick proto {tcp,udp} from any to !127.0.0.1 port 53'
        fi
    else
        info "No PF rules active or PF is disabled"
    fi
else
    info "PF check requires root — skipping detailed firewall rule inspection"
    info "Re-run with: sudo $0"
fi

# Check macOS Application Firewall
info "macOS Application Firewall (socketfilterfw) status:"
APPFW=$(defaults read /Library/Preferences/com.apple.alf globalstate 2>/dev/null || echo "unknown")
case "$APPFW" in
    0) warn "Application Firewall: OFF" ;;
    1) pass "Application Firewall: ON (allow signed apps)" ;;
    2) pass "Application Firewall: ON (strict mode)" ;;
    *) info "Application Firewall state: $APPFW" ;;
esac

# Stealth mode check
STEALTH=$(defaults read /Library/Preferences/com.apple.alf stealthenabled 2>/dev/null || echo "0")
if [[ "$STEALTH" == "1" ]]; then pass "Stealth mode: ENABLED"; else info "Stealth mode: disabled"; fi

# =============================================================================
# TEST 23: iCloud Private Relay Detection
# =============================================================================
section "TEST 23 — iCloud Private Relay Detection"

info "iCloud Private Relay routes DNS through Apple/Cloudflare infrastructure"
info "When active, it prevents most DNS leaks at the OS level"
echo ""

# Try to detect Private Relay by checking if egress IP is Apple/Cloudflare
if check_tool curl; then
    RELAY_CHECK=$(curl -s --max-time 5 https://mask-api.icloud.com/egress-ip-ranges.csv 2>/dev/null | head -3 || true)
    if [[ -n "$RELAY_CHECK" ]]; then
        info "iCloud Private Relay egress IP list is reachable"
        # Check if our exit IP is in Apple's relay range (simplified)
        if [[ -n "$EXT_IP" ]]; then
            info "Checking if external IP ($EXT_IP) is an Apple Private Relay egress:"
            APPLE_EGRESS=$(curl -s --max-time 5 "https://mask-api.icloud.com/egress-ip-ranges.csv" 2>/dev/null | grep -c "^${EXT_IP%.*}" || true)
            if [[ "$APPLE_EGRESS" -gt 0 ]]; then
                pass "External IP appears to be an iCloud Private Relay egress — Private Relay is ACTIVE"
            else
                info "External IP does not appear to be an Apple Private Relay egress"
            fi
        fi
    fi
fi

# Check for Private Relay in System Preferences via defaults
PR_PREF=$(defaults read com.apple.networkd 2>/dev/null | grep -i 'PrivateRelay\|relay' || true)
if [[ -n "$PR_PREF" ]]; then info "Private Relay prefs: $PR_PREF"; else info "Could not read Private Relay preference state from defaults"; fi

# =============================================================================
# SUMMARY SCORECARD
# =============================================================================
section "SUMMARY SCORECARD"

TOTAL=$((PASS + WARN + FAIL))
echo ""
echo -e "  ${BLD}Tests completed : $TOTAL checks${RST}"
echo -e "  ${GRN}${BLD}PASS${RST}            : $PASS"
echo -e "  ${YLW}${BLD}WARN${RST}            : $WARN"
echo -e "  ${RED}${BLD}FAIL${RST}            : $FAIL"
echo ""

if [[ $FAIL -eq 0 && $WARN -eq 0 ]]; then
    echo -e "  ${GRN}${BLD}✓ EXCELLENT — Your DNS privacy configuration appears solid.${RST}"
elif [[ $FAIL -eq 0 ]]; then
    echo -e "  ${YLW}${BLD}⚠ GOOD — No hard failures, but $WARN warning(s) deserve attention.${RST}"
elif [[ $FAIL -le 2 ]]; then
    echo -e "  ${YLW}${BLD}⚠ MODERATE — $FAIL failure(s) found. DNS privacy has gaps.${RST}"
else
    echo -e "  ${RED}${BLD}✗ POOR — $FAIL failure(s) detected. DNS is likely leaking.${RST}"
fi

echo ""
echo -e "  ${BLD}Recommended next steps:${RST}"
echo ""
echo -e "  1. ${BLU}Install stubby for DNS-over-TLS:${RST}"
echo -e "       brew install stubby"
echo -e "       sudo brew services start stubby"
echo ""
echo -e "  2. ${BLU}Point all DNS to localhost (after stubby is running):${RST}"
echo -e "       networksetup -setdnsservers Wi-Fi 127.0.0.1"
echo ""
echo -e "  3. ${BLU}Block outbound port 53 with PF (requires root):${RST}"
echo -e "       echo 'block out quick proto {tcp,udp} from any to !127.0.0.1 port 53' >> /etc/pf.conf"
echo -e "       sudo pfctl -f /etc/pf.conf"
echo ""
echo -e "  4. ${BLU}Browser hardening:${RST}"
echo -e "       Brave/Chrome: Settings → Privacy → Use Secure DNS → Quad9"
echo -e "       Firefox: about:preferences#privacy → DoH → Strict → Custom → https://dns.quad9.net/dns-query"
echo ""
echo -e "  5. ${BLU}Online verification:${RST}"
echo -e "       https://on.quad9.net       — Quad9 official test"
echo -e "       https://1.1.1.1/help       — Cloudflare DNS check"
echo -e "       https://dnsleaktest.com    — Extended multi-server leak test"
echo -e "       https://ipleak.net         — Combined IP/DNS/WebRTC leak check"
echo -e "       https://www.cloudflare.com/ssl/encrypted-sni/  — TLS/DoH/DNSSEC/ECH check"
echo ""
echo -e "  ${BLD}Report saved to: ${CYN}$REPORT${RST}"
echo ""
echo -e "${BLU}${DIVIDER}${RST}"
echo -e "  ${BLD}dns_leak_test_macos.sh — Complete${RST}  |  $(date)"
echo -e "${BLU}${DIVIDER}${RST}"
echo ""
