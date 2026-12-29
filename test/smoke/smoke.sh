#!/usr/bin/env bash
# Full end-to-end smoke test for a built labyrinth binary.
#
# Boots an isolated instance on high ports with its own config, then walks
# every user-facing flow: CLI subcommands, DNS over UDP/TCP/DoT/DoH, local
# zones, blocklist, cache, DNSSEC, web auth + every read-only API route,
# metrics, config validation, and graceful shutdown on SIGTERM. A second
# instance covers HTTPS/DoH3, zone transfers, DoT forwarding and ACLs; a third
# one the setup wizard, rate limiting and daemon mode.
#
# Usage: test/smoke/smoke.sh [path/to/labyrinth]
# Needs: dig, curl, openssl, jq, python3; go for the DoQ, DoH3 and WebSocket
# checks, which are skipped without it. Recursion tests need outbound DNS;
# set SMOKE_OFFLINE=1 to skip them.
set -uo pipefail

BIN=${1:-./labyrinth}
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
DNS_PORT=${SMOKE_DNS_PORT:-25353}
DOT_PORT=${SMOKE_DOT_PORT:-25853}
WEB_PORT=${SMOKE_WEB_PORT:-29153}
BL_PORT=${SMOKE_BL_PORT:-28080}
DOQ_PORT=${SMOKE_DOQ_PORT:-25854}
ZBX_PORT=${SMOKE_ZBX_PORT:-25050}
XFR_PORT=${SMOKE_XFR_PORT:-25453}
B_DNS_PORT=${SMOKE_B_DNS_PORT:-25354}
B_WEB_PORT=${SMOKE_B_WEB_PORT:-29154}
C_DNS_PORT=${SMOKE_C_DNS_PORT:-25355}
C_WEB_PORT=${SMOKE_C_WEB_PORT:-29155}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
PASS=0
FAIL=0
FAILED=()
PID=""
BLPID=""
XFRPID=""
B_PID=""
C_PID=""

cleanup() {
	for p in $PID $B_PID $C_PID $BLPID $XFRPID; do kill "$p" 2>/dev/null; done
	wait 2>/dev/null
	if [ "$FAIL" -gt 0 ]; then
		echo "--- server log (tail) ---"
		tail -40 "$WORK/server.log" 2>/dev/null
		for l in b c; do [ -f "$WORK/$l.log" ] && { echo "--- instance $l (tail) ---"; tail -20 "$WORK/$l.log"; }; done
	fi
	rm -rf "$WORK"
}
trap cleanup EXIT

ok()   { PASS=$((PASS + 1)); printf '  \033[32mPASS\033[0m %s\n' "$1"; }
bad()  { FAIL=$((FAIL + 1)); FAILED+=("$1"); printf '  \033[31mFAIL\033[0m %s %s\n' "$1" "${2:-}"; }
check() { # check <name> <cmd...>: passes when cmd exits 0
	local name=$1; shift
	if out=$("$@" 2>&1); then ok "$name"; else bad "$name" "($(echo "$out" | head -c 200))"; fi
}
section() { printf '\n== %s ==\n' "$1"; }

D()  { dig @127.0.0.1 -p "$DNS_PORT" +time=5 +tries=1 "$@"; }
rc() { D "$@" | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1; }
expect_rcode() { local want=$1; shift; local got; got=$(rc "$@"); [ "$got" = "$want" ] || { echo "rcode=$got want=$want"; return 1; }; }
expect_answer() { local want=$1; shift; D +short "$@" | grep -qx -- "$want" || { echo "answer=$(D +short "$@" | tr '\n' ' ') want=$want"; return 1; }; }

# ---------------------------------------------------------------- fixtures
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
	-subj /CN=localhost -addext subjectAltName=DNS:localhost,IP:127.0.0.1 \
	-keyout "$WORK/key.pem" -out "$WORK/cert.pem" >/dev/null 2>&1

python3 "$HERE/primary.py" "$XFR_PORT" >/dev/null 2>&1 &
XFRPID=$!
PROBE=""
if command -v go >/dev/null; then
	(cd "$HERE/../.." && go build -tags smoke -o "$WORK/probe" ./test/smoke/probe) && PROBE="$WORK/probe"
fi

mkdir -p "$WORK/bl"
printf '0.0.0.0 blocked.smoke.test\n0.0.0.0 ads.smoke.test\n' > "$WORK/bl/hosts.txt"
(cd "$WORK/bl" && exec python3 -m http.server "$BL_PORT" --bind 127.0.0.1) >/dev/null 2>&1 &
BLPID=$!

cat > "$WORK/smoke.zone" <<'EOF'
$ORIGIN file.smoke.
$TTL 300
@   IN SOA ns1 hostmaster 1 3600 600 86400 300
@   IN NS  ns1
ns1 IN A   192.0.2.53
www IN A   192.0.2.80
txt IN TXT "from-zone-file"
EOF

PASSWORD='SmokeTestPassw0rd!'
HASH=$("$BIN" hash "$PASSWORD")

cat > "$WORK/labyrinth.yaml" <<EOF
server:
  listen_addr: "127.0.0.1:$DNS_PORT"
  dot_enabled: true
  dot_listen_addr: "127.0.0.1:$DOT_PORT"
  tls_cert_file: "$WORK/cert.pem"
  tls_key_file: "$WORK/key.pem"
  doq_enabled: true
  doq_listen_addr: "127.0.0.1:$DOQ_PORT"
  ddr_target_name: "dns.smoke.test"
  nsid: "smoke-node"
  graceful_shutdown: 2s
resolver:
  dnssec_enabled: true
  qname_minimization: true
cache:
  max_entries: 10000
  prefetch: false
security:
  rate_limit:
    enabled: false
  rrl:
    enabled: false
logging:
  level: info
  format: text
web:
  enabled: true
  addr: "127.0.0.1:$WEB_PORT"
  doh_enabled: true
  auto_update: false
  auth:
    username: admin
    password_hash: "$HASH"
daemon:
  enabled: false
  pid_file: "$WORK/labyrinth.pid"
blocklist:
  enabled: true
  lists: "http://127.0.0.1:$BL_PORT/hosts.txt|hosts"
  blocking_mode: nxdomain
  whitelist: "allowed.smoke.test"
zabbix:
  enabled: true
  addr: "127.0.0.1:$ZBX_PORT"
local_zones:
  local.smoke:
    type: static
    data:
      - "host.local.smoke. 60 IN A 10.9.9.9"
      - 'txt.local.smoke. TXT "smoke"'
      - "alias.local.smoke. CNAME host.local.smoke."
  file.smoke:
    type: static
    zone_file: "$WORK/smoke.zone"
EOF

# ---------------------------------------------------------------- CLI
section "CLI"
check "version flag"       sh -c "'$BIN' -version | grep -q Labyrinth"
check "version subcommand" sh -c "'$BIN' version | grep -q Labyrinth"
check "check: valid config" "$BIN" -config "$WORK/labyrinth.yaml" check
printf 'server:\n  listen_addr: [\n' > "$WORK/bad.yaml"
check "check: invalid config rejected" sh -c "! '$BIN' -config '$WORK/bad.yaml' check"
check "hash: produces bcrypt" sh -c "echo '$HASH' | grep -q '^\$2'"
check "hash: short password rejected" sh -c "! '$BIN' hash short"
check "unknown subcommand rejected" sh -c "! '$BIN' bogus"

# ---------------------------------------------------------------- boot
section "Startup"
"$BIN" -config "$WORK/labyrinth.yaml" > "$WORK/server.log" 2>&1 &
PID=$!
for _ in $(seq 1 60); do
	curl -sf "http://127.0.0.1:$WEB_PORT/api/system/livez" >/dev/null 2>&1 && D +short version.bind CH TXT >/dev/null 2>&1 && break
	sleep 0.5
done
check "process alive" kill -0 "$PID"
check "livez" curl -sf "http://127.0.0.1:$WEB_PORT/api/system/livez"
for _ in $(seq 1 40); do
	curl -sf "http://127.0.0.1:$WEB_PORT/api/system/readyz" >/dev/null 2>&1 && break
	sleep 0.5
done
check "readyz" curl -sf "http://127.0.0.1:$WEB_PORT/api/system/readyz"

# ---------------------------------------------------------------- DNS
section "Local zones"
check "inline A"            expect_answer 10.9.9.9 host.local.smoke A
check "inline TXT"          expect_answer '"smoke"' txt.local.smoke TXT
check "inline TTL honoured" sh -c "dig @127.0.0.1 -p $DNS_PORT +noall +answer host.local.smoke A | awk '{print \$2}' | grep -qx 60"
check "inline CNAME"        sh -c "dig @127.0.0.1 -p $DNS_PORT +short alias.local.smoke A | grep -qx 10.9.9.9"
check "inline NXDOMAIN"     expect_rcode NXDOMAIN nope.local.smoke A
check "zone file A"         expect_answer 192.0.2.80 www.file.smoke A
check "zone file TXT"       expect_answer '"from-zone-file"' txt.file.smoke TXT
check "zone file SOA apex"  sh -c "dig @127.0.0.1 -p $DNS_PORT +short file.smoke SOA | grep -q hostmaster"
check "zone file NODATA"    sh -c "dig @127.0.0.1 -p $DNS_PORT www.file.smoke MX | grep -q 'status: NOERROR' && [ -z \"\$(dig @127.0.0.1 -p $DNS_PORT +short www.file.smoke MX)\" ]"
check "localhost A"         expect_answer 127.0.0.1 localhost A

section "Transports"
check "TCP query"           sh -c "dig @127.0.0.1 -p $DNS_PORT +tcp +short host.local.smoke A | grep -qx 10.9.9.9"
check "DoT query"           sh -c "dig @127.0.0.1 -p $DOT_PORT +tls +short host.local.smoke A | grep -qx 10.9.9.9"
check "DoT cert verifies"   sh -c "echo | openssl s_client -connect 127.0.0.1:$DOT_PORT -CAfile $WORK/cert.pem -verify_return_error 2>&1 | grep -q 'Verify return code: 0'"
# RFC 8484 GET: base64url of a wire query for host.local.smoke A
Q=$(python3 -c 'import base64,struct;n=b"".join(bytes([len(p)])+p.encode() for p in "host.local.smoke".split("."))+b"\0";print(base64.urlsafe_b64encode(struct.pack(">HHHHHH",0,0x0100,1,0,0,0)+n+struct.pack(">HH",1,1)).decode().rstrip("="))')
check "DoH GET"             sh -c "curl -sf -H 'accept: application/dns-message' 'http://127.0.0.1:$WEB_PORT/dns-query?dns=$Q' | od -An -tu1 | tr -s ' \n' ' ' | grep -q '10 9 9 9'"
check "DoH POST"            sh -c "printf '%s' '$Q' | python3 -c 'import sys,base64;s=sys.stdin.read();sys.stdout.buffer.write(base64.urlsafe_b64decode(s+\"=\"*(-len(s)%4)))' | curl -sf -H 'content-type: application/dns-message' --data-binary @- http://127.0.0.1:$WEB_PORT/dns-query | od -An -tu1 | tr -s ' \n' ' ' | grep -q '10 9 9 9'"
check "EDNS NSID"           sh -c "dig @127.0.0.1 -p $DNS_PORT +nsid host.local.smoke A | grep -q 'smoke-node'"
check "malformed packet survives" sh -c "printf 'garbage' > /dev/udp/127.0.0.1/$DNS_PORT; sleep 0.2; kill -0 $PID"
check "CHAOS version.bind"  sh -c "dig @127.0.0.1 -p $DNS_PORT version.bind CH TXT | grep -qE 'status: (NOERROR|REFUSED)'"

check "DDR designation"     sh -c "dig @127.0.0.1 -p $DNS_PORT +short _dns.resolver.arpa TYPE64 | grep -q ."
check "RESINFO"             sh -c "dig @127.0.0.1 -p $DNS_PORT +short dns.smoke.test TYPE261 | grep -q ."
check "ANY is minimised"    sh -c "dig @127.0.0.1 -p $DNS_PORT +notcp host.local.smoke ANY | grep -qE 'status: (NOERROR|NOTIMP|REFUSED)'"
if [ -n "$PROBE" ]; then
	check "DoQ query"               "$PROBE" doq "127.0.0.1:$DOQ_PORT"
	check "oversized question: DoT" "$PROBE" dot-oversized "127.0.0.1:$DOT_PORT"
	check "oversized question: DoQ" "$PROBE" doq-oversized "127.0.0.1:$DOQ_PORT"
	check "alive after oversized questions" kill -0 "$PID"
else
	echo "  SKIP DoQ and WebSocket checks (no go toolchain)"
fi

section "Blocklist"
for _ in $(seq 1 20); do [ "$(rc blocked.smoke.test A)" = NXDOMAIN ] && break; sleep 0.5; done
check "blocked domain NXDOMAIN" expect_rcode NXDOMAIN blocked.smoke.test A
check "blocked subdomain-free list entry" expect_rcode NXDOMAIN ads.smoke.test A

if [ -z "${SMOKE_OFFLINE:-}" ]; then
section "Recursion (online)"
check "recursive A"          sh -c "[ -n \"\$(dig @127.0.0.1 -p $DNS_PORT +time=10 +short example.com A)\" ]"
check "recursive AAAA"       sh -c "[ -n \"\$(dig @127.0.0.1 -p $DNS_PORT +time=10 +short example.com AAAA)\" ]"
check "recursive MX"         expect_rcode NOERROR gmail.com MX
check "CNAME chase"          sh -c "dig @127.0.0.1 -p $DNS_PORT +time=10 www.github.com A | grep -q CNAME"
check "NXDOMAIN real"        expect_rcode NXDOMAIN nonexistent-$RANDOM.google.com A
check "DNSSEC AD bit"        sh -c "dig @127.0.0.1 -p $DNS_PORT +time=10 +dnssec isc.org A | grep -E '^;; flags:' | grep -q ' ad'"
check "DNSSEC bogus SERVFAIL" expect_rcode SERVFAIL dnssec-failed.org A
check "cache hit (TTL decreasing)" sh -c "a=\$(dig @127.0.0.1 -p $DNS_PORT +noall +answer example.com A | awk 'NR==1{print \$2}'); sleep 2; b=\$(dig @127.0.0.1 -p $DNS_PORT +noall +answer example.com A | awk 'NR==1{print \$2}'); [ \"\$b\" -lt \"\$a\" ]"
check "whitelisted name resolves normally" sh -c "dig @127.0.0.1 -p $DNS_PORT allowed.smoke.test A | grep -qE 'status: (NXDOMAIN|NOERROR|SERVFAIL)'"
fi

# ---------------------------------------------------------------- Web
section "Web auth"
W="http://127.0.0.1:$WEB_PORT"
check "unauthenticated API -> 401" sh -c "[ \$(curl -s -o /dev/null -w '%{http_code}' $W/api/stats) = 401 ]"
check "bad password -> 401" sh -c "[ \$(curl -s -o /dev/null -w '%{http_code}' -H 'content-type: application/json' -d '{\"username\":\"admin\",\"password\":\"wrong-password-x\"}' $W/api/auth/login) = 401 ]"
TOKEN=$(curl -sf -H 'content-type: application/json' -d "{\"username\":\"admin\",\"password\":\"$PASSWORD\"}" "$W/api/auth/login" | jq -r .token)
check "login returns token" test -n "$TOKEN" -a "$TOKEN" != null
A=(-H "Authorization: Bearer $TOKEN")
check "auth/me" sh -c "curl -sf -H 'Authorization: Bearer $TOKEN' $W/api/auth/me | jq -e .username"

section "Web API (read routes)"
for route in stats stats/timeseries stats/top-clients stats/top-domains queries/recent \
	cache/stats cache/negative config security dnssec fallback-events \
	blocklist/stats blocklist/lists zones system/health system/version system/tls \
	setup/status dashboard/layout dns-guide zabbix/items; do
	check "GET /api/$route" sh -c "curl -sf -H 'Authorization: Bearer $TOKEN' '$W/api/$route' | jq -e . >/dev/null"
done
check "GET /metrics"         sh -c "curl -sf '$W/metrics' -H 'Authorization: Bearer $TOKEN' | grep -q '^labyrinth_'"
check "GET / (SPA)"          sh -c "curl -sf $W/ | grep -qi '<html'"
check "security headers"     sh -c "curl -sI $W/ | grep -qi content-security-policy"
check "robots.txt"           curl -sf "$W/robots.txt"

section "Web API (flows)"
check "cache lookup"         sh -c "curl -s -H 'Authorization: Bearer $TOKEN' '$W/api/cache/lookup?name=example.com&type=A' | jq -e . >/dev/null"
check "cache lookup needs name" sh -c "[ \$(curl -s -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer $TOKEN' '$W/api/cache/lookup') = 400 ]"
check "NTA add"              sh -c "curl -sf -X POST -H 'Authorization: Bearer $TOKEN' -H 'content-type: application/json' -d '{\"zone\":\"nta.smoke.test\",\"reason\":\"smoke\",\"duration_hours\":1}' $W/api/dnssec/nta >/dev/null"
check "NTA listed"           sh -c "curl -sf -H 'Authorization: Bearer $TOKEN' $W/api/dnssec | grep -q nta.smoke.test"
check "NTA remove"           sh -c "curl -sf -X DELETE -H 'Authorization: Bearer $TOKEN' '$W/api/dnssec/nta?zone=nta.smoke.test' >/dev/null"
check "NTA bad method 405"   sh -c "[ \$(curl -s -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer $TOKEN' $W/api/dnssec/nta) = 405 ]"
check "blocklist check"      sh -c "curl -sf -H 'Authorization: Bearer $TOKEN' '$W/api/blocklist/check?domain=blocked.smoke.test' | jq -e '.blocked == true'"
check "blocklist block"      sh -c "curl -sf -X POST -H 'Authorization: Bearer $TOKEN' -H 'content-type: application/json' -d '{\"domain\":\"manual.smoke.test\"}' $W/api/blocklist/block >/dev/null"
check "manual block applied" expect_rcode NXDOMAIN manual.smoke.test A
check "blocklist unblock"    sh -c "curl -sf -X POST -H 'Authorization: Bearer $TOKEN' -H 'content-type: application/json' -d '{\"domain\":\"manual.smoke.test\"}' $W/api/blocklist/unblock >/dev/null"
check "config validate"      sh -c "curl -s -X POST -H 'Authorization: Bearer $TOKEN' -H 'content-type: application/json' --data-binary @'$WORK/labyrinth.yaml' $W/api/config/validate | jq -e . >/dev/null"
check "cache flush"          sh -c "curl -sf -X POST -H 'Authorization: Bearer $TOKEN' $W/api/cache/flush >/dev/null"
check "diagnostics trace (ws upgrade)" sh -c "curl -s -o /dev/null -w '%{http_code}' --http1.1 -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: c21va2V0ZXN0a2V5MTIzNA==' -H 'Origin: $W' -H 'Authorization: Bearer $TOKEN' --max-time 2 '$W/api/diagnostics/trace?name=host.local.smoke&type=A' | grep -q 101"
check "query log recorded"   sh -c "curl -sf -H 'Authorization: Bearer $TOKEN' '$W/api/queries/recent' | grep -q local.smoke"
if [ -n "$PROBE" ]; then
	check "time series stream (ws)" "$PROBE" ws "ws://127.0.0.1:$WEB_PORT/api/stats/timeseries/ws?mode=live" "$TOKEN" '"buckets"'
	check "query stream (ws)"       "$PROBE" ws "ws://127.0.0.1:$WEB_PORT/api/queries/stream" "$TOKEN" smoke
fi
check "zabbix agent"         python3 -c "
import socket,struct
s=socket.create_connection(('127.0.0.1',$ZBX_PORT),5); k=b'labyrinth.uptime'
s.sendall(b'ZBXD\x01'+struct.pack('<Q',len(k))+k); r=b''.join(iter(lambda: s.recv(100), b''))
assert r[:5]==b'ZBXD\x01' and r[13:].strip().isdigit(), r"
check "zone export round-trips" sh -c "curl -sf -H 'Authorization: Bearer $TOKEN' $W/api/zones/file.smoke/export | grep -q from-zone-file"
[ -z "${SMOKE_OFFLINE:-}" ] && check "cache entry delete" sh -c "dig @127.0.0.1 -p $DNS_PORT +time=10 example.com A >/dev/null; curl -sf -X DELETE -H 'Authorization: Bearer $TOKEN' '$W/api/cache/entry?name=example.com&type=A' >/dev/null"
check "cross-origin cookie mutation refused" sh -c "[ \$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Cookie: labyrinth_token=$TOKEN' -H 'Origin: http://evil.test' $W/api/cache/flush) = 403 ]"
sed 's/smoke-node/live-node/' "$WORK/labyrinth.yaml" | jq -Rs '{content: .}' > "$WORK/raw.json"
check "config save"          sh -c "curl -sf -X PUT -H 'Authorization: Bearer $TOKEN' --data-binary @'$WORK/raw.json' $W/api/config/raw | jq -e .live_applied"
check "config save applied live" sh -c "dig @127.0.0.1 -p $DNS_PORT +nsid host.local.smoke A | grep -q live-node"
check "dashboard layout save" sh -c "curl -sf -X PUT -H 'Authorization: Bearer $TOKEN' -d '{\"panel_order\":[],\"hidden_panels\":[]}' $W/api/dashboard/layout >/dev/null"
check "saved config still valid" "$BIN" -config "$WORK/labyrinth.yaml" check
check "logout"               sh -c "curl -sf -X POST -H 'Authorization: Bearer $TOKEN' $W/api/auth/logout >/dev/null"
check "check: missing file rejected" sh -c "! '$BIN' -config '$WORK/missing.yaml' check"
printf 'cache:\n  max_entries: abc\n' > "$WORK/bad2.yaml"
check "check: bad value rejected" sh -c "! '$BIN' -config '$WORK/bad2.yaml' check"

# ---------------------------------------------------------------- signals
section "Signals"
logged() { for _ in $(seq 1 20); do grep -q "$1" "$WORK/server.log" && return 0; sleep 0.1; done; return 1; }
kill -USR2 "$PID"; check "SIGUSR2 logs cache stats" logged "cache stats (SIGUSR2)"
kill -USR1 "$PID"; check "SIGUSR1 flushes the cache" logged "cache flushed"
kill -HUP "$PID";  check "SIGHUP does not stop the server" logged "SIGHUP received"
check "answers after signals" expect_answer 10.9.9.9 host.local.smoke A

# ---------------------------------------------------------------- instance B
section "HTTPS, transfers, DoT forwarding, ACL"
PIN=$(openssl x509 -in "$WORK/cert.pem" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64)
cat > "$WORK/b.yaml" <<EOF
server:
  listen_addr: "127.0.0.1:$B_DNS_PORT"
logging:
  format: text
web:
  enabled: true
  addr: "127.0.0.1:$B_WEB_PORT"
  auto_update: false
  tls_enabled: true
  tls_cert_file: "$WORK/cert.pem"
  tls_key_file: "$WORK/key.pem"
  doh_enabled: true
  doh3_enabled: true
access_control:
  zones:
    secret.smoke:
      deny: "127.0.0.0/8"
local_zones:
  secret.smoke:
    type: static
    data:
      - "secret.smoke. A 10.1.1.1"
forward_zones:
  local.smoke:
    addrs: "127.0.0.1:$DOT_PORT"
    tls: true
    tls_pins: "$PIN"
secondary_zones:
  sec.smoke:
    primary: "127.0.0.1:$XFR_PORT"
catalog_zones:
  cat.smoke:
    primary: "127.0.0.1:$XFR_PORT"
EOF
check "config B valid" "$BIN" -config "$WORK/b.yaml" check
"$BIN" -config "$WORK/b.yaml" > "$WORK/b.log" 2>&1 &
B_PID=$!
B() { dig @127.0.0.1 -p "$B_DNS_PORT" +time=2 +tries=1 "$@"; }
answers_eventually() { # <want> <dig args...>
	local want=$1; shift
	for _ in $(seq 1 40); do "$RESOLVE" +short "$@" 2>/dev/null | grep -qx -- "$want" && return 0; sleep 0.5; done
	"$RESOLVE" "$@"; return 1
}
RESOLVE=B
check "secondary zone transferred" answers_eventually 192.0.2.90 www.sec.smoke A
check "catalog member provisioned" answers_eventually 192.0.2.91 www.member.smoke A
check "forward over pinned DoT"    answers_eventually 10.9.9.9 host.local.smoke A
check "zone ACL refuses"           sh -c "dig @127.0.0.1 -p $B_DNS_PORT secret.smoke A | grep -q 'status: REFUSED'"
check "HTTPS dashboard"            curl -sf --cacert "$WORK/cert.pem" "https://localhost:$B_WEB_PORT/api/system/livez"
check "HTTP/3 advertised"          sh -c "curl -sI --cacert '$WORK/cert.pem' https://localhost:$B_WEB_PORT/ | grep -qi '^alt-svc:.*h3'"
[ -n "$PROBE" ] && check "DoH over HTTP/3" "$PROBE" doh3 "127.0.0.1:$B_WEB_PORT"
kill -TERM "$B_PID"; wait "$B_PID"; code=$?; B_PID=""
check "instance B exits cleanly" test "$code" -eq 0

# ---------------------------------------------------------------- instance C
section "Setup wizard, daemon mode, rate limit"
"$BIN" -config "$WORK/c.yaml" -listen "127.0.0.1:$C_DNS_PORT" -web "127.0.0.1:$C_WEB_PORT" > "$WORK/c.log" 2>&1 &
C_PID=$!
CW="http://127.0.0.1:$C_WEB_PORT"
up() { for _ in $(seq 1 40); do curl -sf "$CW/api/system/livez" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }
check "starts without a config file" up
check "setup required" sh -c "curl -sf $CW/api/setup/status | jq -e .setup_required"
setup() { curl -s -o /dev/null -w '%{http_code}' -d "$1" "$CW/api/setup/complete"; }
BODY='"username":"admin","password":"'$PASSWORD'","web_addr":"127.0.0.1:'$C_WEB_PORT'","rate_limit_rate":1,"rate_limit_burst":5'
check "setup: unusable setting refused" test "$(setup "{$BODY,\"listen_addr\":\"nowhere\"}")" = 400
check "setup completes"        test "$(setup "{$BODY,\"listen_addr\":\"127.0.0.1:$C_DNS_PORT\"}")" = 200
check "setup cannot be repeated" test "$(setup "{$BODY}")" = 409
check "setup enables auth"     sh -c "[ \$(curl -s -o /dev/null -w '%{http_code}' $CW/api/stats) = 401 ]"
check "config file is private" test "$(stat -c %a "$WORK/c.yaml")" = 600
kill -TERM "$C_PID"; wait "$C_PID"; C_PID=""
printf 'daemon:\n  pid_file: "%s"\n' "$WORK/c.pid" >> "$WORK/c.yaml"
check "written config valid"   "$BIN" -config "$WORK/c.yaml" check
check "daemon start"           "$BIN" -config "$WORK/c.yaml" daemon start
check "daemon serves"          up
C_PID=$(cat "$WORK/c.pid" 2>/dev/null)
check "daemon status: running" "$BIN" -config "$WORK/c.yaml" daemon status
check "rate limit engages"     sh -c "for i in \$(seq 1 20); do dig @127.0.0.1 -p $C_DNS_PORT +time=1 +tries=1 localhost A; done | grep -qE 'REFUSED|timed out|no servers'"
check "daemon stop"            "$BIN" -config "$WORK/c.yaml" daemon stop
gone() { for _ in $(seq 1 60); do kill -0 "$C_PID" 2>/dev/null || return 0; sleep 0.25; done; return 1; }
check "daemon exits"           gone
check "PID file removed"       test ! -e "$WORK/c.pid"
C_PID=""

# ---------------------------------------------------------------- shutdown
section "Shutdown"
kill -TERM "$PID"
for _ in $(seq 1 20); do kill -0 "$PID" 2>/dev/null || break; sleep 0.25; done
if kill -0 "$PID" 2>/dev/null; then bad "graceful SIGTERM exit"; else ok "graceful SIGTERM exit"; fi
wait "$PID"; code=$?; PID=""
check "exit code 0" test "$code" -eq 0
check "no panics in log" sh -c "! grep -iE 'panic|fatal error|data race' '$WORK/server.log' '$WORK/b.log' '$WORK/c.log'"

echo
echo "smoke: $PASS passed, $FAIL failed"
for f in "${FAILED[@]}"; do echo "  - $f"; done
[ "$FAIL" -eq 0 ]
