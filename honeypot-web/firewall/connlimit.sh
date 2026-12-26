#!/usr/bin/env bash
# Per-source concurrent connection limit in the kernel (nftables or iptables), for the ports in front of
# tlsfp/Traefik. It is the outer net: tlsfp has its own per-IP cap, this one also covers port 80 and everything
# else, and it drops the SYN before a socket, a goroutine or a conntrack entry beyond the limit exists.
#
#   ./connlimit.sh apply | remove | show
#
# Environment:
#   PORTS    tcp ports to protect, comma separated            (default 80,443)
#   LIMIT    max concurrent connections per source             (default 100; keep it above tlsfp's max_conns_per_ip)
#   ALLOW    comma separated CIDRs that are never limited      (your own addresses, monitoring)
#   BACKEND  auto | nft | iptables                              (default auto: nft if present)
#   DRY_RUN  1 = print what would be run
#
# IPv4 is counted per address, IPv6 per /64. The rule sits in "prerouting" at priority -150: before Docker's
# DNAT, so it also protects published container ports (a rule in "input" would never see those packets).
# Rules are not persistent: use the systemd unit or run "apply" at boot.
set -euo pipefail

PORTS="${PORTS:-80,443}"
LIMIT="${LIMIT:-100}"
ALLOW="${ALLOW:-}"
BACKEND="${BACKEND:-auto}"
DRY_RUN="${DRY_RUN:-0}"
TABLE="tls_connlimit"
CHAIN="TLS_CONNLIMIT"

die() { echo "connlimit: $*" >&2; exit 1; }
run() { if [ "$DRY_RUN" = 1 ]; then echo "+ $*"; else "$@"; fi; }

[[ "$LIMIT" =~ ^[0-9]+$ ]] && [ "$LIMIT" -ge 1 ] || die "LIMIT must be a positive number"
[[ "$PORTS" =~ ^[0-9]+(,[0-9]+)*$ ]] || die "PORTS must look like 80,443"
IFS=',' read -ra PORT_LIST <<<"$PORTS"
for p in "${PORT_LIST[@]}"; do [ "$p" -ge 1 ] && [ "$p" -le 65535 ] || die "bad port $p"; done
A4=(); A6=()
if [ -n "$ALLOW" ]; then
  IFS=',' read -ra AL <<<"$ALLOW"
  for c in "${AL[@]}"; do
    c="${c// /}"
    [[ "$c" =~ ^[0-9a-fA-F:.]+(/[0-9]{1,3})?$ ]] || die "bad ALLOW entry: $c"
    if [[ "$c" == *:* ]]; then A6+=("$c"); else A4+=("$c"); fi
  done
fi

if [ "$BACKEND" = auto ]; then
  if command -v nft >/dev/null; then BACKEND=nft; elif command -v iptables >/dev/null; then BACKEND=iptables; else die "neither nft nor iptables found"; fi
fi
join() { local IFS=,; echo "$*"; }

nft_apply() {
  nft_remove quiet
  local dports; dports="$(join "${PORT_LIST[@]}")"
  local f; f="$(mktemp)"; trap 'rm -f "$f"' RETURN
  {
    echo "table inet $TABLE {"
    echo "  set count4 { type ipv4_addr; size 262144; flags dynamic; }"
    echo "  set count6 { type ipv6_addr; size 262144; flags dynamic; }"
    [ ${#A4[@]} -gt 0 ] && echo "  set allow4 { type ipv4_addr; flags interval; elements = { $(join "${A4[@]}") } }"
    [ ${#A6[@]} -gt 0 ] && echo "  set allow6 { type ipv6_addr; flags interval; elements = { $(join "${A6[@]}") } }"
    echo "  chain pre {"
    echo "    type filter hook prerouting priority -150; policy accept;"
    [ ${#A4[@]} -gt 0 ] && echo "    ip saddr @allow4 accept"
    [ ${#A6[@]} -gt 0 ] && echo "    ip6 saddr @allow6 accept"
    echo "    tcp dport { $dports } ct state new add @count4 { ip saddr ct count over $LIMIT } counter drop"
    echo "    tcp dport { $dports } ct state new add @count6 { ip6 saddr and ffff:ffff:ffff:ffff:: ct count over $LIMIT } counter drop"
    echo "  }"
    echo "}"
  } >"$f"
  if [ "$DRY_RUN" = 1 ]; then cat "$f"; else nft -f "$f"; fi
  echo "connlimit (nft): max $LIMIT concurrent connections per source on tcp $PORTS"
}
nft_remove() { if [ "$DRY_RUN" = 1 ]; then echo "+ nft delete table inet $TABLE"; else nft delete table inet "$TABLE" 2>/dev/null || true; fi; [ "${1:-}" = quiet ] || echo "connlimit (nft): removed"; }
nft_show() { nft list table inet "$TABLE" 2>/dev/null || echo "connlimit: not active (nft)"; }

ipt_apply() {
  ipt_remove quiet
  local dports; dports="$(join "${PORT_LIST[@]}")"
  local ipt
  for ipt in iptables ip6tables; do
    command -v "$ipt" >/dev/null || continue
    local mask=32; [ "$ipt" = ip6tables ] && mask=64
    local allow=("${A4[@]}"); [ "$ipt" = ip6tables ] && allow=("${A6[@]}")
    run "$ipt" -t mangle -N "$CHAIN"
    local c
    for c in "${allow[@]}"; do run "$ipt" -t mangle -A "$CHAIN" -s "$c" -j RETURN; done
    run "$ipt" -t mangle -A "$CHAIN" -p tcp --syn -m connlimit --connlimit-above "$LIMIT" --connlimit-mask "$mask" --connlimit-saddr -j DROP
    run "$ipt" -t mangle -I PREROUTING 1 -p tcp -m multiport --dports "$dports" -j "$CHAIN"
  done
  echo "connlimit (iptables): max $LIMIT concurrent connections per source on tcp $PORTS"
}
ipt_remove() {
  local ipt
  for ipt in iptables ip6tables; do
    command -v "$ipt" >/dev/null || continue
    if [ "$DRY_RUN" = 1 ]; then echo "+ $ipt -t mangle (unhook, flush, delete $CHAIN)"; continue; fi
    while "$ipt" -t mangle -S PREROUTING 2>/dev/null | grep -q -- "-j $CHAIN"; do
      local rule; rule="$("$ipt" -t mangle -S PREROUTING | grep -- "-j $CHAIN" | head -1 | sed 's/^-A /-D /')"
      # shellcheck disable=SC2086
      "$ipt" -t mangle $rule
    done
    "$ipt" -t mangle -F "$CHAIN" 2>/dev/null || true
    "$ipt" -t mangle -X "$CHAIN" 2>/dev/null || true
  done
  [ "${1:-}" = quiet ] || echo "connlimit (iptables): removed"
}
ipt_show() { iptables -t mangle -S "$CHAIN" 2>/dev/null || echo "connlimit: not active (iptables)"; }

case "${1:-}" in
  apply)  [ "$DRY_RUN" = 1 ] || [ "$(id -u)" = 0 ] || die "run as root"; "${BACKEND/iptables/ipt}_apply" ;;
  remove) [ "$DRY_RUN" = 1 ] || [ "$(id -u)" = 0 ] || die "run as root"; "${BACKEND/iptables/ipt}_remove" ;;
  show)   "${BACKEND/iptables/ipt}_show" ;;
  *) echo "usage: $0 apply|remove|show   (env: PORTS LIMIT ALLOW BACKEND DRY_RUN)"; exit 2 ;;
esac
