#!/bin/sh
# Honeyports with iptables / ip6tables (use this OR honeyports.nft, never both: you would log every hit twice).
# Logs, never drops, new connections to ports where nothing legitimate listens. Same log line format as the nft
# version, so the CrowdSec files are identical.
#
#   sudo ./honeyports-iptables.sh apply     # (re)create the HONEYPORT chain and hook it into INPUT; safe to re-run
#   sudo ./honeyports-iptables.sh remove    # undo
#   sudo ./honeyports-iptables.sh show
#
# Edit the variables below, or override them from the environment:
#   TCP_PORTS="445,3389,5900:5903" ALLOW="203.0.113.5 2001:db8::/48" ./honeyports-iptables.sh apply
#
# Only traffic addressed to the host itself (INPUT) is seen; published Docker ports are forwarded, not affected.
# Persist after reboot: netfilter-persistent save (Debian/Ubuntu), or run "apply" from a systemd oneshot unit
# (see README) that runs after docker.service.
set -eu

# Remove every port a real service on this host uses. Ranges use a colon (5900:5903).
TCP_PORTS="${TCP_PORTS:-135,139,445,1433,1521,2375,3306,3389,5432,5900:5903,5984,8291,9200,11211,27017}"
UDP_PORTS="${UDP_PORTS:-137,161,1900,5060,11211}"
# Your own addresses or CIDRs (IPv4 and IPv6 mixed, space separated) that must never be logged.
ALLOW="${ALLOW:-}"
RATE="${RATE:-20/second}"
BURST="${BURST:-40}"
CHAIN=HONEYPORT

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }

# multiport takes at most 15 ports per rule and a range counts as two: emit groups of 7 items.
groups() {
  echo "$1" | tr ',' '\n' | awk 'NF{a[n++]=$0} END{s="";c=0;for(i=0;i<n;i++){s=s (c?",":"") a[i];c++;if(c==7){print s;s="";c=0}} if(c)print s}'
}

apply_one() {  # $1 = iptables|ip6tables
  ipt="$1"
  command -v "$ipt" >/dev/null 2>&1 || { echo "skip $ipt (not installed)"; return 0; }
  $ipt -w -N "$CHAIN" 2>/dev/null || $ipt -w -F "$CHAIN"
  for a in $ALLOW; do
    case "$a" in
      *:*) [ "$ipt" = ip6tables ] || continue ;;
      *)   [ "$ipt" = iptables ] || continue ;;
    esac
    $ipt -w -A "$CHAIN" -s "$a" -j RETURN
  done
  for g in $(groups "$TCP_PORTS"); do
    $ipt -w -A "$CHAIN" -p tcp -m multiport --dports "$g" -m conntrack --ctstate NEW \
      -m limit --limit "$RATE" --limit-burst "$BURST" -j LOG --log-prefix "HONEYPORT "
  done
  for g in $(groups "$UDP_PORTS"); do
    $ipt -w -A "$CHAIN" -p udp -m multiport --dports "$g" \
      -m limit --limit "$RATE" --limit-burst "$BURST" -j LOG --log-prefix "HONEYPORT "
  done
  # LOG does not stop evaluation; the chain simply returns to INPUT. Hook it in once, at the top.
  $ipt -w -C INPUT -j "$CHAIN" 2>/dev/null || $ipt -w -I INPUT 1 -j "$CHAIN"
  echo "$ipt: HONEYPORT chain applied"
}

remove_one() {
  ipt="$1"
  command -v "$ipt" >/dev/null 2>&1 || return 0
  while $ipt -w -D INPUT -j "$CHAIN" 2>/dev/null; do :; done
  $ipt -w -F "$CHAIN" 2>/dev/null && $ipt -w -X "$CHAIN" 2>/dev/null && echo "$ipt: HONEYPORT chain removed" || true
}

case "${1:-}" in
  apply)  apply_one iptables; apply_one ip6tables ;;
  remove) remove_one iptables; remove_one ip6tables ;;
  show)   for i in iptables ip6tables; do command -v $i >/dev/null 2>&1 && { echo "== $i"; $i -w -S "$CHAIN" 2>/dev/null || echo "(no chain)"; }; done ;;
  *) echo "usage: $0 apply|remove|show" >&2; exit 2 ;;
esac
