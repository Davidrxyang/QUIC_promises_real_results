#!/usr/bin/env bash
# Shows which network this machine scans from (public IPv4/IPv6, ASN,
# resolver), so an add-on run starts from the intended vantage point.
# Uses DNS only (Cloudflare whoami, Team Cymru).
#
# usage: deploy/whereami.sh
set -uo pipefail

asn() {
  local ip=$1 q
  if [[ $ip == *:* ]]; then
    q=$(python3 -c "import ipaddress,sys; print('.'.join(reversed(ipaddress.ip_address(sys.argv[1]).exploded.replace(':',''))))" "$ip").origin6.asn.cymru.com
  else
    q=$(echo "$ip" | awk -F. '{print $4"."$3"."$2"."$1}').origin.asn.cymru.com
  fi
  dig +short +time=3 TXT "$q" | tr -d '"' | cut -d'|' -f1-3
}

# dig prints errors on stdout, so keep only lines that look like addresses.
v4=$(dig +short +time=3 TXT CH whoami.cloudflare @1.1.1.1 2>/dev/null | tr -d '"' | grep -E '^[0-9.]+$' | head -1)
v6=$(dig +short +time=3 TXT CH whoami.cloudflare @2606:4700:4700::1111 2>/dev/null | tr -d '"' | grep -E '^[0-9a-fA-F:]+$' | head -1)
echo "public IPv4: ${v4:-none}   ${v4:+AS $(asn "$v4")}"
echo "public IPv6: ${v6:-none}   ${v6:+AS $(asn "$v6")}"
echo "resolver:    $(resolvectl status 2>/dev/null | awk -F': ' '/Current DNS Server/{print $2; exit}')"
echo "IPv6 usable: $([[ -n $v6 ]] && echo yes '(use IPV6=1)' || echo no '(use IPV6=0)')"
