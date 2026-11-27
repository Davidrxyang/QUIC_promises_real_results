#!/usr/bin/env bash
# One-time setup of a scan VM (Ubuntu 24.04 or 26.04 LTS, amd64 or arm64).
#
# usage (from the repo checkout on the VM):
#   sudo deploy/setup_vm.sh you@example.edu
#
# It installs Go and the tools, runs a local recursive resolver (unbound)
# that the whole system uses, serves the opt-out page on port 80, raises the
# open-file limit, and builds the scanner binaries as the invoking user.
# Safe to run again.
set -euo pipefail

CONTACT=${1:?usage: sudo deploy/setup_vm.sh <contact email>}
GO_VERSION=1.26.0
REPO=$(cd "$(dirname "$0")/.." && pwd)
USER_NAME=${SUDO_USER:?run with sudo from a normal user}

[[ $EUID -eq 0 ]] || { echo "run with sudo"; exit 1; }

echo "== packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q git tmux unbound nginx dnsutils python3 rsync curl ca-certificates

echo "== Go $GO_VERSION"
arch=$(dpkg --print-architecture)   # amd64 or arm64
if ! /usr/local/go/bin/go version 2>/dev/null | grep -q "go$GO_VERSION "; then
  curl -fsSL -o /tmp/go.tgz "https://go.dev/dl/go${GO_VERSION}.linux-${arch}.tar.gz"
  rm -rf /usr/local/go
  tar -C /usr/local -xzf /tmp/go.tgz
  rm /tmp/go.tgz
fi
echo 'export PATH=$PATH:/usr/local/go/bin' > /etc/profile.d/go.sh

echo "== unbound (local recursive resolver on 127.0.0.1 and ::1)"
cat > /etc/unbound/unbound.conf.d/scan.conf <<'EOF'
server:
    interface: 127.0.0.1
    interface: ::1
    access-control: 127.0.0.0/8 allow
    access-control: ::1/128 allow
    do-ip6: yes
    num-threads: 2
    # Short-lived study: no prefetching, modest cache.
    prefetch: no
    msg-cache-size: 64m
    rrset-cache-size: 128m
    hide-identity: yes
    hide-version: yes
EOF
unbound-checkconf
systemctl enable --now unbound
systemctl restart unbound

# Route the rest of the system (Go's resolver in the fetch stage, curl, ...)
# through unbound as well, so every stage sees the same resolver.
mkdir -p /etc/systemd/resolved.conf.d
cat > /etc/systemd/resolved.conf.d/scan.conf <<'EOF'
[Resolve]
DNS=127.0.0.1
Domains=~.
EOF
systemctl restart systemd-resolved

echo "== open-file limit"
cat > /etc/security/limits.d/scan.conf <<'EOF'
*  soft  nofile  65535
*  hard  nofile  65535
EOF

echo "== opt-out page on port 80"
ipv4=$(dig +short +time=3 TXT CH whoami.cloudflare @1.1.1.1 | tr -d '"' || true)
ipv6=$(dig +short +time=3 TXT CH whoami.cloudflare @2606:4700:4700::1111 | tr -d '"' || true)
sed -e "s|__CONTACT__|$CONTACT|g" -e "s|__IPV4__|${ipv4:-unknown}|g" -e "s|__IPV6__|${ipv6:-no IPv6}|g" \
  "$REPO/deploy/optout/index.html" > /var/www/html/index.html
systemctl enable --now nginx

echo "== build (as $USER_NAME)"
sudo -u "$USER_NAME" -H bash -lc "cd '$REPO/scanner' && export PATH=\$PATH:/usr/local/go/bin && \
  go build -o h3scan ./cmd/h3scan && go build -o testserver/testserver ./testserver && go test ./..."
echo "$CONTACT" > "$REPO/deploy/.contact"
chown "$USER_NAME": "$REPO/deploy/.contact"

echo
echo "== checks"
echo "public IPv4: ${ipv4:-NONE}"
echo "public IPv6: ${ipv6:-NONE  (no IPv6: check the VPC/subnet IPv6 setup and the ::/0 route and egress rule)}"
printf 'unbound HTTPS record for cloudflare.com: '
dig +short +time=3 @127.0.0.1 cloudflare.com HTTPS | head -1 || echo FAILED
printf 'system resolver: '
getent hosts www.google.com >/dev/null && echo ok || echo FAILED
printf 'opt-out page: '
curl -fsS -o /dev/null -w '%{http_code}\n' http://127.0.0.1/ || echo FAILED
echo
echo "Done. Next: deploy/selftest.sh"
echo "(The deploy scripts set PATH and the file limit themselves; to use go by hand in this"
echo " shell, run: source /etc/profile.d/go.sh)"
