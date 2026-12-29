#!/bin/bash
# Sets up and runs the four tests on the virtax server.
set -e
cd "$(dirname "$0")"
[ -f ~/virtax-env ] && . ~/virtax-env
echo "== getting tools"
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq clang gcc libbpf-dev libelf-dev zlib1g-dev linux-tools-generic >/tmp/rt-apt.log 2>&1 </dev/null || { tail -5 /tmp/rt-apt.log; exit 1; }
if ! node -e 'process.exit(+process.versions.node.split(".")[0] >= 22 ? 0 : 1)' 2>/dev/null; then
  echo "== getting Node 22"
  mkdir -p ~/.node22
  V=$(curl -fsSL https://nodejs.org/dist/latest-v22.x/SHASUMS256.txt | grep -o 'node-v22[0-9.]*-linux-x64.tar.xz' | head -1)
  curl -fsSL "https://nodejs.org/dist/latest-v22.x/$V" | tar -xJ --strip-components=1 -C ~/.node22
  export PATH="$HOME/.node22/bin:$PATH"
fi
npm install --silent --no-fund --no-audit
./build.sh
# Docker drops forwarded traffic; these are the two lines virtax's installer gives (gone after a restart).
C=FORWARD; sudo iptables -n -L DOCKER-USER >/dev/null 2>&1 && C=DOCKER-USER
rule() { sudo iptables -C "$C" "$@" 2>/dev/null || sudo iptables -I "$C" "$@"; }
rule -s 10.64.0.0/10 -j ACCEPT
rule -d 10.64.0.0/10 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
echo "== running the four tests"
node four-tests.mjs 2>&1 | tee result.log
