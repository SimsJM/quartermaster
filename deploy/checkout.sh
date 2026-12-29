#!/bin/sh
# Get this host ready for checkout (docs/checkout-spec.md). Run as root after setup.sh, with till.py in /root.
# Usage: sh checkout.sh <the browser's till door, e.g. 192.168.1.40:9444> [the browser's certificate, e.g. /root/browser.pem]
# It makes a user that can't read the Details, and a virtualenv of its own with Playwright for that user to run the till.
# Checkout stays off until you set checkout.enabled to true in /etc/quartermaster/config.json. Safe to run again.
set -e
BROWSER=${1:?give the host and port of the till door on the browser host}
CA=${2:-}
echo "$BROWSER" | grep -Eq '^[A-Za-z0-9.-]+:[0-9]+$' || { echo "Stop: give host:port, without wss:// or a path" >&2; exit 1; }
T=/opt/quartermaster-till E=/etc/quartermaster
PLAYWRIGHT=1.62.0   # must match the browser server's Playwright, to the minor version: see Scout's uv.lock

id qm-till >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin qm-till
[ -x $T/bin/python ] || python3 -m venv $T
$T/bin/python -m pip install -q "playwright==$PLAYWRIGHT"   # no browser: that runs elsewhere
install -m 644 /root/till.py $T/till.py
[ -z "$CA" ] || install -m 644 "$CA" $T/browser.pem
chmod -R a+rX $T
if setpriv --reuid qm-till --regid qm-till --clear-groups test -x $E; then
  echo "Stop: qm-till can get into $E: chmod 700 $E" >&2
  exit 1
fi
/opt/quartermaster/bin/python -I - "$BROWSER" "${CA:+$T/browser.pem}" <<EOF
import json, os, sys
p = "$E/config.json"
d = json.load(open(p))
c = d.setdefault("checkout", {})
c.setdefault("enabled", False)
if sys.argv[1] not in c.setdefault("browsers", []):
    c["browsers"].append(sys.argv[1])
c.update(python="$T/bin/python", till="$T/till.py", user="qm-till", ca=sys.argv[2] or c.get("ca", ""))
with open(p + ".tmp", "w") as f:
    f.write(json.dumps(d, indent=1))
os.chmod(p + ".tmp", 0o600)
os.replace(p + ".tmp", p)
print("the till may use the browser at:", ", ".join(c["browsers"]), "(remove old ones from checkout.browsers)")
print("checkout is", "ON" if c["enabled"] else "off: set checkout.enabled to true to turn it on")
EOF
