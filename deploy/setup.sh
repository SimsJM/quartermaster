#!/bin/sh
# Install or update Quartermaster on a dedicated Debian or Ubuntu host (an LXC container or small VM). Run as root,
# with quartermaster.py and requirements.lock in /root.
# Usage: sh setup.sh <agent IP for the tools port, e.g. 192.168.1.20> <subnet for the web page, e.g. 192.168.1.0/24>
# Idempotent: keeps the cert, details and the rest of config.json.
set -e
ALLOW=${1:?give the IP allowed to reach the tools port}
UI_ALLOW=${2:?give the subnet allowed to reach the web page}
D=/opt/quartermaster E=/etc/quartermaster IP=$(hostname -I | awk '{print $1}')

# The virtualenv, pinned to requirements.lock. pip runs every time, so an update to the lock reaches the server
[ -x $D/bin/python ] || { apt-get update -q >/dev/null && apt-get install -y -q python3-venv openssl nftables >/dev/null && python3 -m venv $D; }
$D/bin/python -m pip install -q -r /root/requirements.lock   # -m: works even if the venv was moved
install -m 755 /root/quartermaster.py $D/quartermaster.py
printf '#!/bin/sh\nexec %s/bin/python -I %s/quartermaster.py "$@"\n' $D $D > /usr/local/bin/quartermaster
chmod 755 /usr/local/bin/quartermaster
install -d -m 700 $E
# Self-signed cert for this IP; agents pin it (e.g. ssl_verify: <path to cert.pem> in the agent's MCP config)
[ -f $E/key.pem ] || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
  -subj /CN=quartermaster -addext "subjectAltName=IP:$IP" -keyout $E/key.pem -out $E/cert.pem 2>/dev/null
chmod 600 $E/key.pem
[ -f $E/config.json ] || printf '{"host": "%s", "allow_from": ["%s"]}\n' "$IP" "$ALLOW" > $E/config.json
$D/bin/python -I -c "
import json, os, sys; p = '$E/config.json'; d = json.load(open(p)); d['ui_allow_from'] = ['$UI_ALLOW']
open(p + '.tmp', 'w').write(json.dumps(d, indent=1)); os.chmod(p + '.tmp', 0o600); os.replace(p + '.tmp', p)"
chmod 600 $E/config.json
# The tools port opens to every address in allow_from (the first run writes $ALLOW there; add Scout or a second agent to it)
TOOLS_FROM=$($D/bin/python -I -c "import json; print(', '.join(json.load(open('$E/config.json'))['allow_from']))")
/usr/local/bin/quartermaster ui-cert
/usr/local/bin/quartermaster encrypt   # details.json sealed with details.key (ADR-007); no-op once done

# Inbound: allow_from on 8443, the person's subnet on 8444 (plus DHCP replies and ping). Outbound stays open (Telegram, apt).
cat > /etc/nftables.conf <<EOF
#!/usr/sbin/nft -f
flush ruleset
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    iif lo accept
    ct state established,related accept
    ip saddr { $TOOLS_FROM } tcp dport 8443 accept
    ip saddr $UI_ALLOW tcp dport 8444 accept
    udp sport 67 udp dport 68 accept
    meta l4proto { icmp, ipv6-icmp } accept
  }
}
EOF
systemctl enable -q nftables && systemctl restart nftables

cat > /etc/systemd/system/quartermaster.service <<EOF
[Unit]
Description=Quartermaster
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/quartermaster serve
Restart=on-failure
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes

[Install]
WantedBy=multi-user.target
EOF
sed -e 's/^Description=Quartermaster/Description=Quartermaster web page/' -e 's#quartermaster serve#quartermaster ui#' \
  /etc/systemd/system/quartermaster.service > /etc/systemd/system/quartermaster-ui.service
systemctl daemon-reload
systemctl enable -q quartermaster quartermaster-ui
systemctl restart quartermaster
systemctl restart quartermaster-ui
sleep 2
systemctl is-active quartermaster quartermaster-ui || true
echo "vault: https://$IP:8443/mcp, allows $TOOLS_FROM; web page: https://$IP:8444, allows $UI_ALLOW"
