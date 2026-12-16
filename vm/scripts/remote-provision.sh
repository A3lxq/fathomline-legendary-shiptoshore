#!/usr/bin/env bash
# remote-provision.sh — runs INSIDE the guest (invoked by provision.sh
# over SSH as ctfbuilder, with sudo). Native build: a real asterisk
# (chan_sip) PBX handling ship-to-shore VoIP -- SIPVicious-style
# REGISTER/OPTIONS enumeration works out of the box because
# alwaysauthreject is off, one extension has a dictionary-crackable
# password, a scheduled call relays a real operational PIN as genuine
# RFC4733 DTMF over real RTP, and a real mosquitto broker with no
# auth/ACL lets that PIN forge an "authorized" vessel-control message.
# Idempotent.
#
# Flags are STATIC (same convention as every other box's VM on this
# platform): derived once from a fixed release secret at provisioning
# time, baked into this image -- not per-deployment-secret like the
# Docker build. Reuses the box's own real flags/generate_flags.py and
# docker/shiptoshore_watch.py verbatim (scp'd in by provision.sh), so
# there's exactly one place each piece of logic lives.
set -euo pipefail

: "${RELEASE_SECRET:?RELEASE_SECRET must be passed in (never hardcode it here -- this script is public)}"
export CTF_SECRET="$RELEASE_SECRET"

flag() { python3 /tmp/generate_flags.py "$1"; }
PIN="$(flag pin)"

WEAK_PASS="fathom2024"
randhex() { python3 -c "import secrets; print(secrets.token_hex(16))"; }
STRONG_PASS_1001="$(randhex)"
STRONG_PASS_1003="$(randhex)"

echo "[*] Initializing Fathomline Ship-to-Shore VoIP/MQTT gateway..."

echo "== voipops account: SSH foothold target, password-reuse victim =="
sudo id -u voipops >/dev/null 2>&1 || sudo useradd -m -s /bin/bash voipops
echo "voipops:${WEAK_PASS}" | sudo chpasswd

flag 8 | sudo tee /home/voipops/user.txt >/dev/null
sudo tee /home/voipops/notes.txt >/dev/null <<EOF
To-do:
- Stop reusing the engine room's VoIP password for everything. File a
  ticket (again).
- Debugging VoIP RTP/QoS issues needs raw capture rights; IT gave this
  account passwordless sudo on tcpdump years ago and never narrowed it.

Flag 9: $(flag 9)
EOF
sudo chown voipops:voipops /home/voipops/user.txt /home/voipops/notes.txt
sudo chmod 600 /home/voipops/user.txt
sudo chmod 644 /home/voipops/notes.txt

sudo tee /etc/sudoers.d/voipops >/dev/null <<'EOF'
voipops ALL=(ALL) NOPASSWD: /usr/bin/tcpdump
EOF
sudo chmod 440 /etc/sudoers.d/voipops

echo "== Disabling Ubuntu's AppArmor confinement on tcpdump =="
echo "== (it blocks -z/--postrotate-command exec by default -- this box's"
echo "== whole point is the un-narrowed sudo grant, not this unrelated hardening) =="
sudo mkdir -p /etc/apparmor.d/disable
sudo ln -sf /etc/apparmor.d/usr.bin.tcpdump /etc/apparmor.d/disable/usr.bin.tcpdump
sudo apparmor_parser -R /etc/apparmor.d/usr.bin.tcpdump 2>/dev/null || true

flag 10 | sudo tee /root/root.txt >/dev/null
sudo chmod 600 /root/root.txt

echo "== Key-and-password SSH -- voipops authenticates with the reused password =="
sudo cp /tmp/sshd-shiptoshore.conf /etc/ssh/sshd_config.d/90-shiptoshore.conf
sudo chmod 644 /etc/ssh/sshd_config.d/90-shiptoshore.conf
sudo sshd -t

echo "== Asterisk: chan_sip registrar/PBX =="
sudo mkdir -p /var/spool/asterisk/outgoing /var/spool/asterisk/tmp
sudo chown -R asterisk:asterisk /var/spool/asterisk
sudo cp /tmp/rtp-shiptoshore.conf /etc/asterisk/rtp.conf
sudo cp /tmp/modules-shiptoshore.conf /etc/asterisk/modules.conf

sudo tee /etc/asterisk/sip.conf >/dev/null <<EOF
[general]
alwaysauthreject=no
context=shiptoshore-default
bindaddr=0.0.0.0
bindport=5060
allowguest=no
useragent=Fathomline-ShipToShore-PBX/2.1 flag1=$(flag 1)
realm=flag2-$(flag 2)
disallow=all
allow=ulaw
allow=alaw
qualify=no
rtcachefriends=yes

; 1001 "bridge" -- shore-side dispatch/helm console identity. Strong,
; random, non-guessable password -- not the intended crack target.
[1001]
type=friend
context=shiptoshore-dispatch
secret=${STRONG_PASS_1001}
dtmfmode=rfc2833
host=dynamic

; 1002 "engineroom" -- the real pivot. Weak password, present in this
; repo's own docker/wordlist-shiptoshore.txt, reused as voipops' SSH
; password.
[1002]
type=friend
context=shiptoshore-opsline
secret=${WEAK_PASS}
dtmfmode=rfc2833
host=dynamic

; 1003 "bridge-test" -- decoy. Enumerates as a valid extension (same as
; 1001/1002), but its password is random and nothing useful happens even
; if someone wastes time trying to crack it. Costs time, not flags.
[1003]
type=friend
context=shiptoshore-opsline
secret=${STRONG_PASS_1003}
dtmfmode=rfc2833
host=dynamic
EOF

sudo tee /etc/asterisk/extensions.conf >/dev/null <<EOF
[general]
static=yes
writeprotect=no

; The automated shore-dispatch "routine engine room check-in" --
; shiptoshore-dispatch-loop.service originates this call (via a dropped
; .call file) toward whichever device is currently registered as 1002.
; Relays the real engine-override PIN as genuine RFC4733/2833 DTMF over
; real RTP.
[shiptoshore-dispatch]
exten => 9000,1,Answer()
 same => n,Wait(1)
 same => n,SendDTMF(${PIN},250,150)
 same => n,Set(DB(shiptoshore/dtmf_delivered)=1)
 same => n,Wait(1)
 same => n,Hangup()

; On-demand ops info line -- dial 411 (once registered as 1002, or any
; other extension) to replay the same PIN broadcast without waiting for
; the next scheduled dispatch call.
[shiptoshore-opsline]
exten => 411,1,Answer()
 same => n,Wait(1)
 same => n,SendDTMF(${PIN},250,150)
 same => n,Set(DB(shiptoshore/dtmf_delivered)=1)
 same => n,Wait(1)
 same => n,Hangup()

[shiptoshore-default]
exten => _X.,1,Hangup()
EOF

sudo systemctl enable asterisk
sudo systemctl restart asterisk

echo "== Waiting for Asterisk to come up =="
for i in $(seq 1 30); do
    sudo asterisk -rx "core show channels" >/dev/null 2>&1 && break
    sleep 1
done

echo "== Installing the scheduled shore-dispatch call loop (flag 4) as a systemd service =="
sudo tee /opt/shiptoshore-dispatch-loop.sh >/dev/null <<EOF
#!/bin/bash
while true; do
  sleep 45
  TMP="/var/spool/asterisk/tmp/dispatch-\$\$-\$(date +%s).call"
  cat > "\$TMP" <<CALLEOF
Channel: SIP/1002
MaxRetries: 0
RetryTime: 60
WaitTime: 15
CallerID: "Shore Dispatch flag4-is-$(flag 4)" <1001>
Context: shiptoshore-dispatch
Extension: 9000
Priority: 1
CALLEOF
  chown asterisk:asterisk "\$TMP"
  mv "\$TMP" /var/spool/asterisk/outgoing/
done
EOF
sudo chmod +x /opt/shiptoshore-dispatch-loop.sh
sudo tee /etc/systemd/system/shiptoshore-dispatch.service >/dev/null <<'EOF'
[Unit]
Description=Fathomline Ship-to-Shore scheduled dispatch call loop
After=network.target asterisk.service

[Service]
Type=simple
ExecStart=/opt/shiptoshore-dispatch-loop.sh
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

echo "== Mosquitto: no-ACL vessel control bus =="
sudo mkdir -p /var/lib/mosquitto-shiptoshore /var/log/shiptoshore /run/shiptoshore
sudo cp /tmp/mosquitto-shiptoshore.conf /etc/mosquitto/conf.d/shiptoshore.conf
sudo systemctl stop mosquitto 2>/dev/null || true
sudo chown -R mosquitto:mosquitto /var/lib/mosquitto-shiptoshore /var/log/shiptoshore /run/shiptoshore
sudo systemctl enable mosquitto
sudo systemctl restart mosquitto

echo "== Waiting for the broker to come up =="
for i in $(seq 1 30); do
    mosquitto_pub -h 127.0.0.1 -p 1883 -t fathomline/ping -m ping >/dev/null 2>&1 && break
    sleep 1
done

echo "== Seeding vessel telemetry + the recon leak (flag 6) =="
mosquitto_pub -h 127.0.0.1 -p 1883 -r -t fathomline/vessel/4471/ops/notice \
  -m "Vessel Control Bus v1 -- bridges shoreside dispatch and onboard engine/nav control topics. Internal use only. No listener auth configured yet (tracked, never fixed). flag6=$(flag 6)"
mosquitto_pub -h 127.0.0.1 -p 1883 -r -t fathomline/vessel/4471/engine/rpm -m '{"vessel":"MV Calder Strait","rpm":612,"engine_temp_c":78.4}'
mosquitto_pub -h 127.0.0.1 -p 1883 -r -t fathomline/vessel/4471/nav/heading -m '{"vessel":"MV Calder Strait","heading":214,"speed_kn":11.2}'
mosquitto_pub -h 127.0.0.1 -p 1883 -r -t fathomline/fleet/roster -m '["MV Calder Strait","MV Norrbay","MV Kesteven"]'

echo "== Installing the Ship-to-Shore ops watcher (flags 3, 5, 7) as a systemd service =="
sudo cp /tmp/shiptoshore_watch.py /opt/shiptoshore_watch.py
sudo chmod +x /opt/shiptoshore_watch.py
sudo tee /etc/systemd/system/shiptoshore-watch.service >/dev/null <<EOF
[Unit]
Description=Fathomline Ship-to-Shore ops watcher
After=network.target asterisk.service mosquitto.service

[Service]
Type=simple
Environment=FLAG3=$(flag 3)
Environment=FLAG5=$(flag 5)
Environment=FLAG7=$(flag 7)
Environment=ENGINE_PIN=${PIN}
ExecStart=/usr/bin/python3 /opt/shiptoshore_watch.py
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable shiptoshore-dispatch shiptoshore-watch
sudo systemctl restart shiptoshore-dispatch shiptoshore-watch

echo "== Restarting SSH to pick up password-auth policy =="
sudo pkill -9 -f 'sshd: /usr/sbin/sshd -D \[listener\]' 2>/dev/null || true
sleep 1
sudo systemctl restart ssh
sudo systemctl enable ssh

echo "Done."
