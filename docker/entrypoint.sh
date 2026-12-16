#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

flag() { python3 /opt/generate_flags.py "$1"; }
PIN="$(flag pin)"

# The one credential ops reused everywhere: SIP extension 1002's REGISTER
# password, the voipops shell account's SSH password, and the one entry
# this box's wordlist is seeded with so a real dictionary attack
# (sipvicious svcrack or equivalent) actually finds it.
WEAK_PASS="fathom2024"
randhex() { python3 -c "import secrets; print(secrets.token_hex(16))"; }
STRONG_PASS_1001="$(randhex)"
STRONG_PASS_1003="$(randhex)"

echo "[*] Initializing Fathomline Ship-to-Shore VoIP/MQTT gateway..."

# --- voipops account: SSH foothold target, password-reuse victim ---------
if ! id voipops &>/dev/null; then
    useradd -m -s /bin/bash voipops
fi
echo "voipops:${WEAK_PASS}" | chpasswd

echo "$(flag 8)" > /home/voipops/user.txt
cat << EOF > /home/voipops/notes.txt
To-do:
- Stop reusing the engine room's VoIP password for everything. File a
  ticket (again).
- Debugging VoIP RTP/QoS issues needs raw capture rights; IT gave this
  account passwordless sudo on tcpdump years ago and never narrowed it.

Flag 9: $(flag 9)
EOF
chown voipops:voipops /home/voipops/user.txt /home/voipops/notes.txt
chmod 600 /home/voipops/user.txt
chmod 644 /home/voipops/notes.txt

cat << 'EOF' > /etc/sudoers.d/voipops
voipops ALL=(ALL) NOPASSWD: /usr/bin/tcpdump
EOF
chmod 440 /etc/sudoers.d/voipops

echo "$(flag 10)" > /root/root.txt
chmod 600 /root/root.txt

mkdir -p /run/sshd
ssh-keygen -A

# --- Asterisk: chan_sip registrar/PBX -------------------------------------
mkdir -p /var/spool/asterisk/outgoing /var/spool/asterisk/tmp /var/log/asterisk
chown -R asterisk:asterisk /var/spool/asterisk /var/log/asterisk

cat << EOF > /etc/asterisk/sip.conf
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

; 1002 "engineroom" -- the real pivot. Weak password, present in
; docker/wordlist-shiptoshore.txt, reused as voipops' SSH password.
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

cat << EOF > /etc/asterisk/extensions.conf
[general]
static=yes
writeprotect=no

; The automated shore-dispatch "routine engine room check-in" -- Asterisk
; itself originates this call (via a dropped .call file, see the loop
; below) toward whichever device is currently registered as 1002. Relays
; the real engine-override PIN as genuine RFC4733/2833 DTMF over real RTP.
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

echo "[*] Starting Asterisk (chan_sip)..."
/usr/sbin/asterisk -p -U asterisk -G asterisk

echo "[*] Waiting for Asterisk to come up..."
for i in $(seq 1 60); do
    asterisk -rx "core show channels" >/dev/null 2>&1 && break
    sleep 1
done

echo "[*] Starting the scheduled shore-dispatch call loop (flag 4 + the real DTMF/PIN relay)..."
(
  while true; do
    sleep 45
    TMP="/var/spool/asterisk/tmp/dispatch-$$-$(date +%s).call"
    cat << EOF > "$TMP"
Channel: SIP/1002
MaxRetries: 0
RetryTime: 60
WaitTime: 15
CallerID: "Shore Dispatch flag4-is-$(flag 4)" <1001>
Context: shiptoshore-dispatch
Extension: 9000
Priority: 1
EOF
    chown asterisk:asterisk "$TMP"
    mv "$TMP" /var/spool/asterisk/outgoing/
  done
) &

# --- Mosquitto: no-ACL vessel control bus ---------------------------------
chown -R mosquitto:mosquitto /var/lib/mosquitto-shiptoshore /var/log/shiptoshore /run/shiptoshore
echo "[*] Starting Mosquitto (no auth, no ACL)..."
mosquitto -c /etc/mosquitto/conf.d/shiptoshore.conf -d

echo "[*] Waiting for the broker to come up..."
for i in $(seq 1 30); do
    mosquitto_pub -h 127.0.0.1 -p 1883 -t fathomline/ping -m ping >/dev/null 2>&1 && break
    sleep 1
done

echo "[*] Seeding vessel telemetry + the recon leak (flag 6)..."
mosquitto_pub -h 127.0.0.1 -p 1883 -r -t fathomline/vessel/4471/ops/notice \
  -m "Vessel Control Bus v1 -- bridges shoreside dispatch and onboard engine/nav control topics. Internal use only. No listener auth configured yet (tracked, never fixed). flag6=$(flag 6)"
mosquitto_pub -h 127.0.0.1 -p 1883 -r -t fathomline/vessel/4471/engine/rpm -m '{"vessel":"MV Calder Strait","rpm":612,"engine_temp_c":78.4}'
mosquitto_pub -h 127.0.0.1 -p 1883 -r -t fathomline/vessel/4471/nav/heading -m '{"vessel":"MV Calder Strait","heading":214,"speed_kn":11.2}'
mosquitto_pub -h 127.0.0.1 -p 1883 -r -t fathomline/fleet/roster -m '["MV Calder Strait","MV Norrbay","MV Kesteven"]'

echo "[*] Starting the Ship-to-Shore ops watcher (flags 3, 5, 7)..."
FLAG3="$(flag 3)" FLAG5="$(flag 5)" FLAG7="$(flag 7)" ENGINE_PIN="${PIN}" python3 /opt/shiptoshore_watch.py &

echo "[*] Starting SSH..."
exec /usr/sbin/sshd -D -e
