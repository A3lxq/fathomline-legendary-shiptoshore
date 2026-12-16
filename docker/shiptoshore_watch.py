#!/usr/bin/env python3
"""
Ship-to-Shore ops watcher -- the box's only "ops monitoring" logic.

It never performs any part of the attack chain itself. It only observes two
real, independently-verifiable artifacts of a real player's own actions, and
reciprocates by publishing a flag back onto the same exposed,
unauthenticated MQTT broker the player is already able to reach (closing the
loop through a channel they already have, the same convention every other
Fathomline/Halcyon box on this platform uses):

  1. A real, successful SIP REGISTER for extension 1002 ("engineroom") using
     the weak password a player cracked from the wordlist via a real
     sipvicious/svcrack-style dictionary attack against the box's own
     chan_sip registrar. Detected by polling Asterisk's own "sip show
     peers" CLI output for peer 1002 showing a real bound contact address
     (anything other than the unregistered "(Unspecified)" placeholder).
     -> publishes flag3.

  2. A real completed call to the dispatch/ops-line dialplan that actually
     sent the engine-override PIN as genuine RFC4733/2833 DTMF telephone
     events over real RTP (SendDTMF()), confirmed by the dialplan's own
     Set(DB(shiptoshore/dtmf_delivered)=1) astdb write once SendDTMF
     returns. -> publishes flag5.

  3. A real publish, by anyone, to the engine-override MQTT control topic
     containing the correct PIN -- the no-ACL/no-auth pivot: this broker
     enforces nothing about who may publish "authorized" vessel-control
     commands. -> publishes flag7 as an acknowledgement on the ack topic.

The RCE/pivot techniques here are entirely real: chan_sip has no TLS/SRTP
requirement and a crackable password, Asterisk really sends the PIN as
in-band RFC2833 DTMF over real RTP, and Mosquitto really has
allow_anonymous=true with no ACL file restricting any topic.
"""
import os
import subprocess
import time

FLAG3 = os.environ.get("FLAG3", "")
FLAG5 = os.environ.get("FLAG5", "")
FLAG7 = os.environ.get("FLAG7", "")
PIN = os.environ.get("ENGINE_PIN", "")

MQTT_HOST = "127.0.0.1"
MQTT_PORT = "1883"
TOPIC_SIP_ALERT = "fathomline/vessel/4471/ops/sip-alert"
TOPIC_DTMF_ALERT = "fathomline/vessel/4471/ops/dtmf-alert"
TOPIC_OVERRIDE = "fathomline/vessel/4471/engine/override"
TOPIC_ACK = "fathomline/vessel/4471/ops/ack"


def mqtt_pub_retained(topic, message):
    try:
        subprocess.run(
            ["mosquitto_pub", "-h", MQTT_HOST, "-p", MQTT_PORT, "-r", "-t", topic, "-m", message],
            capture_output=True, timeout=5,
        )
    except Exception:
        pass


def sip_peer_registered(peer):
    try:
        out = subprocess.run(
            ["asterisk", "-rx", "sip show peers"],
            capture_output=True, text=True, timeout=5,
        ).stdout
    except Exception:
        return False
    for line in out.splitlines():
        parts = line.split()
        if not parts:
            continue
        name = parts[0].split("/")[0]
        if name == peer and "(Unspecified)" not in line:
            return True
    return False


def dtmf_delivered():
    try:
        out = subprocess.run(
            ["asterisk", "-rx", "database get shiptoshore dtmf_delivered"],
            capture_output=True, text=True, timeout=5,
        ).stdout
    except Exception:
        return False
    return "Value: 1" in out


def mqtt_override_watcher():
    """Long-lived subscriber on the engine-override control topic -- the
    no-ACL MQTT pivot. Anyone (including us, for real, right now) can
    publish here; we just happen to be the process that reciprocates with
    flag7 once the real PIN shows up in a real publish."""
    ack_sent = False
    while True:
        try:
            proc = subprocess.Popen(
                ["mosquitto_sub", "-h", MQTT_HOST, "-p", MQTT_PORT, "-v", "-t", TOPIC_OVERRIDE],
                stdout=subprocess.PIPE, text=True,
            )
            for line in proc.stdout:
                if not ack_sent and PIN and PIN in line:
                    mqtt_pub_retained(
                        TOPIC_ACK,
                        f"ACK override accepted -- no credential check on this bus, only the PIN "
                        f"matched. flag7={FLAG7}",
                    )
                    ack_sent = True
        except Exception:
            pass
        time.sleep(2)
        if ack_sent:
            # Keep the subscriber loop alive in case mosquitto_sub needs a
            # restart, but there's nothing left to detect.
            time.sleep(3600)


def main():
    import threading
    threading.Thread(target=mqtt_override_watcher, daemon=True).start()

    sip_seen = False
    dtmf_seen = False
    while True:
        try:
            if not sip_seen and sip_peer_registered("1002"):
                mqtt_pub_retained(
                    TOPIC_SIP_ALERT,
                    "ALERT real SIP REGISTER success for extension 1002 (engineroom) using a "
                    f"cracked weak password -- a live foothold registration. flag3={FLAG3}",
                )
                sip_seen = True

            if not dtmf_seen and dtmf_delivered():
                mqtt_pub_retained(
                    TOPIC_DTMF_ALERT,
                    "ALERT a completed call relayed the engine-override PIN as real RFC4733 "
                    f"DTMF over RTP -- if you captured and decoded it, you have it. flag5={FLAG5}",
                )
                dtmf_seen = True
        except Exception:
            pass
        time.sleep(2)


if __name__ == "__main__":
    main()
