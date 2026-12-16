# VM / OVA -- Ship-to-Shore

Guest OS: **Ubuntu Server 24.04 LTS** (official cloud image), via
QEMU/KVM + cloud-init (NoCloud). Native build -- a real `asterisk`
(chan_sip) PBX and a real `mosquitto` broker, no Docker anywhere. The
SIP enumeration/weak-credential/DTMF/MQTT chain is identical to the
Docker build on this box -- there's no Docker/VM split on the
vulnerability itself (see the root README's note on why no
capability-substitution was needed here, unlike some other boxes on
this platform).

Flags are **static**, baked in once at provisioning time from a fixed
release secret (not a per-deployment secret like the Docker build
uses) -- every copy of the exported OVA has the same flags. The
release secret itself is never committed; `organizer/release-secret.txt`
(gitignored) holds it, and `organizer/verify.py` uses it to check
submissions.

## Layout

```
vm/
    images/            base cloud image (downloaded, gitignored, large)
    cloud-init/        user-data.yaml, meta-data.yaml, network-config.yaml
                       (committed -- this IS the reproducible setup)
    seed/              generated cloud-init seed.img (gitignored)
    disks/             the VM's writable qcow2 disk (gitignored, large)
    keys/              build-only SSH keypair (gitignored -- never shared
                       with players; regenerate your own if rebuilding)
    scripts/
        box.sh                  full build in one command (create -> boot
                                 -> provision -> verify -> export -> OVA)
        create-disk.sh           build the disk + seed from the base image
        boot-vm.sh               start the VM (host-only networking)
        stop-vm.sh               clean shutdown
        provision.sh             (host) deploy the challenge via SSH
        remote-provision.sh      (runs inside the VM) actual setup logic --
                                 real asterisk/chan_sip + real mosquitto,
                                 same misconfigurations as the Docker build
        sip_verify_tool.py      minimal SIP client used only by verify.sh
                                 (stands in for sipvicious + a softphone)
        verify.sh                proves all 10 flags work, over SSH,
                                 including a REAL REGISTER digest
                                 dictionary attack, a REAL inbound call
                                 with REAL RFC4733 DTMF over REAL RTP, a
                                 REAL no-ACL MQTT pivot, and a real sudo/
                                 GTFOBins (tcpdump) root escalation
        export-vm.sh             snapshot + flatten to a standalone qcow2
        export-ova.sh             package that into a standard OVA
```

## Build from source

```
cd vm
# put ubuntu-24.04-server-cloudimg-amd64.img in images/ first
# put your own ed25519 keypair in keys/ctfbuilder_ed25519[.pub],
# and reference the .pub in cloud-init/user-data.yaml
# generate a release secret: openssl rand -hex 32 > ../organizer/release-secret.txt
./scripts/box.sh
```

Or run the individual steps by hand (same sequence `box.sh` runs):
`create-disk.sh` -> `boot-vm.sh` -> `provision.sh` -> `verify.sh` ->
`export-vm.sh` -> `export-ova.sh`.

Before committing or uploading, run `../scripts/check-flag-leak.sh`
from the repo root to confirm no real flag value ever landed in the
tracked source tree.

## A note on ports

This box needs more than just SIP's signaling port reachable:
`5060/udp` for SIP, `1883/tcp` for MQTT, `22/tcp` for SSH, and the
box's own (deliberately narrow) RTP media range,
`10000-10020/udp` (see `vm/scripts/remote-provision.sh` and
`docker/rtp-shiptoshore.conf`) -- without that last range, SIP
signaling works but no call audio/DTMF can ever reach a player outside
the VM's network. Whatever networking mode you import the OVA with
(bridged, NAT with explicit port-forwards, host-only lab segment),
make sure all four are reachable.

## Using the pre-built OVA

Download the `.ova` from this repo's Releases page, then File > Import
Appliance in VirtualBox (or Open in VMware Workstation/Fusion). Power
it on and wait for boot (a minute or so) -- everything is already set
up, nothing to configure. Find its IP (depends on your chosen
networking mode), and start with `svmap <ip> -p5060`.

**This is an intentionally vulnerable machine. Import it only on an
isolated network.**
