# Fathomline -- Ship-to-Shore

![banner](banner.jpeg)

**Difficulty: Legendary tier.** The sixth of eight tiers in
**Fathomline**, a network-protocol-exploitation game -- a separate
ladder from [The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, telling one escalating security engagement against a regional
ferry/cargo shipping operator whose shoreside IT network and ships'
own operational-technology network were never properly segmented.
Each Fathomline tier is self-contained -- there's nothing to carry
forward from the earlier boxes in this ladder.

This box: the operator's shipboard/shoreside VoIP system -- a real
`asterisk` PBX (`chan_sip`) handling "ship-to-shore" comms between the
bridge and the engine room, plus a vessel control message bus (a real
`mosquitto` MQTT broker) with no authentication and no ACLs at all.
Nobody ever turned Asterisk's `alwaysauthreject` hardening back on
after an old interoperability ticket needed it off, so the registrar
answers SIP extension-enumeration tooling (SIPVicious-style
`REGISTER`/`OPTIONS` scanning) exactly the way these tools expect: a
plain `404` for an extension that doesn't exist and a `401` challenge
-- revealing a real digest realm -- for one that does. One of those
extensions, the engine room's, has a weak, dictionary-crackable
password that turns out to be reused everywhere else on this box. A
scheduled "routine check-in" call from the bridge to whoever is
currently registered as the engine room relays a real operational PIN
as genuine in-band DTMF (RFC4733/2833) over real RTP -- eavesdroppable
by anyone who can capture that call's media, exactly the way an
unencrypted analog or VoIP phone line always has been. That PIN is the
only thing standing between an anonymous client and "authorized"
control of vessel engine/nav topics on the MQTT bus, because the
broker enforces nothing about who may publish there. From there: the
same reused password is also the SSH password for the VoIP admin
account, and a `sudo`/GTFOBins (`tcpdump`) path to root, granted for a
one-time RTP debugging session years ago and never narrowed. 10 real
flags, no decoys.

> "Every system on this ship talks to shore. None of them ever agreed
> on who's allowed to listen." -- see [`STORY.md`](STORY.md) for the
> full case file.

## The flag chain

1. **Flag 1 -- SIP banner.** An unauthenticated `OPTIONS`/`REGISTER`
   probe (`svmap`) against the PBX's SIP port returns a `User-Agent`/
   `Server` string the operator customized -- and leaked a flag into.
2. **Flag 2 -- extension enumeration.** `alwaysauthreject` is off, so
   `REGISTER` scanning (`svwar`) against a range of extensions gets a
   `404` for extensions that don't exist and a real digest `401`
   challenge -- whose `realm` field is another leaked ops note -- for
   the three that do (`1001` bridge, `1002` engineroom, `1003` a
   decoy that enumerates the same way and leads nowhere).
3. **Flag 3 -- the weak credential, for real.** `1002`'s REGISTER
   password is in this repo's own small `docker/wordlist-shiptoshore.txt`
   (the kind of list a real pentester builds from breach dumps and
   default-credential lists) -- crackable in seconds with `svcrack` or
   any REGISTER-digest brute forcer. The box's own ops watcher, which
   only ever observes and never grants anything, recognizes the real,
   successful REGISTER this produces and publishes a flag back onto
   the vessel's own MQTT bus -- the one channel the player is already
   about to be able to reach.
4. **Flag 4 -- eavesdropping on the signaling.** Once something is
   registered as `1002`, Asterisk's own scheduled "shore dispatch"
   job places a real call to it every ~45s. Capturing that call's SIP
   signaling (not even the media) shows a flag sitting in the Caller
   ID of the INVITE.
5. **Flag 5 -- eavesdropping on the media.** The same call (and an
   on-demand "ops info line" at extension `411`, for players who don't
   want to wait for the schedule) relays a real operational PIN as
   genuine RFC4733 DTMF tones inside the real RTP stream -- capture it
   (`tcpdump`) and decode it (`tshark -Y rtpevent`, or any DTMF/RTP
   tool) to recover the PIN. The watcher confirms a real DTMF-bearing
   call completed and reciprocates with a flag over MQTT.
6. **Flag 6 -- the open control bus.** The MQTT broker has
   `allow_anonymous true` and no ACL file. Subscribing to the vessel's
   topics (`#`, or specifically `fathomline/vessel/4471/ops/notice`)
   immediately leaks a flag alongside realistic (non-flag) engine/nav
   telemetry.
7. **Flag 7 -- forging a control message.** Nothing on this broker
   checks who may publish to `fathomline/vessel/4471/engine/override`
   -- an anonymous client with the PIN recovered in step 5 can publish
   a forged "authorized" engine-override command. The watcher
   validates the PIN and acknowledges on `.../ops/ack` with a flag.
8. **Flag 8 -- the foothold.** The PIN isn't the only thing reused:
   `1002`'s SIP password is *also* the `voipops` Unix account's SSH
   password. Logging in for real gets `user.txt`.
9. **Flag 9 -- the next grant.** `voipops`'s notes describe a
   passwordless `sudo` grant on `tcpdump`, left over from one RTP
   debugging session, never narrowed.
10. **Flag 10 -- root.** The real GTFOBins `tcpdump` escape
    (`--postrotate-command`/`-z`) runs an arbitrary command as root. On
    the native VM build, Ubuntu's own AppArmor profile for `tcpdump`
    would otherwise block exactly this `-z` exec by default; this
    box's provisioning explicitly disables that one profile (the
    Docker build never had it in the first place -- containers don't
    get a nested AppArmor profile for an unprivileged process inside
    them), so the misconfiguration under test is the un-narrowed sudo
    grant, not an unrelated hardening feature that happened to also
    be in the way.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/entrypoint.sh`, the per-team
`CTF_SECRET`/HMAC flag scheme) which the orchestrator pulls in as a git
submodule under its own `boxes-src/fathomline-legendary-shiptoshore/`.

To build and run it standalone for testing:
```bash
cd docker
docker build -t ctf-boxes/fathomline-legendary-shiptoshore:latest -f Dockerfile ..
docker run -d -e CTF_SECRET=<any-string> \
    -p 22:22 -p 5060:5060/udp -p 1883:1883 -p 10000-10020:10000-10020/udp \
    ctf-boxes/fathomline-legendary-shiptoshore:latest
```

The `10000-10020/udp` range is the box's actual (deliberately narrow)
RTP port range -- without publishing it alongside `5060/udp`, SIP
signaling works but a real external player will never receive the
call media/DTMF at all. See `docker/rtp-shiptoshore.conf`.

Then, against the real, unauthenticated-enumerable SIP server and the
real no-ACL MQTT broker:
```bash
svmap <host> -p5060
svwar -e1000-1010 <host> -p5060 -m REGISTER
svcrack -u1002 -d docker/wordlist-shiptoshore.txt <host> -p5060
mosquitto_sub -h <host> -p1883 -t '#' -v
```

## A note on this box's Docker build vs. its VM build

Both builds run the exact same real `asterisk`/`chan_sip` registrar
and the exact same real, no-ACL `mosquitto` broker, and both relay the
same genuine RFC4733 DTMF over real RTP -- there is no simulated step
anywhere in this chain. The only difference: in the VM build, a
player can `tcpdump` the wire themselves from their own attacking
machine on the same network segment. In the shared, multi-tenant
Docker/Kubernetes backend, a player's own container isn't granted raw
packet capture rights on the host's network (house convention on this
platform, matching every other box here that touches raw sockets).
That's not a problem here because capturing the call doesn't require
it either way, in either build: the player is never on-path for the
call's RTP as a man-in-the-middle, they're a *third party* capturing
the box's own two SIP endpoints from outside -- so in both builds they
simply register their own softphone as `1002` (or dial `411`) and
capture the real RTP arriving at *their own* attacking machine, which
needs no elevated capability at all. No substitution was needed on
this box.

## Flag format

`HLC{xxxxxxxxxx}` -- submit exactly as found.

## Rules

- No decoy flags: everything matching the flag format is real and counts.
- Some things in this box are honeypots -- red herrings that cost you time,
  not flags. Nothing shaped like a flag is fake.
- Don't attack this box over a shared or public network.

## More

- [`STORY.md`](STORY.md) -- the in-universe case file
- [`vm/README.md`](vm/README.md) -- native VM/OVA build details
