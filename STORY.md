# Case File 6: Ship-to-Shore

Case File 5 closed on a cache that told Teodor Ibarra exactly how to
break it before he even asked. Case File 6 opens on a system that
doesn't tell him anything -- it just answers.

The scope note this time comes from the operator's own ops manager,
half apology and half complaint: "the bridge and the engine room still
talk over the ship's own phone system, same as it's always been, and
now shore dispatch is on it too." Nobody ever migrated it, hardened
it, or even fully documented it. It's a real `asterisk` PBX, handling
real calls between real extensions, the same technology half the
industry quietly still runs. Teodor starts the way he always does:
politely asking the system what it is. It tells him -- a banner
string in the SIP OPTIONS response, customized by whoever built this
box and never thought to scrub it. Then he asks it which extensions
exist, the exact way automated scanning tools have asked PBXes this
question for two decades, and it answers that too: a flat `404` for
numbers nobody's using, a real authentication challenge -- the kind
that hands over its own realm name for free -- for the three that are
live.

One of those three, the engine room's, doesn't just exist. It wants
him to log in. A short password list -- the kind built from breach
dumps and default-credential lists, nothing exotic -- gets through it
in seconds. That alone doesn't go anywhere by itself. What makes it
dangerous is what happens next: the moment something is registered as
the engine room, the bridge's own automated system calls it,
unprompted, on a schedule it's always run on. A real call, with real
audio and real touch-tones. Teodor doesn't even need to answer it
himself to learn something -- just watching the call get set up leaks
a line in the signaling. Answering it, or dialing the same line
himself, gets him the rest: a string of DTMF tones riding inside the
actual voice call, the exact way a human engineer was always meant to
copy down an override code read to them over the phone. Nothing here
is encrypted, because nothing on this system was ever designed to be
overheard by someone who wasn't supposed to be on the call. It was
never a secure channel. It was just a phone line.

The code he recovers from those tones isn't a password for the PBX.
It's a password for something else entirely -- a message bus the ship
and the shore dispatch office share, one more system Teodor finds
wide open the moment he looks: no login, no access control on any
topic, including the ones that claim to control something. He didn't
need the code to read the bus; anyone can read the bus. He needed it
to be *believed*, to publish a message that looks exactly like an
authorized override instead of a stranger's forgery, because this bus
has no concept of "who" at all -- only "what topic." It can't tell the
genuine engine-room device from Teodor's laptop, and it was never
asked to.

By now the password has done more work than anyone intended. It
cracked a phone extension. It turned out to be the exact same string
protecting the shell account that administers the whole VoIP setup --
and from there, the pattern Teodor's seen in every case file this
engagement has produced holds one more time: a narrow, sensible-
sounding `sudo` grant, handed out once for a single debugging session
years ago, open ever since, wide enough to become root. Six boxes in,
and the lesson is always the same shape, even when the technology
underneath it is decades older than anything else in this engagement:
every system here will tell you exactly what it is, exactly who's
allowed to use it, and exactly how far that permission reaches -- if
you just ask it, the way it was built to be asked.
