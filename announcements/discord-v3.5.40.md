🏔️ *YAKMESH v3.5.40 — the mesh that whispers*

This release is about privacy — the kind you can measure, not just promise.

Until now, our relay server could see more than it should: who was talking, when, and from where. The messages themselves were always encrypted, but the patterns around them told a story. In v3.5.40, that story goes dark.

**Your mail is unreadable — even to us.** Everything stored on the relay is encrypted before it arrives. There is nothing to leak, nothing to hand over, nothing to lose.

**Your address stays yours.** Your real IP never reaches the relay anymore — traffic travels through the mesh itself. From the outside, all anyone sees is encrypted noise on a regular rhythm.

**Even the background chatter works for you.** Routine maintenance signals between nodes now secretly carry the data that used to travel openly — server directories, clock sync, and trust records all move invisibly inside normal-looking traffic.

**Calls connect directly.** Voice signaling between two callers no longer broadcasts across the network — it goes straight to the one peer it's meant for.

Plus: the hardware-key bridge now ships in the npm package, rebuilt and verified — thanks to the outside tester who reported the issue.

`npm install yakmesh` · v3.5.40 · github.com/yakmesh/yakmesh

The mesh that whispers. Sturdy & Secure. 🦬
