🏔️ *YAKMESH v3.5.16 — the mountain learns the gatekeepers' language*

The last stretch was rugged terrain. Our gate — the tunnel that ferries browser traffic for the mesh — kept meeting an old-world problem: fingerprint-gated hosts don't read your headers, they read your *dialect*. A browser confessing HTTP/1.1 through a CONNECT tunnel scores differently than one speaking real h2, and no human out-clicks a transport fingerprint.

So the gate learned dialects. The MITM leg mints per-host certs under a CA your node *declares itself* — ML-DSA-65 signed, served at `/gate/ca` — and the new **yaktls uTLS upstream leg** presents a Chrome-exact HTTP/2 fingerprint outward: ALPN, settings frames, header ordering, the whole accent. Skip-lists graduated from login hosts to *service domains*, because tokens are fingerprint-scoped at issuance — the gate now keeps the token and the voice on the same plane. Zombie dials got symmetric teardown; unroutable v6 candidates get filtered before the walk.

The mesh underneath got sturdier too: **yak-tun** backs off unreachable peers instead of redialing forever, and the ULA route is finally honest — `fd99:199::/32` — so mesh IPv6 actually carries traffic instead of being provisioned-but-dead. **SANGHA** learned that starvation is a circulation-level signal, not a peer-level grudge. The ACT upgrade path took its first field fixes from a live tester run. The **MLV Bible adapter** ships its full content payload with bare-verse lookup. pq-bridge is vendored — platform-resolved, mode-safe. The docs site grew full-text search. And `npm audit` reads zero.

`npm install yakmesh` · v3.5.16 · github.com/yakmesh/yakmesh

Sturdy & Secure. 🦬
