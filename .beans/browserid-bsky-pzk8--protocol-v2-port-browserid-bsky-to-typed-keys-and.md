---
# browserid-bsky-pzk8
title: 'Protocol v2: port browserid-bsky to typed keys and issuer key sets'
status: in-progress
type: task
created_at: 2026-12-07T00:50:03Z
updated_at: 2026-12-07T00:50:03Z
---

Part of the browserid-ng protocol v2 build plan (stage 4). Local branch `v2`, not pushed.

- [x] Rust workspace on the v2 crates; compiles; 179 tests pass
- [x] IdP: typed keys on the wire, keys and optional contact (`IDP_CONTACT`) in the support document, holder ids from the key id
- [x] Issuer keys resolved by protocol v2 §3.2 (`pds-bridge/src/issuer.rs`); certs and status lists verified under the key their kid names
- [x] agent-cli on @browserid-ng/agent 1.x (7 tests pass with the local package linked)
- [ ] Cargo deps are path deps on ../browserid-ng; switch to a git rev once browserid-ng v2 is pushed (Dockerfile and CI need it)
- [ ] New issuer key and `_browserid.bsky.browserid.me` record (`v=browserid2; key=<hash>`) at cutover; the boot log prints the record
- [ ] Check provenance record sizes against a real PDS: an attestation signature is now 2420 bytes and the embedded certs are several KiB each
- [ ] The broker's keys are resolved once at boot; a key the broker adds later is unknown until restart
- [ ] smoke tool not run (needs live services)
