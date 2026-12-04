---
# browserid-bsky-cjhe
title: Relay write-session refresh and DPoP nonce retry tests
status: todo
type: task
created_at: 2026-12-04T17:03:56Z
updated_at: 2026-12-04T17:03:56Z
parent: browserid-bsky-dpzy
---

- [ ] `pds-bridge/src/relay/mod.rs` refresh against a mock token endpoint: rejected grant marks Revoked, subject/DID mismatch marks Revoked, refresh token rotates
- [ ] `relay/oauth.rs` `post_with_dpop` nonce retry (idp side has one; relay doesn't)

Source: the 2026-12-03 cross-repo test review (static reading only; nothing was run, line numbers are as of that date). Confirm each gap in the code before writing tests.
