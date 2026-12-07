Fixtures for `.github/workflows/release-candidate.yml` and
`scripts/release-check.sh`.

`stub-broker/` is served over plain HTTP on 127.0.0.1 during the image smoke
test. The bridge reads a localhost broker's keys from its support document
instead of its DNS record (the dev exception in `pds-bridge/src/issuer.rs`),
so the image can start with no network. The key is an ML-DSA-44 public key
whose private half was discarded when it was made, so it signs nothing.
