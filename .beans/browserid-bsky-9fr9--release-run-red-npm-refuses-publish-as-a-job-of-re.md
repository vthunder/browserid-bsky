---
# browserid-bsky-9fr9
title: 'Release run red: npm refuses publish as a job of release.yml'
status: completed
type: bug
priority: normal
created_at: 2026-12-08T06:43:39Z
updated_at: 2026-12-08T06:48:18Z
---

The release on 2026-12-07 (ea3aed5) deployed the bridge but its publish job failed with npm E404 on PUT. Cause: npm checks the trusted publisher (workflow publish.yml) against the workflow that started the run; called from release.yml the run's workflow is release.yml, so npm refuses. The same file dispatched by hand published 0.3.0 fine.

## Summary of Changes

publish.yml no longer runs as a job of release.yml. It triggers on workflow_run of a successful release on main, checks out the released commit, and publishes only versions ahead of the registry (a no-op otherwise). workflow_dispatch is kept.

Not yet proven with a real publish: nothing is ahead of npm now, so the first version bump is the real test. browserid-ng has the same arrangement and the same latent fault.

Follow-up the same day: the first self-started publish run passed but printed ERROR for the package: npm 12 (installed by the job as npm@latest) prints `npm pack --json` as an object keyed by package name, not an array. The script now reads both shapes, and the publish step runs with --strict so an errored check turns the run red.
