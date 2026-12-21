## What and why

<!-- What changes, and why. Link related issues. -->

## Verification

- [ ] `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test` pass
- [ ] Serverless: `npm run typecheck` and `npm test` pass (if touched)
- [ ] End-to-end demo checked: normal visitor passes, honeypot enters decoy,
      User-Agent rotation does not escape the trap

## Safety checklist

- [ ] No change to safe defaults (monitor mode, canary-secret validation,
      empty allowlist) — or the change is explained above
- [ ] Scoring / identity / trap-duration changes are called out explicitly
- [ ] Decoys still expose no real data, credentials, or upstream access
- [ ] README / serverless README updated if config or limitations changed
