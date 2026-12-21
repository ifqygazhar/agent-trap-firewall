# Contributing to Agent Trap Firewall

Thanks for your interest in contributing. This project is a deception /
active-defense layer for websites: it detects offensive AI agents and
automated scanners and diverts them into decoys. Contributions that make the
trap more convincing, cheaper to run, or safer for legitimate visitors are
especially welcome.

## Ground rules

- **Never weaken the safety defaults.** Monitor mode stays the default,
  placeholder canary secrets must keep being rejected in enforce mode, and
  decoys must never expose real data, real credentials, or a path back to
  the upstream.
- **False positives are bugs.** Anything that traps or blocks a legitimate
  visitor is a serious issue. When in doubt, score lower and log more.
- **Keep the binary small and fast.** The Rust proxy targets a single
  ~3.6 MB static binary with <1 ms added latency for clean requests.
- Be respectful; see [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Development setup

Rust proxy:

```bash
cargo build --release
cargo test
cargo fmt --check
cargo clippy -- -D warnings
```

Serverless adapters (TypeScript):

```bash
cd serverless
npm install
npm run typecheck
npm test
```

Try the end-to-end demo before and after your change (see "End-to-End Demo"
in the README), and test against the live demo behavior: a normal visitor
passes, a honeypot path enters the decoy, and rotating the User-Agent does
not escape the trap.

## Making changes

1. Fork the repository and create a branch from `main`.
2. Keep changes focused: one fix or feature per pull request.
3. Add or update tests for behavior changes. Scoring, identity, canary, and
   config-parsing changes need tests in both the Rust and TypeScript cores
   when they affect shared behavior.
4. Update the README / serverless README when you change configuration,
   defaults, or known limitations.
5. Run `cargo fmt`, Clippy, and the full test suites before opening the PR.

## Pull requests

- Describe what changes, why, and how you verified it.
- Call out any change to defaults, scoring weights, trap/block durations, or
  identity handling explicitly — these affect real visitors.
- CI must pass (Rust fmt/clippy/test and serverless typecheck/test).

## Reporting bugs and ideas

Use the issue templates. For security vulnerabilities in this project
itself, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## License

By contributing, you agree that your contributions are licensed under the
Apache License 2.0, the same license as the project.
