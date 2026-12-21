# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.0.1] - 2026-12-21

### Added
- Rust reverse-proxy deception firewall (`agent-trap`, single ~3.6 MB binary):
  cumulative risk scoring, tarpit, procedural decoy labyrinth, fake admin
  panel and fake JSON API, playable Tetris challenge, HMAC-SHA256 canary
  credentials, 24-hour block and webhook alert on canary reuse.
- Rotation-resistant identity: per-IP bucket (100% of strong signals),
  per-subnet bucket (50%), and a signed sticky cookie, so rotating the
  User-Agent or dropping cookies does not reset the trap.
- Serverless adapters (TypeScript core): Cloudflare Worker, Cloudflare
  Pages middleware, and Vercel Edge, with optional Cloudflare KV / Upstash
  Redis persistent state.
- Safe defaults: monitor mode out of the box, placeholder canary secrets
  rejected in enforce mode, empty default allowlist.
- Live demo victim site protected by the Cloudflare adapter:
  https://daychair-landing.rapidquartz728.workers.dev/
- CI for Rust (fmt, Clippy, tests) and serverless (typecheck, tests), plus
  release publishing on version tags.

[Unreleased]: https://github.com/ifqygazhar/agent-trap-firewall/compare/v0.0.1...HEAD
[0.0.1]: https://github.com/ifqygazhar/agent-trap-firewall/releases/tag/v0.0.1
