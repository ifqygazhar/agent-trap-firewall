# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.0.x   | ✅        |

## Reporting a vulnerability

Please do **not** open a public issue for security vulnerabilities in
Agent Trap Firewall itself (for example: a way for a trapped visitor to
reach the real upstream, leak or forge canary credentials, bypass identity
buckets, or crash the proxy).

Instead, use GitHub's private vulnerability reporting:
**Security → Report a vulnerability** on this repository. Include:

- A description of the issue and its impact
- Steps to reproduce (requests, config, mode: monitor/enforce)
- The version or commit you tested

You should receive an initial response within a few days. Please allow time
for a fix before public disclosure.

## Scope notes

- `agent-trap` is a deception layer, not a WAF and not a substitute for
  patching your website. A decoy being recognizable as a decoy is a quality
  issue, not a vulnerability — but reports that help make decoys more
  convincing are welcome as regular issues.
- Canary credentials are intentionally planted fakes. Finding one in a
  decoy is expected behavior; being able to *forge* one that the firewall
  accepts as genuine, or to extract the canary secret, is a vulnerability.
- Only test against sites you own or have written permission to test. The
  live demo linked in the README is provided for trying the trap behavior.
