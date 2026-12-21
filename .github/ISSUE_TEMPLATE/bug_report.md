---
name: Bug report
about: Something behaves incorrectly (including legitimate visitors being trapped or blocked)
title: "[bug] "
labels: bug
---

**Describe the bug**
What happened, and what did you expect instead?

**Deployment**
- Form: Rust binary / Cloudflare Worker / Cloudflare Pages / Vercel
- Version or commit:
- Mode: monitor / enforce
- State store (serverless): in-memory / KV / Upstash

**Steps to reproduce**
Requests (method, path, relevant headers) and the responses you got.

**Logs**
Relevant JSONL events (redact IPs/secrets if needed).

**False positive?**
If a legitimate visitor was trapped/blocked, say what they were doing
(browser, path, shared NAT/CGNAT?) — these are treated as serious bugs.
