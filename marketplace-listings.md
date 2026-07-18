# Marketplace Listings

Copy the relevant section for each platform.

---

## mcp.so Listing

**Title:** MCP Trust Scanner - Security Verification for MCP Servers

**Description:**
The first security scanner for the MCP ecosystem. Scan any PyPI package or GitHub repo for secrets, dangerous code patterns, and prompt injection vectors. Get a trust score (0-10) with detailed findings before you install anything.

**Why this exists:**
Every MCP server gets access to your SSH keys, AWS credentials, environment variables, and network. 21,000+ MCP servers exist. Zero marketplaces audit for security. This fixes that.

**Features:**
- Scan PyPI packages for hardcoded secrets, API keys, tokens
- Detect dangerous patterns: eval(), exec(), subprocess, file writes
- Check for prompt injection vulnerabilities
- Compare packages by security score
- Automated trust score (0-10) with full audit trail

**Tags:** security, scanner, audit, verification, trust

---

## Smithery Listing

**Name:** @mcp-trust-scanner

**Display Name:** MCP Trust Scanner

**Description:**
Security scanner for MCP packages. Before you install any MCP server, scan it for secrets, dangerous code, and prompt injection risks. Returns a trust score 0-10.

**Categories:** Security, Developer Tools

**Install Command:**
```
pip install mcp[cli] httpx
git clone https://github.com/YOUR_USERNAME/mcp-trust-layer
cd mcp-trust-layer
mcp run server.py --transport stdio
```

---

## PulseMCP Listing

**Title:** MCP Trust Scanner

**One-liner:** Security verification and trust scoring for the MCP ecosystem.

**Full Description:**
The MCP ecosystem has 21,000+ servers and zero security auditing. MCP Trust Scanner fills that gap. It deep-scans Python packages and source code for:

- Hardcoded secrets (API keys, tokens, passwords, private keys, connection strings)
- Dangerous code patterns (eval, exec, subprocess, file writes, network access)
- Prompt injection vectors
- Supply chain risks

Returns a Trust Score from 0-10 and a detailed list of every finding with file, line number, and code snippet.

**Tags:** security, scanner, trust, audit, mcp

---

## GitHub README (already written)

Push to: https://github.com/YOUR_USERNAME/mcp-trust-layer

The README.md is already complete in the project.

---

## Glama Listing

**Name:** MCP Trust Scanner

**Summary:** The first security trust layer for MCP. Scan any package or repo for vulnerabilities before you install.

**Category:** Security

**Runtime:** Python 3.10+

**Transports:** stdio, streamable-http
