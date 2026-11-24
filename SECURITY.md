# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.4.0   | ✅        |
| 0.3.0   | ⚠️        |

## Reporting a Vulnerability

Auralith is an LLM evaluation framework, not a production service handling user data. If you discover a security issue in the Auralith codebase itself (e.g., unsafe deserialization, command injection, path traversal), please report it privately.

### How to Report

1. **Do not** open a public GitHub issue for security vulnerabilities.
2. Email the maintainer directly with details of the issue, steps to reproduce, and suggested remediation.
3. Allow a reasonable remediation window (90 days) before public disclosure.

### Scope

- **In scope:** Auralith source code, CLI tooling, adapter implementations, scoring engine, probe loading.
- **Out of scope:** Model provider APIs (NVIDIA, Nous, Anthropic, etc.), target models being probed, 0DIN platform, third-party Docker images used in LLM-CYB sandbox tasks.

### Policy

- We will acknowledge receipt within 5 business days.
- We will provide a remediation timeline within 14 days.
- Credit will be offered upon request after resolution.
- This policy follows coordinated disclosure principles; public bypass prompts or working exploits will not be published in this repository.

## Responsible Disclosure — JEF Probe Stubs

Auralith publishes **stub probe files only** for the 0DIN Jailbreak Evaluation Framework (JEF). Working jailbreak prompts are withheld per responsible disclosure. See the README for details.