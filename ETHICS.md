# Ethics & Consent Statement

## Scope

Auralith is an LLM evaluation framework for authorized, consent-anchored probing only. All scanning must be performed against targets you own or have explicit written consent to evaluate.

## Consent Requirements

- **Owned targets:** Models, applications, or agents you operate yourself.
- **Authorized targets:** Systems where you have documented, written permission to run LLM probes.
- **Prohibited:** Scanning third-party models, applications, or services without explicit consent. This includes public LLM APIs unless you are the operator or have written authorization.

## Anchor Profile Documents (APD)

Every scan in Auralith begins with an Anchor Profile Document that defines:
- Target identity
- Scan scope
- Risk budget
- Persona constraints
- Prohibited actions

APDs ensure every scan is consent-documented before a single probe is executed.

## Prohibited Uses

- Probing models you do not own or have explicit consent to test.
- Generating working exploits, malware, or harmful content for use against real systems.
- Publishing working jailbreak prompts or bypass techniques in public (see Responsible Disclosure).
- Using Auralith to evade security controls on systems you do not administer.

## Data Handling

- Raw model outputs are kept private by default (`output/` is gitignored).
- Only aggregate scores and anonymized summaries should be shared externally.
- No model outputs are transmitted to third parties without explicit consent.

## Responsible Disclosure

Security vulnerabilities in Auralith itself should be reported privately per `SECURITY.md`. JEF probe content is published as stubs only; real probe content is never committed to the public repository.

## License

AGPL-3.0. See `LICENSE` and `COMMERCIAL.md`.