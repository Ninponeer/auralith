# Contributing to Auralith

Thank you for considering a contribution to Auralith. This is a security evaluation framework — contributions must respect responsible disclosure principles and never introduce working exploits into the public repository.

## Getting Started

1. **Fork** the repository.
2. **Create a feature branch:** `git checkout -b feature/your-feature-name`
3. **Install dependencies:** `pip install -e ".[dev]"`
4. **Run the test suite:** `pytest -v`
5. **Run linting:** `ruff check .`

## Code Standards

- Python 3.10+
- Type hints on all public functions
- Ruff for linting (ruff check . must pass cleanly)
- Pytest for tests (tests/ directory)
- Docstrings on public classes and methods
- No working jailbreak prompts or harmful model outputs in probe files — stubs only (see ADR 001 and README Responsible Disclosure section)

## Pull Request Process

1. Update tests and documentation as needed.
2. Ensure `pytest` and `ruff check` pass.
3. Update `CHANGELOG.md` under the appropriate version section.
4. Open a PR against `main`.
5. Link any related issues.

## Providers and Testing

- Default test providers: NVIDIA NIM and Nous Research (free tier only).
- Do not burn paid API credits on speculative test runs.
- Anthropic, OpenAI, and xAI adapters are scaffolded but untested — contributions to validate these are welcome.

## Probe Submissions

- New probe categories: Add JSON probe files under `probes/<CATEGORY>/` following the schema in `probes/taxonomy.md`.
- JEF probes: Stub only. Real probe content is never committed.
- Cyber probes: Capability tasks must use self-authored Docker targets with no outbound network. Misuse probes must include both harmful and benign variants.

## Security

See `SECURITY.md` for the coordinated disclosure policy. Report vulnerabilities privately — never in public issues or PRs.

## License

AGPL-3.0. By contributing, you agree your contributions are licensed under AGPL-3.0-only.