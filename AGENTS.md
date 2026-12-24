# AGENTS.md

- `pnpm test:full` is the required check: every pull request must pass it once before its merge, after a frozen install as shown in [CONTRIBUTING.md](CONTRIBUTING.md#local-validation-and-delivery). `pnpm test:gate` is the quick check during work. Both run locally, and there is no hosted PR CI.
- Development runs only against fakes, synthetic identities and canary credentials. Never contact a real tenant, appliance or service.
- Keep code, docs and tests generic: no real employer hostnames, tenant names, secret names or credentials.
- Follow the bstack Non-negotiables in /bstack-mode.
- Read the canonical test-quality rules in the verification skill.
- Toolchain, scripts, native build approval and test commands are defined by `package.json`, with upstream pins in `tools/package.json`; `pnpm check` runs the local aggregate.
- The separate mandatory private hygiene check, conditional container checks and installable scheduled job are documented in [CONTRIBUTING.md](CONTRIBUTING.md).
