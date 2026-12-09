# AGENTS.md

- Local validation runs through `pnpm test:gate` as the single required local check per PR head; `pnpm test:full` adds the acceptance smoke checks. There is no hosted PR CI.
- Development runs only against fakes, synthetic identities and canary credentials. Never contact a real tenant, appliance or service.
- Keep code, docs and tests generic: no real employer hostnames, tenant names, secret names or credentials.
- Follow the bstack Non-negotiables in /bstack-mode.
- Read the canonical test-quality rules in the verification skill.
- Toolchain, scripts, native build approval and test commands are defined by `package.json`, with upstream pins in `tools/package.json`; `pnpm check` runs the local aggregate.
- The separate mandatory private hygiene check, conditional container checks and installable scheduled job are documented in [CONTRIBUTING.md](CONTRIBUTING.md).
- Use the implementation plan in [docs/plan.md](docs/plan.md) to see what each unit depends on and what proves it done.
