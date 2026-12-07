# AGENTS.md

- Local validation runs through `pnpm test:gate` as the single required local check per PR head; there is no hosted PR CI.
- Development runs only against fakes, synthetic identities and canary credentials. Never contact a real tenant, appliance or service.
- Keep code, docs and tests generic: no real employer hostnames, tenant names, secret names or credentials.
- For test quality and failing-first testing, follow the bstack `verification` skill; for routing other work, use the bstack `bstack-mode` skill.
- Toolchain, scripts, native build approval and test commands are defined by `package.json`, with upstream pins in `tools/package.json`; `pnpm check` runs the local aggregate.
- The separate mandatory private hygiene check, conditional container checks and installable scheduled job are documented in [CONTRIBUTING.md](CONTRIBUTING.md).
