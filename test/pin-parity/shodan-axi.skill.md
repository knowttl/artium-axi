---
name: shodan-axi
description: Read Shodan account information with Artium-managed credentials.
---

# Shodan

Use `artium-axi shodan-axi info` or `artium-axi shodan-axi account profile`.
Artium supplies the managed API key.
Local profiles and credential overrides are unavailable.
Confirmed-write commands call `/v1/tools/shodan-axi/writes/preview` and `/v1/tools/shodan-axi/writes/execute` on the server.
Alert, notifier and organization changes need an administrator policy, a preview and an exact confirmation, and an administrator grant while the tool's Restrict commands setting is on, and always for commands that handle credentials. Run `artium-axi shodan-axi alert remove --help` for the commands, never write provider secrets into command arguments, and never retry an `OUTCOME_UNKNOWN` or `READBACK_UNVERIFIED` result before reading the object.
