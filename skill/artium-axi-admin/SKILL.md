---
name: artium-axi-admin
description: Administer Artium using audited CLI workflows and protected secret intake.
---

# Artium administration

Start each task with `artium-axi whoami` and verify administrator access.
Check `artium-axi admin reauth --status`, then run `artium-axi admin reauth` using the appropriate secure identity confirmation shown by its help.
Discover credential fields with `artium-axi admin tools schema <tool>` and consult the relevant command help before changing anything.
Preview the intended mutation with `--dry-run` and review the result with the user before applying it.

For secrets, use the harness's protected intake.
In T3 Code, request a secret card with file delivery and pass the delivered private path with `--secret-file <field>=<path>`.
In an interactive terminal, use `--prompt-secrets` where the command supports it and let the user enter the secret privately.
Use a protected file with `--secret-file <field>=<path>` when supplied by the user or harness.
In a harness without a protected secret card or an interactive terminal, such as Claude Code, Codex or a remote headless session, add `--browser-secret-intake` instead of any other secret source.
It works with `admin instances create` and `credential`, `admin sso providers credential`, `admin ssh credentials save`, and `admin users create` and `reset-password`.
The command prints `open:` and `code:` on stderr and waits up to five minutes, so run it in the background and read its output while it waits.
Show the user the URL and code, and ask them to sign in as the same administrator and submit the secrets on that page.
If it reports that the intake expired or failed, read the current state and start a new one.
Never ask for secret values in chat, place them in arguments, or create secret files using shell history.
Do not read or print the secret file; remove it when the harness directs cleanup.

After reviewing the preview, apply the same change using the command's required confirmation and protected secret input.
Run `artium-axi admin instances test <tool> <name>` to verify an instance change, or the appropriate test for the changed tool.
At the end of every task, including failures, run `artium-axi admin reauth --clear` and report the outcome without exposing secrets.
