---
name: hybrid-axi
description: Investigate Hybrid Analysis through Artium with confirmed writes and authenticated CLI archive saving.
user-invocable: false
---

# hybrid-axi

Run every command through `artium-axi hybrid-axi` after signing in to Artium.
Artium supplies the managed credentials and connection settings on the server.
Do not install the upstream CLI, configure local credentials, select a profile or tenant, or run standalone login/setup commands.
Administrators control tool access and write permissions.
Run `artium-axi tools` for current access and `artium-axi hybrid-axi quota --help` for command guidance.

## Managed investigation and writes

Use `artium-axi hybrid-axi quota`, hash show, report show, search terms and hunting yara list for investigation.
Artium manages one API key and the fixed Hybrid Analysis origin.
Submissions, YARA mutations, consuming matches and four reviewed archive downloads are selected independently by an administrator while the tool's Restrict commands setting is on, and always for commands that handle credentials. Native preview, --execute, exact --confirm and durable journal remain required.
Use `artium-axi hybrid-axi api post|put|patch|delete <path> [--labs] [--body <json>|--form <json>]` for API writes: they send once without an administrator write grant, preview or confirmation, need the Raw API read-writes mode and a role raw grant, and a read-only instance or token, or a delegated pick without API writes, refuses them. Check the target before sending an uncertain API write again.
Sandbox submission previews disclose community visibility. Consuming matches marks results delivered; never replay an ambiguous outcome. Reconcile its audit ID and journal.
Quick scans are read exceptions that transmit the supplied sample or URL.
File flags accept uploaded leaf names only; body-file also accepts explicit stdin (-). Server paths are unavailable.
Use `artium-axi download --help` for authenticated one-shot CLI verified saving of hash-download-bin, report-download-bin, report-download-dropped-files and report-download-memory after operator prerequisites pass. Ordinary tool-run downloads and browser artifact saving are blocked.
Live malware: this archive may contain executable malware. Save only; do not extract or execute. Password protection is unverified; bytes are saved exactly as provided.
Downloads require fresh identity proof, an exact new destination and explicit execution within the absolute ten-minute expiry; never retry an uncertain outcome. Administrator selection cannot grant upstream download entitlement.
Labs contracts are experimental; preserve filters and query IDs when resuming bounded reads. A denial or malformed result is never an empty result.
Run each command with --help for selectors, defaults and examples.

Use `artium-axi hybrid-axi report batch <id>... --limit <1-20>` for up to 20 known report IDs; bare hashes are refused and incomplete items are explicit.
Use `artium-axi hybrid-axi report wait <id> --timeout <1-20>` or `artium-axi hybrid-axi quick-scan wait <id> --timeout <1-20>` for bounded reads of existing results without resubmission.

Managed commands: `artium-axi hybrid-axi api delete`, `artium-axi hybrid-axi api get`, `artium-axi hybrid-axi api patch`, `artium-axi hybrid-axi api post`, `artium-axi hybrid-axi api put`, `artium-axi hybrid-axi auth status`, `artium-axi hybrid-axi doctor`, `artium-axi hybrid-axi feed abuse`, `artium-axi hybrid-axi feed detonation`, `artium-axi hybrid-axi feed latest`, `artium-axi hybrid-axi feed quick-scan`, `artium-axi hybrid-axi hash search`, `artium-axi hybrid-axi hash show`, `artium-axi hybrid-axi home`, `artium-axi hybrid-axi hunting matches`, `artium-axi hybrid-axi hunting yara create`, `artium-axi hybrid-axi hunting yara delete`, `artium-axi hybrid-axi hunting yara list`, `artium-axi hybrid-axi hunting yara show`, `artium-axi hybrid-axi hunting yara update`, `artium-axi hybrid-axi quick-scan file`, `artium-axi hybrid-axi quick-scan scanners`, `artium-axi hybrid-axi quick-scan show`, `artium-axi hybrid-axi quick-scan submit`, `artium-axi hybrid-axi quick-scan url`, `artium-axi hybrid-axi quick-scan wait`, `artium-axi hybrid-axi quota`, `artium-axi hybrid-axi report batch`, `artium-axi hybrid-axi report children`, `artium-axi hybrid-axi report memory hex`, `artium-axi hybrid-axi report memory list`, `artium-axi hybrid-axi report memory strings`, `artium-axi hybrid-axi report screenshots`, `artium-axi hybrid-axi report show`, `artium-axi hybrid-axi report state`, `artium-axi hybrid-axi report wait`, `artium-axi hybrid-axi search results`, `artium-axi hybrid-axi search run`, `artium-axi hybrid-axi search terms`, `artium-axi hybrid-axi submit dropped-file`, `artium-axi hybrid-axi submit file`, `artium-axi hybrid-axi submit url`, `artium-axi hybrid-axi system action-scripts`, `artium-axi hybrid-axi system configuration`, `artium-axi hybrid-axi system environments`, `artium-axi hybrid-axi system queue-size`, `artium-axi hybrid-axi system stats`, `artium-axi hybrid-axi system total-submissions`, `artium-axi hybrid-axi system version`.

