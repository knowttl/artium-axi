# Implementation plan: agent-driven, CLI-complete configuration

This plan builds the `artium-axi admin` and `artium-axi account` commands, their small server additions, the admin agent skill and the one-time browser secret intake that `docs/agent-config-design.md` approves.
It serves Artium administrators who ask an agent to configure Artium without opening the Admin UI.
It has 35 units in five stages, built in the order 1, 2, 3, 5, 4.
Stage 4 is last and separable: no unit of stages 1, 2, 3 or 5 depends on it.
The units in order are S1.1, S1.2, S1.3, S1.4, S1.5, S1.6, S1.7, S1.8, S1.9, S1.10, S1.11, S1.12, S1.13, S1.14, S2.1, S2.2, S2.3, S2.4, S2.5, S2.6, S2.7, S3.1, S3.2, S3.3, S3.4, S3.5, S3.6, S3.7, S3.8, S3.9, S5.1, S5.2, S4.1, S4.2, S4.3.

## How to read this

A unit is done only when its evidence exists and passes.
This plan describes the work and is not an instruction to start any unit.
Each unit is sized for one reviewable pull request of about 500 hand-written product lines, with a ceiling of about 800.
Every unit carries the non-functional targets NFR-1 to NFR-5 and the threat rows T1 to T8 that constrain it as evidence, and the unit list below shows which unit carries which.
The plan is temporary.
Remove this plan when `test/admin-secret-intake-live.test.ts` exists.

## Build order

1. S1.1 Spike: measure the gate time and file-size limit baseline. Depends on: none.
2. S1.2 Extend the client transport with PATCH, PUT, 201 and custom headers. Depends on: S1.1.
3. S1.3 Read secrets from files, stdin, descriptors and a TTY prompt. Depends on: S1.1.
4. S1.4 Refuse inline secret flags and guard admin output with SecretScanner. Depends on: S1.3.
5. S1.5 Enforce Bearer confirm-name after authorization and add the route-table auth test. Depends on: S1.1.
6. S1.6 Accept Bearer tokens on account session routes without CSRF. Depends on: S1.1.
7. S1.7 Serve the admin overview summary at GET /v1/admin/overview. Depends on: S1.5.
8. S1.8 Wire the lazy admin and account CLI skeleton with the overview home view. Depends on: S1.2, S1.4, S1.7.
9. S1.9 Manage the cached reauth ticket in a 0600 reauth.json. Depends on: S1.2, S1.3, S1.8.
10. S1.10 Plan mutations with dry-run diffs, no-op detection and revision checks. Depends on: S1.8.
11. S1.11 Add the admin users commands. Depends on: S1.3, S1.5, S1.9, S1.10.
12. S1.12 Add the admin roles commands. Depends on: S1.5, S1.9, S1.10.
13. S1.13 Add the account sessions commands. Depends on: S1.6, S1.8.
14. S1.14 Prove Stage 1 end to end against a local server. Depends on: S1.11, S1.12, S1.13.
15. S2.1 Serve the tool credential schema at GET /v1/admin/tools/:tool/schema. Depends on: S1.14.
16. S2.2 Add the admin tools commands. Depends on: S2.1, S1.10.
17. S2.3 Assemble credential input from --field, config JSON and secret files. Depends on: S2.1, S1.4, S1.10.
18. S2.4 Add the admin instances commands. Depends on: S2.2, S2.3.
19. S2.5 Add the AWX origin, GitHub connect and certificate-PEM credential flows. Depends on: S2.4.
20. S2.6 Add the admin certs commands. Depends on: S2.4.
21. S2.7 Prove Stage 2 end to end against the fake services. Depends on: S2.5, S2.6.
22. S3.1 Serve token settings, SSO provider schema and role-rule matches. Depends on: S2.7.
23. S3.2 Add the SSO providers commands. Depends on: S3.1, S2.3.
24. S3.3 Add the SSO role rules commands. Depends on: S3.2.
25. S3.4 Add the SSO invitations commands with the claim-URL guard. Depends on: S3.2.
26. S3.5 Add the admin tokens commands. Depends on: S3.1, S1.10, S1.5.
27. S3.6 Add the SSH hosts and credentials commands. Depends on: S2.3, S1.10, S1.5.
28. S3.7 Add the SSH bindings and grants commands. Depends on: S3.6.
29. S3.8 Add the audit list and streaming export commands. Depends on: S3.7, S1.2.
30. S3.9 Prove Stage 3 end to end against the fake services. Depends on: S3.3, S3.4, S3.5, S3.8.
31. S5.1 Bundle the admin skill and install it only for administrators during setup. Depends on: S3.9.
32. S5.2 Update the command docs for admin and account commands. Depends on: S5.1.
33. S4.1 Create, poll and cancel one-time secret intake sessions on the server. Depends on: S5.2.
34. S4.2 Serve the browser intake form and the single-use submit. Depends on: S4.1.
35. S4.3 Add the browser-secret-intake CLI flag and prove Stage 4 end to end. Depends on: S4.2.

Stages:

- Stage 1: Core admin foundation, reauth, users, roles and account sessions: S1.1, S1.2, S1.3, S1.4, S1.5, S1.6, S1.7, S1.8, S1.9, S1.10, S1.11, S1.12, S1.13, S1.14. Acceptance cases: AC-1.5, AC-2.1, AC-2.2, AC-2.3, AC-2.4.
- Stage 2: Tools, instances, credentials and certificates: S2.1, S2.2, S2.3, S2.4, S2.5, S2.6, S2.7. Acceptance cases: AC-1.1, AC-1.2, AC-1.3, AC-1.4, AC-3.2.
- Stage 3: SSO, invitations, tokens, SSH and audit: S3.1, S3.2, S3.3, S3.4, S3.5, S3.6, S3.7, S3.8, S3.9. Acceptance cases: AC-3.1, AC-3.3, AC-3.4.
- Stage 5: Admin agent skill and setup integration (runs before Stage 4): S5.1, S5.2. Acceptance cases: AC-4.2.
- Stage 4: One-time browser secret intake (last, separable): S4.1, S4.2, S4.3. Acceptance cases: AC-4.1.

## Units

### S1.1 Spike: measure the gate time and file-size limit baseline

Depends on: none
Design: `docs/agent-config-design.md:446`, `docs/agent-config-design.md:486`, `docs/agent-config-design.md:487`
Boundary: `pnpm test:gate` and `pnpm lint` budget (repo tooling, no product code)
Estimated hand-written product lines added: 0
Stage: 1.

Done when:
- Hypothesis: `pnpm test:gate` on unchanged main finishes in under 4 minutes, leaving at least one minute of headroom for the new tests.
- The wall-clock time of `pnpm test:gate` on main is recorded in the pull request description, with the machine described.
- The repo file-size or complexity limit that `pnpm lint` enforces is named, or the pull request states that none exists, because the design cites a "sizeratchet" the repo does not contain.
- A baseline under 4 minutes confirms the NFR-5 budget; a baseline of 4 minutes or more is reported to the owner as an open question before S1.2 starts.

Evidence:
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S1.2 Extend the client transport with PATCH, PUT, 201 and custom headers

Depends on: S1.1
Design: `docs/agent-config-design.md:33`, `docs/agent-config-design.md:34`, `docs/agent-config-design.md:35`, `docs/agent-config-design.md:36`
Boundary: `src/cli/http.ts` client transport (`Client.request`, `Client.authenticated`)
Estimated hand-written product lines added: 120
Stage: 1.

Done when:
- `Client.authenticated` accepts PUT and PATCH and sends `x-artium-reauth-ticket` and `x-artium-confirm-name` when given.
- `Client.request` accepts PATCH and treats HTTP 201 as success.
- Existing GET, POST and DELETE callers behave as before, and `Client.artifact` is unchanged.
- A new transport test exists and fails when a header is dropped or 201 is rejected.

Evidence:
- check: `test/admin-http.test.ts (added by this unit)`
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S1.3 Read secrets from files, stdin, descriptors and a TTY prompt

Depends on: S1.1
Design: `docs/agent-config-design.md:329`, `docs/agent-config-design.md:333`, `docs/agent-config-design.md:334`, `docs/agent-config-design.md:335`, `docs/agent-config-design.md:336`, `docs/agent-config-design.md:337`
Boundary: `src/cli/secrets.ts` client-local secret reader (file, stdin, fd, TTY)
Estimated hand-written product lines added: 420
Stage: 1.

Done when:
- `--secret-file <field>=<path>` and `--secrets-json-file` read only a regular file owned by the caller with mode 0600 or stricter and size within 64 KiB (256 KiB for PEM), using `O_RDONLY|O_NOFOLLOW|O_NONBLOCK` plus `fstat` on the same descriptor.
- A table test rejects a symlink leaf, FIFO, other-owner file, mode 0644 and oversize file with exit 2 `INVALID_INPUT` and the exact permission rule, without hanging, and the file is never unlinked.
- `--secret-stdin` and `--secrets-json-stdin` refuse a TTY, enforce the 5-second EOF deadline and 64 KiB bound; `--secret-fd` accepts fd 3 or higher that is a FIFO, socket or regular file; `--prompt-secrets` requires stdin and stderr TTYs and prompts only for missing `x-secret` fields.
- One trailing newline is trimmed unless `--raw-secret`, and `type: object` secrets parse as JSON.

Evidence:
- check: `test/admin-secrets.test.ts (added by this unit)` (carries T3: --secret-file symlink, FIFO, wrong owner, loose mode and oversize inputs are refused without a hang)
- check: `test/admin-secrets.test.ts canary scan (added by this unit)` (carries NFR-1: zero secret bytes in argv, stdout, stderr, audit rows or error messages (canary scan, 0 occurrences))
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S1.4 Refuse inline secret flags and guard admin output with SecretScanner

Depends on: S1.3
Design: `docs/agent-config-design.md:341`, `docs/agent-config-design.md:342`, `docs/agent-config-design.md:405`, `docs/agent-config-design.md:457`
Boundary: `src/cli/secrets.ts` (`rejectArgvSecrets`, `createAdminOutputGuard`) and the existing `src/server/runner/scan.ts` scanner
Estimated hand-written product lines added: 200
Stage: 1.

Done when:
- `--client-secret=canary` and any flag matching the static denylist or the secret-keyword pattern is refused with exit 2 `INVALID_INPUT` before any HTTP call, with `=.*` stripped from the printed flag name so `canary` never appears (AC-1.5).
- The output guard is seeded with every secret read, the access token and any cached reauth ticket, and fails closed with `SECRET_IN_OUTPUT` when a seeded byte reaches stdout, stderr or an error.
- The guard test fails when a seeded secret is written to either stream.

Evidence:
- check: `test/admin-secrets.test.ts (extended by this unit)` (carries NFR-1: zero secret bytes in argv, stdout, stderr, audit rows or error messages (canary scan, 0 occurrences))
- check: `test/admin-secrets.test.ts argv refusal cases (added by this unit)` (carries T2: inline secret flags and --field secret keys are refused with exit 2 before HTTP or logging)
- check: `test/admin-secrets.test.ts output guard cases (added by this unit)` (carries T1: no secret reaches LLM context, chat or CLI output (argv refusal, SecretScanner fail-closed with SECRET_IN_OUTPUT))
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S1.5 Enforce Bearer confirm-name after authorization and add the route-table auth test

Depends on: S1.1
Design: `docs/agent-config-design.md:45`, `docs/agent-config-design.md:319`, `docs/agent-config-design.md:384`, `docs/agent-config-design.md:414`, `docs/agent-config-design.md:464`
Boundary: `src/server/admin/confirmation.ts` preValidation hook and `src/shared/confirmation-routes.ts`
Estimated hand-written product lines added: 200
Stage: 1.

Done when:
- A Bearer DELETE or POST to each Tier-3 route without `x-artium-confirm-name` returns 428 `CONFIRMATION_REQUIRED`, and `POST /v1/admin/tokens/revoke-all` requires `revoke-all` for Bearer callers while browser behaviour stays Tier 2.
- An unauthenticated, non-admin or delegated caller receives 401 or 403 with a `denial` audit row before any name lookup, and the response is identical whether the target exists or not.
- A missing target for an authenticated administrator returns 404 `NOT_FOUND`; a correct name executes and is audited.
- A route-table test walks every registered `/v1/admin/*` route and fails when one skips the administrator, undelegated and reauth checks, and asserts that no route exposes backup, restore, rotate-key or recover-admin.
- Existing browser confirmation tests still pass.

Evidence:
- check: `test/admin-confirmation-gate.test.ts (added by this unit)` (carries NFR-2: every /v1/admin/* route enforces administrator, undelegated session and reauth ticket before any target lookup (route-table auth test, 0 bypasses))
- check: `test/admin-confirmation-gate.test.ts oracle cases (added by this unit)` (carries T5: authorizeAdmin runs before any confirm-name lookup, a missing target is 404, and list edits use --add/--remove and expectedRevision)
- check: `test/admin-confirmation-gate.test.ts delegated and non-admin cases (added by this unit)` (carries T4: delegated tokens and non-admins are rejected with a denial audit row, and the cached reauth window is closable with admin reauth --clear)
- check: `test/admin-route-table.test.ts (added by this unit)` (carries T8: backup, restore, rotate-key and recover-admin have no HTTP route and no CLI admin command)
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S1.6 Accept Bearer tokens on account session routes without CSRF

Depends on: S1.1
Design: `docs/agent-config-design.md:44`, `docs/agent-config-design.md:134`, `docs/agent-config-design.md:416`, `docs/agent-config-design.md:465`, `docs/agent-config-design.md:527`
Boundary: `src/server/auth/browser.ts` and `src/server/shell.ts` (`isBrowser`), `/v1/account/sessions*`
Estimated hand-written product lines added: 150
Stage: 1.

Done when:
- An undelegated Bearer token can list, revoke one and revoke all of its own user sessions with no `CSRF_INVALID`, and another user sessions are untouched.
- A full non-admin user can list, revoke and revoke all of its own sessions, because account sessions are self-service (AC-2.4).
- A delegated token is rejected, and cookie sessions still require Origin and CSRF checks on the same routes.
- The test that exercises cookie and Bearer paths together exists and fails when the CSRF exemption is widened to cookie requests.

Evidence:
- check: `test/account-sessions-bearer.test.ts (added by this unit)` (carries NFR-2: every /v1/admin/* route enforces administrator, undelegated session and reauth ticket before any target lookup (route-table auth test, 0 bypasses))
- check: `test/account-sessions-bearer.test.ts delegated and non-admin own-session cases (added by this unit)` (carries T4: delegated tokens are rejected with a denial audit row on account commands, which are self-service so a full non-admin user succeeds on its own sessions)
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S1.7 Serve the admin overview summary at GET /v1/admin/overview

Depends on: S1.5
Design: `docs/agent-config-design.md:40`, `docs/agent-config-design.md:123`, `docs/agent-config-design.md:145`, `docs/agent-config-design.md:462`
Boundary: `src/server/admin/parity-api.ts` (new) and `src/server/admin/overview.ts`
Estimated hand-written product lines added: 160
Stage: 1.

Done when:
- `GET /v1/admin/overview` returns the summary the `/admin` page computes, sharing one computation, and the page output is unchanged.
- Non-admin, delegated and ticketless calls are rejected as in S1.5, and the body contains no secret material.
- The new route appears in the route-table test.

Evidence:
- check: `test/admin-overview-api.test.ts (added by this unit)` (carries NFR-2: every /v1/admin/* route enforces administrator, undelegated session and reauth ticket before any target lookup (route-table auth test, 0 bypasses))
- check: `test/admin-route-table.test.ts (extended by this unit)` (carries NFR-1: zero secret bytes in argv, stdout, stderr, audit rows or error messages (canary scan, 0 occurrences))
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S1.8 Wire the lazy admin and account CLI skeleton with the overview home view

Depends on: S1.2, S1.4, S1.7
Design: `docs/agent-config-design.md:48`, `docs/agent-config-design.md:49`, `docs/agent-config-design.md:50`, `docs/agent-config-design.md:51`, `docs/agent-config-design.md:52`, `docs/agent-config-design.md:279`, `docs/agent-config-design.md:280`, `docs/agent-config-design.md:281`, `docs/agent-config-design.md:282`, `docs/agent-config-design.md:445`
Boundary: `src/cli/admin/index.ts`, `src/cli/help.ts`, `src/cli/commands.ts` CLI entry, `scripts/build-cli.mjs` bundling, `scripts/build-npm.mjs` package allowlist, `test/npm-package.test.ts`
Estimated hand-written product lines added: 380
Stage: 1. User-facing.

Done when:
- `artium-axi admin` and `admin overview` print TOON with counts, attention items and next commands, and `--json` works on every admin and account command.
- `admin` and `account` bypass the flat argument validation and reject unknown flags, duplicate non-repeatable flags and inline secret flags offline with exit 2, proven by a server that fails the test on any request.
- `admin` and `account` are refused under `--managed-session`.
- The admin and account code loads only through a dynamic import, and `scripts/build-cli.mjs` is changed to esbuild splitting with `src/cli/admin/index.ts` and `src/cli/account.ts` as extra entry points, so the shipped build emits them as separate files `dist/cli/admin.mjs` and `dist/cli/account.mjs` beside `dist/cli/artium-axi.mjs` (the current single-file bundle gives a loader hook no per-module URLs to see). The script writes the chunks beside whatever output path it is given, so in the npm build they land under `bin/`, but the generated package manifest in `scripts/build-npm.mjs` allowlists only `bin/artium-axi.mjs`. This unit adds `bin/admin.mjs` and `bin/account.mjs` to that `files` allowlist, and `test/npm-package.test.ts` expects both in the packed tarball file list and runs `artium-axi admin --help` from the installed package, so a chunk that npm excludes fails the package test. A new startup test spawns the built `dist/cli/artium-axi.mjs` with a Node module-load hook (a `NODE_OPTIONS=--import` hook that records every loaded module URL) running `artium-axi --version` and asserts that neither `dist/cli/admin.mjs` nor `dist/cli/account.mjs` was loaded, and spawns it with the same hook running `artium-axi admin --help` and asserts that the hook records `dist/cli/admin.mjs`, so the first assertion can fail. The existing subprocess smoke test `subprocess smoke: startup boundary runs the built bundle --version` stays as the behaviour check.
- Every admin stdout and stderr write passes through the S1.4 output guard.

Evidence:
- check: `test/admin-cli-skeleton.test.ts (added by this unit)` (carries NFR-4: unknown flags fail offline before network I/O with exit 2 and the valid flags listed (flag-validation suite, 100% of admin and account subcommands))
- check: `test/admin-startup.test.ts (added by this unit)` (carries NFR-3: artium-axi --version is unaffected by admin CLI code (existing fast-path test, no regression))
- check: `test/admin-cli-skeleton.test.ts canary cases (added by this unit)` (carries NFR-1: zero secret bytes in argv, stdout, stderr, audit rows or error messages (canary scan, 0 occurrences))
- check: `test/admin-cli-skeleton.test.ts argv cases (added by this unit)` (carries T1: no secret reaches LLM context, chat or CLI output (argv refusal, SecretScanner fail-closed with SECRET_IN_OUTPUT))
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S1.9 Manage the cached reauth ticket in a 0600 reauth.json

Depends on: S1.2, S1.3, S1.8
Design: `docs/agent-config-design.md:55`, `docs/agent-config-design.md:103`, `docs/agent-config-design.md:108`, `docs/agent-config-design.md:111`, `docs/agent-config-design.md:301`, `docs/agent-config-design.md:304`, `docs/agent-config-design.md:305`, `docs/agent-config-design.md:306`, `docs/agent-config-design.md:307`, `docs/agent-config-design.md:386`, `docs/agent-config-design.md:458`, `docs/agent-config-design.md:538`
Boundary: `src/cli/reauth.ts` and `${configDir}/reauth.json` beside `session.json`
Estimated hand-written product lines added: 420
Stage: 1. User-facing.

Done when:
- `admin reauth --sso` prints `open:` and `code:`, polls until approved and writes `{ ticket, expiresAt, serverUrl, loginGeneration }` to `reauth.json` with mode 0600 in a 0700 directory, reusing the `SessionStore` permission checks.
- `--password-file`, `--password-stdin` and `--prompt-secrets` authenticate a local admin and write the same file; `--status` shows remaining time and never the ticket; `--clear` deletes the file.
- A ticket that is expired or bound to another `serverUrl` or `loginGeneration` is ignored and the command exits 1 with `REAUTH_REQUIRED` and a `next:` command.
- `logout`, `passwd` and `login` delete `reauth.json`, and `login` and `passwd` accept `--password-file`.
- The ticket is seeded into the output guard and never appears in output, and `--sso` prints the code under `--json` for headless use.

Evidence:
- check: `test/admin-reauth.test.ts (added by this unit)` (carries T7: reauth.json, audit exports and claim-URL files are 0600 and created with O_CREAT|O_EXCL|O_NOFOLLOW where files are written)
- check: `test/admin-reauth.test.ts clear cases (added by this unit)` (carries T4: delegated tokens and non-admins are rejected with a denial audit row, and the cached reauth window is closable with admin reauth --clear)
- check: `test/admin-reauth.test.ts canary cases (added by this unit)` (carries NFR-1: zero secret bytes in argv, stdout, stderr, audit rows or error messages (canary scan, 0 occurrences))
- check: `test/admin-reauth.test.ts flag cases (added by this unit)` (carries NFR-4: unknown flags fail offline before network I/O with exit 2 and the valid flags listed (flag-validation suite, 100% of admin and account subcommands))
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S1.10 Plan mutations with dry-run diffs, no-op detection and revision checks

Depends on: S1.8
Design: `docs/agent-config-design.md:285`, `docs/agent-config-design.md:286`, `docs/agent-config-design.md:293`, `docs/agent-config-design.md:458`, `docs/agent-config-design.md:459`, `docs/agent-config-design.md:501`
Boundary: `src/cli/admin/plan.ts` shared planner for admin mutations
Estimated hand-written product lines added: 330
Stage: 1.

Done when:
- A dry-run fetches current state, resolves names to ids, prints `status: dry-run`, per-field before and after with `[provided]`, `[unchanged]` or `[required]` for secrets, the exact apply command in `next:`, exits 0 and a row count assertion shows zero writes.
- When desired state equals current state the planner prints `status: no-op`, exits 0 and leaves the revision unchanged.
- `expectedRevision` and `expectedId` are sent automatically, and a 409 `REVISION_CONFLICT` fails with no retry.
- Creations and rotations never report no-op.

Evidence:
- check: `test/admin-plan.test.ts (added by this unit)` (carries NFR-1: zero secret bytes in argv, stdout, stderr, audit rows or error messages (canary scan, 0 occurrences))
- check: `test/admin-plan.test.ts flag cases (added by this unit)` (carries NFR-4: unknown flags fail offline before network I/O with exit 2 and the valid flags listed (flag-validation suite, 100% of admin and account subcommands))
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S1.11 Add the admin users commands

Depends on: S1.3, S1.5, S1.9, S1.10
Design: `docs/agent-config-design.md:147`, `docs/agent-config-design.md:148`, `docs/agent-config-design.md:149`, `docs/agent-config-design.md:296`, `docs/agent-config-design.md:297`, `docs/agent-config-design.md:298`, `docs/agent-config-design.md:413`, `docs/agent-config-design.md:414`, `docs/agent-config-design.md:415`, `docs/agent-config-design.md:409`
Boundary: `src/cli/admin/users.ts`
Estimated hand-written product lines added: 450
Stage: 1. User-facing.

Done when:
- `users list|show|create|update|roles|unlock|reset-password|archive|sessions|revoke-session|revoke-sessions` cover all 11 user operations with selectors by username or id and `count: N of M total` on lists.
- `users roles alice --add soc-analyst` keeps `viewer`, adds the role, and the repeat exits 0 with `status: no-op` (AC-2.1); `--add`, `--remove` and `--set` are mutually exclusive as specified.
- `users archive alice` without `--confirm` exits 2, a wrong name is rejected by the server, and the right name archives with an audit row (AC-2.2).
- A non-admin or delegated caller is denied with `ADMIN_REQUIRED` or `DELEGATED_SCOPE_DENIED`, a `denial` audit row and no state change (AC-2.3).
- `users create` and `reset-password` read the temporary password through the S1.3 secret contract, and it never reaches argv, output or audit rows.
- Every mutating command supports `--dry-run`.

Evidence:
- check: `test/admin-users.test.ts (added by this unit)` (carries NFR-1: zero secret bytes in argv, stdout, stderr, audit rows or error messages (canary scan, 0 occurrences))
- check: `test/admin-users.test.ts flag cases (added by this unit)` (carries NFR-4: unknown flags fail offline before network I/O with exit 2 and the valid flags listed (flag-validation suite, 100% of admin and account subcommands))
- check: `test/admin-users.test.ts denial cases (added by this unit)` (carries T4: delegated tokens and non-admins are rejected with a denial audit row, and the cached reauth window is closable with admin reauth --clear)
- check: `test/admin-users.test.ts confirm and list-edit cases (added by this unit)` (carries T5: authorizeAdmin runs before any confirm-name lookup, a missing target is 404, and list edits use --add/--remove and expectedRevision)
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S1.12 Add the admin roles commands

Depends on: S1.5, S1.9, S1.10
Design: `docs/agent-config-design.md:163`, `docs/agent-config-design.md:174`, `docs/agent-config-design.md:175`, `docs/agent-config-design.md:176`, `docs/agent-config-design.md:294`, `docs/agent-config-design.md:295`, `docs/agent-config-design.md:409`, `docs/agent-config-design.md:414`
Boundary: `src/cli/admin/roles.ts`
Estimated hand-written product lines added: 430
Stage: 1. User-facing.

Done when:
- `roles list|show|members|create|rename|delete|tools|instances|raw-api|writes` cover all 10 role operations.
- `roles tools`, `roles instances` and the other list edits support `--add`, `--remove` and `--set`, plus `--all` for instances, and repeat as `no-op`.
- `roles delete soc-analyst` without `--confirm` exits 2 and the server rejects a Bearer call with no name (AC-2.2).
- Every mutating command supports `--dry-run` and sends `expectedRevision`.

Evidence:
- check: `test/admin-roles.test.ts (added by this unit)` (carries NFR-4: unknown flags fail offline before network I/O with exit 2 and the valid flags listed (flag-validation suite, 100% of admin and account subcommands))
- check: `test/admin-roles.test.ts confirm and list-edit cases (added by this unit)` (carries T5: authorizeAdmin runs before any confirm-name lookup, a missing target is 404, and list edits use --add/--remove and expectedRevision)
- check: `test/admin-roles.test.ts denial cases (added by this unit)` (carries T4: delegated tokens and non-admins are rejected with a denial audit row, and the cached reauth window is closable with admin reauth --clear)
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S1.13 Add the account sessions commands

Depends on: S1.6, S1.8
Design: `docs/agent-config-design.md:52`, `docs/agent-config-design.md:264`, `docs/agent-config-design.md:268`, `docs/agent-config-design.md:269`, `docs/agent-config-design.md:270`, `docs/agent-config-design.md:416`, `docs/agent-config-design.md:460`
Boundary: `src/cli/account.ts`
Estimated hand-written product lines added: 150
Stage: 1. User-facing.

Done when:
- `account sessions list`, `revoke <session-id>` and `revoke-all` act only on the caller own sessions with no `CSRF_INVALID` (AC-2.4).
- When the revoked set includes the current session, the CLI clears `session.json` and `reauth.json` and says so.
- A full non-admin user succeeds on all three commands; there is no administrator requirement on `account` commands, and a delegated token is rejected.
- Unknown flags exit 2 offline.

Evidence:
- check: `test/account-sessions-cli.test.ts (added by this unit)` (carries NFR-4: unknown flags fail offline before network I/O with exit 2 and the valid flags listed (flag-validation suite, 100% of admin and account subcommands))
- check: `test/account-sessions-cli.test.ts non-admin success and delegated denial cases (added by this unit)` (carries T4: delegated tokens are rejected with a denial audit row on account commands, which are self-service so a full non-admin user succeeds on its own sessions)
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S1.14 Prove Stage 1 end to end against a local server

Depends on: S1.11, S1.12, S1.13
Design: `docs/agent-config-design.md:483`, `docs/agent-config-design.md:485`, `docs/agent-config-design.md:486`, `docs/agent-config-design.md:487`, `docs/agent-config-design.md:491`
Boundary: Local fake-service test harness (`pnpm test:fake-services`, `pnpm test:gate`), no product code
Estimated hand-written product lines added: 0
Stage: 1. User-facing.

Done when:
- A scripted run against a local server with a synthetic admin performs `admin reauth`, `admin`, `admin roles create` and `tools`, `admin users create --secret-file`, `admin users roles --add`, and `account sessions list` and `revoke`, checking dry-run, no-op, Tier-3 confirm and non-admin and delegated denials.
- The run scans captured stdout, stderr and audit rows for the canary secret and finds none.
- `pnpm test:gate` passes in under 5 minutes.

Evidence:
- check: `test/admin-stage1-live.test.ts (added by this unit)` (carries NFR-1: zero secret bytes in argv, stdout, stderr, audit rows or error messages (canary scan, 0 occurrences))
- check: `test/admin-stage1-live.test.ts denial cases (added by this unit)` (carries T4: delegated tokens and non-admins are rejected with a denial audit row, and the cached reauth window is closable with admin reauth --clear)
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S2.1 Serve the tool credential schema at GET /v1/admin/tools/:tool/schema

Depends on: S1.14
Design: `docs/agent-config-design.md:42`, `docs/agent-config-design.md:184`, `docs/agent-config-design.md:462`
Boundary: `src/server/admin/parity-api.ts` with `src/server/admin/credential-form.ts`
Estimated hand-written product lines added: 220
Stage: 2.

Done when:
- The route returns the non-secret fields, `x-secret` fields, supported write operations, `userGrantPolicies` and `writePolicies` for each tool, including virtual `certificatePem` for `az-axi` and `mg-axi` and the JSON `auth` object for `rest-axi`.
- Non-admin, delegated and ticketless calls are rejected, and no secret value is ever returned.
- The route appears in the route-table test.

Evidence:
- check: `test/admin-tool-schema-api.test.ts (added by this unit)` (carries NFR-2: every /v1/admin/* route enforces administrator, undelegated session and reauth ticket before any target lookup (route-table auth test, 0 bypasses))
- check: `test/admin-route-table.test.ts (extended by this unit)` (carries NFR-1: zero secret bytes in argv, stdout, stderr, audit rows or error messages (canary scan, 0 occurrences))
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S2.2 Add the admin tools commands

Depends on: S2.1, S1.10
Design: `docs/agent-config-design.md:178`, `docs/agent-config-design.md:184`, `docs/agent-config-design.md:185`, `docs/agent-config-design.md:186`, `docs/agent-config-design.md:187`, `docs/agent-config-design.md:188`, `docs/agent-config-design.md:189`, `docs/agent-config-design.md:190`, `docs/agent-config-design.md:401`, `docs/agent-config-design.md:404`
Boundary: `src/cli/admin/tools.ts`
Estimated hand-written product lines added: 450
Stage: 2. User-facing.

Done when:
- `tools list|show|schema|enable|disable|settings|write-access|user-grants|raw-api|raw-api-routes|test` cover all 9 operations, and `tools test` supports `--retest`.
- `tools schema falcon-axi` prints TOON with every non-secret field, `x-secret` field and write operation (AC-1.1).
- `tools enable falcon-axi` on an enabled tool exits 0 with `status: no-op` and `tools.revision` is unchanged (AC-1.4).
- Every mutating command supports `--dry-run`.

Evidence:
- check: `test/admin-tools.test.ts (added by this unit)` (carries NFR-4: unknown flags fail offline before network I/O with exit 2 and the valid flags listed (flag-validation suite, 100% of admin and account subcommands))
- check: `test/admin-tools.test.ts no-op cases (added by this unit)` (carries NFR-1: zero secret bytes in argv, stdout, stderr, audit rows or error messages (canary scan, 0 occurrences))
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S2.3 Assemble credential input from --field, config JSON and secret files

Depends on: S2.1, S1.4, S1.10
Design: `docs/agent-config-design.md:53`, `docs/agent-config-design.md:283`, `docs/agent-config-design.md:289`, `docs/agent-config-design.md:341`, `docs/agent-config-design.md:381`, `docs/agent-config-design.md:445`
Boundary: `src/cli/admin/fields.ts` shared field and credential input assembly (static secret-key list and read-only schema lookup)
Estimated hand-written product lines added: 300
Stage: 2.

Done when:
- Repeatable `--field <key>=<value>`, `--config-json` and `--config-json-file` produce the non-secret payload, and `--field <key>=null` clears optional `rest-axi` fields.
- A `--field` key on the static secret-key list or matching the secret-keyword pattern (for example `clientSecret`, `password`, `apiKey`, `privateKey`, `passphrase`) is refused offline with exit 2 and zero HTTP requests, which proves AC-1.5 for `--field clientSecret=canary` on a cold client (design clarification C1).
- For a key that only the server schema marks `x-secret`, the only request the CLI makes before the refusal is the read-only GET of the tool schema, which carries no field value; it then exits 2 before any credential write or any request carrying a field value. This is design clarification C1.
- A non-secret key containing a keyword substring, such as `tokenUrl`, is accepted (assumption A2).
- `--secret-file auth=<path>` parses a JSON object for `rest-axi` `auth`.
- The test proves, for a schema-only secret key, that no request other than the schema GET is made, that no request body, URL or header contains the canary, that nothing is written, and that stdout and stderr never contain the canary (design clarification C1).

Evidence:
- check: `test/admin-fields.test.ts (added by this unit)` (carries T2: static-list and secret-keyword --field keys are refused with exit 2 before any HTTP; schema-only secret keys follow design clarification C1 (see Open questions))
- check: `test/admin-fields.test.ts canary cases (added by this unit)` (carries NFR-1: zero secret bytes in argv, stdout, stderr, audit rows or error messages (canary scan, 0 occurrences))
- check: `test/admin-fields.test.ts flag cases (added by this unit)` (carries NFR-4: unknown flags fail offline before network I/O with exit 2 and the valid flags listed (flag-validation suite, 100% of admin and account subcommands))
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S2.4 Add the admin instances commands

Depends on: S2.2, S2.3
Design: `docs/agent-config-design.md:192`, `docs/agent-config-design.md:198`, `docs/agent-config-design.md:199`, `docs/agent-config-design.md:200`, `docs/agent-config-design.md:201`, `docs/agent-config-design.md:202`, `docs/agent-config-design.md:288`, `docs/agent-config-design.md:401`, `docs/agent-config-design.md:402`, `docs/agent-config-design.md:403`
Boundary: `src/cli/admin/instances.ts`
Estimated hand-written product lines added: 450
Stage: 2. User-facing.

Done when:
- `instances list|show|create|update|credential|delete|test` work, `credential` defaults to PATCH and `--replace` sends PUT, and `instances test` supports `--retest`.
- `instances create falcon-axi prod --field clientId=<id> --field region=us-1 --dry-run` prints `status: dry-run` with `[provided]` or `[required]` for `clientSecret` and writes no rows (AC-1.2).
- The same command with `--secret-file clientSecret=<0600-path>` and no `--dry-run` stores the instance encrypted, writes an `admin-change` audit row for the administrator, and `instances test falcon-axi prod` reports health (AC-1.3).
- `instances delete` requires `--confirm <name>` (Tier 3).

Evidence:
- check: `test/admin-instances.test.ts (added by this unit)` (carries NFR-1: zero secret bytes in argv, stdout, stderr, audit rows or error messages (canary scan, 0 occurrences))
- check: `test/admin-instances.test.ts flag cases (added by this unit)` (carries NFR-4: unknown flags fail offline before network I/O with exit 2 and the valid flags listed (flag-validation suite, 100% of admin and account subcommands))
- check: `test/admin-instances.test.ts confirm cases (added by this unit)` (carries T5: authorizeAdmin runs before any confirm-name lookup, a missing target is 404, and list edits use --add/--remove and expectedRevision)
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S2.5 Add the AWX origin, GitHub connect and certificate-PEM credential flows

Depends on: S2.4
Design: `docs/agent-config-design.md:203`, `docs/agent-config-design.md:204`, `docs/agent-config-design.md:206`, `docs/agent-config-design.md:290`, `docs/agent-config-design.md:184`
Boundary: `src/cli/admin/instances.ts` special flows (`awx-origin`, `gh-connect`) and the virtual `certificatePem` secret
Estimated hand-written product lines added: 300
Stage: 2. User-facing.

Done when:
- `instances awx-origin <name> --origin <url>` saves the origin and the two-step AWX sequence completes with `instances credential awx-axi <name>`.
- `instances gh-connect [name]` runs start, poll and cancel of the device flow and never silently reports no-op.
- `certificatePem` for `az-axi` and `mg-axi` is accepted as a secret file and never echoed.

Evidence:
- check: `test/admin-instances-flows.test.ts (added by this unit)` (carries NFR-1: zero secret bytes in argv, stdout, stderr, audit rows or error messages (canary scan, 0 occurrences))
- check: `test/admin-instances-flows.test.ts flag cases (added by this unit)` (carries NFR-4: unknown flags fail offline before network I/O with exit 2 and the valid flags listed (flag-validation suite, 100% of admin and account subcommands))
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S2.6 Add the admin certs commands

Depends on: S2.4
Design: `docs/agent-config-design.md:208`, `docs/agent-config-design.md:213`, `docs/agent-config-design.md:214`, `docs/agent-config-design.md:215`, `docs/agent-config-design.md:216`, `docs/agent-config-design.md:425`
Boundary: `src/cli/admin/certs.ts`
Estimated hand-written product lines added: 350
Stage: 2. User-facing.

Done when:
- `certs list|inspect|trust|use-name|remove` work for a tool and for a named instance.
- `certs inspect` then `trust --inspection <id> --fingerprint <sha256> --mode ca|pin [--replace] [--fill-fields]` trusts a self-signed fake certificate and writes the same audit record as the UI (AC-3.2).
- A wrong fingerprint is rejected without trusting.

Evidence:
- check: `test/admin-certs.test.ts (added by this unit)` (carries NFR-4: unknown flags fail offline before network I/O with exit 2 and the valid flags listed (flag-validation suite, 100% of admin and account subcommands))
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S2.7 Prove Stage 2 end to end against the fake services

Depends on: S2.5, S2.6
Design: `docs/agent-config-design.md:483`, `docs/agent-config-design.md:485`, `docs/agent-config-design.md:486`, `docs/agent-config-design.md:487`, `docs/agent-config-design.md:492`
Boundary: Local fake-service test harness (`pnpm test:fake-services`), no product code
Estimated hand-written product lines added: 0
Stage: 2. User-facing.

Done when:
- A scripted run discovers the `falcon-axi` schema, runs `--dry-run` before and after supplying a secret, creates the instance with `--secret-file`, tests it, enables the tool, grants a write operation and inspects and trusts a self-signed fake certificate.
- The run scans stdout, stderr and audit rows for the canary secret and finds none.
- `pnpm test:gate` passes in under 5 minutes.

Evidence:
- check: `test/admin-stage2-live.test.ts (added by this unit)` (carries NFR-1: zero secret bytes in argv, stdout, stderr, audit rows or error messages (canary scan, 0 occurrences))
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S3.1 Serve token settings, SSO provider schema and role-rule matches

Depends on: S2.7
Design: `docs/agent-config-design.md:41`, `docs/agent-config-design.md:42`, `docs/agent-config-design.md:43`, `docs/agent-config-design.md:462`, `docs/agent-config-design.md:493`
Boundary: `src/server/admin/parity-api.ts` with `providers.ts` and `delegated-tokens.ts`
Estimated hand-written product lines added: 260
Stage: 3.

Done when:
- `GET /v1/admin/token-settings` returns `{ mintingEnabled, maxLifetimeMs, ssoWindowMs }`.
- `GET /v1/admin/sso/providers/schema` returns provider fields including virtual `certificatePem`.
- `GET /v1/admin/sso/role-rules/:id/matches` returns the matched users.
- All three reject non-admin, delegated and ticketless calls and return no secrets, and all appear in the route-table test.

Evidence:
- check: `test/admin-parity-api.test.ts (added by this unit)` (carries NFR-2: every /v1/admin/* route enforces administrator, undelegated session and reauth ticket before any target lookup (route-table auth test, 0 bypasses))
- check: `test/admin-route-table.test.ts (extended by this unit)` (carries NFR-1: zero secret bytes in argv, stdout, stderr, audit rows or error messages (canary scan, 0 occurrences))
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S3.2 Add the SSO providers commands

Depends on: S3.1, S2.3
Design: `docs/agent-config-design.md:218`, `docs/agent-config-design.md:222`, `docs/agent-config-design.md:223`, `docs/agent-config-design.md:224`, `docs/agent-config-design.md:225`, `docs/agent-config-design.md:226`, `docs/agent-config-design.md:424`
Boundary: `src/cli/admin/sso.ts` (providers)
Estimated hand-written product lines added: 380
Stage: 3. User-facing.

Done when:
- `sso providers list|create|update|credential|enable|disable` work, and `credential --secret-file` reads the secret or PEM through the S1.3 contract.
- `enable` honours the break-glass readiness check and every mutation supports `--dry-run`.
- `create`, `credential`, `enable` succeed with matching audit records (AC-3.1, providers part).

Evidence:
- check: `test/admin-sso-providers.test.ts (added by this unit)` (carries NFR-1: zero secret bytes in argv, stdout, stderr, audit rows or error messages (canary scan, 0 occurrences))
- check: `test/admin-sso-providers.test.ts flag cases (added by this unit)` (carries NFR-4: unknown flags fail offline before network I/O with exit 2 and the valid flags listed (flag-validation suite, 100% of admin and account subcommands))
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S3.3 Add the SSO role rules commands

Depends on: S3.2
Design: `docs/agent-config-design.md:227`, `docs/agent-config-design.md:228`, `docs/agent-config-design.md:424`
Boundary: `src/cli/admin/sso.ts` (role rules)
Estimated hand-written product lines added: 260
Stage: 3. User-facing.

Done when:
- `sso rules list|create|update|delete|matches` work.
- `rules delete` requires `--confirm <value>` (Tier 3).
- `rules matches <rule-id>` lists matched users (AC-3.1, rules part).

Evidence:
- check: `test/admin-sso-rules.test.ts (added by this unit)` (carries NFR-4: unknown flags fail offline before network I/O with exit 2 and the valid flags listed (flag-validation suite, 100% of admin and account subcommands))
- check: `test/admin-sso-rules.test.ts confirm cases (added by this unit)` (carries T5: authorizeAdmin runs before any confirm-name lookup, a missing target is 404, and list edits use --add/--remove and expectedRevision)
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S3.4 Add the SSO invitations commands with the claim-URL guard

Depends on: S3.2
Design: `docs/agent-config-design.md:230`, `docs/agent-config-design.md:235`, `docs/agent-config-design.md:236`, `docs/agent-config-design.md:237`, `docs/agent-config-design.md:298`, `docs/agent-config-design.md:386`, `docs/agent-config-design.md:424`
Boundary: `src/cli/admin/sso.ts` (invitations)
Estimated hand-written product lines added: 300
Stage: 3. User-facing.

Done when:
- `sso invitations list|create|resend|revoke` work.
- `create` and `resend` fail pre-flight with exit 2 when stdout is not a TTY and none of `--claim-url-file <0600-path>`, `--claim-url-fd <fd>` (fd 3 or higher) or `--print-claim-url` is given, before any HTTP call (AC-3.1).
- `--claim-url-file` is written with `O_CREAT|O_EXCL|O_NOFOLLOW` and mode 0600, and the claim URL is never in stdout without `--print-claim-url`.

Evidence:
- check: `test/admin-sso-invitations.test.ts (added by this unit)` (carries T7: reauth.json, audit exports and claim-URL files are 0600 and created with O_CREAT|O_EXCL|O_NOFOLLOW where files are written)
- check: `test/admin-sso-invitations.test.ts canary cases (added by this unit)` (carries NFR-1: zero secret bytes in argv, stdout, stderr, audit rows or error messages (canary scan, 0 occurrences))
- check: `test/admin-sso-invitations.test.ts flag cases (added by this unit)` (carries NFR-4: unknown flags fail offline before network I/O with exit 2 and the valid flags listed (flag-validation suite, 100% of admin and account subcommands))
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S3.5 Add the admin tokens commands

Depends on: S3.1, S1.10, S1.5
Design: `docs/agent-config-design.md:239`, `docs/agent-config-design.md:243`, `docs/agent-config-design.md:244`, `docs/agent-config-design.md:245`, `docs/agent-config-design.md:427`
Boundary: `src/cli/admin/tokens.ts`
Estimated hand-written product lines added: 200
Stage: 3. User-facing.

Done when:
- `tokens settings`, `list`, `revoke <id>` and `revoke-all` work, and settings updates are idempotent with `no-op` (AC-3.4).
- `tokens revoke-all` requires `--confirm revoke-all`, and the server rejects a Bearer call without the header.

Evidence:
- check: `test/admin-tokens.test.ts (added by this unit)` (carries NFR-4: unknown flags fail offline before network I/O with exit 2 and the valid flags listed (flag-validation suite, 100% of admin and account subcommands))
- check: `test/admin-tokens.test.ts confirm cases (added by this unit)` (carries T5: authorizeAdmin runs before any confirm-name lookup, a missing target is 404, and list edits use --add/--remove and expectedRevision)
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S3.6 Add the SSH hosts and credentials commands

Depends on: S2.3, S1.10, S1.5
Design: `docs/agent-config-design.md:247`, `docs/agent-config-design.md:251`, `docs/agent-config-design.md:254`, `docs/agent-config-design.md:426`
Boundary: `src/cli/admin/ssh.ts` (hosts, credentials)
Estimated hand-written product lines added: 340
Stage: 3. User-facing.

Done when:
- `ssh hosts list|save|delete` and `ssh credentials list|save|delete` work, and `credentials save --secret-file` reads a key and passphrase through the S1.3 contract (AC-3.3).
- `hosts delete` and `credentials delete` require `--confirm <id>` (Tier 3).
- Every mutation supports `--dry-run`.

Evidence:
- check: `test/admin-ssh.test.ts (added by this unit)` (carries NFR-1: zero secret bytes in argv, stdout, stderr, audit rows or error messages (canary scan, 0 occurrences))
- check: `test/admin-ssh.test.ts flag cases (added by this unit)` (carries NFR-4: unknown flags fail offline before network I/O with exit 2 and the valid flags listed (flag-validation suite, 100% of admin and account subcommands))
- check: `test/admin-ssh.test.ts confirm cases (added by this unit)` (carries T5: authorizeAdmin runs before any confirm-name lookup, a missing target is 404, and list edits use --add/--remove and expectedRevision)
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S3.7 Add the SSH bindings and grants commands

Depends on: S3.6
Design: `docs/agent-config-design.md:252`, `docs/agent-config-design.md:253`, `docs/agent-config-design.md:293`, `docs/agent-config-design.md:426`
Boundary: `src/cli/admin/ssh.ts` (bindings, grants)
Estimated hand-written product lines added: 200
Stage: 3. User-facing.

Done when:
- `ssh bindings save` and `ssh grants save` fetch `ssh_hosts.revision` automatically and send it as the expected revision (AC-3.3).
- A stale revision fails with `REVISION_CONFLICT` and no retry.

Evidence:
- check: `test/admin-ssh-bindings.test.ts (added by this unit)` (carries NFR-4: unknown flags fail offline before network I/O with exit 2 and the valid flags listed (flag-validation suite, 100% of admin and account subcommands))
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S3.8 Add the audit list and streaming export commands

Depends on: S3.7, S1.2
Design: `docs/agent-config-design.md:36`, `docs/agent-config-design.md:255`, `docs/agent-config-design.md:257`, `docs/agent-config-design.md:261`, `docs/agent-config-design.md:262`, `docs/agent-config-design.md:299`, `docs/agent-config-design.md:386`, `docs/agent-config-design.md:427`
Boundary: `src/cli/admin/audit.ts` and `Client.artifact` streaming exports
Estimated hand-written product lines added: 300
Stage: 3. User-facing.

Done when:
- `audit list` supports the documented filters with `count: N of M total`, and `ssh audit list` works (AC-3.3, AC-3.4).
- `audit export --format jsonl|csv --output <path>` and `ssh audit export` stream through `Client.artifact`, creating the file with `O_CREAT|O_EXCL|O_NOFOLLOW` and mode 0600, and an existing path or symlink is refused.

Evidence:
- check: `test/admin-audit.test.ts (added by this unit)` (carries T7: reauth.json, audit exports and claim-URL files are 0600 and created with O_CREAT|O_EXCL|O_NOFOLLOW where files are written)
- check: `test/admin-audit.test.ts flag cases (added by this unit)` (carries NFR-4: unknown flags fail offline before network I/O with exit 2 and the valid flags listed (flag-validation suite, 100% of admin and account subcommands))
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S3.9 Prove Stage 3 end to end against the fake services

Depends on: S3.3, S3.4, S3.5, S3.8
Design: `docs/agent-config-design.md:483`, `docs/agent-config-design.md:485`, `docs/agent-config-design.md:486`, `docs/agent-config-design.md:487`, `docs/agent-config-design.md:493`
Boundary: Local fake-service test harness (`pnpm test:fake-services`), no product code
Estimated hand-written product lines added: 0
Stage: 3. User-facing.

Done when:
- A scripted run configures a fake OIDC provider with credential, a role rule and an invitation, updates token settings, configures an SSH host, credential, binding and grant, and queries and exports the audit log.
- The run scans stdout, stderr and audit rows for the canary secret and finds none.
- `pnpm test:gate` passes in under 5 minutes.

Evidence:
- check: `test/admin-stage3-live.test.ts (added by this unit)` (carries NFR-1: zero secret bytes in argv, stdout, stderr, audit rows or error messages (canary scan, 0 occurrences))
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S5.1 Bundle the admin skill and install it only for administrators during setup

Depends on: S3.9
Design: `docs/agent-config-design.md:58`, `docs/agent-config-design.md:59`, `docs/agent-config-design.md:436`, `docs/agent-config-design.md:450`, `docs/agent-config-design.md:466`, `docs/agent-config-design.md:495`
Boundary: `skill/artium-axi-admin/SKILL.md`, `src/cli/setup.ts` and `GET /v1/me`
Estimated hand-written product lines added: 140
Stage: 5. User-facing.

Done when:
- `skill/artium-axi-admin/SKILL.md` exists in the client package without a `/v1/skills` schema change, teaches whoami, `admin reauth`, schema discovery, `--dry-run`, harness-native secret intake, apply, `test` and `admin reauth --clear`, and documents only flags that the Stage 3 CLI accepts, with every documented flag checked against it (assumption A1).
- `artium-axi setup --host claude` (and `codex`, `opencode`, `pi`) installs the bundled `artium-axi-admin/SKILL.md` when `/v1/me` reports `administrator: true`.
- For non-admins it is not installed, and for a demoted admin an installed copy is reported as `retained` (AC-4.2).

Evidence:
- check: `test/cli-setup.test.ts (extended by this unit)` (carries NFR-4: unknown flags fail offline before network I/O with exit 2 and the valid flags listed (flag-validation suite, 100% of admin and account subcommands))
- check: `test/tool-skills.test.ts (extended by this unit)` (carries T4: delegated tokens and non-admins are rejected with a denial audit row, and the cached reauth window is closable with admin reauth --clear)
- check: `test/tool-skills.test.ts documented-flag cases (extended by this unit)` (carries A1: every flag named in `skill/artium-axi-admin/SKILL.md` is accepted by the Stage 3 admin and account CLI, and a flag the CLI rejects fails the test)
- check: `test/tool-skills.test.ts secret-flag cases (extended by this unit)` (carries T1: no secret reaches LLM context, chat or CLI output (argv refusal, SecretScanner fail-closed with SECRET_IN_OUTPUT))
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S5.2 Update the command docs for admin and account commands

Depends on: S5.1
Design: `docs/agent-config-design.md:271`, `docs/agent-config-design.md:495`
Boundary: `docs/commands.md` and `README.md`
Estimated hand-written product lines added: 0
Stage: 5. User-facing.

Done when:
- `docs/commands.md` and `README.md` document every `admin` and `account` command and the `login` and `passwd` `--password-file` flag.
- `pnpm check` passes (lint, errors-reference, test, packages, build, axi-check).

Evidence:
- check: `pnpm check` (carries NFR-5: pnpm test:gate passes in under 5 minutes)
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S4.1 Create, poll and cancel one-time secret intake sessions on the server

Depends on: S5.2
Design: `docs/agent-config-design.md:46`, `docs/agent-config-design.md:353`, `docs/agent-config-design.md:356`, `docs/agent-config-design.md:358`, `docs/agent-config-design.md:371`, `docs/agent-config-design.md:385`, `docs/agent-config-design.md:463`
Boundary: `src/server/admin/secret-intake.ts` (new) process-local intake store and `/v1/admin/secret-intake{,/poll,/cancel}`
Estimated hand-written product lines added: 450
Stage: 4.

Done when:
- `POST /v1/admin/secret-intake` validates the target and non-secret fields and revisions, returns a 256-bit token stored hashed and a `XXXX-XXXX` code with a 5-minute TTL, at most 50 pending, and logs `secret-intake-create`.
- Poll and cancel take the token in the POST body only, require the same `actorUserId` and `familyId`, never return secret values and rate limit polling to `intervalMs`.
- Per-IP `AuthRateLimits` apply to create, and all three routes appear in the route-table test.

Evidence:
- check: `test/admin-secret-intake-api.test.ts (added by this unit)` (carries NFR-2: every /v1/admin/* route enforces administrator, undelegated session and reauth ticket before any target lookup (route-table auth test, 0 bypasses))
- check: `test/admin-secret-intake-api.test.ts binding and rate-limit cases (added by this unit)` (carries T6: intake codes are rate limited, single use, bound to actorUserId and familyId, token in POST body only, with a synchronous submitting lock)
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S4.2 Serve the browser intake form and the single-use submit

Depends on: S4.1
Design: `docs/agent-config-design.md:361`, `docs/agent-config-design.md:365`, `docs/agent-config-design.md:368`, `docs/agent-config-design.md:369`, `docs/agent-config-design.md:370`, `docs/agent-config-design.md:385`, `docs/agent-config-design.md:463`, `docs/agent-config-design.md:479`
Boundary: `src/server/admin/secret-intake.ts` `GET/POST /admin/secret-intake` browser form
Estimated hand-written product lines added: 450
Stage: 4. User-facing.

Done when:
- `GET /admin/secret-intake?code=` redirects through login or reauth with a same-origin `returnTo`, shows the operation summary, requesting IP and only the secret inputs, and never echoes submitted values.
- Per-IP `AuthRateLimits` apply to code entry on `GET` and to `POST` submit, and exceeding the limit returns the rate-limit error without consuming the intake.
- `POST` requires CSRF, recent browser auth and the same user (otherwise 403 with a `denial` audit row), moves `pending` to `submitting` synchronously before any await, and a concurrent double submit performs one write.
- Validation errors keep `pending` up to 5 attempts, a `REVISION_CONFLICT` marks `failed`, expiry returns `expired`, and success stores the encrypted credential with an audit row and `completed` public metadata.

Evidence:
- check: `test/admin-secret-intake-form.test.ts (added by this unit)` (carries NFR-1: zero secret bytes in argv, stdout, stderr, audit rows or error messages (canary scan, 0 occurrences))
- check: `test/admin-secret-intake-form.test.ts per-IP rate-limit cases on code entry and submit (added by this unit)` (carries T6: intake codes are rate limited, single use, bound to actorUserId and familyId, token in POST body only, with a synchronous submitting lock)
- check: `test/admin-secret-intake-form.test.ts race, cross-user, CSRF and expiry cases (added by this unit)` (carries T6: intake codes are rate limited, single use, bound to actorUserId and familyId, token in POST body only, with a synchronous submitting lock)
- check: `test/admin-secret-intake-form.test.ts (route-table cases)` (carries NFR-2: every /v1/admin/* route enforces administrator, undelegated session and reauth ticket before any target lookup (route-table auth test, 0 bypasses))
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

### S4.3 Add the browser-secret-intake CLI flag and prove Stage 4 end to end

Depends on: S4.2
Design: `docs/agent-config-design.md:338`, `docs/agent-config-design.md:285`, `docs/agent-config-design.md:349`, `docs/agent-config-design.md:435`, `docs/agent-config-design.md:494`
Boundary: `src/cli/secrets.ts` (`--browser-secret-intake`), `skill/artium-axi-admin/SKILL.md` intake section
Estimated hand-written product lines added: 250
Stage: 4. User-facing.

Done when:
- `--browser-secret-intake` calls the create route, prints `open:` and `code:`, polls and completes, and `--dry-run` skips creating an intake session.
- A non-TTY run with a same-user browser submission saves the encrypted credential, poll returns `completed` with public metadata only, a cross-user submission is rejected with 403, and no secret bytes exist on the client host (AC-4.1).
- The skill gains the intake section, and removing Stage 4 leaves Stages 1, 2, 3 and 5 passing `pnpm test:gate`.

Evidence:
- check: `test/admin-secret-intake-live.test.ts (added by this unit)` (carries NFR-1: zero secret bytes in argv, stdout, stderr, audit rows or error messages (canary scan, 0 occurrences))
- check: `test/admin-secret-intake-live.test.ts client-disk scan (added by this unit)` (carries T1: no secret reaches LLM context, chat or CLI output (argv refusal, SecretScanner fail-closed with SECRET_IN_OUTPUT))
- check: `test/admin-secret-intake-live.test.ts flag cases (added by this unit)` (carries NFR-4: unknown flags fail offline before network I/O with exit 2 and the valid flags listed (flag-validation suite, 100% of admin and account subcommands))
- check: `pnpm test:gate` (carries NFR-5: pnpm test:gate passes in under 5 minutes)

## Design clarifications

- C1. Timing of the secret-flag refusal for schema-only keys, a deliberate reading of the T2 row (design line 381) and the `--field` decision (design lines 53 and 283).
  Static denylist and secret-keyword keys are refused offline with exit 2 before any HTTP, which is the literal T2 requirement.
  For keys that only the schema marks `x-secret`, the design forbids hardcoded per-tool fields, so the CLI cannot know them offline on first use.
  For a key that only the server schema marks `x-secret`, the only request the CLI makes before the refusal is the read-only GET of the tool schema, which carries no field value; it then exits 2 before any credential write or any request carrying a field value.
  This meets the purpose of T2: no secret byte leaves the process, is sent or is logged.
  The argv exposure that T2 guards against has already happened when the user typed the value, and refusal timing cannot undo it.
  S2.3 proves it: no request other than the schema GET is made, no request body, URL or header contains the canary, nothing is written, and stdout and stderr never contain the canary.
  `docs/agent-config-design.md` is not edited.

## Decisions

Owner decisions in Appendix B of the design are final: Stage 4 is in scope and separable, and the 15-minute reauth ticket is cached in a 0600 `reauth.json` and cleared after each task.
The builder check raised seven questions.
None is left to the owner: each is recorded below as an assumption, and the experiment-answerable one became the spike S1.1.

- A1. Stage 5 ships before Stage 4, so the admin skill names only flags that exist after Stage 3.
  Source: Design section 2 item 4 and section 8 matrix recommend `--browser-secret-intake`, which does not exist until Stage 4. S5.1 writes the skill once without that flag, S4.3 adds the intake section, and dropping Stage 4 leaves a valid skill.
- A2. The secret-keyword pattern applies to flag names. A `--field` key is refused offline when it is on a static secret-key list, and a key that only the schema marks `x-secret` is refused with exit 2 under design clarification C1.
  Source: The keyword pattern would block non-secret fields such as `tokenUrl`. The design forbids hardcoded per-tool fields, so schema-only secret keys cannot be known offline on first use. C1 records what S2.3 proves.
- A3. `admin users create` and `reset-password` take the temporary password from the caller through the secret contract (field `temporaryPassword`); the server does not generate one.
  Source: `adminUserCreateSchema` in `src/shared/api.ts` requires `temporaryPassword` from the caller, so no generated secret has to be shown. Stage 4 targets `user-create` and `user-reset` use the same field.
- A4. `account sessions revoke` and `revoke-all` follow the existing server behaviour. When the current session is revoked, the CLI deletes `session.json` and `reauth.json` and reports it, exit 0.
  Source: Design section 5 rows 68 and 69 give no lock-out rule; matching the server and clearing local state is the smallest behaviour that cannot leave a dead cached ticket. S1.13 proves it.
- A5. `--password-file` on `login` and `passwd` is Stage 1 work in S1.9; `--secret-stdin`, `--secret-fd` and `--prompt-secrets` are required only on admin commands.
  Source: Design section 5 row 70 to 82 names only `--password-file`, and the reauth lifecycle in section 6 already touches `login` and `passwd`.
- A6. `src/cli/secrets.ts` imports `SecretScanner` from `src/server/runner/scan.ts` where it is, with no move to `src/shared`.
  Source: `src/cli/managed-session.ts` already imports that scanner, so the import direction is established.
- A7. The "sizeratchet" limit in NFR-5 is read as the file-size or complexity limits that `pnpm lint` enforces, if any, plus the 5-minute `pnpm test:gate` budget.
  Source: The repo has no file named sizeratchet. S1.1 is a spike that measures the gate baseline and names the real limit before work starts.
- A8. A headless SSO-only admin uses `admin reauth --sso`, which prints `open:` and `code:` (also under `--json`) for a human to approve elsewhere; no other path is added.
  Source: This follows the `/device` pattern in the design and adds no surface beyond section 6.
- D1. NFR-3's wall-clock comparison with the Node baseline is replaced by the S1.8 module-load check, because a wall-clock timing gate is not deterministic on shared hosts and every timing scheme can fail on an unchanged CLI.
  Source: The design says "no regression vs the node baseline". The module-load check proves that admin and account code is not loaded by `artium-axi --version`, which removes the largest cause of a regression, but it does not bound parse or initialization cost of the code that is loaded, so the approved comparison is listed as open question Q2 and not claimed as met.

Defaults taken without a question:

- Each stage keeps its boundary, and a stage too large for one pull request is split into units inside it.
- The first unit of each stage depends on the last live-acceptance unit of the previous stage, so the stage order holds even where code does not depend on it.
- Security rules (confirm-name gate, route-table auth test, secret reader, output guard) are their own small units, as the plan format requires.
- The route-table auth test is created in S1.5 and extended by every unit that adds a server route.

## Open questions

- Q1. T2 timing for schema-only secret keys. The T2 row (design line 381) says refusal happens before HTTP or logging for schema `x-secret` fields, but the design also forbids hardcoded per-tool fields, so a key that only the server schema marks secret cannot be known offline on first use. C1 reads T2 by its purpose: the only request before refusal is the secret-free schema GET, and no secret byte is sent, written or logged. The owner may confirm C1 or choose another reading before S2.3 starts, and the design is not edited here. S2.3 proves the static-list and keyword cases as literal pre-HTTP refusals and the schema-only case as C1.
- Q2. NFR-3 comparison with the Node baseline. The design target is no regression of `artium-axi --version` against `node -e "console.log(1)"`. No deterministic check of latency exists, and a timing gate can fail on an unchanged CLI on shared hosts, so S1.8 enforces only that the admin and account files are not loaded (D1). The owner may accept that, or choose a non-gating timing record, before S1.8 starts.
If S1.1 measures a gate baseline of 4 minutes or more, the NFR-5 budget becomes an owner question before S1.2 starts.

## Gaps

- `VISION.md` does not exist; `/vision` would create it.
- No glossary exists; `/glossary` would create one.
- No project design document (`DESIGN.md`) exists, so unit boundaries are named from the approved design; `/architecture` would create one.
- No verification kit exists under `.agents/skills/`, so units name checks and no kit features; `/verification` would create one.
- Register this plan with `/maintenance create` under the ID `plan`.
