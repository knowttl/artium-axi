# Agent-Driven, CLI-Complete Configuration

This design records the original CLI plan.
For current access setup and supported commands, see the [administrator guide](admin-guide.md#browser-administration) and the [command reference](commands.md#administration-and-account-sessions).

Status: Approved
Target: artium-axi
Scope: Feature
Related docs: `README.md`, `AGENTS.md`, `docs/commands.md`, `docs/safety.md`, `skill/artium-axi/SKILL.md`
Principles applied: `AGENTS.md`, AXI standard

This design is a point-in-time input for `/plan`, and living module boundaries belong in `DESIGN.md`.

## 1 Summary

**Make every artium-axi administration and account-session operation configurable through an AXI-compliant CLI (`artium-axi admin` and `artium-axi account`) with server-enforced authorization, full audit parity, and a single cross-harness secret intake contract so users can ask an agent to configure Artium end to end without opening the Admin UI.**

Today, `artium-axi` already exposes 64 of 69 missing administration and account actions over audited `/v1/admin/*` and `/v1/account/*` HTTP JSON routes that enforce administrator RBAC and recent-auth tickets (`src/server/auth/authorize-admin.ts:11-28`), yet the CLI implements zero admin commands (`src/cli/commands.ts:201-313`). Users must log into the web UI to manage tools, instances, credentials, roles, permissions, users, SSO providers, invitations, delegated token policy, SSH hosts, certificates, and audit logs. This design closes the entire gap with minimal server additions (5 read/parity endpoints, Bearer + CSRF-exemption support on 3 account-session routes, server-side Tier-3 confirmation for Bearer token callers, and optional one-time browser secret intake), a thin `src/cli/admin/` command layer with `--dry-run`, idempotency, and TOON output, a unified secret intake contract (`--secret-file`, `--secret-stdin`, `--secret-fd`, `--prompt-secrets`, and `--browser-secret-intake`), and an admin skill installed only for administrator accounts.

| KPI | Current | Target | How measured |
| --- | --- | --- | --- |
| UI/API parity in CLI | 13 / 82 operations (15.9%) | 82 / 82 operations (100%) | Parity inventory matrix + live CLI acceptance tests per stage |
| Missing admin & account operations | 69 (64 already have `/v1/` APIs) | 0 | Automated parity test suite across all 12 domains |
| New server API route families required | 0 | 5 read/parity routes + 1 optional secret-intake family | Route count in `src/server/admin/` |
| Secrets exposed in argv, logs, chat, or history | N/A (not in CLI) | 0 | Deterministic argv rejection (exit 2) + `SecretScanner` fail-closed tests |
| Privilege escalation paths (delegated or non-admin) | 0 | 0 | Server `authorizeAdmin` + `verifyUndelegated` negative tests |
| Plan-before-apply coverage for admin mutations | 0% | 100% (`--dry-run` on all admin writes) | Automated `--dry-run` zero-mutation assertions |
| Delivery stages | 0 | 5 end-to-end vertical slices | Each stage verified live against local server with `pnpm test:gate` |

## 2 Recommendation

Adopt a **Server-Backed Admin CLI + Unified Secret Intake** architecture that reuses Artium's existing `/v1/admin/*` API, Zod schemas, optimistic revision checks, and atomic SQLite audit pipeline rather than duplicating business logic in the client.

### Exact Planned Changes

1. **Client HTTP transport upgrades (`src/cli/http.ts`)**:
   - Extend `Client.request` (`src/cli/http.ts:54-56`) to accept `'PATCH'` and HTTP `201 Created` (`src/cli/http.ts:104`, returned by `POST /v1/admin/users`, `POST /v1/admin/roles`, and `POST /v1/admin/sso/invitations`).
   - Extend `Client.authenticated` (`src/cli/http.ts:114`) to accept `'PUT' | 'PATCH'` (currently only `'GET' | 'POST' | 'DELETE'`) plus optional custom headers (`x-artium-reauth-ticket`, `x-artium-confirm-name`).
   - Reuse `Client.artifact(..., 'GET')` (`src/cli/http.ts:152-197`) for streaming non-JSON exports (`GET /v1/admin/audit/export` CSV/JSONL and `GET /v1/admin/ssh/audit/export`), writing atomically with `O_CREAT | O_EXCL | O_NOFOLLOW` and mode `0600`.

2. **Minimal server parity and security additions (`src/server/`)**:
   - Add 5 read-only `/v1/admin/*` endpoints (all guarded by `authorizeAdmin(request)`, returning non-secret metadata only):
     - `GET /v1/admin/overview` returning the structured summary currently computed inline in `src/server/admin/overview.ts:36-93`.
     - `GET /v1/admin/token-settings` alongside `PATCH /v1/admin/token-settings` (`src/server/app.ts:400-411`) returning `{ mintingEnabled, maxLifetimeMs, ssoWindowMs }`.
     - `GET /v1/admin/tools/:tool/schema` and `GET /v1/admin/sso/providers/schema` exposing `editorProfile` (`src/server/admin/credential-form.ts:23-81`), virtual `certificatePem` support for `az-axi`/`mg-axi`/SSO providers (`src/server/admin/tools.ts:552-559`, `src/server/admin/providers.ts:143-147`), `userGrantPolicies` (`src/shared/user-grants.ts`), and `writePolicies` supported operations.
     - `GET /v1/admin/sso/role-rules/:id/matches` returning matched users currently computed inline in `src/server/admin/providers.ts:202-220`.
   - Enable undelegated Bearer auth on `/v1/account/sessions*` in `src/server/auth/browser.ts:133-154` (extracting `{ user_id, family_id }` via `verifyUndelegated`), AND update `src/server/shell.ts:250` so `isBrowser()` exempts `/v1/account/sessions(?:\/(?:revoke|[^/]+\/revoke))?` when `request.headers.authorization` is present (preventing `CSRF_INVALID` while keeping strict Origin/CSRF checks for cookie sessions).
   - Enforce `x-artium-confirm-name` server-side for Bearer token callers in `src/server/admin/confirmation.ts` on all Tier-3 destructive routes (`src/shared/confirmation-routes.ts:17,29,30,51,52,54`) plus `POST /v1/admin/tokens/revoke-all` (keeping `revoke-all` at Tier 2 in browser UI to avoid breaking existing UI flows). Critically, invoke `shell.services.authorizeAdmin(request)` **before** looking up `confirmationNames[key]` or returning `428 CONFIRMATION_REQUIRED` (and return `404 NOT_FOUND` if the target does not exist), preventing any unauthenticated target-name oracle.
   - Add optional **One-Time Browser Secret Intake** (`POST /v1/admin/secret-intake`, `POST /v1/admin/secret-intake/poll`, `POST /v1/admin/secret-intake/cancel`, and `GET/POST /admin/secret-intake`) gated on Decision 1.

3. **AXI Admin & Account CLI (`src/cli/admin/`, `src/cli/account.ts`, `src/cli/secrets.ts`, `src/cli/reauth.ts`, `src/cli/help.ts`, `src/cli/commands.ts`)**:
   - Lazy-import `src/cli/admin/` from `src/cli/commands.ts` so `artium-axi --version` and ordinary tool runs incur zero startup penalty.
   - Bypass flat `validateArguments` in `src/cli/help.ts:151` for `admin` and `account` (matching `token`), delegating strict per-subcommand flag validation to `src/cli/admin/` and `src/cli/account.ts`.
   - Refuse `admin` and `account` in `--managed-session` mode (`src/cli/commands.ts:121`).
   - Add `artium-axi admin` covering all 11 admin domains (overview, reauth, users, roles, tools, instances, certs, sso, tokens, ssh, audit) and `artium-axi account sessions` (list, revoke, revoke-all).
   - Use fixed repeatable `--field <key>=<value>` (plus `--config-json` / `--config-json-file`) for tool-specific non-secret fields on `instances create|credential` and `sso providers credential`, eliminating hardcoded per-tool flags while preserving offline unknown-flag rejection (exit 2).
   - Support `--dry-run` on every mutating admin command (including pre-secret planning showing `[required]` for missing secrets), idempotent `no-op` on declarative updates, `--add`/`--remove`/`--set` for list assignments, and `SecretScanner` fail-closed scanning on all admin CLI stdout/stderr output.
   - Add `artium-axi admin reauth` managing the 15-minute `x-artium-reauth-ticket` (with `clearReauthTicket()` wired into `logout`, `passwd`, and `login`).

4. **Admin Agent Skill & Setup Integration (`skill/artium-axi-admin/SKILL.md`, `src/cli/setup.ts`)**:
   - Statically bundle `skill/artium-axi-admin/SKILL.md` in the client package (no `/v1/skills` schema change) teaching agents the `whoami` -> `admin reauth` -> discover schema -> `--dry-run` -> harness-native secret intake -> apply -> `test` -> `admin reauth --clear` workflow.
   - Update `src/cli/setup.ts` to call `GET /v1/me` and install `artium-axi-admin/SKILL.md` only when `'administrator' in me && me.administrator === true`; include `'artium-axi-admin'` in `setup.ts`'s `retained` list if a previously admin user is demoted.

## 3 Options considered

### Option A: Server-Backed Admin CLI + Unified Secret Intake (Recommended)

Reuse Artium's existing `/v1/admin/*` API with 5 small read/parity endpoints, a structured `artium-axi admin` AXI CLI, and a unified local + browser-fallback secret intake contract.

- **Pros**: Single source of truth for validation, authorization, optimistic concurrency, and atomic SQLite audit; zero business logic duplication; works remotely over HTTPS from any client host; works across T3 Code, Claude Code, Codex, and plain terminals; incremental 5-stage rollout.
- **Cons**: Requires 5 small parity endpoints, `shell.ts` CSRF exception for Bearer token sessions, `Client.request`/`authenticated` HTTP method upgrades, and managing the 15-minute reauth ticket.

### Option B: Direct SQLite / Server-Host-Only Admin CLI (`artium-axi-server`)

Extend `bin/artium-axi-server` (`src/server/maintenance.ts`) to configure users, roles, tools, and credentials directly against SQLite on the server host.

- **Pros**: No HTTP endpoints or reauth tickets needed; local access to the database and master key.
- **Cons**: **Rejected.** Breaks Artium's core security boundary: agents run on client hosts, not the server host; giving an agent shell access to the server host exposes the plaintext master key and SQLite database (`README.md:113`), bypassing RBAC, per-user attribution, and SSO reauth.

### Option C: Generic Raw Admin API Passthrough Only (`artium-axi admin api <METHOD> <path>`)

Expose only a raw HTTP wrapper over `/v1/admin/*` instead of typed subcommands.

- **Pros**: Minimal client code (~150 lines).
- **Cons**: **Rejected.** Violates AXI standards: agents must guess raw JSON payloads, UUIDs, and `expectedRevision` numbers; no `--dry-run` diffing; no idempotent `--add`/`--remove` semantics; high risk of accidental list overwrite (`PUT /v1/admin/users/:id/roles` replaces all direct roles); no safe secret-file merging without leaking secrets into JSON strings in argv.

### Option D: Declarative YAML/JSON Manifest Sync Only (`artium-axi admin apply -f artium.yaml`)

Manage Artium solely via an IaC manifest applied in bulk.

- **Pros**: Useful for GitOps drift reconciliation.
- **Cons**: **Rejected as primary interface.** Poor fit for conversational agent requests ("add my Proxmox instance and give Alice read-only access"); forces full-state snapshots before small edits; mixes secret references awkwardly into declarative files. Can be layered on top of Option A later if needed.

## 4 Owner decisions (resolved)

### Include one-time browser secret intake fallback in Stage 4?

**Summary:** Agents in T3 Code can request secrets through T3 Code's private `request_secret` card (`delivery: "file"`), whereas Claude Code and Codex Bash tool calls run without a TTY and have no native secret card. Decide whether to include a server-hosted one-time browser secret intake page (`/admin/secret-intake`, mirroring `/device`) in Stage 4 alongside local `--secret-file` / `--secret-stdin` / `--secret-fd` / `--prompt-secrets`.

**Options:**
- **Include one-time browser secret intake in Stage 4 (recommended):** Adds `POST /v1/admin/secret-intake` (5-minute single-use code, bound to the admin's `userId` and `familyId`, rate-limited, secrets submitted directly to the Artium server over HTTPS without ever touching the agent host). Gives Claude Code, Codex, and headless SSH sessions a zero-friction, zero-disk-footprint secret path.
- **Local CLI secret intake only (defer browser hand-off):** Ship `--secret-file`, `--secret-stdin`, `--secret-fd`, and `--prompt-secrets` only. Smaller server surface, but Claude Code and Codex users must manually create `0600` secret files in a separate terminal for every credential setup.

**Why I recommend it:** The owner request explicitly calls for secure secret prompting "like t3 code or if in other harnesses". Reusing Artium's proven `/device` short-code browser approval pattern keeps secrets completely off the agent host in harnesses that lack native secret cards.

### Cache the 15-minute admin reauth ticket locally for multi-step CLI configuration?

**Summary:** Every `/v1/admin/*` call requires a valid `x-artium-reauth-ticket` (`src/server/auth/authorize-admin.ts:22-23`, 15-minute TTL matching the browser UI). Decide whether `artium-axi admin reauth` should cache that ticket in a private `0600` `reauth.json` file beside `session.json` so an agent can complete multi-step configuration in one approval window, or require fresh reauth on every CLI invocation.

**Options:**
- **Cache the 15-minute ticket in `0600` `reauth.json` bound to `serverUrl` + `loginGeneration` (recommended):** Matches the Admin UI's 15-minute confirmation window (`authDefaults.recentAuthMs`). An agent setting up a tool, instance, test, role, and user assignment prompts the human once instead of 5 times. Automatically cleared on `logout`, `passwd`, `login`, expiry, or `artium-axi admin reauth --clear` (which the admin skill runs when finished). Trade-off: within an active 15-minute window, a prompt-injected agent in that session could issue additional admin calls until the ticket expires or is cleared.
- **No ticket caching (require reauth per CLI invocation via `--reauth-sso` / `--reauth-password-file`):** Eliminates any cached reauth window on disk, but forces a separate browser `/device` approval or password file on every single `artium-axi admin` command, making multi-step agent configuration high-friction.

**Why I recommend it:** The server already enforces the 15-minute TTL and binds the ticket to `session_families.id` (`src/server/auth/tokens.ts:105-121`). Caching it in the same `0600` directory as `session.json` matches browser Admin UI ergonomics with identical server-side revocation and expiry guarantees, while `admin reauth --clear` lets the agent close the window immediately after a task.

---

## 5 Parity Inventory (UI & API vs. CLI)

Every configuration, administration, and account operation in `artium-axi` was audited across `src/server/app.ts`, `src/server/admin/*.ts`, `src/server/auth/*.ts`, `src/shared/api.ts`, `src/shared/confirmation-routes.ts`, and `src/cli/commands.ts`.

### Summary by Domain

| Domain | Total Ops | Existing CLI | Missing CLI | Existing `/v1/` API | New Server Work Needed |
| --- | --- | --- | --- | --- | --- |
| 1. Admin Overview | 1 | 0 | 1 | 0 | `GET /v1/admin/overview` |
| 2. Users & User Sessions | 11 | 0 | 11 | 11 | Tier-3 Bearer token confirmation on `archive` |
| 3. Roles & Permissions | 10 | 0 | 10 | 10 | Tier-3 Bearer token confirmation on `delete` |
| 4. Tools & Native Settings | 9 | 0 | 9 | 8 | `GET /v1/admin/tools/:tool/schema` |
| 5. Tool Instances & Credentials | 9 | 0 | 9 | 9 | Tier-3 Bearer token confirmation on `delete` |
| 6. Certificates & TLS Trust | 5 | 0 | 5 | 5 | None |
| 7. SSO Providers & Role Rules | 7 | 0 | 7 | 5 | `GET .../providers/schema`, `GET .../role-rules/:id/matches`, Tier-3 Bearer token confirmation on rule `delete` |
| 8. SSO Invitations | 4 | 0 | 4 | 4 | None |
| 9. Delegated Tokens & Policy | 3 | 0 | 3 | 2 | `GET /v1/admin/token-settings`, Bearer token confirmation on `revoke-all` |
| 10. SSH Administration & Audit | 5 | 0 | 5 | 5 | Tier-3 Bearer token confirmation on host/cred `delete` |
| 11. Global Audit Log & Export | 2 | 0 | 2 | 2 | None (use `Client.artifact` for export) |
| 12. Account & Client Operations | 16 | 13 | 3 | 3 (cookie-only) + 13 | Bearer auth + `shell.ts` CSRF exemption on 3 `/v1/account/sessions*` routes |
| **Total** | **82** | **13** | **69** | **64 of 69 missing** | **5 read/parity routes + 1 optional secret-intake family** |

*(Note: Server-host offline maintenance commands `backup`, `restore`, `rotate-key`, and `recover-admin` already exist in `bin/artium-axi-server` / `src/server/maintenance.ts:13-49` and intentionally remain server-host-only. UI-only `/theme` CSS toggle in `src/server/admin/theme-mode.ts` has no CLI meaning.)*

### Complete Action-by-Action Parity Matrix

#### Domain 1: Admin Overview (1 op)

| # | UI Page / Action | Server Route & Citation | Existing CLI | Status | Planned CLI Command |
| --- | --- | --- | --- | --- | --- |
| 1 | Admin overview dashboard (stats, attention, setup checklist, recent changes) | `GET /admin` (`src/server/admin/overview.ts:29-95`) | None | **Missing** (needs `GET /v1/admin/overview`) | `artium-axi admin` / `artium-axi admin overview` |

#### Domain 2: Users & User Sessions (11 ops)

| # | UI Page / Action | Server Route & Citation | Existing CLI | Status | Planned CLI Command |
| --- | --- | --- | --- | --- | --- |
| 2 | List/filter users (`q`, `source`, `status`, `role`, `cursor`, `limit`) | `GET /v1/admin/users` (`src/server/admin/api.ts:104-119`, `src/shared/api.ts:285`) | None | **Missing** | `artium-axi admin users list` |
| 3 | Get user detail & effective tools | `GET /v1/admin/users/:id` (`src/server/admin/api.ts:160-174`, `src/shared/api.ts:287`) | None | **Missing** | `artium-axi admin users show <user>` |
| 4 | Create local user (temporary password + roles) | `POST /v1/admin/users` (`src/server/admin/api.ts:175-188`, `src/shared/api.ts:289`) | None | **Missing** | `artium-axi admin users create` |
| 5 | Update user (`displayName`, `enabled`, `administrator`, `breakGlass`) | `PATCH /v1/admin/users/:id` (`src/server/admin/api.ts:189-211`, `src/shared/api.ts:291`) | None | **Missing** | `artium-axi admin users update <user>` |
| 6 | Assign/replace direct user roles | `PUT /v1/admin/users/:id/roles` (`src/server/admin/api.ts:240-257`, `src/shared/api.ts:299`) | None | **Missing** | `artium-axi admin users roles <user> --add\|--remove\|--set` |
| 7 | Unlock locked-out user | `POST /v1/admin/users/:id/unlock` (`src/server/admin/api.ts:212-223`, `src/shared/api.ts:293`) | None | **Missing** | `artium-axi admin users unlock <user>` |
| 8 | Reset local user password | `POST /v1/admin/users/:id/password-reset` (`src/server/admin/api.ts:224-238`, `src/shared/api.ts:296`) | None | **Missing** | `artium-axi admin users reset-password <user>` |
| 9 | Archive user (Tier-3 destructive) | `POST /v1/admin/users/:id/archive` (`src/server/admin/api.ts:147-159`, `src/shared/api.ts:282`) | None | **Missing** | `artium-axi admin users archive <user> --confirm <username>` |
| 10 | List user active sessions | `GET /v1/admin/users/:id/sessions` (`src/server/admin/api.ts:120-128`, `src/shared/api.ts:276`) | None | **Missing** | `artium-axi admin users sessions <user>` |
| 11 | Revoke one user session | `POST /v1/admin/users/:id/sessions/:sessionId/revoke` (`src/server/admin/api.ts:129-137`, `src/shared/api.ts:278`) | None | **Missing** | `artium-axi admin users revoke-session <user> <session-id>` |
| 12 | Revoke all sessions for a user | `POST /v1/admin/users/:id/sessions/revoke` (`src/server/admin/api.ts:138-146`, `src/shared/api.ts:280`) | None | **Missing** | `artium-axi admin users revoke-sessions <user>` |

#### Domain 3: Roles & Permissions (10 ops)

| # | UI Page / Action | Server Route & Citation | Existing CLI | Status | Planned CLI Command |
| --- | --- | --- | --- | --- | --- |
| 13 | List roles | `GET /v1/admin/roles` (`src/server/admin/api.ts:308-315`, `src/shared/api.ts:706`) | None | **Missing** | `artium-axi admin roles list` |
| 14 | Get role detail (tools, instance grants, rawApi, writes) | `GET /v1/admin/roles/:id` (`src/server/admin/api.ts:272-275`, `src/shared/api.ts:708`) | None | **Missing** | `artium-axi admin roles show <role>` |
| 15 | List role members | `GET /v1/admin/roles/:id/members` (`src/server/admin/api.ts:276-287`, `src/shared/api.ts:710`) | None | **Missing** | `artium-axi admin roles members <role>` |
| 16 | Create role | `POST /v1/admin/roles` (`src/server/admin/api.ts:316-324`, `src/shared/api.ts:716`) | None | **Missing** | `artium-axi admin roles create <name>` |
| 17 | Rename role | `PATCH /v1/admin/roles/:id` (`src/server/admin/api.ts:325-333`, `src/shared/api.ts:718`) | None | **Missing** | `artium-axi admin roles rename <role> --name <new>` |
| 18 | Delete role (Tier-3 destructive) | `DELETE /v1/admin/roles/:id` (`src/server/admin/api.ts:288-306`, `src/shared/api.ts:712`) | None | **Missing** | `artium-axi admin roles delete <role> --confirm <name>` |
| 19 | Set role's granted tools | `PUT /v1/admin/roles/:id/tools` (`src/server/admin/api.ts:334-345`, `src/shared/api.ts:721`) | None | **Missing** | `artium-axi admin roles tools <role> --add\|--remove\|--set` |
| 20 | Scope role's instances for a tool (`all` vs named list) | `PUT /v1/admin/roles/:id/tools/:tool/instances` (`src/server/admin/api.ts:346-366`, `src/shared/api.ts:724`) | None | **Missing** | `artium-axi admin roles instances <role> <tool> --all\|--set\|--add\|--remove` |
| 21 | Toggle role's Raw API grant for a tool | `PUT /v1/admin/roles/:id/tools/:tool/raw-api` (`src/server/admin/api.ts:367-384`, `src/shared/api.ts:728`) | None | **Missing** | `artium-axi admin roles raw-api <role> <tool> --enable\|--disable` |
| 22 | Toggle role's write grant for a tool | `PUT /v1/admin/roles/:id/tools/:tool/writes` (`src/server/admin/api.ts:385-402`, `src/shared/api.ts:731`) | None | **Missing** | `artium-axi admin roles writes <role> <tool> --enable\|--disable` |

#### Domain 4: Tools, Write Access, Raw API & Native Settings (9 ops)

| # | UI Page / Action | Server Route & Citation | Existing CLI | Status | Planned CLI Command |
| --- | --- | --- | --- | --- | --- |
| 23 | List all tools with admin status, health, writes, rawApi | `GET /v1/admin/tools` (`src/server/admin/tools.ts:353-357`, `src/shared/api.ts:546`) | None | **Missing** | `artium-axi admin tools list` |
| 24 | Show tool admin configuration | `GET /v1/admin/tools/:tool` (`src/server/admin/tools.ts:363-367`, `src/shared/api.ts:525`) | None | **Missing** | `artium-axi admin tools show <tool>` |
| 25 | Discover tool credential profile, secret fields (including virtual `certificatePem`), write ops & user-grant policies | UI form builder (`src/server/admin/credential-form.ts:23-81`, `src/server/admin/pages.ts:51-67,175-184`) | None | **Missing** (needs `GET /v1/admin/tools/:tool/schema`) | `artium-axi admin tools schema <tool>` |
| 26 | Enable/disable tool or update native settings JSON | `PATCH /v1/admin/tools/:tool` (`src/server/admin/tools.ts:502-536`, `src/shared/api.ts:548`) | None | **Missing** | `artium-axi admin tools enable\|disable <tool>`, `artium-axi admin tools settings <tool>` |
| 27 | Configure write access (`enabled`, `operations`, `allowDeletes`, `allowSecurityAdministration`) | `PATCH /v1/admin/tools/:tool/write-access` (`src/server/admin/tools.ts:368-389`, `src/shared/api.ts:531`) | None | **Missing** | `artium-axi admin tools write-access <tool>` |
| 28 | Configure per-user tool grants (Shodan sessions/scans/writes/exports, K8s sessions) | `PUT /v1/admin/tools/:tool/user-grants` (`src/server/admin/tools.ts:390-435`, `src/shared/api.ts:535`) | None | Removed with the old access model | None |
| 29 | Set tool Raw API mode (`off`, `read`, `read-writes`) | `PATCH /v1/admin/tools/:tool/raw-api` (`src/server/admin/tools.ts:436-451`, `src/shared/api.ts:539`) | None | **Missing** | `artium-axi admin tools raw-api <tool> --mode <mode>` |
| 30 | Set tool Raw API route allowlists (`write`, `get`) | `PUT /v1/admin/tools/:tool/raw-api/routes` (`src/server/admin/tools.ts:452-470`, `src/shared/api.ts:543`) | None | **Missing** | `artium-axi admin tools raw-api-routes <tool>` |
| 31 | Test tool credentials (supports `--retest` -> `x-artium-retest: 1`) | `POST /v1/admin/tools/:tool/test` (`src/server/admin/tools.ts:652-667`, `src/shared/api.ts:585`) | None | **Missing** | `artium-axi admin tools test <tool> [--retest]` |

#### Domain 5: Tool Instances & Credentials (9 ops)

| # | UI Page / Action | Server Route & Citation | Existing CLI | Status | Planned CLI Command |
| --- | --- | --- | --- | --- | --- |
| 32 | List tool instances | `GET /v1/admin/tools/:tool/instances` (`src/server/admin/tools.ts:668-673`, `src/shared/api.ts:594`) | None | **Missing** | `artium-axi admin instances list <tool>` |
| 33 | Show instance detail & public metadata | `GET /v1/admin/tools/:tool/instances/:name` (`src/server/admin/tools.ts:674-678`, `src/shared/api.ts:600`) | None | **Missing** | `artium-axi admin instances show <tool> <name>` |
| 34 | Create instance with credential | `POST /v1/admin/tools/:tool/instances` (`src/server/admin/tools.ts:537-651`, `src/shared/api.ts:596`) | None | **Missing** | `artium-axi admin instances create <tool> <name> [--field k=v]...` |
| 35 | Update instance flags (`enabled`, `readOnly`, `description`) | `PATCH /v1/admin/tools/:tool/instances/:name` (`src/server/admin/tools.ts:679-700`, `src/shared/api.ts:601`) | None | **Missing** | `artium-axi admin instances update <tool> <name>` |
| 36 | Save/patch (`PATCH`, default) or replace (`PUT`, `--replace`) instance credential | `PATCH/PUT /v1/admin/tools/:tool/instances/:name/credential` (`src/server/admin/tools.ts:537-651`, `src/shared/api.ts:608-613`) | None | **Missing** | `artium-axi admin instances credential <tool> <name> [--replace]` |
| 37 | Delete instance (Tier-3 destructive) | `DELETE /v1/admin/tools/:tool/instances/:name` (`src/server/admin/tools.ts:701-714`, `src/shared/api.ts:606`) | None | **Missing** | `artium-axi admin instances delete <tool> <name> --confirm <name>` |
| 38 | Test instance connection (supports `--retest`) | `POST /v1/admin/tools/:tool/instances/:name/test` (`src/server/admin/tools.ts:652-667`, `src/shared/api.ts:614`) | None | **Missing** | `artium-axi admin instances test <tool> <name> [--retest]` |
| 39 | Save AWX controller origin before password exchange | `PUT /v1/admin/tools/awx-axi/origin` (`src/server/admin/tools.ts:471-501`, `src/shared/api.ts:558`) | None | **Missing** | `artium-axi admin instances awx-origin <name> --origin <url>` |
| 40 | Connect GitHub via Device Flow (start, poll, cancel) | `POST /v1/admin/tools/gh-axi/device{,/poll,/cancel}` (`src/server/admin/tools.ts:299-352`, `src/shared/api.ts:512-520`) | None | **Missing** | `artium-axi admin instances gh-connect [name]` |

*(Legacy single-instance routes `GET/PATCH/PUT /v1/admin/tools/:tool/credential` at `src/server/admin/tools.ts:358-362,537-651` are superseded by named instance routes; the CLI targets named instance routes uniformly.)*

#### Domain 6: Certificates & TLS Trust (5 ops)

| # | UI Page / Action | Server Route & Citation | Existing CLI | Status | Planned CLI Command |
| --- | --- | --- | --- | --- | --- |
| 41 | List trusted certificates for tool/instance | `GET /v1/admin/tools/:tool[/instances/:name]/certificates` (`src/server/admin/certificates.ts:87-91`, `src/shared/api.ts:499,615`) | None | **Missing** | `artium-axi admin certs list <tool> [instance]` |
| 42 | Inspect upstream TLS certificate chain | `POST /v1/admin/tools/:tool[/instances/:name]/certificates/inspect` (`src/server/admin/certificates.ts:92-147`, `src/shared/api.ts:501`) | None | **Missing** | `artium-axi admin certs inspect <tool> [instance]` |
| 43 | Trust inspected certificate (`ca` or `pin`, fingerprint confirm, `--replace`, `--fill-fields`) | `POST /v1/admin/tools/:tool[/instances/:name]/certificates/trust` (`src/server/admin/certificates.ts:188-209`, `src/shared/api.ts:503`) | None | **Missing** | `artium-axi admin certs trust <tool> [instance] --inspection <id> --fingerprint <sha256> --mode ca\|pin [--replace] [--fill-fields]` |
| 44 | Adopt inspected certificate hostname (`use-name`) | `POST /v1/admin/tools/:tool[/instances/:name]/certificates/use-name` (`src/server/admin/certificates.ts:148-187`, `src/shared/api.ts:505`) | None | **Missing** | `artium-axi admin certs use-name <tool> [instance] --inspection <id>` |
| 45 | Remove trusted certificate | `DELETE /v1/admin/tools/:tool[/instances/:name]/certificates` (`src/server/admin/certificates.ts:210-232`, `src/shared/api.ts:507`) | None | **Missing** | `artium-axi admin certs remove <tool> [instance] <cert-id>` |

#### Domain 7: SSO Providers & Role Rules (7 ops)

| # | UI Page / Action | Server Route & Citation | Existing CLI | Status | Planned CLI Command |
| --- | --- | --- | --- | --- | --- |
| 46 | List SSO providers | `GET /v1/admin/sso/providers` (`src/server/admin/providers.ts:103-108`, `src/shared/api.ts:635`) | None | **Missing** | `artium-axi admin sso providers list` |
| 47 | Create SSO provider (`entra` or `oidc`) | `POST /v1/admin/sso/providers` (`src/server/admin/providers.ts:109-132`, `src/shared/api.ts:637`) | None | **Missing** | `artium-axi admin sso providers create` |
| 48 | Update SSO provider settings | `PATCH /v1/admin/sso/providers/:id` (`src/server/admin/providers.ts:109-132`, `src/shared/api.ts:639`) | None | **Missing** | `artium-axi admin sso providers update <provider>` |
| 49 | Read/save SSO provider credential (secret or PEM cert) + schema | `GET/PATCH /v1/admin/sso/providers/:id/credential` (`src/server/admin/providers.ts:133-165`, `src/shared/api.ts:643-648`) | None | **Missing** (needs `GET /v1/admin/sso/providers/schema`) | `artium-axi admin sso providers credential <provider>` |
| 50 | Enable/disable SSO provider (checks break-glass readiness) | `PATCH /v1/admin/sso/providers/:id/activation` (`src/server/admin/providers.ts:89-102`, `src/shared/api.ts:652`) | None | **Missing** | `artium-axi admin sso providers enable\|disable <provider>` |
| 51 | List/create/update/delete SSO role rules (delete is Tier-3) | `GET/POST/PATCH/DELETE /v1/admin/sso/role-rules[/:id]` (`src/server/admin/role-rules.ts:29-71`, `src/shared/api.ts:664-671`) | None | **Missing** | `artium-axi admin sso rules list\|create\|update\|delete` |
| 52 | Inspect users matching an SSO role rule | UI inline (`src/server/admin/providers.ts:202-220`) | None | **Missing** (needs `GET /v1/admin/sso/role-rules/:id/matches`) | `artium-axi admin sso rules matches <rule-id>` |

#### Domain 8: SSO Invitations (4 ops)

| # | UI Page / Action | Server Route & Citation | Existing CLI | Status | Planned CLI Command |
| --- | --- | --- | --- | --- | --- |
| 53 | List invitations | `GET /v1/admin/sso/invitations` (`src/server/admin/invitations.ts:40-48`, `src/shared/api.ts:685`) | None | **Missing** | `artium-axi admin sso invitations list` |
| 54 | Create invitation (new user or link local user; one-time `claimPath`) | `POST /v1/admin/sso/invitations` (`src/server/admin/invitations.ts:49-71`, `src/shared/api.ts:687`) | None | **Missing** | `artium-axi admin sso invitations create` |
| 55 | Resend invitation (rotates token, extends expiry) | `POST /v1/admin/sso/invitations/:id/resend` (`src/server/admin/invitations.ts:72-98`, `src/shared/api.ts:691`) | None | **Missing** | `artium-axi admin sso invitations resend <id>` |
| 56 | Revoke invitation | `POST /v1/admin/sso/invitations/:id/revoke` (`src/server/admin/invitations.ts:72-98`, `src/shared/api.ts:694`) | None | **Missing** | `artium-axi admin sso invitations revoke <id>` |

#### Domain 9: Delegated Token Administration (3 ops)

| # | UI Page / Action | Server Route & Citation | Existing CLI | Status | Planned CLI Command |
| --- | --- | --- | --- | --- | --- |
| 57 | Read/update delegation policy (`mintingEnabled`, `maxLifetimeMs`, `ssoWindowMs`) | `PATCH /v1/admin/token-settings` (`src/server/app.ts:400-411`); read inline in `src/server/admin/delegated-tokens.ts:54` | None | **Missing** (needs `GET /v1/admin/token-settings`) | `artium-axi admin tokens settings` |
| 58 | List all users' delegated tokens | `GET /v1/admin/tokens` (`src/server/app.ts:412-417`) | None | **Missing** | `artium-axi admin tokens list` |
| 59 | Revoke one delegated token or revoke all (Bearer token callers confirm `revoke-all`) | `POST /v1/admin/tokens/:id/revoke`, `POST /v1/admin/tokens/revoke-all` (`src/server/app.ts:418-432`) | None | **Missing** | `artium-axi admin tokens revoke <id>`, `artium-axi admin tokens revoke-all --confirm revoke-all` |

#### Domain 10: SSH Administration & SSH Audit (5 ops)

| # | UI Page / Action | Server Route & Citation | Existing CLI | Status | Planned CLI Command |
| --- | --- | --- | --- | --- | --- |
| 60 | List/save/delete SSH hosts (delete is Tier-3) | `GET/POST /v1/admin/ssh/hosts`, `POST /v1/admin/ssh/host-delete` (`src/server/admin/ssh.ts:40,42-57,96-112`) | None | **Missing** | `artium-axi admin ssh hosts list\|save\|delete` |
| 61 | Save SSH host ordinary/sudo credential binding (fetches `ssh_hosts.revision`) | `POST /v1/admin/ssh/binding` (`src/server/admin/ssh.ts:58-73`) | None | **Missing** | `artium-axi admin ssh bindings save` |
| 62 | Save per-user SSH host grant (`shell`, `sudo`; fetches `ssh_hosts.revision`) | `POST /v1/admin/ssh/grant` (`src/server/admin/ssh.ts:74-86`) | None | Removed with the old access model | None |
| 63 | List/save/delete SSH credentials (delete is Tier-3) | `GET /v1/admin/ssh/credentials`, `POST /v1/admin/ssh/credential`, `POST /v1/admin/ssh/credential-delete` (`src/server/admin/ssh.ts:41,87-112`) | None | **Missing** | `artium-axi admin ssh credentials list\|save\|delete` |
| 64 | Read/export SSH execution & connection audit | `GET /v1/admin/ssh/audit`, `GET /v1/admin/ssh/audit/export` (`src/server/admin/ssh-audit.ts:44-48`) | None | **Missing** | `artium-axi admin ssh audit list\|export` |

#### Domain 11: Global Audit Log & Export (2 ops)

| # | UI Page / Action | Server Route & Citation | Existing CLI | Status | Planned CLI Command |
| --- | --- | --- | --- | --- | --- |
| 65 | Query audit log with filters (`user`, `tool`, `instance`, `event`, `outcome`, `errorCode`, `requestId`, `delegationId`, `failed`, `from`, `to`, `cursor`, `limit`) | `GET /v1/admin/audit` (`src/server/admin/api.ts:53-56`, `src/shared/api.ts:346`) | None | **Missing** | `artium-axi admin audit list` |
| 66 | Export audit log (`csv` or `jsonl`) to private `0600` local file | `GET /v1/admin/audit/export` (`src/server/admin/api.ts:57-79`, `src/shared/api.ts:323`) | None | **Missing** | `artium-axi admin audit export --format jsonl\|csv --output <path>` |

#### Domain 12: Self-Service Account & Existing CLI Operations (16 ops: 3 missing, 13 present)

| # | UI Page / Action | Server Route & Citation | Existing CLI | Status | Planned CLI Command |
| --- | --- | --- | --- | --- | --- |
| 67 | List own active sessions | `GET /v1/account/sessions` (`src/server/auth/browser.ts:133-138`, `src/shared/api.ts:267`) | None | **Missing** (add Bearer + `shell.ts` CSRF exception) | `artium-axi account sessions list` |
| 68 | Revoke one own session | `POST /v1/account/sessions/:sessionId/revoke` (`src/server/auth/browser.ts:139-154`, `src/shared/api.ts:268`) | None | **Missing** (add Bearer + `shell.ts` CSRF exception) | `artium-axi account sessions revoke <session-id>` |
| 69 | Revoke all own sessions | `POST /v1/account/sessions/revoke` (`src/server/auth/browser.ts:139-154`, `src/shared/api.ts:269`) | None | **Missing** (add Bearer + `shell.ts` CSRF exception) | `artium-axi account sessions revoke-all` |
| 70-82 | Existing 13 CLI commands: `login`, `logout`, `passwd`, `whoami`, `tools`, `tools show`, `doctor`, `setup`, `session-context`, `update`, `token create`, `token list`, `token revoke`, plus `download` | `src/server/app.ts:157-398`, `src/server/transfer-routes.ts` | `src/cli/commands.ts:201-360`, `src/cli/token.ts:11-109` | **Present** (13 ops) | Keep; add `--password-file` to `login`/`passwd`; extend `setup` for `artium-axi-admin` skill |

---

## 6 AXI CLI Design

### Design Principles (AXI Standard)

1. **Token-efficient TOON by default**: Every `artium-axi admin` and `artium-axi account` command emits TOON on stdout (via `@toon-format/toon`, `package.json:72`), with `--json` supported across all `admin` and `account` commands. Diagnostics, polling notices, and `request_id` go to stderr.
2. **Content-first home view**: `artium-axi admin` (no subcommand) calls `GET /v1/admin/overview` and prints compact summary counts, attention items, and 3-4 contextual `next:` commands.
3. **Minimal default list schemas + total counts**: List commands show 3-5 key columns plus `count: N of M total` and definitive empty states (`users: 0 matching users found`). Long fields appear only in `show` or with `--fields` / `--full`.
4. **Fail loud on unrecognized flags (offline, exit code 2)**: Every subcommand declares a fixed flag set and rejects unknown flags, duplicate non-repeatable flags, or inline secret flags before any network call with exit code `2` and inline valid flags. All error formatting strips `=.*` from rejected flag names so `--unknown-secret=VAL` never echoes `VAL`.
5. **Fixed `--field <key>=<value>` grammar for dynamic tool schemas**: `admin instances create|credential` and `admin sso providers credential` accept repeatable `--field <key>=<value>` (plus `--config-json` / `--config-json-file`) for non-secret fields rather than dynamic `--<field>` flags. This guarantees zero hardcoded per-tool flags while keeping unknown-flag validation 100% offline. For `rest-axi`, optional fields can be cleared with `--field <key>=null`.
6. **Plan-then-apply (`--dry-run`) and Idempotency**:
   - Every mutating admin command accepts `--dry-run`. It fetches current state, resolves names to IDs, validates non-secret fields against the server schema, computes the field-level diff from the flags and the schema without reading any secret source (redacting supplied secrets to `[provided]`, retained secrets to `[unchanged]`, omitted required secrets to `[required]`, and secrets a JSON source may supply to `[if in JSON]`), prints `status: dry-run` + `next: <exact apply command>`, and exits `0` with zero writes. If `--dry-run` is combined with `--prompt-secrets` or `--browser-secret-intake`, it skips prompting or creating a server intake session.
   - Declarative state updates (`enable`/`disable`, `update`, `roles`, `tools`, `write-access`, `raw-api`, `settings`, `token-settings`) are idempotent: when desired state equals current state, the CLI prints `status: no-op` and exits `0` without burning a revision. Non-idempotent creations/rotations (`users create`, `users reset-password`, `invitations create`, `gh-connect`) never silently `no-op`.
7. **Credential `PATCH` vs `PUT` and multi-step tool flows**:
   - `admin instances credential` defaults to `PATCH /v1/admin/tools/:tool/instances/:name/credential` (retaining unchanged secrets when `sameIdentity` holds per `src/server/admin/tools.ts:606-623`), with `--replace` to send `PUT`.
   - When a schema `x-secret` field has `type: 'object'` (`rest-axi` `auth`), `--secret-file auth=<path>` parses the file as JSON.
   - `awx-axi` password exchange follows the documented 2-step sequence: `admin instances awx-origin <name> --origin <url>` -> (optional `admin certs`) -> `admin instances credential awx-axi <name>`.
8. **Human-friendly selectors & optimistic concurrency**:
   - Users accept `username` or UUID; roles accept `name` or UUID; SSO providers accept `name` or UUID; instances accept `name`.
   - The CLI fetches current `revision` (and `id` for instances; `ssh_hosts.revision` for SSH bindings/grants) automatically and sends `expectedRevision` / `expectedId`. On `REVISION_CONFLICT` (409), it fails cleanly without blind retry.
9. **Safe list mutations (`--add`, `--remove`, `--set`)**:
   - `tools write-access --operations` supports repeatable `--add` / `--remove` as well as mutually exclusive `--set`.
10. **Tier-3 destructive confirmation & protected outputs**:
    - Destructive commands (`users archive`, `roles delete`, `sso rules delete`, `instances delete`, `ssh hosts delete`, `ssh credentials delete`, `tokens revoke-all`) require `--confirm <exact-target-name>` (sending `x-artium-confirm-name`).
    - `sso invitations create|resend` validate pre-flight (before HTTP) that stdout is a TTY or one of `--claim-url-file <0600-path>`, `--claim-url-fd <fd>` (`fd >= 3`), or explicit `--print-claim-url` is provided, preventing orphaned one-time invitation tokens.
    - `admin audit export --output <path>` and `admin ssh audit export --output <path>` write atomically using `O_CREAT | O_EXCL | O_NOFOLLOW` with mode `0600`.

### Reauth Lifecycle (`artium-axi admin reauth`)

- **If Decision 2 = cache 15-minute ticket (recommended)**:
  - `artium-axi admin reauth --sso` starts `POST /v1/auth/reauth`, prints `open: <server>/device` and `code: <XXXX-XXXX>`, polls until approved, and writes `{ ticket, expiresAt, serverUrl, loginGeneration }` to `${configDir}/reauth.json` (`0600`, inside `0700` dir, reusing `SessionStore` permission/Windows ACL checks).
  - `artium-axi admin reauth --password-file <path> | --password-stdin | --prompt-secrets` authenticates a local admin and writes `reauth.json`.
  - `--status` reports remaining TTL (never prints the ticket); `--clear` deletes `reauth.json`.
  - `logout`, `passwd` (`Client.changePassword`), and `login` (session change) automatically call `clearReauthTicket()`.
- **If Decision 2 = no caching**:
  - Every `artium-axi admin` command accepts `--reauth-sso`, `--reauth-password-file <path>`, `--reauth-password-stdin`, or `--prompt-secrets` to mint a single-invocation ticket in memory without writing `reauth.json`.

---

## 7 Authorization & Audit Architecture

1. **Identical RBAC to the Admin UI**: Every `artium-axi admin` command calls `/v1/admin/*` guarded by `authorizeAdmin` (`src/server/auth/authorize-admin.ts:11-28`).
2. **Delegated tokens cannot administer Artium**: `authorizeAdmin` calls `verifyAccessToken` -> `verifyUndelegated` (`src/server/auth/tokens.ts:40-42,76-80`), unconditionally rejecting delegated sessions (`delegation_id IS NOT NULL`) with `DELEGATED_SCOPE_DENIED` (403) and writing a `denial` audit row.
3. **Non-administrators cannot escalate**: `authorizeAdmin` checks `users.administrator === 1` (`src/server/auth/authorize-admin.ts:20-21`) and rejects non-admins with `ADMIN_REQUIRED` (403).
4. **Human-gated recent authentication**: `authorizeAdmin` enforces `requireRecentAuth(db, token, ticket)` (`src/server/auth/tokens.ts:115-121`), requiring a 15-minute ticket bound to `family_id` obtained only via browser SSO `/device` approval or local password verification.
5. **Oracle-free server-side Tier-3 confirmation for Bearer token callers**: In `src/server/admin/confirmation.ts`, the gate calls `shell.services.authorizeAdmin(request)` **first**, then checks target existence (`404 NOT_FOUND` if missing), then verifies `x-artium-confirm-name` matches `confirmationNames[key]` (or `revoke-all` for `POST /v1/admin/tokens/revoke-all`), else throws `CONFIRMATION_REQUIRED` (428).
6. **Atomic audit trail**: All admin mutations execute inside `audit.change(...)` (`src/server/audit/audit.ts:157-175`), committing state and audit record in one `IMMEDIATE` transaction with `user_id`, `action`, `target_id`, `tool`, `instance`, `credential_id`, `settingsChanges`, `request_id`, and `client_address`.
7. **Last-administrator & break-glass invariants preserved**: SQLite triggers (`005-last-administrator.sql`) and server checks (`src/server/admin/api.ts:91,200-202`, `src/server/admin/providers.ts:79-88`) remain strictly enforced.

---

## 8 Secure Secret Intake Across Harnesses

### One Unified CLI Secret Interface (`src/cli/secrets.ts`)

Every command accepting secrets (`admin reauth`, `admin instances create|credential`, `admin sso providers credential`, `admin users create|reset-password`, `admin ssh credentials save`, plus `login` and `passwd`) accepts the same secret-input contract:

| Flag | Transport | Validation & Ownership | Best For |
| --- | --- | --- | --- |
| `--secret-file <field>=<path>` (repeatable) | Local private file | `openSync(path, O_RDONLY \| O_NOFOLLOW \| O_NONBLOCK)` + `fstatSync(fd)` checks: `isFile()`, `uid === process.getuid()`, `(mode & 0o077) === 0`, `size <= 64 KiB` (256 KiB for PEM); reads bounded bytes directly from `fd`; trims one trailing newline unless `--raw-secret`. `O_NOFOLLOW` rejects a symlink at the leaf file (allowing OS `/tmp` symlinks). Caller/harness owns file cleanup; CLI never silently unlinks `--secret-file`. | T3 Code `request_secret` (`delivery: "file"`), CI/scripts |
| `--secrets-json-file <path>` | Local private JSON object file | Same `O_RDONLY \| O_NOFOLLOW \| O_NONBLOCK` + `fstatSync(fd)` checks; keys validated against schema `x-secret` fields. | Multi-secret credentials (`tenable-axi`, `rest-axi` OAuth2, SSH key + passphrase) |
| `--secret-stdin <field>` / `--secrets-json-stdin` | Piped stdin | Refuses TTY; 5-second EOF deadline; <= 64 KiB. | Password managers (`op read ... \| artium-axi ...`) |
| `--secret-fd <field>=<fd>` | Inherited FD (`fd >= 3`) | `fstatSync(fd)` must be FIFO, socket, or regular file; bounded read. | Orchestrators with private pipes (matches `--token-fd`, `--credential-fd`) |
| `--prompt-secrets` | No-echo TTY prompt | Requires `stdin.isTTY && stderr.isTTY`; raw-mode masked input (`src/cli/password.ts`); prompts only missing required `x-secret` fields. | Plain terminal human use |
| `--browser-secret-intake` | Server-hosted one-time HTTPS form | Calls `POST /v1/admin/secret-intake`; prints `open: <url>` + `code: XXXX-XXXX`; polls until complete; zero secret bytes ever touch client host. | Claude Code, Codex, remote/headless harnesses |

**Deterministic rejections (exit code 2) & fail-closed output scanning**:
- Any CLI flag matching the static secret denylist, a secret-keyword pattern (`password|secret|token|apikey|api-key|private-key|passphrase|pem`), or a schema `x-secret` field name (including inside `--field <secretKey>=...`) is rejected with exit `2` (`INVALID_INPUT`) before HTTP submission, stripping `=.*` from any printed flag name.
- `SecretScanner` (`src/server/runner/scan.ts`) is wired directly into the `src/cli/admin/` stdout/stderr and error output boundary (seeded with all secrets read by `src/cli/secrets.ts`, the active `accessToken`, and any cached `reauth` ticket), failing closed with `SECRET_IN_OUTPUT` if any secret byte appears in output.

### Cross-Harness Integration Matrix

| Harness | How the Agent Obtains Secrets | Exact Flow | Secret Exposure |
| --- | --- | --- | --- |
| **T3 Code** | Native `request_secret` MCP tool with `delivery: "file"` (`fields[]` supports up to 8 fields in one card) | 1. Agent runs `artium-axi admin tools schema <tool>` to get required `x-secret` fields.<br>2. Agent runs `--dry-run` to preview the plan.<br>3. Agent calls `request_secret({ label, reason, delivery: "file", fields: [...] })`; user enters secrets in masked UI card; T3 Code returns `{ files: { <name>: "<path>" } }`.<br>4. Agent runs `artium-axi admin instances create ... --secret-file <name>=<path>` without ever reading the file. | **LLM**: Never sees secret.<br>**History/argv**: Path only.<br>**Disk**: T3 Code ephemeral `0600` file. |
| **Claude Code** | `--browser-secret-intake` (recommended) or user-created `0600` file | 1. Agent runs `artium-axi admin instances create ... --browser-secret-intake`.<br>2. CLI prints one-time URL + 8-char code.<br>3. Agent shows URL + code; user submits secret directly on Artium's HTTPS page.<br>4. CLI poll completes and runs `test`. | **LLM**: Never sees secret.<br>**History/argv**: None.<br>**Disk**: Zero secret bytes on agent host. |
| **Codex** | `--browser-secret-intake` (recommended) or user-created `0600` file | Same as Claude Code. | Same as Claude Code. |
| **Plain Terminal** | `--prompt-secrets`, `--secret-stdin`, or `--secret-file` | User runs CLI directly; masked TTY prompt, piped stdin, or `0600` file. | **LLM**: N/A.<br>**History/argv**: None.<br>**Disk**: None (TTY/stdin). |

### One-Time Browser Secret Intake Protocol (Stage 4, Gated on Decision 1)

Mirrors `src/server/auth/device.ts` (`registerDevice`) with strict security controls:
1. `POST /v1/admin/secret-intake` (requires `authorizeAdmin`, extracts `familyId` via `verifyAccessFamily`, per-IP `AuthRateLimits`):
   - Accepts `{ target: { kind: 'tool-instance-create' | 'tool-instance-save' | 'tool-instance-replace' | 'sso-provider-credential' | 'ssh-credential' | 'user-create' | 'user-reset', ... }, nonSecretFields, expectedRevision?, expectedToolRevision?, expectedId? }`.
   - Validates `nonSecretFields` and revisions immediately, generates a 256-bit `intakeToken` (stored hashed via `hashToken`) and 8-character `userCode` (`XXXX-XXXX`), stores in a bounded process-local `Map` (max 50 pending, 5-minute TTL, cleared on shutdown) bound to `{ actorUserId, familyId, requestIp, target, nonSecretFields, expectedRevisions, state: 'pending', attempts: 0 }`.
   - Logs `secret-intake-create` audit event with `requestingAddress: request.ip`.
   - Returns `{ intakeToken, userCode, verificationUri: "<origin>/admin/secret-intake", expiresAt, intervalMs: 2000 }` with `Cache-Control: no-store`.
2. `GET /admin/secret-intake?code=XXXX-XXXX` (per-IP `AuthRateLimits` on code entry):
   - If the browser lacks an active admin session or recent browser auth, redirects cleanly through `/login` or `/reauth` with a validated same-origin `returnTo=/admin/secret-intake?code=XXXX-XXXX`.
   - Verifies `current.user_id === pending.actorUserId` (else `403 ADMIN_REQUIRED` + `denial` audit row).
   - Displays exact operation summary, requesting IP (`pending.requestIp`), timestamp, CSRF token, and ONLY the `x-secret` input fields (never pre-filling or echoing submitted secret values).
3. `POST /admin/secret-intake` (per-IP `AuthRateLimits`, CSRF, browser admin session `current.user_id === pending.actorUserId`, recent browser auth):
   - Performs synchronous state transition `pending -> submitting` before any `await` (preventing concurrent double-submit races on async `hashPassword`).
   - Re-checks expiry and `expectedRevision` / `expectedToolRevision`.
   - On validation failure: never echoes secret values back into the form, increments `attempts`, returns to `pending` while `attempts < 5` (else transitions to `failed`).
   - On `REVISION_CONFLICT`: transitions to `failed` (requiring a fresh intake).
   - On success: executes the exact encrypted store write + `audit.change(...)` (recording `requestingAddress: pending.requestIp`), clears secret buffers, and transitions state to `completed` (retaining only non-secret public metadata).
4. `POST /v1/admin/secret-intake/poll` and `POST /v1/admin/secret-intake/cancel` (pass `{ intakeToken }` in POST JSON body, NEVER in URL path; `Cache-Control: no-store`; requires `authorizeAdmin` matching both `actorUserId` AND `familyId` via `verifyAccessFamily`):
   - Poll is rate-limited to `intervalMs` and returns `{ status: 'pending' | 'completed' | 'failed' | 'cancelled' | 'expired', result?: <public metadata>, errorCode?: <ErrorCode> }`. Never returns secret values.

---

## 9 Threat Model

| ID | Threat | Attack Vector | Mitigation (Deterministic Mechanism) | Residual Risk & Detection |
| --- | --- | --- | --- | --- |
| **T1** | Secret leakage into LLM context, chat, or CLI output | Agent asks user to paste secret in chat, reads `--secret-file`, or echoes secret in error/stdout | CLI refuses secret flags in argv (exit 2) and strips `=.*` from rejected flags; T3 Code uses `request_secret(delivery:"file")`; other harnesses use `--browser-secret-intake` (zero bytes on agent host); `SecretScanner` wired on admin CLI stdout/stderr fails closed with `SECRET_IN_OUTPUT` | A compromised agent with shell access could still `cat` a local `--secret-file`; mitigated by `--browser-secret-intake` when the agent host is untrusted |
| **T2** | Secret leakage in shell history or `/proc/<pid>/cmdline` | Secret passed as `--client-secret=abc` or `--field clientSecret=...` | Deterministic exit-2 refusal before HTTP/logging for static denylist, secret-keyword pattern, and schema `x-secret` fields | User must avoid `echo secret > file` in shell history (use T3 card, TTY prompt, or browser intake) |
| **T3** | Symlink, FIFO hang, or permission abuse on `--secret-file` | Attacker passes a symlink, FIFO, or world-readable file | `openSync(path, O_RDONLY \| O_NOFOLLOW \| O_NONBLOCK)` + `fstatSync(fd)` verifies `isFile()`, `uid === process.getuid()`, `(mode & 0o077) === 0`, bounded size; reads directly from `fd` (zero TOCTOU) | Another `0600` file owned by the same OS user could still be read; server schema validation rejects non-matching content without echoing it |
| **T4** | Prompt-injected agent escalates privileges | Prompt injection runs `artium-axi admin` under non-admin, delegated token, or active admin session | Server `authorizeAdmin` rejects delegated tokens (`verifyUndelegated` -> `DELEGATED_SCOPE_DENIED`) and non-admins (`ADMIN_REQUIRED`), and requires 15-minute human-verified `x-artium-reauth-ticket` | **Honest residual risk (Decision 2):** During an active 15-minute cached `reauth.json` window, a prompt-injected agent in that admin's session can run admin commands (skipping `--dry-run` and supplying `--confirm`). Mitigated by `artium-axi-admin` skill running `admin reauth --clear` after each task, short 15m TTL, full SQLite audit trail, or choosing "no caching" in Decision 2 |
| **T5** | Unauthenticated target-name oracle or accidental destructive action | Unauthenticated/non-admin probes Tier-3 `x-artium-confirm-name`, or agent overwrites roles / deletes instance | Server runs `authorizeAdmin` BEFORE `confirmationNames` lookup (`401`/`403` + `denial` audit row); `404` on missing target; `x-artium-confirm-name` enforced for Bearer token callers on Tier-3 routes + `tokens/revoke-all`; `--add`/`--remove` avoids list overwrite; `expectedRevision` prevents stale writes | Confirmed destructive admin action is still executed; fully audited in SQLite |
| **T6** | Phishing, brute-force, or double-submit on `--browser-secret-intake` | Attacker guesses 8-char code, tricks another admin, or races `POST /admin/secret-intake` | Per-IP `AuthRateLimits` on create and code entry; `intakeToken` in POST body only (never URL); bound to `actorUserId` + `familyId`; displays `requestIp` + target; synchronous `pending -> submitting` lock; 5-minute TTL; single-use; CSRF + recent browser auth | Same-user compromise of both CLI and browser; mitigated by HTTPS + IP display + audit trail |
| **T7** | Theft of cached `reauth.json` or exported audit/invite files | Local reader accesses `reauth.json`, audit export, or invite claim URL | `reauth.json` stored `0600` in `0700` dir, useless without matching `accessToken` from same `family_id`, cleared on `logout`/`passwd`/`login`; audit export and `--claim-url-file` written `O_CREAT \| O_EXCL \| O_NOFOLLOW` `0600` | Malware running as the same OS user already has access to `session.json` |
| **T8** | Server-host key exposure | Remote admin attempts master-key rotation or SQLite restore over CLI | `backup`, `restore`, `rotate-key`, `recover-admin` stay strictly in `bin/artium-axi-server` (`src/server/maintenance.ts`) with zero HTTP routes | None |

---

## 10 Design Specification (Ready for `/plan`)

### Story Map

#### Configure Tools, Instances, and Credentials via CLI

**US-1. Configure a managed tool end to end without the UI.** As an Artium administrator working with an agent, I want the agent to inspect a tool's schema, create a named instance with securely supplied secrets, test the connection, enable the tool, and configure write/Raw API settings via the CLI, so that I never have to open the Admin UI.
Release: Core.
User-facing: yes.

- **AC-1.1.** Given an authenticated administrator with a valid reauth ticket, when `artium-axi admin tools schema falcon-axi` runs, then stdout emits TOON listing every non-secret field, `x-secret` field (including `certificatePem` for `az-axi`/`mg-axi`), and supported write operation from the server's `CredentialProfile`. Check: assert.
- **AC-1.2.** Given an administrator running `artium-axi admin instances create falcon-axi prod --field clientId=<id> --field region=us-1 --dry-run` (with or without `--secret-file clientSecret=<path>`), when executed, then stdout shows `status: dry-run` with `[provided]` or `[required]` for `clientSecret` (never the secret value) and zero rows are written to SQLite. Check: assert.
- **AC-1.3.** Given the same command with `--secret-file clientSecret=<0600-path>` and without `--dry-run`, when executed, then the instance is created encrypted in SQLite, an `admin-change` audit record is written under the administrator's `user_id`, and `artium-axi admin instances test falcon-axi prod` reports health status. Check: assert.
- **AC-1.4.** Given an administrator enabling an already-enabled tool with `artium-axi admin tools enable falcon-axi`, when executed, then the command exits `0` with `status: no-op` and does not increment `tools.revision`. Check: assert.
- **AC-1.5.** Given an inline secret flag such as `--client-secret=canary` or `--field clientSecret=canary`, when passed to any admin command, then the CLI exits `2` (`INVALID_INPUT`) before sending the secret over HTTP and never echoes `canary` in stdout or stderr. Check: assert.

#### Manage Roles, Permissions, Users, and Sessions via CLI

**US-2. Manage users, roles, and permissions safely via CLI.** As an Artium administrator, I want the agent to create roles, scope tool/instance/write/Raw API grants, create or update users, and assign roles idempotently with dry-run previews, so that access changes are fast, auditable, and safe.
Release: Core.
User-facing: yes.

- **AC-2.1.** Given a user `alice` with role `viewer`, when `artium-axi admin users roles alice --add soc-analyst` runs, then `alice` retains `viewer` and gains `soc-analyst`, and repeating the command exits `0` with `status: no-op`. Check: assert.
- **AC-2.2.** Given a Tier-3 destructive command (`artium-axi admin users archive alice` or `artium-axi admin roles delete soc-analyst`) without `--confirm <exact-name>`, when executed, then the CLI exits `2` and the server also rejects a direct authenticated Bearer token request lacking `x-artium-confirm-name` with `428 CONFIRMATION_REQUIRED` (while unauthenticated/non-admin callers still receive `401`/`403` before any name check). Check: assert.
- **AC-2.3.** Given a non-admin user or a delegated token (`artd_*`), when any `artium-axi admin ...` command runs, then the server rejects it with `ADMIN_REQUIRED` (403) or `DELEGATED_SCOPE_DENIED` (403), logs a `denial` audit row, and makes zero state changes. Check: assert.
- **AC-2.4.** Given a full user (admin or non-admin) with a Bearer token, when `artium-axi account sessions list`, `revoke`, and `revoke-all` run, then only that user's own sessions are listed/revoked without triggering `CSRF_INVALID`. Check: assert.

#### Configure SSO, Invitations, Tokens, Certificates, SSH, and Audit via CLI

**US-3. Complete parity for SSO, certificates, tokens, SSH, and audit.** As an Artium administrator, I want every remaining Admin UI capability (SSO providers, role rules, invitations, delegated token policy, TLS certificate inspection/trust, SSH hosts/bindings/grants/credentials/audit, and global audit query/export) available in `artium-axi admin`, so that 100% of Artium configuration works through the CLI.
Release: Core.
User-facing: yes.

- **AC-3.1.** Given an SSO provider and a break-glass local admin, when `artium-axi admin sso providers create`, `credential --secret-file`, `enable`, `rules create`, `rules matches`, and `invitations create --claim-url-file <0600-path>` run, then each succeeds with matching audit records and non-TTY `invitations create` without a claim-URL output flag fails pre-flight with exit `2`. Check: assert.
- **AC-3.2.** Given a tool instance with an untrusted certificate, when `artium-axi admin certs inspect <tool> <instance>` followed by `trust --inspection <id> --fingerprint <sha256> --mode ca|pin [--replace] [--fill-fields]` runs, then the certificate is trusted and audited identically to the UI. Check: assert.
- **AC-3.3.** Given an administrator, when `artium-axi admin ssh hosts save`, `credentials save --secret-file`, `bindings save`, and `audit list|export` run, then all SSH configuration and audit reads work end to end. Check: assert.
- **AC-3.4.** Given an administrator, when `artium-axi admin tokens settings`, `artium-axi admin audit list --tool falcon-axi`, and `artium-axi admin audit export --format jsonl --output <new-path>` run, then token settings read/update cleanly and audit export writes atomically with mode `0600`. Check: assert.

#### Secure Cross-Harness Secret Intake & Agent Skill

**US-4. Prompt for secrets securely in any harness and teach agents the workflow.** As a user in T3 Code, Claude Code, Codex, or a plain terminal, I want the agent to collect my secrets safely without them ever appearing in chat or shell history, using an installed admin skill.
Release: Core.
User-facing: yes.

- **AC-4.1.** Given a non-TTY harness invoking `--browser-secret-intake` (if Decision 1 approved), when the administrator opens `/admin/secret-intake?code=...` in their browser as the same user and submits the secret, then the server saves the encrypted credential directly, `POST /v1/admin/secret-intake/poll` returns `status: completed` with public metadata only, cross-user submission is rejected with `403`, and zero secret bytes exist on the client host. Check: assert.
- **AC-4.2.** Given an administrator running `artium-axi setup --host claude` (or `codex`/`opencode`/`pi`), when `/v1/me` reports `administrator: true`, then `artium-axi-admin/SKILL.md` is installed alongside granted tool skills; for non-admins or demoted admins, it is not installed (and reported as `retained` if previously installed). Check: assert.

### Non-Functional Requirements

| ID | Quality | Requirement | Target | How it is checked | Constrains |
| --- | --- | --- | --- | --- | --- |
| **NFR-1** | Security (Secret Hygiene) | Zero secret bytes in argv, stdout, stderr, audit table, or error messages | 0 occurrences across all negative and positive tests | Automated test scanning captured stdout, stderr, and SQLite `audit` rows for canary secret strings + `SecretScanner` fail-closed tests | `src/cli/secrets.ts`, `src/cli/admin/*`, `secret-intake` |
| **NFR-2** | Security (Authorization) | 100% of `/v1/admin/*` routes enforce `administrator=1`, undelegated session, and valid `x-artium-reauth-ticket` before any target lookup | 0 bypasses; 100% negative test coverage | Automated route-table auth test over all `/v1/admin/*` routes | All new server routes + `confirmation.ts` |
| **NFR-3** | Latency (CLI Fast Path) | `artium-axi --version` stays unaffected by admin CLI code | No regression vs `node -e "console.log(1)"` baseline | Existing fast-path test in `pnpm test:gate` | `src/cli/main.ts`, lazy dynamic import of `src/cli/admin/` |
| **NFR-4** | Ergonomics (AXI) | Unknown flags fail offline before network I/O with exit code 2 and inline valid flags | 100% of `admin` and `account` subcommands | Automated flag-validation unit suite | `src/cli/admin/*`, `src/cli/account.ts`, `src/cli/help.ts` |
| **NFR-5** | Modularity & Gate Speed | Keep files within sizeratchet and `pnpm test:gate` budget | `pnpm test:gate` passes in < 5 minutes | `pnpm test:gate` | All new files |

### How It Works

The user makes a plain-language request to their agent (for example, *"Add our Falcon prod tenant and give Alice read-only access"*). The agent loads `artium-axi-admin/SKILL.md`, checks `artium-axi whoami` and `artium-axi admin reauth --status`, discovers the tool's credential schema via `artium-axi admin tools schema falcon-axi`, previews changes with `--dry-run`, collects secrets via the harness's secure channel (`request_secret` file in T3 Code, `--browser-secret-intake` in Claude Code/Codex, or `--prompt-secrets` in a TTY), applies the mutations over HTTPS to `/v1/admin/*`, runs `artium-axi admin instances test falcon-axi prod`, clears the cached reauth ticket (`artium-axi admin reauth --clear`), and reports the verified result.

#### Parts

| Part | Responsibility | Public Interface | Depends On | Touches |
| --- | --- | --- | --- | --- |
| `src/cli/http.ts` (update) | Add `PATCH`, HTTP `201`, `PUT`/`PATCH` + custom headers on `Client.authenticated`; reuse `Client.artifact` for streaming exports | `Client.request`, `Client.authenticated`, `Client.artifact` | `node:https`, `src/cli/session.ts` | Client transport only |
| `src/cli/secrets.ts` (new) | Unified secret reader (`--secret-file`, `--secrets-json-file`, `--secret-stdin`, `--secret-fd`, `--prompt-secrets`), `O_RDONLY \| O_NOFOLLOW \| O_NONBLOCK` + `fstatSync` validation, JSON parsing for `type: 'object'` secrets, argv secret refusal, `SecretScanner` wiring | `readSecrets(spec, args)`, `rejectArgvSecrets(args)`, `createAdminOutputGuard(secrets)` | `node:fs`, `src/cli/password.ts`, `src/server/runner/scan.ts` | Client local file/stdin/TTY |
| `src/cli/reauth.ts` (new) | Manage 15-minute `reauth.json` (`0600`) bound to `serverUrl` + `loginGeneration`, SSO device poll + local password reauth, cleanup on `logout`/`passwd`/`login` | `adminReauthCommand`, `readCachedReauthTicket`, `clearReauthTicket` | `src/cli/http.ts`, `src/cli/secrets.ts`, `src/cli/session.ts` | `${configDir}/reauth.json` |
| `src/cli/admin/` (new, split by domain) | `index.ts`, `users.ts`, `roles.ts`, `tools.ts`, `instances.ts`, `certs.ts`, `sso.ts`, `tokens.ts`, `ssh.ts`, `audit.ts`, `plan.ts` | `adminCommand(args, output, managed)` (lazy-imported from `commands.ts`) | `src/cli/http.ts`, `src/cli/reauth.ts`, `src/cli/secrets.ts`, `@toon-format/toon` | Client CLI only |
| `src/cli/account.ts` (new) | Self-service `artium-axi account sessions list\|revoke\|revoke-all` | `accountCommand(args, output, managed)` | `src/cli/http.ts` | Client CLI only |
| `src/cli/help.ts` & `src/cli/commands.ts` (update) | Bypass flat `validateArguments` for `admin`/`account`, refuse in `--managed-session`, clear `reauth.json` on `logout`/`passwd`/`login` | `runCli`, `validateArguments` | `src/cli/admin/`, `src/cli/account.ts`, `src/cli/reauth.ts` | Client CLI entry |
| `src/server/admin/parity-api.ts` (new) | `GET /v1/admin/overview`, `GET /v1/admin/token-settings`, `GET /v1/admin/tools/:tool/schema`, `GET /v1/admin/sso/providers/schema`, `GET /v1/admin/sso/role-rules/:id/matches` | `registerAdminParityApi(shell, db, ...)` | `overview.ts`, `credential-form.ts`, `providers.ts` | Server read-only routes |
| `src/server/admin/secret-intake.ts` (new, Stage 4) | One-time browser secret intake (`/v1/admin/secret-intake{,/poll,/cancel}` + `/admin/secret-intake` HTML form) | `registerSecretIntake(shell, db, audit, authorize, ...)` | `tools.ts`, `providers.ts`, `ssh.ts`, `api.ts`, `attempts.ts` | Process-local `Map` + existing encrypted stores |
| `src/server/admin/confirmation.ts` (update) | Enforce `authorizeAdmin` then `x-artium-confirm-name` on Tier-3 routes + `tokens/revoke-all` for Bearer token callers | Existing `confirmationGatePreValidation` hook | `src/shared/confirmation-routes.ts`, `authorize-admin.ts` | Server preValidation hook |
| `src/server/auth/browser.ts` & `src/server/shell.ts` (update) | Accept undelegated Bearer token on `/v1/account/sessions*` and exempt Bearer token requests from `isBrowser()` CSRF check | Existing `accountSessionRoutes`, `isBrowser` | `src/server/auth/tokens.ts` | Server account session routes |
| `skill/artium-axi-admin/SKILL.md` + `src/cli/setup.ts` | Bundled admin skill + `/v1/me`-gated install and demotion `retained` reporting | `artium-axi setup --host <host>` | `/v1/me` (`administrator: true`) | Host skill directory |

#### When It Fails

| What Fails | What the User or Caller Sees | What Happens Next |
| --- | --- | --- |
| Caller is not an administrator | Exit 1; TOON `error.code: ADMIN_REQUIRED` | Server logs `denial` audit row; agent informs user an admin account is required |
| Caller uses a delegated token (`artd_*`) | Exit 1; TOON `error.code: DELEGATED_SCOPE_DENIED` | Server logs `denial` audit row; agent instructs user to sign in with a full admin session |
| Reauth ticket missing or expired (> 15 min) | Exit 1; TOON `error.code: REAUTH_REQUIRED` with `next:` command | Agent triggers `artium-axi admin reauth` and retries |
| Secret passed inline in argv (e.g. `--client-secret=abc`) | Exit 2; TOON `error.code: INVALID_INPUT` (`=.*` stripped; never echoes `abc`) | Zero network calls; agent switches to `--secret-file` / `--browser-secret-intake` |
| Secret file is symlink, FIFO, wrong owner, or mode `0644` | Exit 2; TOON `error.code: INVALID_INPUT` with exact permission rule | File is closed immediately without reading |
| Concurrent edit (`REVISION_CONFLICT`, HTTP 409) | Exit 1; TOON `error.code: REVISION_CONFLICT` | No blind retry; agent re-reads state, re-runs `--dry-run`, and re-applies |
| Tier-3 destructive command missing `--confirm <name>` | Exit 2 (CLI) or HTTP 428 `CONFIRMATION_REQUIRED` (authenticated Bearer) | Agent shows impact and obtains explicit user confirmation before passing `--confirm` |
| Browser secret intake validation error, conflict, expiry, or wrong user | Validation error keeps `pending` (max 5 attempts, never echoes secret); `REVISION_CONFLICT` marks `failed`; wrong user gets `403` + `denial` audit row; expiry returns `status: expired` | Zero partial writes; agent starts a fresh intake if needed |

---

## 11 Build Stages (Ready for `/plan`)

**Live environment:** Local `artium-axi` server with SQLite + fake upstream services (`pnpm test:gate` and `pnpm test:fake-services`), synthetic identities, and canary credentials only (never a live tenant).
**Verification command:** `pnpm test:gate` during each stage, then `pnpm test:full` once before each merge.
**When a check fails:** Stop, diagnose root cause, fix the defect and its test before advancing to the next stage.

| Stage | What Runs End to End | Acceptance Cases Made Live | Live Check | Offline Checks |
| --- | --- | --- | --- | --- |
| **Stage 1: Core Admin Foundation, Reauth, Users, Roles & Account Sessions** | `src/cli/http.ts` (PATCH/PUT/201/headers) + `src/cli/secrets.ts` (file/stdin/fd/TTY + argv refusal + `SecretScanner`) + `src/cli/reauth.ts` + `src/cli/help.ts`/`commands.ts` wiring + `GET /v1/admin/overview` + oracle-free Tier-3 Bearer `x-artium-confirm-name` gate + Bearer `/v1/account/sessions*` + `src/server/shell.ts:250` CSRF exemption + `artium-axi admin` (overview, reauth, users, roles) + `artium-axi account sessions` | AC-1.5, AC-2.1, AC-2.2, AC-2.3, AC-2.4 | Start local server with synthetic admin, run `admin reauth`, `admin`, `admin roles create/tools`, `admin users create --secret-file`, `admin users roles --add`, `account sessions list/revoke` (verify `--dry-run`, `no-op`, Tier-3 `--confirm`, and non-admin/delegated 403 denials) | `pnpm test:gate` (unit + API + CLI + security negative tests) |
| **Stage 2: Tools, Instances, Credentials & Certificates** | `GET /v1/admin/tools/:tool/schema` (including `certificatePem` & `rest-axi` JSON `auth`) + `artium-axi admin tools` (all 9 ops) + `artium-axi admin instances` (all 9 ops including `PATCH`/`--replace`, `awx-origin`, `gh-connect`, `--retest`) + `artium-axi admin certs` (all 5 ops including `--replace`/`--fill-fields`) | AC-1.1, AC-1.2, AC-1.3, AC-1.4, AC-3.2 | Against local fake-service server, discover `falcon-axi` schema, `--dry-run` before & after secret, create instance with `--secret-file`, test connection, enable tool, grant write op, inspect/trust self-signed fake cert | `pnpm test:gate` (schema exposure, credential retention, secret-redaction scans) |
| **Stage 3: SSO, Invitations, Tokens, SSH & Audit** | `GET /v1/admin/token-settings`, `GET /v1/admin/sso/providers/schema`, `GET /v1/admin/sso/role-rules/:id/matches` + `artium-axi admin sso` (providers, rules, invitations with non-TTY claim-URL guard) + `artium-axi admin tokens` + `artium-axi admin ssh` (hosts, bindings, grants, credentials, audit) + `artium-axi admin audit` (list, streaming `0600` export via `Client.artifact`) | AC-3.1, AC-3.3, AC-3.4 | Configure fake OIDC provider + credential + role rule + invitation, update token settings, configure SSH host/credential/binding/grant, query & stream-export audit log | `pnpm test:gate` (full parity coverage + streaming export + `0600` file tests) |
| **Stage 4: One-Time Browser Secret Intake** *(gated on Decision 1)* | `POST /v1/admin/secret-intake{,/poll,/cancel}` (body token, `familyId` binding, `AuthRateLimits`, sync `submitting` lock) + `GET/POST /admin/secret-intake` (with login/reauth `returnTo`) + `--browser-secret-intake` CLI flag | AC-4.1 | Start CLI with `--browser-secret-intake`, submit canary secret via local server browser endpoint as same admin, assert encrypted save, poll completion with public metadata only, and zero secret bytes on client | `pnpm test:gate` (cross-user hijack, rate limit, double-submit race, expiry, CSRF, revision conflict tests) |
| **Stage 5: Admin Agent Skill & Setup Integration** | Statically bundled `skill/artium-axi-admin/SKILL.md` + `/v1/me`-gated install and demotion `retained` check in `src/cli/setup.ts` + `docs/commands.md` & `README.md` updates | AC-4.2 | Run `artium-axi setup --host claude` as admin (verifies `artium-axi-admin` installed) and as non-admin/demoted user (verifies omitted/retained); run `pnpm check` | `pnpm check` (lint, errors-reference, test, packages, build, axi-check) |

### Left to the Builder

- Exact internal file split inside `src/cli/admin/` so each file stays cleanly under sizeratchet limits.
- Exact TOON column selection for secondary list views (must stay <= 5 default columns and include total counts).
- Formatting of `--dry-run` diff lines in TOON (must show `status: dry-run`, before/after per changed field, `[provided]`/`[unchanged]`/`[required]` for secrets, and exact apply command).

### Out of Scope

- **Server-host offline maintenance (`backup`, `restore`, `rotate-key`, `recover-admin`)**: Already implemented in `bin/artium-axi-server` (`src/server/maintenance.ts:13-49`); requires local filesystem/master-key custody and must never be exposed over HTTP.
- **Browser UI theme switcher (`/theme`)**: Browser CSS preference only (`src/server/admin/theme-mode.ts`).
- **Declarative GitOps manifest sync (`admin apply -f`)**: Can be layered later on top of Stage 1-3 primitives.
- **Windows/macOS native file-permission acceptance**: Repo acceptance is Linux/WSL (`README.md:115-116`); `--secret-file` permission checks follow Linux/WSL `0600` semantics (Windows ACL support deferred to future platform verification).
- **Modifying upstream tool CLIs**: Only `artium-axi` client and server are in scope.

---

## Appendix A: Engineering Panel & Builder-Check Review

Three independent read-only reviewers audited the draft against the live `artium-axi` codebase before finalization: a **Security Architect Panelist**, a **Principal CLI / AXI Systems Panelist**, and a **Fresh Builder-Check Engineer**.

### Reviewer Verdicts

| Reviewer | Verdict | Findings Raised | Disposition |
| --- | --- | --- | --- |
| **Security Architect Panelist** | `APPROVE WITH CHANGES` | 9 (4 High, 3 Medium, 2 Low) | All 9 addressed and folded into this report |
| **Principal CLI / AXI Systems Panelist** | `APPROVE WITH CHANGES` | 8 (1 Critical, 4 High, 2 Medium, 1 Low) | All 8 addressed and folded into this report |
| **Fresh Builder-Check Engineer** | 7 ambiguity/contradiction findings | 7 (5 Answered/Fixed, 2 tied to Section 4 Owner Decisions) | All 7 resolved or explicitly specified in Sections 4, 6, 8, 10 |

### Key Findings & Changes Incorporated

1. **CSRF hook blocking Bearer `/v1/account/sessions*` (Critical, CLI + Security Panelists)**: Spotted that `src/server/shell.ts:249-252` classifies all `/v1/account/*` routes except `/v1/account/tokens*` as browser routes, which would reject Bearer `POST /v1/account/sessions/...` with `CSRF_INVALID`. **Change**: Added `src/server/shell.ts:250` exemption for Bearer `/v1/account/sessions*` and `verifyUndelegated` (`{ user_id, family_id }`) extraction in `src/server/auth/browser.ts`.
2. **Tier-3 confirmation oracle & `tokens/revoke-all` tier mismatch (High, Security + CLI Panelists + Builder-Check)**: Spotted that running `confirmationNames[key]` before `authorizeAdmin` in `confirmationGatePreValidation` creates an unauthenticated target-name oracle, and that `POST /v1/admin/tokens/revoke-all` is currently Tier 2 in browser UI. **Change**: Specified invoking `authorizeAdmin` first (preserving `401`/`403` + `denial` audit rows), returning `404` for missing targets, and keeping `revoke-all` Tier 2 in browser UI while requiring `x-artium-confirm-name: revoke-all` for Bearer token callers
3. **Offline unknown-flag validation vs. zero hardcoded tool fields (Builder-Check #1)**: Resolved the contradiction between dynamic `--client-id` flags and NFR-4's offline unknown-flag rejection by standardizing on repeatable `--field <key>=<value>` (plus `--config-json` / `--config-json-file`) and stripping `=.*` from all rejected flag names in error output.
4. **Hardened One-Time Browser Secret Intake (High, Security Panelist + Builder-Check #4)**: Moved `intakeToken` out of URL paths into POST JSON bodies (`/poll`, `/cancel`); added per-IP `AuthRateLimits`; bound `create`/`poll`/`cancel` to both `actorUserId` and `familyId` (`verifyAccessFamily`); added synchronous `pending -> submitting` lock against async `hashPassword` races; defined `failed` status, validation retry cap (5, never echoing secrets), `returnTo` login/reauth redirect, explicit `target` discriminated union, and `requestingAddress` audit attribution.
5. **Hardened `--secret-file` TOCTOU/FIFO defense & `SecretScanner` wiring (High, Security Panelist)**: Switched to `openSync(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)` + `fstatSync(fd)` + bounded fd read; clarified leaf-only `O_NOFOLLOW` and caller-owned cleanup; wired `SecretScanner` directly into `src/cli/admin/` output/error boundary (since `--managed-session` refuses admin commands).
6. **`Client.authenticated` missing `PUT` & streaming CSV/JSONL exports (High, CLI + Security Panelists)**: Updated `src/cli/http.ts` plan to add both `'PUT'` and `'PATCH'` plus custom headers to `Client.authenticated`, and routed `admin audit export` and `admin ssh audit export` through `Client.artifact(..., 'GET')` with atomic `O_CREAT | O_EXCL | O_NOFOLLOW` `0600` writes.
7. **`validateArguments` bypass, `tools.ts` credential traps, and `setup.ts` skill bundling (High/Medium, CLI Panelist + Builder-Check)**: Added `admin`/`account` bypass in `src/cli/help.ts:151`, `--managed-session` refusal in `commands.ts:121`, `clearReauthTicket()` in `logout`/`passwd`/`login`, `PATCH` default + `--replace` for `PUT`, JSON parsing for `rest-axi` `auth`, virtual `certificatePem` in `/schema`, `--retest`/`--replace`/`--fill-fields` flags, pre-flight non-TTY guard for `sso invitations create|resend`, static bundling + `retained` demotion check for `artium-axi-admin/SKILL.md`, and removed unauthenticated `x-artium-client-surface` header.
8. **Parity count reconciliation & Decision 2 honesty (High/Medium, CLI + Security Panelists + Builder-Check)**: Reconciled Section 1 KPI and Section 5 domain counts to 82 total operations (13 existing, 69 missing, 64 with existing `/v1/` APIs), explicitly documented the 15-minute prompt-injection blast radius in Decision 2 and T4, and specified the per-command `--reauth-*` fallback if Decision 2 selects "no caching".
## Appendix B: Owner decisions

- Decision 1: include the one-time browser secret intake. Stage 4 is in scope and stays separable.
- Decision 2: cache the 15-minute reauth ticket in a 0600 `reauth.json`, cleared after each task. The cached ticket design in section 6 applies.
