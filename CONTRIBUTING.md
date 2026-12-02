# Contributing

[Build from source](#build-from-source) · [Local validation and delivery](#local-validation-and-delivery) · [Container acceptance](#container-acceptance) · [Upstream pin freshness](#upstream-pin-freshness) · [Compatibility policy](#compatibility-policy) · [Private hygiene check](#private-hygiene-check) · [Historical verification records](#historical-verification-records)

Use Linux and the Node and pnpm versions declared in [package.json](package.json).
The [source toolchain](#build-from-source) lists the remaining build prerequisites and approved native dependencies.
Develop only against fakes, synthetic identities and canary credentials.
Never contact real tenants, appliances or services during validation.
Keep code, documentation, fixtures and generated output generic.

## Build from source

Use Node 24.11.0+, pnpm 10.22.0, OpenSSL, Python 3, curl and sha256sum on Linux.

```sh
git clone https://github.com/knowttl/artium-axi.git
cd artium-axi
pnpm install --frozen-lockfile
pnpm build
node dist/cli/artium-axi.mjs --help
```

Use `node dist/cli/artium-axi.mjs` in place of `artium-axi` for the same login and discovery steps.
The root install also installs frozen upstream dependencies; native build approval is limited to argon2, better-sqlite3 and esbuild.
`pnpm build:npm` stages the public client in `dist/npm`; `npm pack --dry-run ./dist/npm` inspects its contents.

## Local validation and delivery

Run from the repository root:

```sh
pnpm install --frozen-lockfile
pnpm lint
pnpm test:gate
```

`pnpm lint` (`scripts/lint.ts`) runs the four TypeScript projects and the script checks concurrently and prints each check's duration; a failed check prints its diagnostics.
`pnpm lint` runs `scripts/flaky-test-patterns.ts` on `*.test.ts` files under `src/` and `test/` and on `.ts` and `.mjs` files directly under `test/browser/`.
With a baseline, findings on added or changed lines fail lint.
The check covers the whole file for non-ignored untracked tests and for files renamed into scope.
Standalone lint defaults to the unique merge base of `HEAD` and `origin/main`.
When no baseline is available, the checker scans all tracked and non-ignored untracked test files in scope and reports findings without failing lint.

The checker flags `waitForTimeout`, waits resolved by a real `setTimeout` (including imports from `node:timers/promises`), and call-count assertions such as checks on the length of `mock.calls`.
It detects direct awaits and timer promises returned by tests, hooks and supported `page.eval` callbacks, including in statically resolved browser script fragments.
Use an observable readiness signal and assert the outcome.
Use failure deadlines to bound event-driven waits, or use fake timers that remain active for the timer being awaited.
For a single-line output contract, use `toHaveBeenCalledExactlyOnceWith` on a spy of `process.stdout.write` or `process.stderr.write` with a newline-terminated string literal or a template using single-argument `JSON.stringify` interpolations.

`pnpm check` verifies generated references, types, inventory and schema freshness, the test suite, compilation and the AXI/distribution checklist (`pnpm test:axi`, or `node scripts/axi-check.ts`).
It does not run container acceptance or the private hygiene check.
Before publication, follow the [private hygiene requirements](#private-hygiene-check).

Every change ships from a feature branch through the local no-mistakes pipeline configured in [.no-mistakes.yaml](.no-mistakes.yaml).
Before submission, check the intended public outcomes across sibling callers and error paths using the review checklist in the gate configuration.
For startup changes, cover installed executable paths, every supported host hook, account replacement, cancellation and session-lock release.
For write changes, cover uncertain outcomes, rename recovery, native help and confirmation rules.
For web UI changes, follow the [design system](docs/design-system.md#changing-the-ui).
Follow the repair scope in the [gate configuration](.no-mistakes.yaml), then review the complete base-to-candidate diff, including earlier repairs and final documentation.
Batch documentation against the repaired behavior before final candidate review; focused checks do not replace the full final-diff review or required validation.
Keep valid findings, acceptance standards and the configured repair budget intact.
Coordinate overlapping upstream pin or generated-inventory changes while an approved change awaits merge, and refresh the base before expensive validation where practical.
Before committing pipeline-bound work, run `pnpm lint` and `pnpm test:gate`; never run `pnpm check` for it, because the pipeline gate already validates the change.
Commit the changes before starting:

```sh
no-mistakes doctor
no-mistakes axi run --intent "Describe the requested outcome and acceptance criteria" --wait 8m
```

Keep the run in the foreground.
If the wait returns before completion, reattach with bare `no-mistakes axi run`.
Read each gate and follow its instructions until the pipeline reports checks passed.
Product and scope decisions require owner approval.
The repository declares `no_ci: true`: there is no hosted test CI, and local no-mistakes validation is the change gate.
Release automation is separate from local acceptance.

The local Test step runs `pnpm test:gate` (G1 affected-test selection) through `commands.test` in the [gate configuration](.no-mistakes.yaml).
If the configured command fails, use the failure digest described in the Test instructions in that configuration.
The selector compares the working tree, staged changes and untracked inputs with the unique merge base of `HEAD` and `origin/main`.
Use `pnpm test:gate --base <commit>` only with a known ancestor when the default base is unavailable.
`pnpm test:gate --plan` prints the selected tests, commands, reasons, base, head and SHA-256 of repository input bytes and the Node version without executing checks.
Keep that output with the validation evidence.
Import dependents select module tests; server changes also select matching adapter owners, a short set of journeys and a security core (audit, audited runs, Azure DevOps authentication, published credentials, key rotation and trusted CAs).
Executable entry points reached by the import graph select their consumer tests; SQL migrations select store dependents, and the shared API selects CLI and server journeys.
Explicit owners retain CLI bundles and installed package journeys where applicable.
Embedded skills run CLI and package checks rather than taking the documentation shortcut.
Admin interface files (`src/views/`, `src/client/` and `src/server/admin/design/*.css`) select their import dependents, the admin interface tests and the server journeys.
Changes under `test/browser/` and `test/fake-service/browser-auth.mjs` run `pnpm test:browser` instead of the full suite.
Changes to `scripts/axi-check.ts` run `pnpm test:axi` and `test/lint.test.ts`.
Documentation under `docs/` of any extension (other than generated references), `CONTRIBUTING.md`, `AGENTS.md`, `.no-mistakes.yaml` and `.gitignore` need no runtime check.
Explicit data rules in `scripts/test-gate.ts` map `Dockerfile`, `.dockerignore`, Compose files (`compose*.ya?ml` and `docker-compose*.ya?ml`), `scripts/build*.mjs`, inventory scripts, `tools/inventories/`, `tools/skills/`, `tools/integrity.json`, fake-service probes, walking-skeleton probes, `src/shared/` and deleted `src/` or `*.test.ts` files (with base-graph consumer resolution) to their owning tests while keeping the server journey and security core intact.
Changes to `package.json`, `pnpm-lock.yaml`, `tools/package.json`, `tools/pnpm-lock.yaml`, `tsconfig*.json`, `vitest.config.ts`, `src/server/app.ts`, `src/server/config.ts`, `src/server/adapters/types.ts`, `test/fixtures/`, `test/fake-service/fixture.ts`, `scripts/test-gate.ts`, `scripts/lint.ts`, unknown paths, non-source deletions, missing or ambiguous bases, unchanged inputs and empty runtime test selections require the full suite.
When the changed paths against the merge base touch container inputs (`Dockerfile`, `.dockerignore`, compose files, `scripts/build*.mjs`, container smoke and harness scripts, `bin/`, `libexec/`, `tools/`, `package.json`, `pnpm-lock.yaml`, `tsconfig.json`, `test/fake-service/` excluding `browser-auth.mjs`, `test/runner/`, `test/walking-skeleton/` or `test/fake-tool/`), `pnpm test:gate` adds `pnpm test:containers` as a gate stage after lint and Vitest; otherwise it skips the container stage with a printed reason.
When the gate runs lint, it passes its selected baseline to the flaky-test checker, including for `--full`.
Lint and the Vitest suite run at the same time, and the first failing check stops the others and sets the exit status.
A passing run is recorded under `$XDG_STATE_HOME/artium-axi/test-gate` (`~/.local/state/artium-axi/test-gate` by default, or `$ARTIUM_AXI_GATE_RECORDS`) for 30 days.
The record key covers the input identity, base, selected checks, installed dependency lockfiles, pnpm version, platform and the `CI`, `TZ`, `LANG`, `LC_ALL`, `NODE_*` and `ARTIUM_*` environment flags.
An identical key reuses the pass without running checks; `pnpm test:gate --fresh` ignores the record, and a failing run never writes one.
Every selection checks `docs/errors.md` freshness with `scripts/errors-reference.ts`.
Changes or deletions of `docs/awx-parity-matrix.md` also select `scripts/awx-parity.mjs`; these generated-reference edits and other documentation-only edits select no runtime tests.
README and license changes also run the package journeys that copy those files.
Freshness checks and types run for runtime changes.
Run `pnpm test:gate --full` before every release and at least weekly during active local development to catch missing ownership relationships.
`pnpm test` and `pnpm check` always retain the full suite, including release automation.
Each Vitest invocation prepares the standalone CLI and npm tarball once in a unique temporary directory and removes them after the run.
Each invocation also prepares one set of `localhost` test certificates, shared by the fake services and the integration setup, and a shared Node compile cache for spawned CLIs.
The integration project hashes passwords with cheap Argon2 parameters; `src/server/auth/local.test.ts` keeps asserting the production parameters.
The GitHub certificate transport tests download and verify the pinned GitHub CLI on Linux amd64; native GitHub CLI checks are skipped on other platforms and architectures.
CLI and package journeys use private writable copies, install prefixes, npm caches and session directories rather than rebuilding shared `dist/` inputs.
Preparation always rebuilds from current source and package content; it does not reuse artifacts from previous invocations.
Selection does not waive the separate container acceptance or private hygiene requirements.

The [gate configuration](.no-mistakes.yaml) owns the validation-handoff evidence fields, reuse rules, repair requirements and documentation-stage policy.
The Test report includes the absolute path to the handoff outside the checkout and its raw logs and selection records, so a later run can receive them through `--verification-plan <file>`.
The verification plan is a UTF-8 file that identifies the saved handoff and the required offline checks, not a command string or a replacement for the baseline.
Keep process evidence uncommitted.

## Container acceptance

`pnpm test:gate` automatically triggers `pnpm test:containers` as a gate stage when changed paths against the merge base touch container inputs (defined as data in `scripts/test-gate.ts`) and skips it with a printed reason for `src/server/`, `src/cli/`, docs, workflow or skill-only changes.
The [gate configuration](.no-mistakes.yaml) and `scripts/test-gate.ts` own the triggering paths and exemptions.
After release-please creates a release, the release workflow's `containers` job runs acceptance against the release tag and must pass before npm and image publication.

The repository ships a [nightly cron definition](scripts/container-acceptance.cron) for an owner to install on a permitted Docker host.
Until an owner installs it, `main` has no scheduled container acceptance.
Use a dedicated clean checkout on `main` with an authenticated remote and the project toolchain installed.
Copy the definition into the owner's crontab with `crontab -e`, replacing `REPLACE_WITH_CHECKOUT_PATH` with the absolute checkout path and `REPLACE_WITH_TOOLCHAIN_PATH` with a colon-separated PATH containing Node, pnpm, git and Docker.
The job runs at 03:00 host time and writes its output to `artium-containers-nightly.log` in the cron user's home directory.
A weekly schedule is acceptable when nightly cost is too high.
Fix or revert a scheduled job failure on `main` before the next release.
Run acceptance on demand when a change warrants early feedback.

Docker must support a private privileged BuildKit worker and its task-owned tmpfs cache.
Container checks cap their CPU and memory requests at the limits reported by the Docker daemon; a lower limit does not waive the artifact probe's memory requirements.
If the host forbids privileged containers, record acceptance as unverified and arrange a permitted host before delivery when the check is required.
Build before probing compiled output:

```sh
pnpm build
docker pull moby/buildkit:buildx-stable-1
pnpm test:containers
```

The container command builds before its fake-only acceptance phases and removes its uniquely owned `artium-test-*` resources and BuildKit cache before returning.
Its production-image artifact probe also requires cgroup v2 memory and swap controls and the dedicated tmpfs and memory contract in the [runbook](docs/runbook.md#scope-and-prerequisites).
The probe exercises four concurrent maximum-size inert artifacts through the pinned native CLI, checking unchanged bytes, child RSS, container memory, zero swap and cleanup.
This local evidence does not establish live deployment acceptance or enable hosted downloads.
Use only isolated internal or no-network Docker networks and synthetic fixtures.
Pinned dependency and image downloads are permitted; application probes must never reach real services.
Never prune globally, change shared Docker settings or touch resources belonging to another run.

Record the command, exit status, timings, environment, tested head SHA, input digest and compiled-output digest emitted by container-inputs/container-evidence, plus image identities and cleanup results.
Reuse evidence only when relevant input and compiled-output digests match the candidate, and explain the relationship between the tested and candidate heads.
Changed relevant inputs require fresh checks.
A failed or refused required check remains unverified until resolved.
See the [release runbook](docs/runbook.md#npm-client-releases) for release evidence requirements.

## Upstream pin freshness

The scheduled [pin-freshness workflow](.github/workflows/pin-freshness.yml) runs `node scripts/pin-freshness.mjs` (also available locally as `pnpm pin:freshness`) every Monday and on demand.
It compares each pin in `tools/package.json` with the latest version `npm view` reports and fails while any pin is behind or the registry cannot be read.
It never changes a pin.
Review the newer release, re-pin `tools/package.json`, `tools/pnpm-lock.yaml` and `tools/integrity.json` together, then regenerate the inventories.
For Home Assistant, pin the scoped `@knowttl/ha-axi` package.
`pnpm lint` checks the tools manifest and lockfile for pins to the unrelated unscoped `ha-axi` package, including npm aliases.

Re-pinning also runs the offered-versus-admitted review in `test/offered-commands.test.ts`.
For awx-axi, the local freshness gate compares commands and flags discovered from the pinned package, plus selection globals, against recorded support decisions in `tools/inventories/awx-axi-parity.json` before inventory freshness checks.
Published help and domain metadata identify named capabilities, while a SHA-256 guard requires re-review when pinned executable files change.
Missing decisions fail with the command or flag name and the decision file, including a previously known flag newly offered on another command.
Review support in `scripts/awx-inventory.mjs` and `scripts/awx-parity.mjs`, record each new decision in `tools/inventories/awx-axi-parity.json`, and update the executable digest and reviewed surface in `scripts/awx-parity.mjs` when required.
Then regenerate with `node scripts/upstream-inventory.mjs --write` and review the resulting decisions.
For focused regeneration, run `node scripts/ado-inventory.ts --write`, `node scripts/ldap-inventory.ts --write` or `node scripts/hybrid-inventory.ts --write`.
Regeneration rejects a recorded classification that differs from the generator; reconcile both before writing the updated matrix.
The check and its synthetic command/flag regressions run offline against the installed pin; they do not fetch a newer upstream version.
For top-level, auth, setup and global capabilities, the pinned upstream exposes help rather than a complete executable registry, so the check cannot detect capabilities omitted from that help.
For gh-axi, ado-axi, ldap-axi, proxmox-axi, gitea-axi, shodan-axi and mg-axi it reads the commands the installed upstream package offers.
Every offered command must be admitted by the tool inventory, blocked by its `blockedCommands`, or recorded as reviewed but unadmitted in `tools/offered-review.json`.
A new gh-axi top-level group missing from the inventory group list and from `blockedCommands` fails with its own message.
Admit or block each new command in the inventory generator, or run `pnpm offered:generate` to record an unadmitted decision and review the resulting `tools/offered-review.json` diff.

## Compatibility policy

Deprecated aliases remain supported for one minor release after deprecation, then are removed.
Document the replacement and deprecation in user-facing migration guidance so callers can migrate during that window.
This policy does not introduce new aliases or remove existing ones in this change.

## Private hygiene check

Before publishing a candidate, commit and build it, then set `ARTIUM_AXI_HYGIENE_DENY_LIST_FILE` to an absolute path to the private deny list **outside the checkout** and run:

```sh
pnpm hygiene:check
```

The command runs `node scripts/hygiene-check.ts`; Node 24 executes both checkers directly.
`pnpm lint` strict-checks hygiene through `tsconfig.scripts.json` and AXI through `tsconfig.axi-check.json`.
The AXI config permits its compiled product dependencies' source types to use non-erasable syntax; Node's syntax check separately enforces erasable syntax in the script itself.

The UTF-8 list contains one literal term per line, matched after trimming whitespace using context-independent Unicode simple case folding; blanks and case-equivalent duplicates are ignored.
Unset, unreadable, empty or in-tree lists fail.
Never copy real terms or the list into this repository.
Record only its revision or SHA-256, candidate commit and pass/fail result.

The check scans tracked, untracked and ignored files, generated output and every commit message reachable from `HEAD`, excluding only `.git` metadata and installed `node_modules` directories.
Supply intended release assets outside the checkout as additional `pnpm hygiene:check` arguments, keeping the list outside those directories too.
Symlinks, unreadable files and BOM-marked UTF-16/UTF-32 assets fail rather than reducing coverage; convert unsupported encodings to UTF-8.
Diagnostics report location (with one-based columns in the original text's UTF-16 code units) and normalized entry number without secret excerpts, and redact labels whose paths match a term using the same folding rule.
The scan cannot guarantee absence of unknown sensitive values and does not approve publication.


## Historical verification records

Historical verification records and the evidence ledger are preserved on [archive/internal-docs](https://github.com/knowttl/artium-axi/tree/archive/internal-docs/docs).
They describe evidence for historical candidates and do not establish acceptance for a new host or release.
Current installation and operation guidance lives in the [README](README.md) and [runbook](docs/runbook.md).
