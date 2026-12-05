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

While iterating on a branch, run only the targeted tests for the files you are changing:

```sh
pnpm install --frozen-lockfile
pnpm exec vitest run path/to/affected.test.ts
```

Before opening or updating a pull request, run the single local gate:

```sh
pnpm test:gate
```

Run `pnpm lint` when checking types or lint rules directly during iteration.
`pnpm test:full` includes lint and type checking.

`pnpm lint` (`scripts/lint.ts`) runs the four TypeScript projects one at a time followed by the script checks with at most 2 checks running concurrently and prints each check's duration; a failed check prints its diagnostics.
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

Every change ships from a feature branch through a single required local check (`pnpm test:gate`) per PR head; there is no hosted PR CI.
Release automation is separate from local acceptance.
Before submission, check the intended public outcomes across sibling callers and error paths.
For startup changes, cover installed executable paths, every supported host hook, account replacement, cancellation and session-lock release.
For write changes, cover uncertain outcomes, rename recovery, native help and confirmation rules.
For web UI changes, follow the [design system](docs/design-system.md#changing-the-ui).
Coordinate overlapping upstream pin or generated-inventory changes while an approved change awaits merge, and refresh the base before expensive validation where practical.
Never run `pnpm check` for normal PR validation when `pnpm test:gate` is already validating the PR head.

`scripts/test-gate.ts` compares the working tree, staged changes and untracked inputs with the unique merge base of `HEAD` and `origin/main`.
Use `pnpm test:gate --base <commit>` only with a known ancestor when the default base is unavailable.
`pnpm test:gate --plan` prints the gate plan, commands, reasons, base, head and SHA-256 of repository input bytes and the Node version without executing checks.
`pnpm test:gate` runs the fast merge suite, including checks for errors, upstream inventories, the headless schema, TLS policy, flaky test patterns and scoped package pins.
Changes or deletions of `docs/awx-parity-matrix.md` also run `scripts/awx-parity.mjs`.
The gate passes its selected baseline to the flaky test checker.
`pnpm test:selective` runs the same complete fast gate.
The gate runs one stage at a time and caps Vitest at two workers, preserving capacity for other work on the host.
Every invocation runs its checks with fresh results and proceeds without taking the host-wide lock.
The fast Vitest config uses local test certificates and skips the packaged client, admin asset and server bundle build fixtures.

### On-demand full suite

Run `pnpm test:full` for the fast Vitest suite plus lint and type checking, package installation, the CLI distribution checklist, three real browser journeys and container readiness.
The browser signs in with a local password, changes the token policy through confirmation and runs a synthetic tool through the connection check.
The container smoke boots the compiled server in the pinned Node image without external network access and checks readiness against a new SQLite database.
Install the browser driver used by `test/browser/harness.mjs` and cache the pinned Node base image from the Dockerfile before running the suite.
Stages and browser tests run serially, and each Vitest invocation is capped at two workers.

The full suite uses a per-user host lock and exits with status 1 if the lock wait reaches 300 seconds.
Set `ARTIUM_AXI_TEST_LOCK_TIMEOUT_SECONDS` to a non-negative number of seconds to change the wait.
The timeout diagnostic includes the holder PID and command when the holder is still visible.
Time spent waiting for a busy host is additional to the measured suite runtime.
`pnpm test:gate` remains lock-free.

Run `pnpm test` for the remaining extended unit and integration coverage, or pass a file to `pnpm exec vitest run <file>` for a specific contract.
The release image and native runtime probes still run through `pnpm test:containers`.
The focused runtime trades early detection of regressions in those extended paths for a shorter feedback loop.
The merge suite includes request authorization, SSO callback and session policies, token rotation, recent-auth confirmation and persisted credential redaction.
The private hygiene requirements still apply.

### Runtime measurements

One baseline and one candidate run of each command were measured on the same host with at most two Vitest workers and one browser test running at a time.

| Command | Baseline wall time and exit | Candidate wall time and exit | Coverage |
| --- | --- | --- | --- |
| `pnpm test:gate` | 47.00 s, exit 0 | 96.65 s, exit 0 | 3,567 passed and 1 skipped before. 3,959 passed and 1 skipped after. |
| `pnpm test:full` | 304.72 s, exit 124 at the measurement cutoff | 267.60 s, exit 0 | The baseline was still running default Vitest. The candidate passed 3,985 Vitest tests, 3 browser tests, 1 container test and 10 distribution checks. |

The baseline inventory was 14,514 default Vitest cases, 24 package tests, 210 browser cases, 10 distribution checks and 37 container commands including setup and image builds.
The baseline did not reach a final test count within the measurement window. [Baseline inventory in PR #686](https://github.com/knowttl/artium-axi/pull/686)

The held-lock regression exceeded its two-second failure deadline before the fix.
With the fix, a second run exits 1 after a 0.2-second lock wait and identifies the gate process or external `flock` holder.

### Removed coverage and accepted risk

- `test/browser/admin-shell.ts` keeps the sign-in, token-policy and tool-run journeys.
  Removing the wider browser matrix drops live coverage of layout, keyboard navigation, late hydration, audit and permission presentation, certificate recovery, credential draft clearing and credential redaction in rendered errors.
- `test/browser/confirmations.ts` is removed because the retained admin write covers the normal confirmation and API integration exercises authorization.
  Browser cancellation, focus restoration, pre-hydration and expired-confirmation recovery can regress independently.
- `test/browser/sso-protocol.ts` is removed because local sign-in and SSO HTTP integration cover the primary contracts without driving dozens of browser sign-ins.
  The real browser popup, cookie hop, provider interactions and device approval can regress despite passing HTTP checks.
- `test/browser/submit-pipeline.ts` and `test/browser/toasts.ts` are removed with the broader browser matrix.
  Client-side coercion of form data, draft error handling and assistive-technology announcements can regress outside the retained write.
- `test/browser/harness.mjs`, `test/browser/harness.d.mts` and `test/fake-service/browser-auth.mjs` drop helpers and routes used only by the removed browser journeys.
- `test/awx-package.test.ts` drops the native-help subprocess matrix over unused inputs.
  The packaged private-input and redaction cases remain, while help can regress for specific flag and attachment combinations.
- `test/integration/tool-skills.test.ts` drops the repeated CLI setup journey.
  The authenticated snapshot still follows changed grants, and CLI setup has its own tests.
  The combination of an existing CLI session with a newly granted role has less end-to-end coverage.
- `scripts/container-checks.mjs` drops the repeated installed-version probes for `gh`, `gh-axi`, `ado-axi`, `awx-axi`, `beyondtrust-axi`, `checkpoint-axi`, `hybrid-axi` and `tenable-axi`.
  The Dockerfile already checks those binaries during build.
  The probes no longer separately catch a missing binary or library after copying artifacts into the final image.

## Container acceptance

Run `pnpm test:containers` for image builds and the release runtime probes.
`pnpm test:full` includes the isolated readiness smoke.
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
