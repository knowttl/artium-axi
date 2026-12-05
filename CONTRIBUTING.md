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
Tests that need those fixtures or forked workers belong in the full suite.

### On-demand full suite

Run `pnpm test:full` before a release and to verify changes that need type checking, slow integration, browser, packaging or container coverage.
It runs full lint and type checking, all default Vitest tests, the package tests, browser tests, distribution checks and container acceptance.
It uses the existing host lock, runs one stage and one browser file at a time, and caps the two Vitest suites at two workers each.
Install the browser driver used by `test/browser/harness.mjs` and make Docker available before running the full suite.
Deferring these checks allows changes to merge with type errors, integration or browser regressions, and packaging or image failures that the full suite would detect.
Run the full suite when those checks are relevant to the change.

`pnpm test` still runs the default Vitest suite.
`test/npm-package.test.ts` and `test/client-package.test.ts` run through `pnpm test:packages`, also included in `pnpm test:full` and `pnpm check`.
The default Vitest suite prepares the standalone CLI and package tarball once in a unique temporary directory and removes them after the run.
Each Vitest invocation of the default suite or merge gate also prepares one set of `localhost` test certificates and a shared Node compile cache for spawned CLIs.
The integration project hashes passwords with cheap Argon2 parameters; `src/server/auth/local.test.ts` keeps asserting the production parameters.
The GitHub certificate transport tests download and verify the pinned GitHub CLI on Linux amd64; native GitHub CLI checks are skipped on other platforms and architectures.
CLI and package journeys use private writable copies, install prefixes, npm caches and session directories rather than rebuilding shared `dist/` inputs.
Preparation always rebuilds from current source and package content; it does not reuse artifacts from previous invocations.
The local gate does not waive the separate container acceptance or private hygiene requirements.
Keep process evidence uncommitted.

#### Files deferred from the merge gate

Package installation and distribution tests live in `test/client-package.test.ts` and `test/npm-package.test.ts`.
The standalone distribution harness is `scripts/axi-check.ts`.
The image-build and runtime-probe stage is `scripts/container-checks.mjs` and includes the fake-service, runner, and walking-skeleton probes.
Run every file listed here with `pnpm test:full`.
The integration, browser and container groups defer checks of runtime authorization, credentials and side effects to that command.
The plugin security contract compiles type proofs and boots the app with generated admin assets.
The delegation tests check grants against each adapter's command inventory.
The local password tests use production-cost Argon2 settings.

<details>
<summary>Default Vitest unit files deferred for measured runtime, package or bundle setup, subprocess lifecycle, or build and static-analysis work</summary>

- `src/cli/network-help.test.ts`
- `src/cli/shodan-export.test.ts`
- `src/cli/shodan-radar.test.ts`
- `src/server/adapters/ado.test.ts`
- `src/server/adapters/awx.test.ts`
- `src/server/adapters/az.test.ts`
- `src/server/adapters/beyondtrust.test.ts`
- `src/server/adapters/checkpoint.test.ts`
- `src/server/adapters/classify.test.ts`
- `src/server/adapters/credential-profile.test.ts`
- `src/server/adapters/falcon.test.ts`
- `src/server/adapters/gh-writes.test.ts`
- `src/server/adapters/gh.test.ts`
- `src/server/adapters/gitea.test.ts`
- `src/server/adapters/hosted-status.test.ts`
- `src/server/adapters/hybrid.test.ts`
- `src/server/adapters/kubernetes.test.ts`
- `src/server/adapters/ldap.test.ts`
- `src/server/adapters/mg.test.ts`
- `src/server/adapters/network-reads.test.ts`
- `src/server/adapters/shodan.test.ts`
- `src/server/adapters/tenable.test.ts`
- `src/server/adapters/vectra.test.ts`
- `src/server/artifacts.test.ts`
- `src/server/auth/delegations.test.ts`
- `src/server/auth/local.test.ts`
- `src/server/health/preflight.test.ts`
- `src/server/policy/policy.test.ts`
- `src/server/policy/shodan-stream.test.ts`
- `src/server/runner/lifecycle.test.ts`
- `src/server/runner/mixed-trust.test.ts`
- `src/server/runner/pinned-http.test.ts`
- `src/server/runner/proxmox.test.ts`
- `src/server/runner/runner.test.ts`
- `src/server/runner/scan.test.ts`
- `src/server/shodan-preview.test.ts`
- `src/server/shodan-sessions.test.ts`
- `src/server/shodan-worker.test.ts`
- `src/server/store/backup.test.ts`
- `src/server/store/db.test.ts`
- `src/server/store/rotate-key.test.ts`
- `src/server/transfer.test.ts`
- `test/admin-client-assets.test.ts`
- `test/awx-package.test.ts`
- `test/awx-parity.test.ts`
- `test/certificate-inspection-view.test.ts`
- `test/cli-device.test.ts`
- `test/cli-refresh.test.ts`
- `test/cli-setup.test.ts`
- `test/cli.test.ts`
- `test/credential-form.test.ts`
- `test/design-system.test.ts`
- `test/fake-service-cleanup.test.ts`
- `test/fake-service.test.ts`
- `test/falcon-rtr-custody.test.ts`
- `test/flaky-test-patterns.test.ts`
- `test/frame.test.ts`
- `test/host-limits.test.ts`
- `test/hygiene.test.ts`
- `test/in-process-cli.test.ts`
- `test/instance-view.test.ts`
- `test/invitations-view.test.ts`
- `test/lint.test.ts`
- `test/people-view.test.ts`
- `test/person-view.test.ts`
- `test/plugin-security-contract.test.ts`
- `test/provider-view.test.ts`
- `test/rest-axi.integration.test.ts`
- `test/role-view.test.ts`
- `test/roles-view.test.ts`
- `test/scoped-pins.test.ts`
- `test/sign-in-view.test.ts`
- `test/test-gate.test.ts`
- `test/tokens-view.test.ts`
- `test/tool-view.test.ts`
- `test/tools-view.test.ts`

</details>

<details>
<summary>Integration files deferred for the cost of local service, server or CLI journeys</summary>

- `test/integration/account-guide.test.ts`
- `test/integration/admin-audit.test.ts`
- `test/integration/admin-confirmation.test.ts`
- `test/integration/admin-providers.test.ts`
- `test/integration/admin-tokens.test.ts`
- `test/integration/admin-tools.test.ts`
- `test/integration/admin-users.test.ts`
- `test/integration/ado-artifact.test.ts`
- `test/integration/ado-write-gate.test.ts`
- `test/integration/ado.test.ts`
- `test/integration/api.test.ts`
- `test/integration/audit.test.ts`
- `test/integration/audited-run.test.ts`
- `test/integration/awx-access.test.ts`
- `test/integration/awx-configuration.test.ts`
- `test/integration/awx-copy-delete.test.ts`
- `test/integration/awx-credentials.test.ts`
- `test/integration/awx-flags.test.ts`
- `test/integration/awx-inventory.test.ts`
- `test/integration/awx-orchestration.test.ts`
- `test/integration/awx-private-input.test.ts`
- `test/integration/awx-resources.test.ts`
- `test/integration/awx-scm-logs.test.ts`
- `test/integration/awx-tokens.test.ts`
- `test/integration/azure-api-writes.test.ts`
- `test/integration/azure-write-recovery.test.ts`
- `test/integration/beyondtrust.test.ts`
- `test/integration/bootstrap.test.ts`
- `test/integration/browser-auth.test.ts`
- `test/integration/browser-sso.test.ts`
- `test/integration/certificate-replacement.test.ts`
- `test/integration/certificate-trust.test.ts`
- `test/integration/checkpoint.test.ts`
- `test/integration/cli-auth.test.ts`
- `test/integration/credential-instances.test.ts`
- `test/integration/delegated-instances.test.ts`
- `test/integration/delegated-proxmox-streams.test.ts`
- `test/integration/delegated-routes.test.ts`
- `test/integration/delegated-tokens.test.ts`
- `test/integration/file-input.test.ts`
- `test/integration/generic-sso.test.ts`
- `test/integration/ha.test.ts`
- `test/integration/health.test.ts`
- `test/integration/hybrid.test.ts`
- `test/integration/instance-discovery.test.ts`
- `test/integration/kubernetes-workspaces.test.ts`
- `test/integration/ldap.test.ts`
- `test/integration/mg-mail-transfers.test.ts`
- `test/integration/mg-mail-writes.test.ts`
- `test/integration/mg-mail.test.ts`
- `test/integration/mg-raw-writes.test.ts`
- `test/integration/network-reads.test.ts`
- `test/integration/proxmox-instances.test.ts`
- `test/integration/published-credentials.test.ts`
- `test/integration/shodan-exports.test.ts`
- `test/integration/shodan-reads.test.ts`
- `test/integration/shodan-stream-preview.test.ts`
- `test/integration/shodan-writes.test.ts`
- `test/integration/ssh-admin.test.ts`
- `test/integration/ssh-credentials-page.test.ts`
- `test/integration/ssh-execution.test.ts`
- `test/integration/ssh-pages.test.ts`
- `test/integration/ssh-sudo.test.ts`
- `test/integration/technitium-reads.test.ts`
- `test/integration/tenable.test.ts`
- `test/integration/tool-skills.test.ts`
- `test/integration/transfers.test.ts`
- `test/integration/trusted-ca.test.ts`
- `test/integration/vectra.test.ts`

</details>

<details>
<summary>Browser files deferred because they build the app and run a real browser</summary>

- `test/browser/admin-shell.ts`
- `test/browser/confirmations.ts`
- `test/browser/harness.mjs`
- `test/browser/sso-protocol.ts`
- `test/browser/submit-pipeline.ts`
- `test/browser/toasts.ts`

</details>

<details>
<summary>Container probe files deferred because they build images and start isolated runtime services</summary>

- `test/fake-service/azure-probe.mjs` exercises Azure operations inside the fake-service image.
- `test/fake-service/backup-probe.mjs`
- `test/fake-service/falcon-probe.mjs`
- `test/fake-service/falcon-writes-probe.ts`
- `test/fake-service/gitea-probe.ts`
- `test/fake-service/kubernetes-probe.ts`
- `test/fake-service/kubernetes-sessions-probe.ts`
- `test/fake-service/kubernetes-writes-probe.ts`
- `test/fake-service/probe.mjs`
- `test/fake-service/proxmox-custody-probe.ts`
- `test/fake-service/proxmox-probe.ts`
- `test/fake-service/proxmox-stream-probe.ts`
- `test/fake-service/ssh-probe.ts`
- `test/fake-service/technitium-writes-probe.ts`
- `test/fake-service/unifi-probe.ts`
- `test/fake-tool/mg-adapter.mjs` verifies the adapter in an isolated container.
- `test/fake-tool/mg-headless.mjs` verifies the headless runtime in an isolated container.
- `test/runner/artifact-probe.mjs`
- `test/runner/probe.mjs`
- `test/walking-skeleton/probe.mjs`

</details>

## Container acceptance

Run `pnpm test:containers` for standalone container acceptance or `pnpm test:full` for container acceptance alongside the other suites.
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
