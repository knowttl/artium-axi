# Contributing

[Build from source](#build-from-source) · [Local validation and delivery](#local-validation-and-delivery) · [Container acceptance](#container-acceptance) · [Upstream pin freshness](#upstream-pin-freshness) · [Compatibility policy](#compatibility-policy) · [Private hygiene check](#private-hygiene-check) · [Historical verification records](#historical-verification-records)

Use Linux and the Node and pnpm versions declared in [package.json](package.json).
The [source toolchain](#build-from-source) lists the remaining build prerequisites and approved native dependencies.
Develop only against fakes, synthetic identities and canary credentials.
Never contact real tenants, appliances or services during validation.
Keep code, documentation, fixtures and generated output generic.

## Build from source

Use Node 24.11.0+, pnpm 10.22.0, OpenSSL, Python 3.12+, curl and sha256sum on Linux.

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
pnpm test path/to/affected.test.ts
```

For a quick check of the whole branch during work, such as before opening or updating a pull request, run:

```sh
pnpm test:gate
```

Before its merge, every pull request must pass the full test once:

```sh
pnpm install --frozen-lockfile --config.confirm-modules-purge=false && pnpm test:full
```

Run `pnpm lint` when checking types or lint rules directly during iteration.
`pnpm test:full` includes lint and type checking.

`pnpm lint` (`scripts/lint.ts`) runs the four TypeScript projects and the configured script checks concurrently and prints each check's duration.
A failed check prints its diagnostics.

`pnpm check` verifies generated references, types, inventory and schema freshness, the test suite, compilation and the AXI/distribution checklist (`pnpm test:axi`, or `node scripts/axi-check.ts`).
It does not run container acceptance or the private hygiene check.
Before publication, follow the [private hygiene requirements](#private-hygiene-check).

Every change ships from a feature branch, and `pnpm test:full` is the required check before its merge.
`pnpm test:gate` is the quick check during work and does not replace it.
Both run locally, and there is no hosted PR CI.
Release automation is separate from local acceptance.
Before submission, check the intended public outcomes across sibling callers and error paths.
For startup changes, cover installed executable paths, every supported host hook, account replacement, cancellation and session-lock release.
For write changes, cover uncertain outcomes, rename recovery, native help and confirmation rules.
For web UI changes, follow the [design system](docs/design-system.md#changing-the-ui).
Coordinate overlapping upstream pin or generated-inventory changes while an approved change awaits merge, and refresh the base before expensive validation where practical.
Never run `pnpm check` for normal PR validation, because `pnpm test:full` already covers its checks.

`scripts/test-gate.ts` runs each check once, in order, and stops at the first failure.
Every invocation runs fresh and takes no host lock.
`pnpm test:gate --plan` prints the mode, the Node version and the commands without executing them.
`--base` and `--fresh` are accepted for compatibility and have no effect.

`pnpm test:gate` (`--fast`) runs, in order:

1. `scripts/errors-reference.ts`, which checks the generated error reference.
2. `scripts/tls-policy.ts`.
3. `scripts/access-policy.ts`, which checks that only its listed owners query or write the access tables and read the tool limits.
4. `scripts/scoped-pins.ts`.
5. The fast Vitest set from `vitest.gate.config.ts`.
6. The host-ownership Vitest set from `vitest.host-ownership.config.ts`.

The fast Vitest set covers the unit tests under `src/` and `test/`.
It leaves out the integration tests, the browser journeys and the two package installation tests.
`pnpm test:selective` is an alias for `pnpm test:gate`.

### Egress isolation

`pnpm test:gate`, `pnpm test:full` and the test scripts in `package.json` (`test`, `test:packages`, `test:browser`, `test:node-extra`, `test:axi` and `test:security`) run each check's whole process tree through `scripts/egress-isolation.py`.
It creates an unprivileged user and network namespace whose only interface is loopback, so no test, fake service, browser or vendor child can reach any non-loopback IPv4 or IPv6 address, including a DNS resolver.
Local fake services on `127.0.0.1` and `::1` keep working.
The launcher needs Linux, Python 3.12 or later and unprivileged user namespaces, and it works under the default AppArmor policy on Ubuntu 24.04 without root.
When the namespace cannot be created it stops before running the command and prints what is missing.
There is no opt-out.

Root-owned files appear owned by the overflow uid inside an unprivileged user namespace, because only the caller's own uid can be mapped without root.
The pinned Falcon RTR lock refuses such paths, so `test/falcon-rtr-custody.test.ts` is the only test file that runs outside egress isolation.
It is listed in `hostOwnershipTests` in `vitest.config.ts`, runs only through `vitest.host-ownership.config.ts` (`pnpm test:host-ownership`, the gate and `pnpm check`), and its children are local fake tools.

The default, gate and package Vitest configs and the browser harness refuse to start in a network namespace that has any interface other than loopback.
To run another command the same way, prefix it with `python3 -I scripts/egress-isolation.py`.
`test/egress-isolation.test.ts` proves that unmodified Python and Node children get `ENETUNREACH` for TCP, HTTPS and DNS traffic to documentation-only IPv4 and IPv6 addresses and fail name lookups, while they still reach loopback.

Dependency, provenance and image downloads stay in separate setup steps, such as `pnpm install` and `docker pull`, that run before and outside the isolated commands.
`src/server/runner/pinned-http.test.ts` installs the pinned `gh` from its verified cache, so on a fresh host run `node scripts/install-gh.mjs tools/gh-source.json <scratch-directory>/gh` once before the gate to fill that cache.
The network namespace does not cover Unix sockets with a filesystem path, so host daemons such as Docker, D-Bus and, on hosts that use it for `.local` names, Avahi stay reachable.
`pnpm test:full` relies on this to run the container smoke through the Docker daemon, which keeps that container's `--network=none` isolation.
The container acceptance scripts (`test:containers`, `test:walking-skeleton`, `test:fake-services`, `test:runner-container`, `test:mg-headless` and `test:build-image`) are not wrapped.
They only drive the Docker daemon, which performs the pinned image builds outside the namespace and runs every application probe in an internal or no-network Docker network.

### No skipped or focused tests

Every Vitest config sets `allowOnly: false`, so a `.only` fails the run.
A reporter (`test/fixtures/zero-skip-reporter.ts`) also fails the run with a non-zero exit when any test is skipped, pending or todo, including a skip decided at run time.
Run or delete such tests instead of leaving them behind.
A run filtered by test name (`-t` or `--testNamePattern`) is exempt, because Vitest reports every filtered-out test as skipped.
Files named `*.windows.test.ts` are excluded from Vitest outside Windows, so a clean Linux run reports zero skips.
The `node:test` stages are not covered by this guard.

### Full suite

Run `pnpm test:full` for the complete local verification, which is required once before each merge.
It runs these stages in order and stops at the first failure:

1. Generated reference, AWX parity, upstream inventory and headless schema checks.
2. `pnpm lint`, which type checks the four projects.
3. `pnpm test:node-extra` for the host updater and key-vault memory tests.
4. `vitest run`, the whole default set including the integration tests, then the host-ownership set.
5. `pnpm test:packages` for the packaged client and npm package installation.
6. `pnpm test:browser`, which builds and then drives the real admin browser journeys.
7. `pnpm test:axi` for the AXI and distribution checklist.
8. The container smoke (`scripts/container-smoke.mjs`).

The default Vitest set includes request authorization, SSO callback and session policies, token rotation, recent-auth confirmation and persisted credential redaction.
The browser suite drives local sign-in, token policy, synthetic tool calls, shared controls and the role access model.
`test:browser` runs every `test/browser/*.ts` file, so a new journey file joins the set without a script change.
Install `chrome-devtools-axi`, the browser driver used by `test/browser/harness.mjs`, and Google Chrome or Chromium before running the suite.
`pnpm install` supplies `chrome-devtools-mcp`, the helper that the driver starts, as a pinned development dependency.
The harness uses Google Chrome when it is installed and otherwise a Chromium found on `PATH`.
A snap Chromium does not start inside the network isolation, so use a Chromium that is not a snap.
If no browser is found, or the chosen one does not start, the suite fails at once and names the problem.
Set `CHROME_DEVTOOLS_AXI_EXECUTABLE_PATH` to use another browser, or `CHROME_DEVTOOLS_AXI_MCP_PATH` to use another helper script.
A value you set wins over the one the harness would choose.

The container smoke boots the compiled server in the pinned Node image without external network access and checks readiness against a new SQLite database.
It runs with `--pull=never`, so pull the pinned image first and repeat the pull whenever the Dockerfile pin changes:

```sh
docker pull "$(sed -n 's/^FROM \(\S*\) AS builder$/\1/p' Dockerfile)"
```

The smoke checks for the image before starting and fails within seconds, printing the `docker pull` command, when the image is absent.

Vitest runs with at most 8 workers.
Set `ARTIUM_AXI_VITEST_MAX_WORKERS` to a positive integer to change the cap.
Stages run serially.
A clean run took about four minutes on a 12-core host.
`pnpm test:gate` is much shorter and is the quick check during work.

Run `pnpm test` for the default Vitest set alone, or pass a file to `pnpm test <file>` for a specific contract.
`pnpm test:full` already includes the default set.
The release image and native runtime probes still run through `pnpm test:containers`.
The private hygiene requirements still apply.

### Removed coverage and accepted risk

- `test/browser/admin-shell.ts` keeps the sign-in, token-policy and tool-run journeys.
  `test/browser/access-migration.ts` drives the move to the new access model on its own fixture server, because finishing the move cannot be undone.
  The access and shared-control browser journeys cover layout, keyboard navigation, hydration and permission presentation for those screens.
  The earlier wider browser journeys for audit presentation, certificate recovery, credential draft clearing and credential redaction in rendered errors remain removed.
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
After release-please creates a release, the release workflow's `verify` job runs acceptance and `pnpm test:gate` against the release commit, and both must pass before npm and image publication, as described in [npm client releases](docs/runbook.md#npm-client-releases).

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
It compares each pin in `tools/package.json` with the registry's dist-tags and fails while any pin is behind, the registry cannot be read, or its dist-tags are not an object of valid versions that includes `latest`.
A stable pin is behind when the `latest` tag is a newer version.
A prerelease pin is behind when any tag, such as `next`, is a newer version, so a prerelease ahead of an older `latest` is current.
It never changes a pin.
Review the newer release, re-pin `tools/package.json`, `tools/pnpm-lock.yaml` and `tools/integrity.json` together, then regenerate the inventories.
Artium starts every tool process with `<TOOL>_AXI_HOSTED=1`, such as `UNIFI_AXI_HOSTED=1`, from [tool-process.ts](src/server/tool-process.ts), and `pnpm lint` refuses any other way to start one.
Newer tool versions allow writes when no setting is given unless they run hosted, so the marker keeps today's limits after a re-pin until Artium passes the read/write choice explicitly.
For Home Assistant, pin the scoped `@knowttl/ha-axi` package.
`pnpm lint` checks the tools manifest and lockfile for pins to the unrelated unscoped `ha-axi` package, including npm aliases.

Re-pinning also runs the offered-versus-admitted review in `test/offered-commands.test.ts`.
For awx-axi, the local freshness gate compares commands and flags discovered from the pinned package, plus selection globals, against recorded support decisions in `tools/inventories/awx-axi-parity.json` before inventory freshness checks.
Published help and domain metadata identify named capabilities, while a SHA-256 guard requires re-review when pinned executable files change.
Missing decisions fail with the command or flag name and the decision file, including a previously known flag newly offered on another command.
Review support in `scripts/awx-inventory.mjs` and `scripts/awx-parity.mjs`, record each new decision in `tools/inventories/awx-axi-parity.json`, and update the executable digest and reviewed surface in `scripts/awx-parity.mjs` when required.
Then regenerate with `node scripts/upstream-inventory.mjs --write` and review the resulting decisions.
For focused regeneration, run `node scripts/ado-inventory.ts --write`, `node scripts/ldap-inventory.ts --write` or `node scripts/hybrid-inventory.ts --write`.
The Hybrid Analysis script stops when the commands, flags, operations or credential settings of the pin differ from the reviewed set, and names each difference.
Decide on each one and update the digest in `scripts/hybrid-inventory.ts` before regenerating.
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
