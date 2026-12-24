# Operations runbook

Contents:

- [Scope and prerequisites](#scope-and-prerequisites)
- [Platform limits](#platform-limits)
- [npm client releases](#npm-client-releases)
- [Verify a later published image](#verify-a-later-published-image)
- [Proxy and certificate trust](#proxy-and-certificate-trust)
- [TLS inspection and private upstream CAs](#tls-inspection-and-private-upstream-cas)
- [Trusting one tool from the administration UI](#trusting-one-tool-from-the-administration-ui)
- [Build-time CA for image builds](#build-time-ca-for-image-builds)
- [CLI launchers and password changes](#cli-launchers-and-password-changes)
- [Scripted administrator sessions](#scripted-administrator-sessions)
- [Roles, credentials and health](#roles-credentials-and-health)
- [Falcon RTR execution](#falcon-rtr-execution)
- [Falcon exclusion removal recovery](#falcon-exclusion-removal-recovery)
- [SSH execution recovery and retention](#ssh-execution-recovery-and-retention)
- [Retention and export](#retention-and-export)
- [First administrator and offline recovery](#first-administrator-and-offline-recovery)
- [Offline master key rotation](#offline-master-key-rotation)
- [Backup, restore and upgrade rollback](#backup-restore-and-upgrade-rollback)
- [Automatic host updates](#automatic-host-updates)
- [Upgrading stores without a key binding](#upgrading-stores-without-a-key-binding)

## Scope and prerequisites

This runbook covers local operation of the packaged server and client, npm client releases and GHCR server-image releases.
Exercise changes first in disposable Linux stores with synthetic identities, canary credentials and fake upstream services.
Live host provisioning, proxy deployment, client installation and live adapter acceptance belong to the owner and have not been exercised here.
The local rehearsal and its limitations are recorded in [S49 verification](https://github.com/knowttl/artium-axi/blob/archive/internal-docs/docs/verification-s49.md).
The [README](../README.md), [Dockerfile](../Dockerfile), [Compose example](../compose.example.yaml) and [server configuration](../src/server/config.ts) own installation, packaging and executable defaults.

The Linux deployment host needs Docker with Compose, space for persistent SQLite data and protected backups, and a trusted HTTPS reverse proxy.
Use the pinned image inputs and record the resulting immutable image identity for recovery; do not treat the mutable `artium-axi:local` tag as a rollback identity.
The image runs as UID 10001 with a read-only root filesystem, writable `/data`, and a 256 MiB `/tmp` tmpfs.
The Compose example sets a 6 GiB memory limit, 192-process limit and an init process.
See the [supported capability boundaries](safety.md) for hosted download availability and [the approved Hybrid Analysis design](hybrid-download-design.md) for its native transfer contract.
These tools share an internal artifact owner that requires a separate, dedicated `/tmp/artium-artifacts` tmpfs of exactly 1 GiB, owned by UID 10001 with mode 0700 and explicit `noexec,nosuid,nodev` mount flags.
It refuses ordinary directories, symlink components, disk fallback, missing cgroup v2 memory evidence, swap allowance and insufficient memory headroom.
The container needs at least 6 GiB of bounded memory with no swap; admission reserves 250 MiB per artifact and budgets 768 MiB resident memory per native child, in addition to the full 1 GiB artifact capacity.
The executable host admission contract is in [src/server/artifacts.ts](../src/server/artifacts.ts); transfer limits are defined in [src/shared/api.ts](../src/shared/api.ts).
Set Docker `--memory` and `--memory-swap` to the same positive value, and verify cgroup v2 `memory.swap.max=0` and `memory.swap.current=0`; the artifact owner checks both before admission.
This prevents tmpfs pages written by the container from entering swap without depending on the optional `noswap` mount spelling, which Docker's `--tmpfs` parser rejects.
See [Docker's swap-limit contract](https://docs.docker.com/engine/containers/resource_constraints/#prevent-a-container-from-using-swap) and the [kernel cgroup v2 swap controller](https://docs.kernel.org/admin-guide/cgroup-v2.html).
Four reservations globally and one per user include incomplete files and remain charged until deletion succeeds.
The ten-minute deadline begins at preparation, cancels generation or delivery, and never extends on activity.
Startup purges stale entries before admission and marks pending transfer metadata interrupted; shutdown stops consumers before unlinking.
Cleanup failure emits a fixed operator diagnostic and blocks admission until cleanup is retried successfully.
The ordinary `/tmp` mount in the Compose example does not satisfy this contract; the example does not provision the dedicated artifact mount.
The server initializes the artifact owner before serving, purging stale bytes even when writes are off; unavailable host admission keeps transfers unavailable.
Missing or invalid dedicated storage blocks artifact admission.
Use fake-only container acceptance to establish mount, maximum-size native RSS and concurrent memory headroom before enabling downloads; an unavailable or refused host check remains unverified.
Operators must arrange security-team-approved, narrowly scoped AV/EDR handling for the dedicated artifact mount and controlled client download directory, exclude the mount from backups and core dumps, and prevent swap capture before enabling downloads.
Never disable protection globally or exclude `/data`, tool installations or a general downloads directory.
Artium does not automatically change AV/EDR policy.
Security software can quarantine or lock even compressed samples, causing delivery failure, changed availability or blocked cleanup; resolve those failures under the approved narrowly scoped policy.
Use a dedicated controlled Linux analysis client and dedicated private download directory, without sync, indexing or automatic opening.
Keep subsequent analysis outside Artium.
See CLI saving for [Hybrid Analysis archives](client-reference.md#hybrid-analysis-archive-saving), [Check Point emails and attachments](client-reference.md#check-point-email-and-attachment-saving) and [Microsoft Graph mail](client-reference.md#microsoft-graph-mail-saving) for destination requirements and verified saving, and [the account screen](admin-guide.md#browser-administration) for browser guidance and metadata.
Live malware: this archive may contain executable malware.
Save only; do not extract or execute.
Password protection is unverified; bytes are saved exactly as provided.
Upstream success, completed server delivery and a client verified-save receipt are separate outcomes; missing receipt is unconfirmed.
For every transfer route defined by `transferRoutesFor` in the [shared API contract](../src/shared/api.ts), reverse proxies must disable caching, request/response body logging, response transformation, automatic retries and range/resume handling, and preserve backpressure and disconnect cancellation.
Unlinking frees temporary storage and does not promise forensic erasure.
Provision data directories for that UID with mode 0700 and key files readable only by the intended runtime and owner.
The Compose example mounts the initial master-key file read-only.
Non-swarm Compose file secrets retain host ownership, so mode-0600 files owned by the operator are not readable by the image's UID 10001.
After preparing the master-key file and exact bootstrap-password file, make both readable by that UID on a standard rootful Docker host:

```sh
sudo chown 10001:10001 ./private/artium_master_key ./private/artium_bootstrap_password
sudo chmod 600 ./private/artium_master_key ./private/artium_bootstrap_password
```

The bootstrap file contains UTF-8 password bytes with no added newline; the master-key file contains exactly 32 raw bytes.
Keep their host directory protected and retain operator access through the approved privileged account.
For rootless Docker or user-namespace remapping, use the mapped host UID corresponding to container UID 10001.
See [master-key custody](#backup-restore-and-upgrade-rollback) for key formats and the saved local copy.
The owner decides key creation; the synthetic key used in rehearsal is not a production provisioning recommendation.

For source-based local rehearsal, use the [source toolchain](../CONTRIBUTING.md#build-from-source).
From the repository root, run:

```sh
pnpm install --frozen-lockfile
pnpm check
docker compose -f compose.example.yaml config --quiet
docker pull moby/buildkit:buildx-stable-1
pnpm test:containers
```

The Compose validation creates no stack and reads no secret contents.
Container acceptance uses only task-owned fake networks, stores and images and removes them before returning.
Check the [container-test prerequisites](../CONTRIBUTING.md#container-acceptance) before running `pnpm test:containers`; arrange verification on a permitted host when local container acceptance is unverified.
Do not use real adapter credentials or globally prune Docker resources.

## Platform limits


Linux client and Linux amd64 container paths have local fake-service acceptance.
Windows/macOS execution, token storage and actual agent-host loading remain unverified.
Local tests do not establish live vendor permissions or production host acceptance.
LDAP uses simple bind over verified TLS; ambient Kerberos, per-user upstream credentials and external secret stores are unsupported.
ADO rejects stdin and file uploads.
See [client input handling](client-reference.md#command-surface-and-subcommands) for reviewed Azure, AWX and Hybrid Analysis uploads and stdin forms, and [Safety](safety.md) for capability boundaries.
See [adapter limits](tool-credentials.md) and [deployment requirements](runbook.md#scope-and-prerequisites).

## npm client releases

The [release workflow](../.github/workflows/release-please.yml) runs on pushes to `main` and uses release-please to create or update a release PR.
Review and merge that PR to create the GitHub release and trigger publication from its tag.
The [release configuration](../release-please-config.json) and [version manifest](../.release-please-manifest.json) own release naming and version tracking.
The publish job installs frozen dependencies, builds the project, then stages the client with `pnpm build:npm` and publishes `@knowttl/artium-axi` with public access and provenance.
It skips publication when no release was created or the staged version already exists on npm.
After npm publication succeeds, the release-only image job builds the same release tag's Dockerfile for Linux amd64 and publishes `ghcr.io/knowttl/artium-axi:<release-tag>`.
It preserves the pinned upstream tools and bundled client; server deployment remains a separate operation.
To publish an existing release tag whose publication failed, run the workflow manually from `main` with the `tag` input set to that tag in `v1.2.3` format.
Tags before `v0.0.29` have no `test:gate` script, so the `verify` job fails and they cannot be published this way.
A manual run builds and publishes from the tag, and takes only the container acceptance tooling from the workflow's own ref, `main`.
After checking out the tag, the container acceptance entry of the `verify` job replaces `scripts/container-checks.mjs`, the image, headless and runner check scripts, `scripts/host-limits.mjs` and `test/runner/probe.mjs` with their `main` versions.
This applies the Docker resource caps to acceptance for tags that predate them.
The npm publish and image jobs build the tag's commit unchanged.
Both entries of the `verify` job must pass before publication.
It runs the quick check, `pnpm test:gate`, and container acceptance, `pnpm test:containers`, as parallel entries, both after `pnpm build`, with read-only repository access and no publishing identity.
If either entry fails, nothing is published to npm or GHCR, although the GitHub release and tag already exist.
Re-run the failed jobs when the failure came from the runner.
If the release is for manual deployment, run the workflow manually from `main` with the tag when the failure came from container acceptance tooling that has since been fixed on `main`, because re-running failed jobs keeps using the original workflow commit.
If the failure came from the tag's source, fix the cause on `main` and release a new version, because a manual run verifies the tag's own source again.
The [host updater](#automatic-host-updates) refuses an image from a manual run that started after `main` moved past the tag.
Its attestation names the `main` commit that started the run, and the updater requires the release tag's commit.
For hosts using automatic updates, publish a new version through the release PR and follow the [updater recovery steps](#automatic-host-updates) for the old release.
The image carries OCI version, source and checked-out revision labels, BuildKit provenance and a GitHub build-provenance attestation bound to the pushed digest.
The image job exposes the digest as an output and records the immutable `ghcr.io/knowttl/artium-axi@sha256:...` identity, tag and revision in the workflow summary.
Use that digest for deployments and rollback records; version tags can move on a rerun.
A final job attaches that identity to the GitHub release as the `image.json` asset, which the [host updater](#automatic-host-updates) reads.

Before the first automated release, the owner must enable GitHub Actions, allow GitHub Actions to create pull requests, and configure the npm package's GitHub Actions trusted publisher for `knowttl/artium-axi` and workflow filename `release-please.yml`, without an environment name.
The workflow uses `GITHUB_TOKEN` for release management and OIDC for npm publication; no npm publish token is required.
The owner must also permit this repository's Actions token to write GHCR packages and attestations and issue OIDC tokens.
Repository or organization Actions policy must allow the image job's `packages: write`, `attestations: write` and `id-token: write` permissions.
For an existing GHCR package, grant this repository Actions access before release; set package visibility deliberately if public pulls are intended.
Only the image job receives `packages: write` and `attestations: write`; it authenticates to GHCR with `GITHUB_TOKEN` and needs no registry password secret.
Before merging every release PR, require passing [private hygiene](../CONTRIBUTING.md#private-hygiene-check) evidence for the release candidate, even when the release PR changes only version metadata.
Record that evidence in the release PR before merge; the workflow does not run it.
See [container acceptance](../CONTRIBUTING.md#container-acceptance) for pull request, release and scheduled checks.
Hosted release handling, including whether the hosted runner supports the container check's privileged BuildKit worker and cgroup v2 controls, npm trusted-publisher configuration, GHCR permissions and actual publication remain unverified by local checks.
An image-job failure emits a setup reminder; inspect the failed step and resolve permissions or build failures before accepting the release.

### Verify a later published image

After an authorized release, record its tag, source commit and image digest from the successful workflow run.
Require successful npm publication, image push and attestation steps before accepting the release.
Resolve the version tag with `docker buildx imagetools inspect ghcr.io/knowttl/artium-axi:<release-tag>` and compare its digest with the workflow's recorded digest.
Pull by that recorded digest and inspect its labels:

```sh
docker pull ghcr.io/knowttl/artium-axi@sha256:<recorded-digest>
docker image inspect ghcr.io/knowttl/artium-axi@sha256:<recorded-digest> --format '{{json .Config.Labels}}'
gh attestation verify oci://ghcr.io/knowttl/artium-axi@sha256:<recorded-digest> \
  --repo knowttl/artium-axi \
  --signer-workflow knowttl/artium-axi/.github/workflows/release-please.yml
```

Require `org.opencontainers.image.version` to match the release version without its `v` prefix, `org.opencontainers.image.source` to equal `https://github.com/knowttl/artium-axi`, and `org.opencontainers.image.revision` to equal the release tag's commit.
Check the verified attestation's source repository and commit against that same tag and commit, rather than accepting any attestation from the repository.
The attestation subject must match the recorded image digest; a missing or failed attestation is an incomplete release even if the image push succeeded.
The attestation verification follows [GitHub's container verification guidance](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations).
Retain the successful verification output and immutable image identity with the release's container acceptance and local hygiene evidence.
These are future owner release checks, not evidence that this change published or verified a hosted image.
The [host updater](#automatic-host-updates) runs the tag resolution, pull, label and attestation checks of this section before each deploy, taking the recorded digest from the release's `image.json` asset.

## Proxy and certificate trust

The packaged API listens on HTTP port 8080 and the Compose example publishes it only on host loopback.
Terminate HTTPS at the owner's proxy and prevent clients from reaching the HTTP listener directly.
Replace incoming forwarding headers, rather than appending to untrusted client values.
Set `ARTIUM_AXI_TRUSTED_PROXIES` to the verified proxy source IP addresses as seen by the server, separated by commas; the default trusts none.
Keep the external origin consistent for browser forms and forward the original HTTPS scheme correctly.
Verify certificate hostname, expiry and full chain before switching traffic.
Proxy installation, firewall configuration, production forwarding-header verification and certificate renewal remain unexercised owner steps.

For a containerized nginx proxy, an owner-configured override can use this static source IP and wait for the example's readiness healthcheck.
Select an unused subnet and update both the proxy address and trusted-proxy setting together.
Use an approved nginx image digest in place of the placeholder and provision the mounted certificate, key and configuration first.

```yaml
services:
  artium:
    environment:
      ARTIUM_AXI_TRUSTED_PROXIES: 172.30.88.10
  proxy:
    image: <approved-nginx-image-digest>
    ports:
      - "443:443"
    depends_on:
      artium:
        condition: service_healthy
    volumes:
      - ./nginx.conf:/etc/nginx/conf.d/default.conf:ro
      - ./tls:/etc/nginx/tls:ro
    networks:
      default:
        ipv4_address: 172.30.88.10
networks:
  default:
    ipam:
      config:
        - subnet: 172.30.88.0/24
```

The corresponding `nginx.conf` replaces client forwarding headers with the proxy's own values:

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    '' close;
}

server {
    listen 443 ssl;
    server_name artium.example.test;
    ssl_certificate /etc/nginx/tls/server.crt;
    ssl_certificate_key /etc/nginx/tls/server.key;
    client_max_body_size 16m;
    location / {
        proxy_pass http://artium:8080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_read_timeout 1h;
        proxy_send_timeout 1h;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-Host $http_host;
        proxy_set_header Forwarded "";
        proxy_set_header X-Forwarded-Port "";
    }
}
```

Replace the synthetic hostname with the certificate's trusted hostname.
The static proxy IP survives recreates; do not trust the whole Docker subnet.
The health dependency waits during initial startup and does not promise uninterrupted traffic during later recreates.

Set `ARTIUM_AXI_URL` to the trusted HTTPS base URL without credentials, query or fragment.
For a private CA, use curl's `--cacert` on both downloads and set `ARTIUM_AXI_CA_FILE` to the readable PEM CA file for the CLI.
Never bypass certificate verification.
The checksum comes from the same trusted server and detects corruption or mixed releases; it does not establish trust in an unknown server.

## TLS inspection and private upstream CAs

For server-wide trust of private upstream CAs, including a network TLS-inspection CA, set `ARTIUM_AXI_EXTRA_CA_FILE` to a readable PEM bundle.
For one tool credential, use the [administration UI flow below](#trusting-one-tool-from-the-administration-ui).
Obtain the public CA certificates and confirm their SHA-256 fingerprints through a trusted operator channel.
The file must contain one or more PEM certificates and whitespace only, with no private keys.
Mount it read-only and make it readable by container UID 10001, using the commented CA secret entries in `compose.example.yaml`.
Use the file's path inside the container for the setting.

The server refuses startup for unreadable, empty or malformed bundles and for any bundle containing a private key.
It warns on expired certificates and certificates expiring within 30 days; an expired certificate is not made valid by trusting it.
Warnings identify fingerprints and never print PEM contents.
After startup, open **Tools** in the administration UI to inspect the loaded subject, issuer, expiry and SHA-256 fingerprint of every certificate.
This view is read-only and shows the loaded snapshot.
Replace the mounted file and restart the server to rotate trust; replacing the file alone does not reload it.

The server adds the bundle to its default Node TLS trust before outbound connections, including global `fetch`, SSO discovery and Azure token acquisition.
The runner supplies `NODE_EXTRA_CA_CERTS` and `REQUESTS_CA_BUNDLE` centrally on every call through private temporary files.
The Requests bundle includes the server's default Node public roots as well as the additional CAs, since Requests replaces its default certifi bundle when this variable is set.
LDAP and Vectra credential-specific CA files receive the server bundle too, preserving those credential-specific CAs as an additive option.
For endpoints with UI-confirmed trust, the [credential-scoped policy below](#trusting-one-tool-from-the-administration-ui) takes precedence.
Certificate verification and hostname verification remain enabled.
With the setting absent, no server-wide trust is added; credential-specific trust still applies.

This setting trusts upstream services from the server and its tools.
The CLI's separate `ARTIUM_AXI_CA_FILE` setting trusts the Artium server from a client.
If an inspected upstream still fails, confirm the intended issuer and fingerprint with the network operator and check certificate validity and the hostname.
Do not disable verification; a temporary network-policy exemption is an alternative while the correct CA is provisioned.

### Trusting one tool from the administration UI

After a credential test reports a TLS verification failure, open the failing instance from the tool's **Instances** tab, go to **Trusted certificates**, select the affected saved endpoint if there is more than one and choose **Inspect certificate**.
AWX also allows inspection before a credential test or token save; first save the controller address as described in [the password sign-in flow](#roles-credentials-and-health).
This uses the existing certificate-inspection timeouts and follows no redirects.
Inspection connects only to an endpoint from the saved credential and tool inventory, performs a TLS handshake, and sends no credentials or application requests.
For LDAP StartTLS, it sends only the anonymous protocol upgrade before reading the TLS chain.
Administration capability and recent identity confirmation are required.
If the endpoint verifies with the server's existing trust, including its server-wide CA bundle, and no saved certificate needs replacement, inspection reports that no trust is needed and offers no trust confirmation, except when a Kubernetes managed name requires an initial endpoint pin.
The API also refuses initial trust for that inspection outside the Kubernetes exception, and no trust change is recorded.

Review the hostname, subject, issuer, names, validity dates, key, signature algorithm and full SHA-256 fingerprint.
When a certificate has no nonblank subject, its displayed subject falls back to the first subject alternative name, or `(no subject)` if none is available.
This applies to inspection, trusted certificate and pinned leaf details, audit subjects and the server-wide CA bundle listing; a missing issuer displays as `(no issuer)`.
An empty subject does not prevent inspection or trust, and two empty subject and issuer names do not establish a self-signed match.
Compare the fingerprint with the appliance’s own display through a trusted channel.
Trust is only as safe as the network path during inspection: an intercepted certificate would be trusted too.
The window highlights weak keys, validity and hostname problems, and fingerprints that differ from previously trusted certificates at the endpoint.
When the certificate does not match the name being verified, inspection offers a name change for supported settings if the certificate has a usable DNS name.
The action keeps the connection address and saves the certificate name for verification; it does not grant trust or automatically test the connection.
Technitium and Kubernetes retain their IP or DNS connection address and update **Certificate name to verify**.
Kubernetes requires a saved exact pin for that endpoint before calls or credential tests can use the managed name; inspection remains available to establish that trust.
UniFi changes the origin to the certificate name and retains the connection IP; for initial setup, choose **Trust this certificate** to fill its trusted certificate and fingerprint, then inspect again to use the name.
UniFi cannot preserve a DNS connection address with this action, and unsupported tools show a refusal reason.
If the endpoint changes, existing instance trust moves to the new endpoint; if both endpoints already have trust records, remove the conflicting records before retrying.
The confirmation window and inspection API report the leaf and trust anchor expiry, with informational warnings when either expires within seven days.
For a short-lived intermediate anchor, the window warns that it will rotate and recommends trusting the long-lived root through the server-wide bundle to avoid repeated confirmation.
Expiry warnings do not block confirmation or change hostname and date verification.
Confirm that you compared the displayed fingerprint, then choose **Trust this certificate**.
Initial setup fills the supported shared certificate fields and saves endpoint trust; tools without shared fields show that limitation and retain confirmed endpoint trust.
The UI automatically tests the connection and shows **Connected** or a failure category with available safe details on the reloaded instance page.
Failures can include the server and upstream HTTP statuses, catalogued error, failed step, recognized tool, transport or Azure provider code, or certificate trust classification.
Network and unreadable-response failures show a category; invalid JSON and unexpected response formats have separate guidance.
The automatic retest does not display raw exception messages, response text or tool diagnostic text.
When a saved strict pin differs from the presented certificate, inspection offers **Replace trusted certificate**.
Without an endpoint trust record, a manually saved self-signed certificate with its matching fingerprint is treated as a strict pin even if the certificate is CA-capable; an explicit CA trust record remains CA trust.
For CA trust with a paired fingerprint, replacement is offered when the fingerprint differs and the presented certificate verifies against the saved CA trust.
When the saved certificate and endpoint CA differ, the presented leaf must verify against both.
Compare and confirm the new fingerprint before replacement; recent identity confirmation is still required.
Strict pin replacement updates supported shared fields and removes previous pin records for every equivalent spelling of the inspected endpoint; Kubernetes preserves its issuing CA when replacing a pin.
CA-mode replacement updates the paired leaf fingerprint and leaves existing CA records unchanged.
If CA verification fails, check the certificate's hostname, validity and chain; update the CA manually if the issuing CA changed.
Replacement preserves strict leaf pinning or CA trust, and automatically tests the connection.
If saving trust, replacing trust or applying a certificate name is rejected, the error appears in the open inspection dialog.
If the error offers **Reload latest**, reload and inspect the affected endpoint again before retrying.
Strict pins reject the old leaf and other leaves from the same CA; CA trust continues to allow leaves signed by the confirmed CA, subject to any separately saved fingerprint.
Removing an endpoint trust record retains the separately saved Certificate verification fields; clear those fields too when revoking that trust.
CA trust is selected when an issuing CA is available; self-signed endpoints select strict leaf pinning.
For a Kubernetes managed name with an issuing CA and no endpoint trust record, inspection instead offers an exact pin and preserves the profile's issuing CA.
UniFi also saves and verifies the leaf fingerprint with CA trust, so confirm its replacement after leaf renewal.
Proxmox also verifies any separately saved fingerprint, which can reject a renewed leaf under the trusted CA.
GitHub supports strict leaf pins through a private per-call HTTP socket relay that verifies the upstream TLS connection before sending application data.
Kubernetes managed static token identities support strict leaf pins through the same relay for kubectl reads and native mutation workflows, preserving the original cluster and identity binding.
Managed client-certificate identities support strict pins for compact and native reads and mutation workflows, including prepare, preview, confirm and server-dry-run.
For these pinned calls, the relay receives the managed client certificate and private key only for the saved endpoint; the private key stays in credential handling and private files, never child process arguments, environment variables or logs.
Workflow identity binding uses the resolved client certificate and private key, so unchanged credentials can confirm across calls with fresh private-key files; changing either credential requires fresh preparation.
Managed Kubernetes profiles can set **Certificate name to verify** (`tlsServerName`) when the saved connection address differs from the certificate DNS name.
With an exact pin for that endpoint, Artium preconfigures the relay name and declares its server-name capability only for that endpoint; every call still verifies the name, validity, chain or exact pin, and leaf fingerprint.
A managed name without a saved exact pin is refused, including CA-only trust; clear the name to use issuing CA trust with the saved endpoint name.
Native kubeconfig certificates, ExecCredential helpers, caller TLS server-name overrides, hosted byte sessions and upgrade connections remain refused with strict pins; use issuing CA trust for supported operations without pins.
Hosted byte sessions also refuse a managed certificate name; clear it and use issuing CA trust for those sessions.
For self-signed Kubernetes endpoints or a missing issuing CA, managed token and client-certificate identities can use strict pins.
Without strict pins, the GitHub CLI child receives system roots, the server bundle and credential CAs through a private `SSL_CERT_FILE`; those CAs are additive across the child's connections.
With strict pins, both gh-axi and direct native GitHub calls use the relay, which restricts saved anchors and fingerprints to the inspected hostname and port and uses normal server trust for unrelated endpoints.
For Kubernetes, system roots, the server bundle and confirmed CAs for the saved cluster origin are appended to the profile's `certificateAuthority` in a private per-call profile for bundled kubectl.
No certificate file or private key is accepted by this flow.

Trust is stored with that tool’s credential and audited with the administrator, time, tool, subject and fingerprint.
Except for the GitHub CLI child without strict pins described above, each confirmed certificate applies only to the inspected endpoint's hostname and port; other endpoints of the same tool require their own confirmations.
Azure inspection includes login, ARM, Graph and Log Analytics.
For Storage, Key Vault and ACR, save service names in the Azure native setting `tlsDestinations`, for example `{"storageAccounts":["synthetic"],"keyVaults":["synthetic-vault"],"registries":["syntheticregistry"]}`.
These saved names produce endpoints under `blob.core.windows.net`, `vault.azure.net` and `azurecr.io` respectively; URLs and caller-supplied inspection hosts are refused.
A complete private chain trusts the issuing CA, while a self-signed endpoint trusts its own certificate for tools supporting leaf pins.
CA trust accepts renewed leaves under the stored issuing CA, including when that CA is an intermediate, provided no separately saved leaf fingerprint rejects them.
The server may present the leaf and issuing intermediate without the root; confirmation anchors trust on the presented intermediate and accepts renewed leaves it issues, subject to any separately saved fingerprint.
Except for the GitHub CLI child without strict pins, connections to an endpoint with confirmed CA trust or strict pins must validate against its saved anchors; a different CA is rejected even if the server otherwise trusts it.
Strict leaf pinning also checks the observed leaf fingerprint before application data is sent, so another certificate under the same issuer requires another inspection and confirmation.
On a pin mismatch, the error explains that the stored fingerprint differs from the presented one; re-inspect the certificate on the affected instance page.
For failed tool runs, including background health checks, the shared runner checks endpoints with strict pins and replaces the CLI error with this message if it observes a different leaf fingerprint.
If the fingerprint still matches or cannot be observed, the original error is retained.
When a failed handshake does not expose its leaf, diagnostics can open a separate, unverified handshake solely to read the fingerprint, using an anonymous StartTLS upgrade for LDAP.
This diagnostic connection sends no credentials or application requests, establishes no trust and leaves the real connection rejected; mismatch errors omit certificate contents and fingerprint values.
On upgrade, saved pins with separate CA anchors are converted once to CA trust; self-signed leaf pins and leaf pins with no issuing CA stored remain pins.
Each converted or retained entry is recorded in the audit log, and cached tool health is cleared.
If migration leaves both modes at one endpoint, a retained pin does not extend CA trust to its issuer.
Previously saved automatic intermediate repairs are removed on upgrade, clearing affected tools' cached health; they do not become confirmed CA anchors.
The shared runner adds the certificate to its existing Node, Python, LDAP and Vectra trust injection, and server-side token acquisition uses the same credential trust.
Trust does not disable date verification; hostname verification remains enabled except for the existing [Proxmox fingerprint option](tool-credentials.md#proxmox).
Across every tool, a saved exact pin remains mandatory even when the endpoint also has CA trust; a CA supplies chain trust and never overrides a pin.
See the [TLS route and fixture inventory](tls-policy.md) for transport scope and the read-only compatibility assessment.
Existing setups that relied on a CA to override a stale pin will fail until the pin is updated.
Inspect the affected endpoint and follow the replacement steps above, or verify the new fingerprint through an independent trusted route before updating it in **Certificate verification** and testing again.
Confirming initial trust for an expired or hostname-mismatched certificate saves trust but does not fix the connection: renew the certificate or use its matching hostname.

If the server omitted an intermediate, inspection can retrieve the leaf certificate’s AIA issuer automatically.
Retrieval accepts only HTTP or HTTPS, follows no redirects, has a three-second total deadline, and reads at most 128 KiB.
An obtained private issuer is offered for explicit CA confirmation even when it is not already trusted.
When no issuing CA can be obtained for a non-self-signed leaf, CA trust is unavailable and strict leaf pinning requires an explicit choice.
Automatic intermediate repair is not included because treating a repaired intermediate as trusted could bypass the confirmed anchor's expiry.
If an endpoint omits an intermediate below a confirmed root, confirm that intermediate as the CA anchor or configure the endpoint to present its complete chain.

The instance page lists trusted certificates and available expiry dates, with warnings within 30 days of expiry.
For remaining CA trust at a resolvable saved endpoint, changing the saved fingerprint or removing a CA record refreshes the displayed leaf from the saved fingerprint, or clears it if no fingerprint applies.
When only the fingerprint is known, matching inspection fills in the leaf details.
To confirm a leaf, follow the trust or replacement steps above when inspection offers the action.
Use the [credential editor](admin-guide.md#browser-administration) to replace a changed CA or remove credential-level trust.
Use **Remove endpoint trust** to retire endpoint entries, and clear separately saved credential trust when it should no longer apply.
These changes take effect on subsequent calls and survive server restarts.
Use the server-wide bundle above for organization-wide inspection CAs instead of confirming the same CA separately for every tool.

## Build-time CA for image builds

Use this only when the image build's `gh` download fails behind a TLS-inspecting proxy.
Obtain the public CA certificate and confirm its SHA-256 fingerprint through a trusted operator channel.
Store its PEM file at `./private/artium_extra_ca.pem`, then uncomment the `build.secrets` entry and the top-level `extra_ca` secret in `compose.example.yaml`.
Compose mounts the file only for the `gh` download step at `/run/secrets/extra_ca`, which sets `NODE_EXTRA_CA_CERTS` for that step.
Without the secret, the build is unchanged and certificate verification stays strict.
The pinned SHA-256 of the `gh` release still gates the downloaded bytes, so trusting the CA does not replace that check.
The build secret is not copied into the final image.
Run `docker compose -f compose.example.yaml build` to build with the CA.

## CLI launchers and password changes

Follow the [Linux download and launcher installation](client-reference.md#verified-client), including both downloads and checksum verification before executing the bundle.
Keep Node on PATH and retain the installed launcher path; rerun setup if the bundle moves.
Install agent skills using the [skill installation guidance](../README.md#use-with-your-agent) for your host.
With that installation and trust configured, the following commands are the local-account operator checks:

```sh
artium-axi login --username synthetic-admin --password-stdin
artium-axi passwd --password-stdin
artium-axi login --username synthetic-admin --password-stdin
artium-axi whoami
artium-axi tools
# Requires an enabled Falcon tool granted through a role:
artium-axi tools show falcon-axi
artium-axi doctor
artium-axi logout
```

Supply passwords through stdin or the hidden terminal prompt, never command arguments.
The first login with a temporary password intentionally returns `PASSWORD_CHANGE_REQUIRED` and exit 1.
Change the password, then log in again; a password change revokes existing sessions.
For an ordinary password change, confirm the current password through the hidden prompt or `ARTIUM_AXI_CURRENT_PASSWORD`, and supply the new password on stdin or at the prompt.
Clear temporary password environment values after use.
Browser users sign in at `/login`, change temporary passwords at `/password`, and sign in again.
See [browser administration](admin-guide.md#browser-administration) for `/account` usage and session management.
See the administrator guide's [password rules](admin-guide.md#security-and-acceptance-boundaries); this runbook does not decide or waive the owner's Password and Secrets Standard.

See [host verification](https://github.com/knowttl/artium-axi/blob/archive/internal-docs/docs/verification-s45.md) for local skill discovery evidence and outstanding host acceptance.
Windows/macOS launchers and live client trust remain unexercised owner acceptance.
Follow [client settings](client-reference.md#client-settings) for default session-file protection and `SESSION_BUSY` recovery, or [externally managed client sessions](client-reference.md#externally-managed-client-sessions) when the caller owns token custody.
An uncertain network outcome is never retried automatically; inspect audit and platform state before deciding whether to repeat a call.

## Scripted administrator sessions

There is no dedicated administrator CLI.
Scripts use the JSON API over the same trusted HTTPS origin; see the [shared contracts](../src/shared/api.ts) for route bodies and revision fields.

Test connection performs credential validation followed by DNS, TCP and verified TLS preflight for every endpoint in the [tool inventory](../src/server/tool-endpoints.ts) before running the tool.
This includes Azure destinations derived from saved `tlsDestinations`; see [credential certificate trust](#trusting-one-tool-from-the-administration-ui) for configuration.
A preflight failure at any inventory endpoint stops the test, even if the health read would use another endpoint.
LDAP URLs negotiate StartTLS before the handshake; LDAPS starts TLS directly.
Preflight sends no credentials.
All administrator tests, certificate retests, background checks and retained run diagnostics share a structured validator.
Only fixed stages, reviewed tool codes or runtime transport codes, validated Azure provider codes, bounded upstream HTTP statuses, certificate trust states, check time and credential revision survive; messages, hints, hosts, issuers, provider text and response excerpts are discarded.
Failure summaries use the error catalogue; background checks run the tool without preflight.
Checks admitted to run also update revision-bound cached health on `/admin/tools`, except for transient admission or authorization failures.
Failures before admission, including missing credentials, overlapping checks and unavailable adapters, return configuration-stage diagnostics without replacing cached health; an absent credential revision is `null`.
Manual preflight certificate-verification diagnostics identify the chain as self-signed or untrusted when available.
For TLS failures, follow [TLS inspection and private upstream CAs](#tls-inspection-and-private-upstream-cas).
Use the failure category and stage to repair token-acquisition failures; see the [error reference](errors.md) for categories and next steps.
Azure identity-provider HTTP service failures, including throttling and server errors, return `TOOL_FAILED` at the token-acquisition stage; credential rejection returns `UPSTREAM_AUTH_FAILED`.
These Azure diagnostics never include raw response bodies.
Tool codes `API_RESPONSE_INVALID`, `AUTH_RESPONSE_INVALID`, `RESPONSE_INVALID`, `MALFORMED_RESPONSE`, `INVALID_RESPONSE` and `PROTOCOL_ERROR` return `UPSTREAM_RESPONSE_INVALID` at the response stage.
Generic `UPSTREAM_ERROR` failures use the ordinary authentication, network or tool-failure classification.
For Check Point schema-validation failures, `RESPONSE_INVALID` includes HTTP `status`, normalized `contentType`, a bounded redacted `shape`, and `issues` with failing JSON paths and received types, without response values or validator messages.
Unavailable status or content type is `null`; unsafe keys become `<key>` and array paths use `[*]`.
See the pinned [Check Point transport guidance](https://github.com/knowttl/checkpoint-axi/blob/v0.1.6/docs/reads.md#doctor-and-transport) for diagnostic limits and recovery.
For BeyondTrust schema-validation failures, `API_RESPONSE_INVALID` includes HTTP `status`, normalized `contentType`, a bounded `shape` report containing JSON paths and value types, bounded validator `issuePaths`, and matching `issues` annotations, never response values or validation-library error text.
Each issue annotation includes `path`, `received` and `expected` types (`unknown` when the expected type is unavailable or outside the safe type vocabulary), plus the Zod `code` when recognized.
The reports echo only identifier-like, non-GUID object keys through the tool's redactor; every other object key appears as `<key>`, and array positions appear as `[*]`.
`shapeTruncated` and `issuePathsTruncated` indicate that the respective report reached a native reporting limit.
These native details appear only in managed command output; administrator health and audit diagnostics omit the shape report.
Check the service endpoint and API compatibility.
`AUTH_ENDPOINT_NOT_FOUND` returns `TOOL_REJECTED_INPUT` at the configuration stage; check the configured service host and token endpoint.
Diagnostics are discarded entirely if the exact-value secret scanner finds a credential value or one of its canonical encodings.
The current credential-test and health-check diagnostic cache is held only in server memory; after a restart, rerun Test connection for current detail or inspect retained failure diagnostics in Audit as described below.
After upgrading, cached categories removed from the error catalogue are ignored; rerun Test connection for a current result.
Audit records retain categories, timing, revision, exit status and byte counts, never diagnostic text or output streams.
Failed tool runs, including credential-test and background health-check runs, separately retain validated structured diagnostics in an administrator-only SQLite table keyed by request ID for 14 days.
The stored diagnostic is bounded to 4 KiB of serialized JSON and appears in the terminal record's [audit detail panel](admin-guide.md#audit-screen-and-api); it is excluded from the audit API, CSV/JSONL exports, audit stream and operational logs.
Legacy rows are validated on read and show only recognized structured fields or a fixed details-unavailable note; upgrading does not migrate or delete stored rows.
Operational and audit error-code fields accept catalogue codes, reviewed diagnostic codes and runtime transport codes, never arbitrary upstream tokens.
Expired diagnostics are hidden immediately and removed by startup and daily retention; protect database backups separately because retention does not rewrite existing backups.
Ordinary users receive catalogue categories without this administrator detail.
For local accounts, start with `POST /v1/auth/login`, with JSON `{ "username": "synthetic-admin", "password": "<password>" }` supplied from protected stdin or a protected file, never command arguments.
Require an `authenticated` response; a `password-change-required` response must complete the password-change flow first.
Keep the returned `accessToken` and `refreshToken` private and out of logs.
Then send `POST /v1/auth/reauth` with `Authorization: Bearer <accessToken>` and JSON `{ "password": "<password>" }` from the same protected input source.
The response contains `ticket` and `expiresAt` (Unix milliseconds).
SSO administrators instead follow the administrator guide's [CLI sign-in and bearer reauthentication instructions](admin-guide.md#sign-in-settings) to obtain artium tokens and a recent-auth ticket through browser approval.
Send both `Authorization: Bearer <accessToken>` and `x-artium-reauth-ticket: <ticket>` on every `/v1/admin/...` request, including reads such as `GET /v1/admin/users` and `GET /v1/admin/audit`.
With curl, provide sensitive headers through a protected configuration file or stdin with `--config -`, rather than command arguments.
Bearer sessions do not use browser CSRF tokens.
For changes that affect access, follow the [access-change preview contract](admin-guide.md#access-change-previews).

The ticket is bound to the login session family and lasts 15 minutes; on `REAUTH_REQUIRED`, obtain a new ticket with that family's access token.
Access tokens last one hour; `POST /v1/auth/refresh` takes `{ "refreshToken": "<refreshToken>" }` and returns replacement tokens.
Replace both stored tokens atomically and never reuse a consumed refresh token.
The ticket remains usable through a refresh of its own family, but cannot authorize another login session.
At completion, send `POST /v1/auth/logout` with the refresh token as the bearer credential, then discard local tokens, tickets and temporary inputs.
See [authentication limits](admin-guide.md#security-and-acceptance-boundaries) for how successful authentication and failures affect the attempt budgets.

## Roles, credentials and health

Follow [browser administration](admin-guide.md#browser-administration) to create local users and manage role access and assignments.
Access changes apply on the next call, including calls using existing tokens.
Users with no tool access receive an explanatory empty list.
Review actor, change time and revision before saving; reload stale forms instead of overwriting newer edits.
See [browser administration](admin-guide.md#browser-administration) for timestamp display and inline identity confirmation.

The stored administrator switches for named writes start off, independently of whether the tool is enabled.
They decide a tool's named writes while its [Restrict commands](safety.md#restrict-commands) setting is on, which is how every tool an upgraded store already had starts.
A new install starts with that setting off, so there the vendor's own permissions decide, and the stored switches limit only what that section lists, every guarded Kubernetes write included.
Follow [browser administration](admin-guide.md#browser-administration) to use **Safety limits** or preserve write policy when replacing settings on the Advanced tab.
For scripted administration, read `GET /v1/admin/tools` or `GET /v1/admin/tools/:tool` to review normalized `writeAccess` capability, current state, fixed read-only reasons, supported and allowed operations, and the actions a grant unlocks or leaves blocked.
`writeAccess` describes the stored settings, and `restrictCommands` in the same response says whether the tool's setting is on.
Use `PATCH /v1/admin/tools/:tool/write-access` to change only write access while preserving other native settings and credential values.
Saving write access, even without changing it, or saving native settings advances every instance's credential revision and invalidates revision-bound work.
Follow the [scripted administrator session procedure](#scripted-administrator-sessions); the request requires administrator capability, recent confirmation and the current tool revision.
Include the fingerprint from the [write access preview](admin-guide.md#access-change-previews).
The [API contract](../src/shared/api.ts) (`adminToolRoutes.writeAccess`) owns the input and response fields and allow-list update semantics.
For scripted [Raw API access](safety.md#raw-api-access) administration, read `rawApi.mode` and the settable `rawApi.modes` from `GET /v1/admin/tools/:tool`, then use `PATCH /v1/admin/tools/:tool/raw-api` to set the mode.
Read `rawApi.routes` from the same response and use `PUT /v1/admin/tools/:tool/raw-api/routes` to replace the tool's GET and write route patterns.
Use `PUT /v1/admin/roles/:id/access` to set the role's Raw API checkbox as part of its whole access configuration.
These requests need the same administrator session as above plus the current tool or role revision, and each saves only with the fingerprint of its [preview](admin-guide.md#access-change-previews).
The contracts in `adminToolRoutes.rawApi`, `adminToolRoutes.rawApiRoutes` and `adminRoleAccessRoutes.access` own their fields.
See the [AWX supported boundary](safety.md#write-gates-by-tool) before enabling its write switch or migrating saved legacy settings.
See [GitHub setup and limitations](tool-credentials.md#github) before activation.
See the [Tenable One supported boundary](tool-credentials.md#tenable-one) before enabling its operation allow-list, including export jobs.
See the [Hybrid Analysis supported boundary](safety.md) before enabling its operation allow-list and [credential setup](tool-credentials.md#hybrid-analysis) before activation.
See [Check Point setup and commissioning](tool-credentials.md#check-point-email-security) before activation; enable only exact intended writes and independently selected downloads.
Check Point uses the same artifact mount, global capacity, expiry and revocation contract as Hybrid Analysis, with a 50 MiB native limit and host-owned download confirmation/evidence.
The owner commissions live authentication, permissions, scopes and hash availability through Artium after the complete build; local checks use fakes only.
For a new AWX instance, enter its name and controller HTTPS origin in **Add instance**, then open the instance.
For an existing instance, choose **Save controller address** first when changing the origin.
This saves only the address before first sign-in; changing an existing address removes its previous token and certificate trust.
Choose **Inspect certificate** for that saved endpoint and follow the [certificate review and scoped trust flow](#trusting-one-tool-from-the-administration-ui) when required.
Then choose password sign-in, enter the username and password and choose **Save connection**.
Until a token is saved, the credential remains unconfigured and ordinary calls cannot use the address-only record.
The same sequence applies when switching controllers; the paste-a-token path remains available.
See the [hosted credential contract](credential-standard.md#per-tool-host-facing-schemas) for the one-time token exchange and password handling.
See the [write capability boundaries](safety.md#write-gates-by-tool) for Graph and Vectra grants and native gates.
Write-policy changes, including changes through the Advanced tab or complete credential replacement, commit atomically with a dedicated [write-access audit event](admin-guide.md#audit-screen-and-api).
Stale revisions never mutate settings, and an audit failure rolls back the change.
Tool lists and health responses report `readOnly`; LDAP remains fixed read-only.
GitHub writes require Artium-owned preview/confirmation, and exact administrator-selected operations while [Restrict commands](safety.md#restrict-commands) is on; see [GitHub setup](tool-credentials.md#github) for the tiers and interrupted-write recovery.
Existing explicit write opt-ins are preserved; omitted grants remain off.
The write-access endpoint rejects changes for LDAP with the fixed read-only reason.
See the [Falcon capability boundary](safety.md#azure-falcon-and-vectra-reads) for named and passthrough write gates.

For shared-credential rotation, obtain the replacement through the owner's approved process, then open the tool at `/admin/tools`.
SSH uses the [dedicated rotation flow](#ssh-rotation) rather than the shared-credential editor.
Follow the [credential editor guidance](admin-guide.md#browser-administration) for guided fields and combined certificate PEM uploads.
Use “Test connection” on the instance page to test the replacement with the fixed harmless read before enabling it; see [save-and-test behavior](admin-guide.md#browser-administration) for testing during a save.
Check cached health and a permitted fake read, then revoke the old upstream credential through the owner's process after acceptance.
AWX username-and-password sign-in mints a personal access token during credential save.
AWX also supports [managed PAT creation and revocation](commands.md); these paths have fake-controller acceptance only.
Live credential issuance and revocation remain owner acceptance steps; other tools use the owner's upstream process.
Credential replacement advances credential and tool revisions, clears health, and invalidates old Azure resource-token cache entries.
The [credential-save contract](../src/shared/api.ts) (`adminToolRoutes.save`) owns API request fields, retention, identity-change restrictions and revision requirements.
This API uses the same authorization, encryption, audit, health refresh and cache invalidation as complete replacement.
Failure to commit the audit event rolls back the local replacement.
Rotate upstream credentials separately from the offline database master key.
See [browser administration](admin-guide.md#browser-administration) for native-settings guidance and the live-results and maintainer-approval requirements before enabling Graph on a running installation.

Check liveness and readiness through the trusted endpoint:

```sh
if [ -n "${ARTIUM_AXI_CA_FILE:-}" ]; then
  set -- --cacert "$ARTIUM_AXI_CA_FILE"
else
  set --
fi
curl --fail "$@" "$ARTIUM_AXI_URL/health/live"
curl --fail "$@" "$ARTIUM_AXI_URL/health/ready"
```

Both return `status: ok` when healthy; readiness returns HTTP 503 when local migration-table access fails.
These checks do not test remote services or reload the key.
Use doctor for the [CLI diagnostics](client-reference.md#toon-output-behavior), including separate TLS-verification and liveness results and cached tool health.
The following shared-credential health schedule does not apply to SSH or Shodan.
For SSH, use [per-host authentication checks](safety.md#ssh-reads).
Shodan account checks use `info` only on an explicit **Test connection** or save-and-test request; see the [default test selection on saving](admin-guide.md#browser-administration).
Startup, scheduled refresh, credential replacement alone and settings or trust changes do not trigger Shodan checks.
After configuration changes, a current cached health result requires an explicit test.
If Shodan package verification returns `SPAWN_FAILED`, restore the pinned package through the normal deployment process rather than bypassing the [integrity check](safety.md#shodan).
Background checks for enabled configured instances of enabled tools become due on the first 10-second tick after startup, then normally 15 minutes after each check completes.
Reachability failures (`UPSTREAM_NETWORK_FAILED`, `TIMEOUT`, `TEMP_UNAVAILABLE`) retry early per instance: consecutive failures wait 1, 2, 4 and 8 minutes after completion, then stay at the normal 15-minute interval.
Success resets the retry backoff; authentication, TLS and configuration failures use the normal interval.
Runner admission failures also use the normal interval, except that queued checks rejected with `TOO_MANY_CALLS` stay due for a later tick.
See [runner admission](#runner-admission) for the shared capacity and queue contract.
Credential and certificate-trust changes request a fresh check for the affected enabled configured instance without a manual test.
Native-settings and write-access saves request a fresh check for one eligible enabled credential instance when instances exist.
While that check is running or queued and no current cached result exists, tool lists and administrator health responses report `checking` instead of `unknown`, including while waiting for runner capacity.
GitHub device connection explicitly checks the new credential identity and revision even when the tool is disabled.
If the runner admission wait expires or another check is in flight, the credential remains saved with a revision-bound `TOO_MANY_CALLS` result and a configuration-stage diagnostic.
The existing health refresh mechanism retries that credential identity and revision once capacity is available, including for disabled tools; a deleted and recreated credential does not inherit the pending check, even if its revision matches.
Disabled tools retain their `disabled` health status while exposing the recorded check's revision, timestamp and error details.
Results superseded by a later configuration change cannot change the schedule or cached health, even when the credential revision is unchanged.
At most two background checks run at once, including replacement checks; work deferred by this cap stays due for a later tick.
Manual tests and background checks share the one-check-per-tool exclusion and runner admission rules.
The schedule is fixed, not operator-configurable; [healthDefaults](../src/server/config.ts) owns the executable constants.
Use “Test connection” on the instance page for a current check and inspect cached health at `/admin/tools` and safe error codes in Tools and Audit; never log secret values to diagnose a failure.

### SSH rotation

Use [SSH setup](tool-credentials.md#ssh) to manage dedicated credentials and host trust.
For replacement, supply the complete new credential; omitted secrets are not retained.
At `/admin/ssh/credentials`, choose **Use a private key** and enter the replacement key and optional passphrase, or choose **Use a password** and enter the replacement password.
Either method can replace the other; the username remains on the host's account.
Replacement advances the encrypted credential revision and never returns stored secrets.
Any credential revision change fences its bindings, closes their live connections and interrupts active commands; inspect remote state before preparing another uncertain command.
For server-key rotation, independently verify the replacement, save it alongside the old key in the host's Edit sheet on the SSH tool page, check authentication with `artium-axi ssh-axi doctor <host>` as a granted caller, then remove the retired key after acceptance.
At most two approved server keys may overlap, and all resolved addresses must remain approved.
Reload after each save to obtain the current revision; a stale edit must be reviewed against the latest state before resubmission.
Deleting a credential removes every host account that uses it. Deleting a host removes its accounts and every level a role gives it.
Recreating either ID advances its retired revision, so old drafts remain stale.
Local fake-service checks do not establish live host acceptance; upstream key installation and retirement remain owner operations.

### Troubleshoot a failed tool call

Read the tool's output and follow its `code:` and `help` lines.
For a non-zero tool exit, keep the stderr request ID described in [client output behavior](client-reference.md#toon-output-behavior).
Artium errors include a server `requestId` in their TOON error envelope; follow `next`.
Every server response also carries `x-artium-request-id`, and browser error pages display the ID.
Client-local failures have no server request ID; follow the [client error guidance](client-reference.md#toon-output-behavior).
If a write returns `OUTCOME_UNKNOWN` or `UNKNOWN_OUTCOME`, check the affected upstream state before sending it again.
Use the returned read-back command when available, and inspect related resources and any additional pages.
A native diagnostic can also accompany an `UNKNOWN_OUTCOME` terminal audit record. See [Audit screen and API](admin-guide.md#audit-screen-and-api).
For Home Assistant, if a REST or WebSocket write reports that the outcome is unknown after a timeout or lost connection, read the affected state on the same instance before retrying.
When escalating, send the administrator the request ID, tool name and time, without credentials or potentially sensitive command output.

Administrators can open `/admin/audit?requestId=<id>` to inspect run-start and run-terminal evidence for admitted runs, or denial evidence for refused calls.
Expand the terminal row for any retained failure diagnostic; see [diagnostic storage and retention](#scripted-administrator-sessions).
Use `/admin/audit?failed=1&tool=<tool>` to find recent failed runs.
See [Audit screen and API](admin-guide.md#audit-screen-and-api) for filter semantics, recorded fields, API queries, pagination and exports.
For a credential, TLS, DNS or network problem, use **Test connection** on the instance page for a current secret-scanned diagnostic.

Search `docker compose -f compose.example.yaml logs --timestamps artium` for the request ID to find the `run` event and any related `error` event.
Operational logs are JSON lines on stderr with `ts` (UTC), `level`, `event` and `requestId` (`null` for events without request context, including lifecycle events).
Background credential checks use a generated request ID shared with their audit records.
Each tool call emits one `run` record with the tool, outcome, exit code, error code, duration, output byte counts and truncation flag, without arguments, stdin or output text.
`startup`, `listening` and `shutdown` identify the server lifecycle; `retention` errors identify the affected store in `target`.
`artifact-cleanup` errors mean new artifact admission is blocked; `trusted-ca` warnings report `CA_EXPIRING` or `CA_EXPIRED`, so inspect the configured bundle's certificates.
The optional audit stream remains on stdout, separate from operational logs.
For `INTERNAL_ERROR` and `SPAWN_FAILED`, the `error` event carries additional safe diagnostics.
The server's stderr JSON line contains `requestId`, a sanitized `errorClass` and the matched route template in `route` (or `(unmatched)`), without actual path parameter values, query strings, request bodies, secrets, certificate contents or error messages.
When available, `errorCode` is a bounded Node errno token such as `ENOENT`; `frames` contains at most five application `dist/` or dependency `node_modules/` file:line locations without function names or messages.
Startup failures also include these safe fields when available and retain the Artium error code for known configuration failures.
Schema validation failures also include `validationFields`, limited to recognized certificate field names; this array can be empty.
These diagnostics leave response error codes unchanged and are separate from audit records.

### Falcon RTR execution

See the [Falcon capability boundary](safety.md#write-gates-by-tool) for exact grants and native execution rules.
Previously saved choices retain their narrow meaning: legacy `allowWrites: true` grants only `rtr run`, and other operations require an explicit selection.
Keep writes off until the required commands, API permissions and independent profile RTR opt-in have been reviewed.
Preview with `artium-axi falcon-axi rtr run <device_id> --command '<complete command>'`, then repeat with `--execute --confirm '<device_id>:<complete command>'` exactly.
The native command restriction still applies, and every run must delete its session during bounded cleanup.
Device custody remains held across users and aliases until cleanup and process-group settlement finish.
Do not remove shared RTR lock state while a controller or its child may still own it.
After an uncertain outcome, inspect native session/audit history and durable journal evidence before starting another execution.
Keep existing Falcon journals intact for audit reconciliation and [retention and export](#retention-and-export).
See [supported Falcon capabilities](safety.md) and [upstream permissions and licensing](tool-credentials.md#falcon).

### Falcon exclusion removal recovery

Check the exclusion list before attempting another removal if the outcome is uncertain, the second read fails, or the result is `PENDING_REMOVE`.
When the output includes a reconciliation query, keep its `--query` argument and run it through `artium-axi --instance <instance> falcon-axi identity graphql`, using the same managed instance as the removal.
Retain the named command's native journal for [audit reconciliation](#retention-and-export).
If a Falcon passthrough write has an uncertain result, inspect the affected upstream state through the same instance before retrying the write.

### SSH execution recovery and retention

After an interrupted or uncertain SSH submission, use the [execution status commands](commands.md#ssh) before taking further action.
Never automatically resubmit the command; inspect remote state before preparing another command, including after an `unknown`, `timed_out` or `cancelled` outcome.
A server restart marks unfinished executions `unknown` without replaying them.
Recovery follows the [current caller and session-family access boundary](safety.md#ssh-reads); signing in again does not restore access to an earlier family's results.
`NOT_FOUND` can mean an unsubmitted preparation, unavailable ownership/access or expired metadata, and does not establish that no remote effect occurred.
After an administrative change interrupts a command, inspect remote state under the same recovery guidance.

The CLI saves command-free receipts in `artium-axi/ssh-executions/` under the [client session base directory](client-reference.md#client-settings), including for managed sessions.
The directory is mode 0700 and receipt files are mode 0600; unsafe ownership, permissions or symlink ancestry refuse custody with `SESSION_STORAGE_UNAVAILABLE` before new submission.
Each receipt contains the server URL, host and signed request key; filenames use the request key's SHA-256, and `latest.json` selects the latest locally saved preparation.
A receipt proves local preparation was saved, not that submission or execution succeeded.
For concurrent commands, retain explicit request keys or execution IDs instead of relying on `latest.json`.
Receipts are not automatically pruned, and another server URL returns `SESSION_SERVER_MISMATCH` when recovering the latest receipt.

The SQLite `ssh_executions` table retains sanitized exact commands, ownership, endpoint and binding revisions and terminal metadata for 90 days after completion.
`ssh_execution_results` retains encrypted output samples of at most 8192 bytes per stream for 14 days after storage.
Cleanup runs at startup, hourly and on authenticated SSH execution requests; expired output leaves metadata and stream counts available until metadata expiry.
Ordinary audit events exclude command content, credentials and output; execution status reads record `ssh-execution-read` audit events.
After [requesting cancellation](commands.md#ssh), inspect remote state before another uncertain command.
Use `/admin/ssh/audit` for administrator-only escaped output inspection and paginated metadata-only exports.
Each page contains up to 50 executions; follow **Older executions** to inspect and export earlier pages.
Exports include sanitized command text and ownership/binding metadata but omit output samples; each page also includes the latest 100 connection events and denials.
Execution, connection and audit reads and every export are recorded.
Retained connection events expire after 90 days and do not contain credentials or output.
Active pruning does not remove snapshots; before commissioning, define and test snapshot and recovery-key disposal that respects both retention windows.
Reusable transports use a separate worker and profile under the [connection access and lifetime boundary](safety.md#ssh-reads) and are discarded on restart.
Policy and identity changes fence affected workers and remove their private profiles before acknowledgement; after restart, explicitly open a new connection only after reconciling uncertain remote work.
SSH credentials and retained output participate in master-key rotation and database backup/restore; protect snapshots under the [backup retention policy](#backup-restore-and-upgrade-rollback).
Restore invalidates the original sessions, so restored execution metadata preserves history without granting a newly signed-in family access to the old results.

## Retention and export

Technitium, AWX, Azure DevOps, Kubernetes and Proxmox protected results stay in process memory and are not persisted or backed up.
The executable limits are owned by `protectedResultLimits` in [server configuration](../src/server/config.ts); consult it for result size, per-user and server-wide capacity, and reference lifetime.
Delegated families together may reserve at most two protected results per creator within the shared per-user capacity.
Proxmox S4 results additionally enforce the native frame bound described in the [private delivery contract](client-reference.md#proxmox-private-results); SPICE uses the raw-byte subtype described there.
Malformed, oversized or misbound native frames yield no retrievable result and require uncertain-write recovery.
Consuming, canceling, clearing or expiring a result releases its stored bytes and expiration timer; server restart removes all pending results.
Protected result routes accept GET for retrieval and return 404 to HEAD without consuming the result.
At capacity, new result-producing calls return `TOO_MANY_CALLS`; retrieve outstanding results or wait for expiration before retrying.
For `OUTPUT_LIMIT` on a read, narrow the native query where supported.
An AWX `job stdout --download` above the result size returns `OUTPUT_TOO_LARGE`; read ranges with `--lines` or the failing tasks with `job events --failed`.
An Azure DevOps pipeline artifact over the protected result limit returns `SIZE_LIMIT` and states the limit in bytes.
Use the Azure DevOps web interface for larger artifacts or when the command returns `REDIRECT_REFUSED`.
A consumed, expired, wrong-user, wrong-operation or superseded-credential reference returns `NOT_FOUND`; delegated results also require the original exchanged session family.
For Technitium, repeat the permitted read to obtain a new reference.
Never repeat a Technitium mutation to recover an expired result; follow the recovery guidance below.
For an unavailable AWX stdout result, repeat `job stdout <id> --download <name>` to obtain a new reference; controller permission denials or missing jobs return an upstream error without a result.
For an expired or consumed Azure DevOps artifact result, repeat the [artifact download command](commands.md#azure-devops-pipeline-artifacts) to obtain a new reference.
Retrieval also rechecks authentication and current tool access, so reauthenticate or ask an administrator to restore access when those checks fail.
For AWX, a missing token result does not undo token creation: inspect controller token state before retrying a failed, malformed or uncertain creation, or one whose result is no longer retrievable.
The pinned CLI has no token-list command; use the controller's token administration to reconcile, and revoke an unwanted token through the [managed revoke flow](commands.md) when its numeric ID is known.
After an interrupted user rename, reconcile with `user list` and `user show <new-username>` before retrying.
For Proxmox, an unavailable result or interrupted private delivery does not undo the mutation or authorize credential recreation or confirmation replay; reconcile the native journal and inspect provider state before preparing another write.
See [AWX result retrieval](commands.md) and its [security boundary](safety.md#write-gates-by-tool), [Technitium result retrieval](commands.md#technitium-dns) and its [confidentiality boundary](safety.md#storage-and-execution-boundaries), [Kubernetes credential delivery](commands.md) and its [capability boundary](safety.md#kubernetes-reads), or [Proxmox private delivery](client-reference.md#proxmox-private-results).

SQLite audit retention runs at startup and daily, deleting events strictly older than the captured 90-day cutoff in batches of at most 500.
Each batch commits its count and cutoff with the deletion.
The runner creates isolated run directories for Azure, Graph and Vectra at `<configured write-log path>.runs/run-*/`.
Native write evidence, when emitted, goes to `writes.log` in that directory.
At startup and daily, retention removes run directories whose modification time is strictly older than 90 days, after validating any journal present.
Graph and Vectra keep each run's native intent/outcome entries together; the legacy Vectra journal still retains paired entries with its existing daily cutoff.
For passthrough writes, see [write recovery](#troubleshoot-a-failed-tool-call) and [audit action classification](admin-guide.md#audit-screen-and-api).
Graph mail downloads instead retain native intent/outcome journals at `<configured write-log path>.<transferId>`; run-journal retention does not prune these files.
Falcon write executions use isolated run directories at `<configured write-log path>.runs/run-*/`, with native journal evidence in `writes.log` when emitted.
These directories expire under the same 90-day retention.
Passive reads and write previews create no isolated run journals.
Tenable, Hybrid Analysis and Check Point named writes each keep one shared native journal at `<database directory>/tool-logs/<tool>/writes.log` so sequential and concurrent invocations retain native intent replay protection.
Check Point downloads use host-owned transfer audit evidence with empty native journal fields; the upstream downloader emits no native journal.
These journals are not pruned by run-journal retention.
Tenable and Hybrid Analysis reserve intent IDs indefinitely; deleting old entries would allow a previously reserved intent to execute again.
Keep their shared journals and adjacent lock files intact, including across restarts.
Check Point's shared journal uses audit IDs rather than the legacy Vectra intent-key format and remains outside automatic retention.
Successful reads for these tools report `read`; executed writes report `write` only when the output's native audit ID matches an intent in the journal, otherwise `unknown`.
Tenable's adjacent `profiles/` directory stores stable configuration files containing secret references; secret values remain in per-call environment variables.

Technitium retains native intent and outcome entries at `<database directory>/tool-logs/technitium-axi/writes.log.d/<confirmation-digest>.json`.
Preserve this private directory with database backups; deleting entries discards replay protection, and no automatic retention prunes them.
Entries retain operation identity, state and keyed hashes, plus preflight topology for cluster recovery; input secrets and response bytes are not journaled.
Keep the original input, confirmation digest and native audit ID after any uncertain write or failed result delivery.
When a validated completed receipt is available but later publication, private-file handling, cleanup or terminal auditing fails, the Artium error's `recovery.receipt` preserves the native audit ID, status and recovery fields without response bytes.
Use that receipt even when the outer error reports an access or credential refusal; completion does not restore result access or authorize replay.
When terminal auditing succeeds, `native_audit_id` and `native_journal_result` retain the same completed outcome for administrator inspection.
For operations supporting native postcondition reconciliation, use the [reconciliation command](commands.md#technitium-dns) with the original input and binding; the current host and native write grants are required as they are for the write itself.
Reconciliation never resends the mutation and cannot recover private response bytes.
Other operations require trusted read inspection of the selected target; changed-binding cluster recovery remains subject to the [capability boundary](safety.md#technitium-dns).
After timeout or cancellation, a cleanup failure remains secondary to the original uncertainty guidance; never replay a mutation or obtain a fresh preview to bypass its journal claim.

Shodan stream sessions keep bounded output in server memory; events expire individually according to the effective retention policy, and capacity pressure evicts the oldest unread events with loss reported on the next read.
After worker cleanup, unread events remain available until their individual expiry, while session metadata remains until `retainedUntil`.
Stopping or expiry releases the active session slot after cleanup, but reserved event and byte capacity remains held until session retention ends, even if all output has been read.
For `TOO_MANY_CALLS`, stop unused active sessions, wait for retained sessions to expire, or ask an administrator to review the [session quotas](tool-credentials.md#shodan).
Relevant policy, credential, trust or sign-in-family changes invalidate pending plans and discard active sessions and their output.
Shutdown discards all sessions; restart never resumes them or restores their output and removes abandoned `session-*` directories under `<database directory>/tool-logs/shodan-axi/sessions/`.
Private worker files are removed after worker settlement; the directory is temporary state, not a recoverable output archive.
Use the [session commands](commands.md#shodan) to inspect status, consume output and stop a session.

Shodan scan results remain in server memory until the collection session's `retainedUntil`; without that deadline, retention runs from local completion for the reserved session retention interval, or fifteen minutes for submission without collection.
Save the CLI's final result; it is not a durable scan archive.
Shutdown or relevant authorization changes discard collections and their results; restart removes abandoned `scan-*` directories under `<database directory>/tool-logs/shodan-axi/collections/` without restoring results or resuming work.
A submitted scan may continue upstream after local collection fails; Artium does not request vendor cancellation.
After a partial result or lost response, inspect upstream scan state with `artium-axi shodan-axi scan list --json` or, when a `scanId` was returned, `artium-axi shodan-axi scan status <scanId> --json` before considering another submission.
When multiple instances are available, select the original instance with `--instance <name>` before `shodan-axi` for these checks.
A missing scan ID does not prove submission failed.

Shodan write plans expire as described in the [command reference](commands.md#shodan-confirmed-writes) and are discarded on relevant binding changes or shutdown; startup removes abandoned private directories under `<database directory>/tool-logs/shodan-axi/writes/`.
After `OUTCOME_UNKNOWN`, `READBACK_UNVERIFIED` or a lost response, inspect the relevant upstream alert, notifier or organization state before considering another change.
The returned native outcome includes completed and unsent steps when available; a failed readback does not establish that the mutation failed.
Save the result, then read the affected object before another preview: `alert list`, `alert info <id>`, `notifier list` or `org info`.
For `alert domain`, `alert import` and `alert clear`, compare the live alerts and notifiers with the result, because earlier steps may have applied.
Select the original instance with `--instance <name>` before `shodan-axi` for these checks.

Shodan export jobs keep one gzip file under `<database directory>/tool-logs/shodan-axi/exports/export-<id>/` until it is retrieved once or the `exports` retention interval ends, counted from completion.
A user may hold two export jobs and the server eight; a user may also hold eight pending previews and the server 128, including previews in progress.
A pending preview holds a private directory until its confirmation is used or expires after fifteen minutes.
An incomplete export stays retrievable and is reported as `partial`; a failed export keeps no file.
Retrieval deletes the file whether or not the transfer finishes, so start a fresh preview and confirmation after an interrupted transfer.
The `artium-axi shodan-axi download` and `alert download` commands retrieve once; a save that fails verification or a path check after retrieval does not create or replace the destination and needs a fresh export.
Shutdown or relevant authorization changes delete pending previews and retained files; restart removes abandoned `export-*` directories without restoring them.
For `TOO_MANY_CALLS`, retrieve or wait out earlier exports, or wait for pending previews to expire.

Kubernetes native mutation requests persist under `<database directory>/tool-logs/kubernetes-axi/workflow/` in private scopes bound to caller, sign-in family and credential revision.
Each call removes its temporary SecretRef profile after process settlement; the native request plan, signing key, atomic claim and outcome remain together without copying claims between call directories.
These plans can contain original resource payloads, including Secret data; protect the directory with the database and inspect only through the caller's saved preview.
Startup and daily maintenance remove scopes inactive for more than 90 days, after their sign-in families have expired.
After an uncertain confirmation, inspect the native result and current resource state; repeated confirmation never resends a claimed mutation, and unfinished work needs a fresh preparation and digest.

Kubernetes workspaces and byte sessions are separate temporary capabilities under `<database directory>/tool-logs/kubernetes-axi/workspaces/` and `byte-sessions/`.
They belong to one caller, sign-in family and credential revision; startup removes abandoned files and never resumes or replays a session.
Workspaces accept at most 100 regular files, 100 MiB per file and 250 MiB total, with four reservations per user and eight globally.
Their default lifetime is five minutes, bounded to thirty minutes; every upload must match its declared size and SHA-256.
Configure byte session access through the [Kubernetes access settings](admin-guide.md#browser-administration).
Keep Allow writes off until the intended mutation kinds are authorized.
Each session owns one operation and one worker, with no reusable transport or later command on that worker.
Sessions retain at most 1 MiB of stdout/stderr within a 64 MiB observed-output limit, have a five-minute default and thirty-minute maximum lifetime, and reserve four slots per user and eight globally including retained results.
Cancel unused sessions to release a slot; expiry, revocation, shutdown and cancellation terminate workers and remove private profiles before cleanup is acknowledged.
Port forwarding needs `port-forward` to be allowed, plus Allow writes and effective write access to the instance.
Confirm the native preview before attaching `tunnel`; only approved remote ports are accepted and client listeners bind to 127.0.0.1.
Forwarding data is opaque traffic and is never retained as session output or audit content.
For service-account token issuance, additionally enable `acquireCredential: true` in advanced native settings.
Keep it disabled unless token acquisition is intended.
Tokens use native prepare/preview/confirm and a separate private runner pipe; ordinary stdout/stderr and audit contain no token bytes.
Use the [credential delivery command](commands.md) to consume the protected reference.
The reference uses the `protectedResultLimits` lifetime above; retrieval requires the original caller, sign-in family, credential revision and current write/acquisition settings.
An otherwise valid reference from a different sign-in family returns `NOT_FOUND`; disabling writes or credential acquisition returns `FLAG_BLOCKED`.
Do not retry an uncertain native token request or a failed consuming delivery; reconcile the saved native outcome before issuing another credential.
Completed copy artifacts remain private until session expiry or cancellation and are scanned and hash-verified before delivery.
Use `session list` after a lost start reply and `session show` or `session output` after an interrupted confirmation; inspect remote state before creating another uncertain operation.
These temporary handles and results do not survive restart, and a missing handle does not prove that remote work was undone.
Local downloads require a new absolute filename in an existing private directory and publish only after byte count and digest verification.

Proxmox retains native preview, intent, claim and outcome records beneath `<database directory>/tool-logs/proxmox-axi/writes.log.d/`.
Keep that complete private directory, including its fingerprint key, with database backups; deleting claims discards replay protection and deleting the key invalidates retained ownership and confirmation bindings.
Only metadata and keyed fingerprints persist; operation inputs and authentication SecretRefs remain per-call and are removed after process settlement.
Native profile grants and administrator host grants are independent; both default to no operation authority.
Use owned `journal show/reconcile <id>` and task status/log/wait with `--journal <id>` after uncertain acknowledgement or runner termination, never repeat a consumed confirmation.
Native reconciliation records observations and may retain uncertainty; inspect provider state before preparing a new mutation.
Records bind caller, sign-in family and credential/settings revision; changing policy or credentials requires a new preview and owner scope.
There is no automatic pruning of native claims; monitor their growth and preserve unresolved records.
For credential setup and automatic sign-in requirements, see [Proxmox setup](tool-credentials.md#proxmox); the [custody amendment](credential-standard.md#proxmox-memory-authentication-and-protected-result-amendment) owns authentication retention and invalidation.
For native `AUTH_SESSION_REQUIRED`, the operation forbids API tokens: an administrator must configure an authorized username/password credential, and TFA accounts cannot use that branch.
For `AUTH_REQUIRED` or `AUTH_SESSION_INVALID`, ask an administrator to verify the stored credential; users have no separate PVE sign-in command.
The failed operation is not retried automatically; reconcile its durable journal before further write action.
For private-result expiry and uncertain delivery, follow the [retention guidance](#retention-and-export); for unavailable transports, see the [capability boundary](safety.md#network-appliance-reads).

Proxmox managed streams use `ARTIUM_PVE_TRANSFER_BYTES` (default and maximum 8 GiB), `ARTIUM_PVE_STREAM_MS` (default five minutes, maximum thirty minutes) and `ARTIUM_PVE_DUPLEX_IDLE_MS` (default thirty seconds, maximum thirty minutes).
Values must be positive safe integers; invalid settings prevent stream registration.
Duplex direction payloads are additionally limited to the smaller of the transfer quota and 64 MiB, with 1 MiB native messages.
Private-result-producing streams are bounded to five minutes; password-authenticated calls also end when their selected ticket expires and never reacquire inside an active operation.
Uploads are bounded to the smaller of the transfer quota and the existing 250 MiB per-source staging bound; SPICE is bounded to the smaller of the transfer quota and the 4 MiB private-result limit.
Proxmox admits at most four staged sources and 1 GiB reserved in total, plus two streams per user and sixteen globally.
Delegated sessions together may hold at most one stream per creator, leaving a slot for the creator's own work.
Provision this additional staging capacity beside the database before enabling uploads; private `byte-streams` directories are removed after each call and abandoned owned directories are removed before startup admission.
Cleanup must finish before reservations are released, and an interrupted upload or console retains native recovery rather than replaying a mutation.
Use [stream limits and private descriptors](client-reference.md#proxmox-managed-streams) to inspect the effective contract.

UniFi keeps native request claims and observations in private directories beneath `<database directory>/tool-logs/unifi-axi/writes.log/`.
Keep these durable records with the database; removing them discards native request-ID replay protection.
The native records contain hashes and sanitized selectors, never uploaded JSON bodies or credential values.
Records are scoped to caller, sign-in family and credential/settings revision; only the same current scope can inspect or reconcile its receipt.
Disabling writes blocks execution immediately, while recovery remains read-only; a policy revision change requires a fresh preview and scope.
Read-only reconciliation can retain an unknown outcome and never resends a claimed request.
There is no automatic pruning of these native records; monitor their growth and do not delete unresolved claims as routine cleanup.

Gitea keeps its shared dispatch journal at `<database directory>/tool-logs/gitea-axi/writes.log` and native receipts and attempt guards in the adjacent `write-receipts/` directory.
These files survive calls and restarts and are not automatically pruned; preserve them together when backing up or recovering write state so replay protection remains intact.
For an uncertain Gitea API write, follow the [remote state check](#troubleshoot-a-failed-tool-call).
After an uncertain named Gitea write, including native `WRITE_OUTCOME_UNKNOWN` and `WRITE_INCOMPLETE`, use `artium-axi gitea-axi write reconcile UUID` with the preview's confirmation UUID to inspect the receipt and current remote observations.
`WRITE_INCOMPLETE` means that earlier steps were applied and a later step was refused or not sent.
A named write that Gitea refused at its first step reports `AUTH_REQUIRED` or `PERMISSION_DENIED` and changed nothing.
The native guards keep refusing the same write in all of these cases, also after reconciliation.
Reconciliation remains available when writes are disabled, subject to the current tool grant and managed credential.
Do not retry the mutation or delete its receipt or attempt guards; native guards refuse redispatch.
Gitea attachment downloads use host-owned transfer evidence with empty native journal fields, separately from mutation receipts.
After an uncertain download, inspect transfer delivery and client-save evidence; a missing save receipt is unconfirmed, and downloads must not be retried automatically.
BeyondTrust executed mutations persist a redacted host `intent.json` before starting the child at `<database directory>/tool-logs/beyondtrust-axi/writes.log.runs/run-*/`.
Native intents live under that run directory's `beyondtrust-axi/writes/`; these directories survive runner cleanup and expire at startup and daily when the run directory's modification time is strictly older than 90 days.
Retention validates the host intent and any native intents before removing the whole directory.
Reconcile an ambiguous write using its native intent ID when available, otherwise its host intent ID, together with the affected remote state.
BeyondTrust downloads use host-owned transfer evidence with empty native journal fields; see [client usage](client-reference.md#beyondtrust-pm-cloud).
Retention leaves malformed Azure, Graph, Vectra, Falcon and BeyondTrust native journals untouched and reports `AUDIT_UNAVAILABLE`; investigate before assuming export is complete.
Cleanup continues for independent run journals and tools even when another journal or SQLite audit retention fails.
Monitor free space on the persistent `/data` volume and track growth under `<database directory>/tool-logs/`, especially the unpruned shared journals and Graph mail-download journals.
Set a capacity alert with enough headroom for writes and backups, and expand storage before it fills.
Do not delete replay-protection journals to reclaim space; reconcile malformed evidence before arranging cleanup.
AWX's upstream journal stays in its isolated per-call state directory and is removed with that directory after the call; Artium retains its host audit without a second persistent AWX journal.
AWX writes returning native `CONTROLLER_UNREACHABLE` or `SERVER_BUSY` are reported as `UNKNOWN_OUTCOME` because the controller may have applied the change before the response failed.
After an uncertain raw AWX write, inspect the resource targeted or created by the request, which may differ from the mutation URL.
After an unknown credential creation or copy outcome, including `team credential-create`, reconcile through `artium-axi awx-axi credential list --limit 100`.
After an unknown execution-environment create or rename outcome, reconcile through `artium-axi awx-axi execution-environment list --limit 100` and inspect the matching environment with `execution-environment show <id|name>`, including the new name after a rename.
After an unknown notification-template create or rename outcome, reconcile through `artium-axi awx-axi notification-template list --limit 100` and inspect the matching template with `notification-template show <id|name>`, including the new name after a rename.
Bulk host deletion returns `PARTIAL_OUTCOME` with `unconfirmed_hosts` unless the controller confirms every requested host as deleted, even after a 2xx response.
Every other requested host was confirmed deleted.
After an `UNKNOWN_OUTCOME` from `inventory host-bulk-create` or `inventory host-bulk-delete`, or a `PARTIAL_OUTCOME` bulk delete, reconcile through `artium-axi awx-axi host list --limit 100`.
If truncated, use `host list --all` within the CLI's row/page budgets or inspect individual hosts with `host show <id|name>`.
Do not replay the original hosts file unchanged.
Follow the returned read-back command and inspect the affected resources and any additional pages before retrying; absence from a bounded read does not prove the write failed.
There is no audit deletion endpoint or general export CLI.
See [Audit screen and API usage](admin-guide.md#audit-screen-and-api) for filtered review, pagination, CSV and JSON-lines downloads and read authorization.

For continuous export, set `ARTIUM_AXI_AUDIT_STDOUT=1` in the server environment and send its committed JSON-line records, containing exactly the persisted fields, to the owner's protected collector before retention expires.
The example Compose service uses Docker's `json-file` log driver with `max-size: 10m` and `max-file: 5` to bound local container logs, including the optional audit stream.
`docker compose -f compose.example.yaml logs --timestamps artium` remains available; rotated local logs are not a substitute for the protected audit collector.
SQLite remains authoritative if the optional stream fails; monitor collector failures and reconcile retained records through the audit API.
Key-rotation receipts are separate maintenance output, not audit export.
The owner selects collector storage, access, retention and deletion policy; no external collector is configured by this runbook.
See [backup retention](#backup-restore-and-upgrade-rollback) for audit data retained in snapshots.

## First administrator and offline recovery

Use the [first-start settings](admin-guide.md#server-settings-and-custody) in the administrator guide.
The username is trimmed and lowercased for lookup, must be nonempty without whitespace or control characters, and keeps the entered spelling as its display name.
The canonical name `synthetic-development-user` remains reserved and cannot be used for bootstrap or recovery.
Use the administrator guide's [local password rules](admin-guide.md#security-and-acceptance-boundaries).
For a source-based disposable first start after building, prepare the protected synthetic files and empty data directory, then run from the repository root:

```sh
ARTIUM_AXI_DATABASE_FILE=/absolute/path/copied-data/artium.db \
ARTIUM_AXI_MASTER_KEY_FILE=/absolute/path/synthetic-key \
ARTIUM_AXI_ADMIN_USERNAME=synthetic-admin \
ARTIUM_AXI_ADMIN_PASSWORD_FILE=/absolute/path/bootstrap-password \
pnpm start
```

The production listener is fixed at port 8080; use an isolated environment and stop the process with SIGTERM after rehearsal.
For Compose first start, uncomment the first-start environment block and both bootstrap-password secret entries in [compose.example.yaml](../compose.example.yaml) before creating the service.
Prepare both secret files with the runtime ownership described above.
The master-key secret alone does not bootstrap a fresh store.
The store must be empty except for migrations and the default tool registry, and must never have been bootstrapped.
Startup commits the administrator and one-time marker atomically, with must-change set and no tool grants.
Remove the bootstrap settings after first start.
Later starts ignore both bootstrap settings and never recreate an administrator, even when no enabled administrator remains.
A missing marker with existing account, role, credential, audit, rotation or changed tool data fails with `BOOTSTRAP_INCONSISTENT`.
Restore a consistent bootstrapped store and matching key.
Do not delete data or manufacture a marker to bypass the startup refusal.

The database prevents disabling, demoting or deleting the last enabled administrator.
Offline recovery can restore an existing, non-archived local account's administrator capability and access, reset its password and clear its lockout.
It sets must-change, revokes every existing CLI token and browser session for the account, and commits a durable audit event in the same transaction.
It also designates the recovered local administrator as break-glass so password access remains possible when SSO is enabled.
The event has action `recover-admin`, the account's internal ID as target and no online actor or password data.
The command does not create an account or bootstrap an inconsistent store.

During development, exercise recovery only on a copy of a disposable store with a canary password and key.
Real administrator recovery requires separate approval.
Stop the server, take a consistent backup and retain its matching master key separately.
After `pnpm build`, run:

```sh
ARTIUM_AXI_DATABASE_FILE=/absolute/path/copied-data/artium.db \
ARTIUM_AXI_MASTER_KEY_FILE=/absolute/path/synthetic-key \
node bin/artium-axi-server recover-admin --username synthetic-admin --password-file /absolute/path/recovery-password
```

For the equivalent stopped-store container command, use the same image, runtime UID and data volume as the server:

```sh
docker run --rm --network none --read-only --tmpfs /tmp \
  --mount type=volume,src=artium-data,dst=/data \
  --mount type=bind,src=/absolute/path/synthetic-key,dst=/run/secrets/artium_master_key,readonly \
  --mount type=bind,src=/absolute/path/recovery-password,dst=/run/secrets/recovery_password,readonly \
  --env ARTIUM_AXI_MASTER_KEY_FILE=/run/secrets/artium_master_key \
  artium-axi:local artium-axi-server recover-admin --username synthetic-admin --password-file /run/secrets/recovery_password
```

Supply an existing local username and readable files, never a password or key value in arguments.
Recovery checks the mounted key against the store's active key ID, authenticates every stored credential and takes the same maintenance lock as the server and rotation.
An unrelated key fails with `MASTER_KEY_INVALID` even if the store has no credentials or rotation history.
An audit failure rolls back the entire recovery.
After success, restart the server, sign in with the recovery password and change it.
Use the [CLI quickstart](client-reference.md#verified-client) or the administrator guide's [browser sign-in and forced password-change flow](admin-guide.md#browser-administration).

## Offline master key rotation

During the build, use only disposable stores and synthetic 32-byte key files.
Production key rotation requires separate approval.

1. Stop the server and take a consistent database backup, including retained audit and account data.
   Protect the backup as sensitive data.
   Keep the matching old master key separately from that backup.
   The online backup command below can also run before stopping; take the final pre-rotation snapshot after admission has stopped.
2. Mount the same data volume and both raw 32-byte key files in a one-shot container using the same application image.
   The new key must differ from the old key, and both files must be readable by the container's runtime UID.
   Set `ARTIUM_AXI_MASTER_KEY_FILE` to the old key file.
   Set `ARTIUM_AXI_DATABASE_FILE` if the store differs from `/data/artium.db`.
3. Run the maintenance command.
   It authenticates existing rows and commits every re-encrypted row, the active store key ID, a key-ID receipt and an audit event in one transaction.
4. Save the printed key-ID receipt, switch the server's mounted startup key to the new key and restart.
   Rotation does not update the saved `.env`; restart with the explicit new key so startup replaces the saved old key before relying on it again.
5. Check every configured adapter before retiring the old key.
   Retain the old key until backups encrypted with it expire.

For an already stopped disposable store, the exact container invocation is:

```sh
docker run --rm --network none --read-only --tmpfs /tmp \
  --mount type=volume,src=artium-data,dst=/data \
  --mount type=bind,src=/absolute/path/old-key,dst=/run/secrets/old_master_key,readonly \
  --mount type=bind,src=/absolute/path/new-key,dst=/run/secrets/new_master_key,readonly \
  --env ARTIUM_AXI_MASTER_KEY_FILE=/run/secrets/old_master_key \
  artium-axi:local artium-axi-server rotate-key --new-key-file /run/secrets/new_master_key
```

Use the same runtime UID and data-volume ownership as the server.
Replace `artium-data` in the invocation with the server's actual volume name; Compose normally prefixes it with the project name.
Replace the bind source paths with the absolute paths of the synthetic key files.
Maintenance does not require development authentication.
For local disposable-store work after `pnpm build`, run `node bin/artium-axi-server rotate-key --new-key-file <path>` with the same database and old-key environment settings.
Only key file paths go in arguments, never key bytes.

The server holds `<database>.maintenance` for its entire lifetime, including shutdown of active calls.
Offline rotation, administrator recovery and restore hold the same SQLite writer lock until they finish.
Online backup does not acquire this lock.
`MAINTENANCE_BUSY` means another server or maintenance process owns the store.
Never remove or replace the lock database to bypass contention.
The operating system releases the lock on process exit or crash.

An interruption before commit leaves the old encrypted rows and previous receipt unchanged.
Restart with the old key.
After commit, restart with the new key, even if no success receipt reached stdout.
The database's `key_rotations` table stores the old and new full SHA-256 key IDs atomically with the credentials.
The `store_metadata` row records the required startup key, and the latest rotation receipt must agree with it.
Inspect it with `SELECT old_key_id, new_key_id FROM key_rotations ORDER BY rowid DESC LIMIT 1` while the server is stopped.
Startup rejects a different key and reports the required full SHA-256 key ID in the `startup` error event's `requiredKeyId` field, including when no credentials remain.
The durable audit event uses action `rotate-key`, no user identity for offline maintenance, and the new key ID as its target.
Maintenance keeps its receipt output separate from the optional online audit stream.

## Backup, restore and upgrade rollback

After a task-owned image build is no longer needed, remove its built tag with `docker image rm <task-owned-tag>`.
On containerd-snapshotter hosts, build-cache cleanup cannot be scoped to one build by cache ID; removing the built image tag is the scoped cleanup step, although shared cached layers may remain.
Do not use global builder or system prune commands to clean up one build, and retain images still needed for rollback.

After `pnpm build`, run `node bin/artium-axi-server backup --out /absolute/path/protected-backups/pre-upgrade.db` with the source database and matching master-key environment settings.
The backup directory must already exist and be protected from other users.
The command uses SQLite online backup with a pinned read snapshot, so it can run while the server writes, including when the server holds its maintenance lock.
It validates schema, integrity, foreign keys, the active key ID and every encrypted credential before publishing a new mode-0600 file.
It refuses to replace an existing destination.
The backup includes encrypted platform and SSH credentials, retained SSH execution metadata and encrypted output, password hashes, accounts, roles, retained audit data and retained failure diagnostics, and must be treated as sensitive data.
Never copy only a live `artium.db` file: committed changes can still be in its WAL.
The master key is never bundled with the backup.
Save the printed full SHA-256 key ID, backup timestamp and the source image digest in a protected recovery inventory.

For supported migration histories, backup, backup verification and restore accept schema formatting differences that preserve definition tokens, including comments, spacing, ASCII case of names and keywords, and equivalent identifier quoting.
Missing required schema objects or differing definition tokens, including changed string literals, cause `STORE_SCHEMA_INVALID`.

For a container backup, use the matching image and runtime UID, mount the source volume at `/data`, the protected backup directory at `/backups`, and the matching raw 32-byte key read-only at `/run/secrets/artium_master_key`.
Set `ARTIUM_AXI_MASTER_KEY_FILE=/run/secrets/artium_master_key` and run `artium-axi-server backup --out /backups/pre-upgrade.db` in a one-shot container with `--network none --read-only --tmpfs /tmp`.
The source-volume directory must be writable by the runtime UID because SQLite may need its WAL shared-memory file.
The backup directory must be writable by that UID.

Choose a new, empty data volume, provision it for the same runtime UID with directory mode 0700, and keep its server stopped throughout restore.
Mount the backup read-only and the same matching master key separately.
Set the destination `ARTIUM_AXI_DATABASE_FILE` and run `artium-axi-server restore --from /backups/pre-upgrade.db` using the image matching the backup, with the same isolated one-shot container settings above.
For a local disposable restore, run:

```sh
ARTIUM_AXI_DATABASE_FILE=/absolute/path/new-data/artium.db \
ARTIUM_AXI_MASTER_KEY_FILE=/absolute/path/synthetic-key \
node bin/artium-axi-server restore --from /absolute/path/protected-backups/pre-upgrade.db
```

Restore refuses a running destination or a nonempty destination directory.
The maintenance lock file and its journal are the only permitted existing files; never delete them to bypass a running owner.
Restore validates SQLite integrity, foreign keys, supported migration history, the required key ID and authenticated credentials on a private copy before publication.
It migrates that copy to the restoring image's schema, removes all saved CLI access, refresh and password-change tokens, browser sessions, session families and reauthentication tickets, then publishes a durable mode-0600 database.
It also revokes every delegated token, including reusable tokens that had not yet been exchanged.
Thus even a token revoked after backup cannot authenticate after restore.
The source backup is unchanged.
Start the matching image with the new volume and key, sign in again, complete any restore review, and check credentials, roles and retained audit data before switching traffic.
Do not assume a restored login still works.

Every restore with this version opens the restore review at `/admin/access-restore`, and only administrators can sign in or keep a session until the review is closed.
Before restoring over a store that is being replaced, stop its server and run `artium-axi-server access-export --out /backups/access-export.json` against that store with its master key.
Use an existing protected directory for the new mode-0600 JSON file.
The export contains no credentials, but lists people, invitations, targets, tools with their settings and what each person can reach, so keep it protected with the backup.
Pass it to the restore with `--access-export /backups/access-export.json`.
The review then lists every enabled tool, enabled target, unlocked target, enabled person, unclaimed and unrevoked invitation, and access the backup has beyond the export.
It also has one line for each enabled tool whose limits differ from the export in either direction: its native settings, **Restrict commands**, and its Raw API mode and routes.
Limits stored inside encrypted credentials are outside that comparison.
An accepted line comes back when the tool's limits change again while the review is open.
A tool that is off gets no limits line, so check its limits before you turn it on later.
An export written by release 0.0.73 or earlier does not record these limits, so its review has one line for every enabled tool.
Check each of those tools' **Safety limits** and **Advanced** tabs before you accept its line, because that export cannot show whether the replaced store allowed less.
An export with recorded limits cannot be read by release 0.0.73 or earlier, so a restore with such an image runs without an export.
Use the offered reduction to remove a line or type its name to accept it.
Without an export, the restore revokes every open invitation, and administrators confirm the people on each role by typing the role name.
A person who is an administrator in the backup but not in the export gets a line that can demote them, and the last enabled administrator can never be demoted or disabled.
The review closes when its last line is resolved, and a review that starts with no lines is closed by an administrator from that page.
A restore refuses a backup that has not finished the move to the role-based access model with `STORE_SCHEMA_INVALID` and publishes nothing; restore it with release 0.0.70 and finish the move there first.

Before every upgrade, stop the server, take a pre-upgrade backup, and record the previous immutable image digest and matching key ID.
Restore that backup into a separate rehearsal volume using the candidate image and matching key to test its migration before touching the live volume.
Start the candidate only against the rehearsal volume, complete any restore review, and verify fresh login, credentials, role permissions and audit reads.
Migration 030 enables delegated token creation once for both new and upgraded stores, including stores where it was previously disabled, while preserving the lifetime cap and SSO sign-in window.
Administrators can disable creation on `/admin/tokens` after migration; that choice survives subsequent restarts.
See [delegated sessions](safety.md#delegated-sessions) for the creation switch's effect on existing tokens and revocation.
Migration 031 set its listed tools to `read` and enabled raw access on their existing role tool grants, preserving raw reads while refusing raw mutations.
Falcon, Tenable and AWX are not included in that migration; their raw access remains subject to the [default restrictions](safety.md#raw-api-access).
This is a one-time compatibility migration; tools and grants created afterward retain the default raw restrictions.
Migration 034 applies the same one-time treatment to Kubernetes, whose `native --` commands now require Raw API access: existing Kubernetes tool rows move to `read` and existing role grants gain raw access.
During upgrade acceptance, verify raw reads, permitted passthrough writes and expected refusals separately from named commands. See the [administrative limitations](admin-guide.md#server-settings-and-custody).
Existing delegated API selections become [read grants](safety.md#delegated-sessions) without a database migration.
Mint a new token using the [API write grant syntax](client-reference.md#delegated-tokens) where delegated writes are needed.
Review existing Raw API modes, route patterns and role raw grants on writable instances during upgrade.
An existing `read-writes` setting can admit the newly supported writes under the [Raw API access rules](safety.md#raw-api-access), even with the named write switch off.
Review writable SSH host grants against the [SSH execution boundary](safety.md#ssh-reads).
The write permissions form on Safety limits ignores a legacy Falcon `raw write` operation and removes it when write permissions are saved successfully.
Tenable's retired `raw-write` selection is also ignored and removed on a successful save.
If that was the only selected operation, the tab shows named writes as disabled.
Migration 032 prepares the store for named credential instances; see [credential instance boundaries](safety.md#credential-instances) for current administration and execution limits.
Existing credentials become `default` instances with an empty description, enabled and without the instance read-only flag, preserving their IDs, encrypted contents, revisions and update attribution.
Saved health records become keyed by credential ID, certificate trust stays attached, and existing role tool grants default to all instances.
The [baseline schema](../src/server/store/schema.ts) owns the storage constraints.
Migration 033 adds `role_tool_instances`, which lists the instances of a role's tool grant when that grant is limited to selected instances; existing grants stay on all instances, and removing a grant or deleting an instance removes its listings.
Administrators manage named instances through `/v1/admin/tools/:tool/instances` and `/v1/admin/tools/:tool/instances/:name`: list, create, read, change enabled and read-only flags, delete, replace or save the credential, test, and manage certificates under `.../certificates`.
Changes to an existing instance's flags or credential and deletion require the observed instance ID and revision; stale values fail with `REVISION_CONFLICT` without change.
Creation and credential changes also require the observed tool revision; certificate operations use their own inspection and revision checks.
Instance changes require administrator access and recent confirmation and are audited with instance attribution.
New instances start enabled and read-only, and their description, enabled and read-only flags are edited with `PATCH .../instances/:name`.
Kubernetes sessions and workspaces record the instance they were admitted on, and deleting an instance closes only the sessions and workspaces bound to it.
Shodan stream sessions and scan collections store the instance they were previewed on; changing or deleting one instance closes only its own sessions and collections.
For an enabled configured tool, cached health selects an error if any eligible enabled instance has a current error; otherwise it uses a current result only when all eligible enabled instances have one.
Discovery and doctor aggregate only instances usable by the caller; a cached result with an invalid error category is treated as absent until refreshed.
AWX instances with only an origin are excluded from this aggregation and background checks.
Background health checks take the enabled instances of a tool one at a time and skip disabled instances; each instance keeps its own cached result and diagnostic.
Shodan checks remain explicit, and a GitHub device connection can request a check even when the tool is disabled.
The GitHub device-flow start and AWX origin routes accept an optional `instance` and `expectedId` to act on a named instance.
The [API contract](../src/shared/api.ts) (`adminInstanceRoutes`) owns the input and response fields.
The Graph and Azure re-pin preserves retained tool configuration and credentials; no administrator edit is needed to refresh the displayed versions.
When an upgraded tool pin activates its credential schema, stored credentials are not automatically converted.
Replace any incompatible credential on its `/admin/tools/:tool` page using the current editor before enabling the tool; stored secrets remain hidden.
A successful migration alone is insufficient acceptance for an upgrade.
Retain the pre-upgrade backup and previous image until the upgrade is accepted and its recovery window expires.
If migration or acceptance fails, stop the candidate, restore the pre-upgrade backup into another empty volume using the previous image and matching key, verify it, then start that previous image on the restored volume.
Rollback loses changes made since the pre-upgrade backup; keep the failed-upgrade volume for investigation until the owner approves its disposal.
Never run an old image against the upgraded volume.
Startup refuses migration versions unknown to its image with `STORE_SCHEMA_INVALID`.
The current image creates a new store from one baseline schema and its later migrations, and upgrades only stores that finished the move to the role-based access model.
It refuses an unfinished store with `STORE_SCHEMA_INVALID` and leaves its contents unchanged.
After a crash, SQLite may finish writing previously committed data to the refused store's file.
The `startup` error event in the server log then gives the reason in `message` and the next step in `next`, and a restore prints both.
To upgrade an unfinished store, follow the next step to start release 0.0.70, using release 0.0.66 first if the store lacks migration 41.
Finish the move on release 0.0.70's Access migration page, then start the current image.
Migration 48 removes the old role grant, instance scope, person role, invitation role and SSH grant tables.
It removes the trial and shadow-comparison records and the per-person `grants` lists in the Kubernetes and Shodan settings.
It also enforces [SSO role rule uniqueness](admin-guide.md#sign-in-settings).
A later duplicate rule is deleted with an `admin-change` audit record naming the rule it duplicated if no person's role still refers to it.
A duplicate that still supplies someone's role stops the upgrade with `STORE_SCHEMA_INVALID` naming the rules.
Delete or change those rules on 0.0.70, then start the current image again.
Migration 47 records each tool's "Restrict commands" setting and turns it on for every tool row the store has, so the tool's current Safety limits, Raw API mode and routes and each role's Raw API checkbox keep applying unchanged.
See [Restrict commands](safety.md#restrict-commands) for current defaults and enforcement.
Migration 46 adds the restore review tables, and an upgraded store starts with no review open.
Migration 43 added the role-based access model in shadow mode, preserving the existing role grants and enforcement at that stage.
It refuses to migrate a store where any person has multiple linked SSO identities, with `STORE_SCHEMA_INVALID`.
Keep one linked identity per person using the previous image before retrying the upgrade.
The SSO identity migration preserves local accounts, credentials, grants, sessions and audit history, and marks existing role grants as direct.
Table rebuilds and master-key validation share one transaction; a failure rolls back the schema and migration version records.
The migration checks foreign keys before committing and enables enforcement before exposing the connection.
Reopening an upgraded store does not reapply migrations or enable SSO providers.
Migration 017 adds break-glass designation, defaulting existing accounts to undesignated and preserving their sessions.
See [Sign-in settings](admin-guide.md#sign-in-settings) for designation and session-revocation behaviour.
Migration 014 adds encrypted provider credential storage without rewriting existing identity or tool data.
Provider credentials participate in startup authentication, offline master-key rotation, backup and restore with the same AES-256-GCM format as tool credentials.
Follow [Sign-in settings](admin-guide.md#sign-in-settings) for provider setup and credential replacement rules.
Migration 016 adds a sign-in identity reference to browser sessions without backfilling existing sessions.
Existing SSO sessions must sign in again before SSO confirmation or optional provider sign-out can work.
Local sessions follow the [local-password policy](admin-guide.md#sign-in-settings) for confirmation.
Migration 018 adds last-successful-sign-in role claims and their observation time to identities without backfilling existing identities.
Existing identities remain unknown to Who matches counts until their next successful sign-in, even if they already hold rule-origin grants.
Migration 019 converts the saved role-value arrays into named claim maps under `roles`, preserving observation times, rules and grants.
Other generic-provider claims become available after the next successful sign-in.
See [Sign-in settings](admin-guide.md#sign-in-settings) for match-count interpretation.

The interim master-key location is an owner-only `.env` in the directory of `ARTIUM_AXI_DATABASE_FILE`; [server configuration](../src/server/config.ts) owns the default database path.
After validating the database key, server startup atomically replaces this file, saving the plaintext key as canonical base64 in `ARTIUM_AXI_MASTER_KEY` with mode 0600 and preserving unrelated settings.
This happens even when the key comes from a mounted secret; the data volume therefore contains both the encrypted database and its decryption key.
Protect access to the whole volume, and do not treat a volume copy as a database-only backup.
Startup fails with `MASTER_KEY_INVALID` if it cannot read or save the key.
`ARTIUM_AXI_MASTER_KEY_FILE` takes precedence and must contain exactly 32 raw bytes; an unreadable configured file never falls back to another source.
Otherwise, `ARTIUM_AXI_MASTER_KEY` must contain canonical base64 for exactly 32 bytes.
When that environment value is unset, the server and maintenance commands read only `ARTIUM_AXI_MASTER_KEY` from the saved `.env`; other settings in that file are not loaded into the process environment.
An empty or invalid explicit environment key fails instead of falling back.
No key is generated or uploaded by this mechanism.
The owner still decides the later vault, access policy and recovery custody.
Keep escrow separate from database backups and retain every required old key until its last backup expires.
The owner must also set the backup schedule, retention window and deletion procedure; database backups retain their captured audit records even after the live store's 90-day audit cleanup.
Remove expired backups under that policy, and retire a key only after all backups requiring it expire.
Without its matching key, a backup cannot recover encrypted platform credentials.
Exercise recovery periodically on isolated copies and record the image digest, required key ID, backup identity and verification results without key bytes or credentials.

### Automatic host updates

The [host updater](../scripts/host-update/update.mjs) deploys the latest published release to the Compose service on the server host.
It runs on that host and only makes outbound requests to the GitHub API and release assets, GHCR and the local server.
It deploys without the manual rehearsal restore above, so use it only where the owner has approved unattended upgrades.

The host needs Node 24, Docker with Compose and Buildx, util-linux `flock`, and a GitHub CLI release that supports `gh attestation verify --source-digest`.
The updater runs as root, so authenticate `gh` and Docker for root as the verification commands above require.
The Compose service must mount a named volume at `/data`, mount the master key as a file, listen on a loopback health URL and keep the database at the image's default path.

From a checkout of this repository, install once with:

```sh
sudo install -D -m 755 scripts/host-update/update.mjs /usr/local/lib/artium-axi-update/update.mjs &&
sudo install -m 644 scripts/host-update/artium-axi-update.service scripts/host-update/artium-axi-update.timer /etc/systemd/system/ &&
sudo install -D -m 600 scripts/host-update/update.env.example /etc/artium-axi/update.env &&
sudo install -d -o 10001 -g 10001 -m 700 /var/backups/artium-axi &&
sudo systemctl daemon-reload
```

For rootless Docker or user-namespace remapping, give the backup directory to the mapped host UID instead.
Edit `/etc/artium-axi/update.env` and set `ARTIUM_UPDATE_NODE` and `ARTIUM_UPDATE_GH` to absolute executable paths accessible to root.
Before enabling the timer, check the configured executables as root:

```sh
sudo sh -c '. /etc/artium-axi/update.env; "$ARTIUM_UPDATE_NODE" --version; "$ARTIUM_UPDATE_NODE" -e "if (Number(process.versions.node.split(\".\")[0]) < 24) process.exit(1)" && "$ARTIUM_UPDATE_GH" attestation verify --help | grep -q -- --source-digest && "$ARTIUM_UPDATE_GH" auth status --hostname github.com' &&
sudo systemctl enable --now artium-axi-update.timer
```

Alternatively, use `sudo systemctl edit artium-axi-update.service` to add a `[Service]` drop-in with an `ExecStart=` reset followed by an `ExecStart=` containing the absolute Node 24 path and updater arguments.
Set `ARTIUM_UPDATE_GH` in `update.env` even when using a drop-in.
The timer runs every 15 minutes; `sudo systemctl start artium-axi-update.service` runs once immediately.

| Setting | Meaning |
|---|---|
| `ARTIUM_UPDATE_NODE` | Absolute path to Node 24 used by the service |
| `ARTIUM_UPDATE_GH` | Absolute path to the authenticated GitHub CLI |
| `ARTIUM_UPDATE_COMPOSE_DIR` | Required directory where `docker compose` manages the server |
| `ARTIUM_UPDATE_SERVICE` | Required Compose service name |
| `ARTIUM_UPDATE_HEALTH_URL` | Required `/health/ready` URL on the server |
| `ARTIUM_UPDATE_NOTIFY_COMMAND` | Optional shell command, called on failure with the cause as its last argument |
| `ARTIUM_UPDATE_BACKUP_DIR` | Backup directory, default `/var/backups/artium-axi` |
| `ARTIUM_UPDATE_STATE_DIR` | State and log directory, default `/var/lib/artium-axi-update` |
| `ARTIUM_UPDATE_MASTER_KEY_FILE` | Path where the container mounts the key file, default `/run/secrets/artium_master_key`; rollback needs this mount |
| `ARTIUM_UPDATE_HEALTH_TIMEOUT_SECONDS` | Readiness wait, default 180 |

Do not put tokens, passwords or key material in this file.

The updater pins the service by writing `compose.override.yaml` in the Compose directory, and refuses to replace one it did not write.
`docker compose` loads that file by default, so manual commands in the directory keep the deployed digest.
If the host passes `-f` or sets `COMPOSE_FILE`, add the override to `COMPOSE_FILE`; the updater refuses to swap when Compose does not load it.

Each run first compares the latest release with the version the running server reports.
Newer releases are deployed one per run in version order.
For the next one it verifies and pulls the recorded digest, stops the service, takes a [container backup](#backup-restore-and-upgrade-rollback) with the running image using the service container's user and supplementary groups (`HostConfig.GroupAdd`), starts the new digest, waits for readiness and checks the reported version.
If the backup fails, it restarts the previous image on the unchanged volume.
If the new image fails to start, become ready or report its version, the updater follows [restore and rollback](#backup-restore-and-upgrade-rollback): it restores that backup into a new volume with the previous image, matching key, and the service container's user and supplementary groups, points the service at the new volume and starts the previous image.
That restore removes saved sessions and delegated tokens, so users sign in again, and loses changes made since the backup.
When the restored image supports restore review, an administrator must complete the [review without an access export](#backup-restore-and-upgrade-rollback) before other users can sign in.
The upgraded volume is kept; dispose of it, and of older restored volumes, once the owner approves.
A first deploy from a locally built image keeps that image under an `artium-axi-previous:` tag.
An interrupted run is finished or rolled back by the next run before anything else happens.
A release that failed after the new image started is listed in `failed-release` in the state directory and passed over; remove its line to retry it.
A release without an image record holds back newer ones until the record appears; add its tag to `failed-release` to pass over it.
A release whose image fails verification, such as one from a [late manual run](#npm-client-releases), also holds back newer ones and is retried on every run.
Mark it as a pre-release on GitHub, and every host passes over it.
Releases from `v0.1.0` refuse a store that has not finished the move to the role-based access model, so the updater rolls back and lists the release in `failed-release`.
Finish the move first, through the releases that [Backup, restore and upgrade rollback](#backup-restore-and-upgrade-rollback) names for an unfinished store.
Releases older than the first one with an image record cannot be deployed and are passed over.

The append-only log is `/var/lib/artium-axi-update/deploy.jsonl`, with one JSON line per run containing the release, digest, previous digest, start and end times and result.
A rollback that restored the backup also names its `restored_volume`.
Results are `current`, `deployed`, `skipped`, `failed`, `rolled_back` and `rollback_failed`; the last three exit non-zero and call the notify command.
Causes name the failed step and include a redacted tail of stderr from failed commands; rerun that step by hand if more output is needed.
Backups are never deleted by the updater, so apply the retention policy above to the backup directory.

#### Manual rollback

Stop the timer first with `sudo systemctl disable --now artium-axi-update.timer`.
To leave a release that deployed successfully, restore its run's `backup` into a new empty volume with the previous image and matching key, following [restore and rollback](#backup-restore-and-upgrade-rollback).
In `compose.override.yaml`, set the service `image` to the log's `previous_digest` as `ghcr.io/knowttl/artium-axi@sha256:...`, or to its `artium-axi-previous:` tag for a locally built image, set the `/data` volume source to the restored volume and declare that volume as `external`.
Run `docker compose up -d --no-build <service>`, and add the abandoned release to `failed-release` before enabling the timer again.

`rollback_failed` means the updater could not start the previous image; every later run retries until it succeeds.
To recover by hand instead, follow the steps above with that run's `backup`, then delete `pending.json` in the state directory.

## Runner admission

The runner admits at most four active calls per authenticated user and eight across the server.
Delegated calls share the creator's limits and may occupy at most two of that creator's active slots across all exchanged families.
The executable defaults are `runnerLimits.userCalls`, `runnerLimits.globalCalls` and `runnerLimits.admissionWaitMs` in [config.ts](../src/server/config.ts).
Calls waiting for either limit enter one queue and wait up to 3,000 ms before returning `TOO_MANY_CALLS`.
When server capacity is available, the oldest queued call eligible under both the user and delegated limits is admitted.
Calls blocked by their user's limit do not delay eligible calls from other users.
The wait covers admission only; the execution deadline starts after admission.
Queued cancellation or client disconnect removes the call without taking a slot.
Admission holds a slot through setup, execution and cleanup; release after success, error or cancellation admits the oldest eligible waiting calls.
Shutdown rejects waiting calls with `RUNNER_CLOSED` and cancels active calls.

## Upgrading stores without a key binding

Follow the [upgrade precautions](#backup-restore-and-upgrade-rollback), but the backup and restore commands require a key-bound store and cannot process an unbound legacy store.
Migration 006 creates store metadata, and opening the store records the supplied key ID only when existing credentials or a rotation receipt provide key evidence.
Every stored credential must authenticate, and the latest rotation receipt must match when present.
Schema migration and binding commit together; refusal rolls back both.
A legacy store with no binding, credentials or rotation receipt cannot establish which key is correct and fails with `MASTER_KEY_INVALID`.
Do not manufacture metadata to bypass that refusal.
For a disposable development store, start a new database with synthetic settings instead.
For a retained store, preserve the backup and use the previous image on its unchanged pre-upgrade volume pending a separately approved migration decision.
