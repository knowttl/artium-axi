# Error reference

Generated from `src/shared/errors.ts` by `pnpm errors:generate`.
Do not edit manually.
Artium errors use TOON on CLI stdout and JSON over HTTP.
See the [README output contract](../README.md#toon-output-and-errors) for upstream output handling.
Graph sign-in failures include the category, token-acquisition stage, check time and credential revision in administrator credential diagnostics.
They do not carry the provider (AADSTS) code because mg-axi does not expose it yet.
Azure token-acquisition diagnostics retain supported provider codes.

| Code | Source | HTTP | CLI exit | Message | Next step |
|---|---|---|---|---|---|
| SUDO_DENIED | artium-axi | 503 | 1 | The approved sudo account could not authenticate for elevation. | Ask an administrator to check the separate sudo binding credential and sudo authorization. |
| CONNECTION_BUSY | artium-axi | 409 | 1 | An SSH command is already active on this connection. | Inspect its execution before submitting another command, or explicitly open another connection. |
| CONNECTION_CLOSED | artium-axi | 409 | 1 | The selected SSH connection is closed or expired. | Inspect remote state before explicitly opening another connection; no reconnection or command replay occurred. |
| STORE_SCHEMA_INVALID | artium-axi | 503 | 1 | The store schema is unsupported by this image. | Use the matching image, or restore the pre-upgrade backup into a new volume with its matching image and key. |
| BACKUP_FAILED | artium-axi | 500 | 1 | Database backup did not complete. | Check the source store and a writable backup directory; choose a new output file. |
| RESTORE_FAILED | artium-axi | 500 | 1 | Database restore did not complete. | Stop the destination server and use an empty new data volume, an intact backup and its matching master key. |
| CLI_OUTDATED | artium-axi | 426 | 1 | The CLI version is too old for this server. | Download the current CLI from /cli/artium-axi.mjs on this server, verify it with the SHA-256 checksum at /cli/artium-axi.mjs.sha256, and install it as artium-axi. |
| CERTIFICATE_INVALID | artium-axi | 503 | 1 | The server certificate could not be verified. | Check certificate trust or set ARTIUM_AXI_CA_FILE to the trusted CA file. |
| ADMIN_REQUIRED | artium-axi | 403 | 1 | Administrator capability is required. | Ask an administrator to perform this operation. |
| REVISION_CONFLICT | artium-axi | 409 | 1 | The record changed since it was read. | Read the current record revision and retry your edit. |
| LAST_ADMINISTRATOR | artium-axi | 409 | 1 | The last enabled administrator must remain enabled. | Enable another administrator before changing this account. |
| ACCESS_PREVIEW_REQUIRED | artium-axi | 428 | 1 | This change can alter access and needs a preview first. | Preview the change, review the people it affects, then save it again with the preview fingerprint. |
| ACCESS_PREVIEW_STALE | artium-axi | 409 | 1 | What this change does to access changed since the preview. Nothing was saved. | Review the new effect returned with this error, then save again with its fingerprint. |
| ACCESS_ROUTE_REPLACED | artium-axi | 410 | 1 | This access route was replaced by the role access model. | Change access on the role with PUT /v1/admin/roles/:id/access, and a person's role with PUT /v1/admin/users/:id/role or PUT /v1/admin/roles/:id/members. |
| ACCESS_MODEL_NOT_STARTED | artium-axi | 409 | 1 | The role access model is only a preview until the trial starts, because the current access model still decides. | Use the current role and grant settings until the access trial starts. |
| ACCESS_CHANGE_HELD | artium-axi | 503 | 1 | Changes that could give access are held while the access model moves to its next state. | Try again in a moment. |
| ACCESS_MOVE_REFUSED | artium-axi | 409 | 1 | This move between access models is not allowed from the current state. | Read the access migration state and choose a move it offers. |
| ACCESS_MOVE_BLOCKED | artium-axi | 409 | 1 | The access model cannot move yet. Nothing switched. | Resolve what the move preview lists, preview the move again and confirm it with the new fingerprint. |
| ACCESS_COPY_INVALID | artium-axi | 500 | 1 | The old model copy would give someone more than the role model. Nothing switched. | Report this with the request ID. The server stays in its current access model. |
| ACCESS_BACKUP_DIRECTORY_INVALID | artium-axi | 400 | 1 | The backup directory cannot be used. | Choose an existing, writable directory on a separate mount outside the data volume. |
| ACCESS_RESTORE_REVIEW | artium-axi | 503 | 1 | This server was restored from a backup and lets in administrators only until the restore review is finished. | Ask an administrator to finish the restore review. |
| USERNAME_INVALID | artium-axi | 400 | 1 | The local username is invalid. | Supply a nonempty username without whitespace or control characters. |
| PASSWORD_FILE_INVALID | artium-axi | 400 | 1 | The password file is missing or unreadable. | Supply a readable UTF-8 password file containing the exact password, without an added newline. |
| BOOTSTRAP_INCONSISTENT | artium-axi | 503 | 1 | The store contains data without a bootstrap marker. | Stop the server and restore a consistent bootstrapped store and matching master key. |
| RECOVERY_FAILED | artium-axi | 500 | 1 | Administrator recovery did not complete. | Use an existing local username in a bootstrapped store, check the matching master key and inspect local storage. |
| PASSWORD_INVALID | artium-axi | 400 | 1 | The password must be non-empty and at most 512 UTF-8 bytes. | Enter a password of at most 512 UTF-8 bytes. |
| SIGN_IN_FAILED | artium-axi | 401 | 1 | The username or password is incorrect. | Check your username and password. |
| SSO_STATE_INVALID | artium-axi | 400 | 1 | The SSO sign-in request expired or was already used. | Start a new sign-in from this browser. |
| SSO_TOKEN_INVALID | artium-axi | 401 | 1 | The identity provider response could not be verified. | Start a new sign-in or ask an administrator to check provider settings. |
| SSO_NOT_INVITED | artium-axi | 403 | 1 | This identity is not linked to an artium account. | Ask an administrator for an invitation and open its link to sign in. |
| SSO_INVITE_INVALID | artium-axi | 403 | 1 | This invitation cannot be claimed by this identity. | Use the expected sign-in username or ask an administrator for a new invitation link. |
| SSO_PROVIDER_ERROR | artium-axi | 503 | 1 | SSO sign-in is unavailable. | Ask an administrator to check the provider configuration or try again later. |
| DEVICE_CODE_INVALID | artium-axi | 400 | 1 | The device code is invalid or was already used. | Run artium-axi login --sso to start a new request. |
| DEVICE_CODE_EXPIRED | artium-axi | 400 | 1 | The device request expired. | Run artium-axi login --sso to start a new request. |
| DEVICE_DENIED | artium-axi | 403 | 1 | The device request was denied. | Start a new sign-in only if you requested it. |
| DEVICE_POLL_LIMITED | artium-axi | 429 | 1 | The device request was polled too quickly. | Wait for the requested polling interval before polling again. |
| INTAKE_CODE_INVALID | artium-axi | 400 | 1 | The secret intake code is invalid or was already used. | Start a new intake from your CLI. |
| INTAKE_CODE_EXPIRED | artium-axi | 400 | 1 | The secret intake request expired. | Start a new intake from your CLI. |
| INTAKE_POLL_LIMITED | artium-axi | 429 | 1 | The secret intake was polled too quickly. | Wait for the requested polling interval before polling again. |
| AUTH_RATE_LIMITED | artium-axi | 429 | 1 | The authentication attempt limit was reached. | Wait 15 minutes before trying again. |
| ACCOUNT_LOCKED | artium-axi | 429 | 1 | The account is temporarily locked. | Wait 15 minutes or ask an administrator to unlock the account. |
| REAUTH_REQUIRED | artium-axi | 401 | 1 | Recent identity confirmation is required. | In the browser, confirm at /reauth using Microsoft for SSO or your local password. Local CLI users confirm their password through /v1/auth/reauth. |
| CSRF_INVALID | artium-axi | 403 | 1 | The form token or request origin is invalid. | Reload the form on this server and submit it again. |
| CONFIRMATION_REQUIRED | artium-axi | 428 | 1 | This change needs your confirmation. | Confirm the change on the administration page, or reload the page and try again. |
| AUTH_BUSY | artium-axi | 429 | 1 | The concurrent password hashing limit was reached. | Wait for an active authentication request to finish. |
| MAINTENANCE_BUSY | artium-axi | 503 | 1 | The store is held by another server or maintenance process. | Stop the server and wait for maintenance to finish before retrying. |
| MAINTENANCE_UNAVAILABLE | artium-axi | 503 | 1 | The store maintenance lock is unavailable. | Check data-volume capacity and permissions. |
| ROTATION_FAILED | artium-axi | 500 | 1 | Master key rotation did not complete. | Keep both keys. Inspect the durable key_rotations receipt and restart with its latest new_key_id, or the old key if no rotation committed. |
| CLIENT_CONFIG_INVALID | artium-axi | 400 | 2 | The CLI server configuration is invalid. | Set ARTIUM_AXI_URL to an HTTPS URL; optionally set ARTIUM_AXI_CA_FILE. |
| SESSION_STORAGE_UNAVAILABLE | artium-axi | 500 | 1 | Secure CLI session storage is unavailable. | Check your configuration folder permissions and capacity, then sign in again. |
| SESSION_SERVER_MISMATCH | artium-axi | 400 | 1 | The stored session belongs to a different server. | Restore ARTIUM_AXI_URL or use artium-axi logout before signing in to the new server. |
| SESSION_BUSY | artium-axi | 503 | 1 | Another CLI process holds the session lock. | Wait for the other CLI process. If all CLI processes exited, remove the session.lock directory in your artium-axi configuration folder. |
| SESSION_CHANGED | artium-axi | 409 | 1 | The signed-in user changed during this operation. | Check the signed-in identity before starting a new operation. |
| PASSWORD_CHANGE_REQUIRED | artium-axi | 409 | 1 | Change your temporary password before using tools. | Run artium-axi passwd --password-stdin. |
| SERVER_UNAVAILABLE | artium-axi | 503 | 1 | The CLI could not receive a server response. | Check the server address and certificate trust; confirm the previous call outcome before retrying. |
| INVALID_RESPONSE | artium-axi | 500 | 1 | The server returned an invalid response. | Check the server URL and API version. |
| KEY_LEVEL_RESTRICTED | artium-axi | 403 | 1 | HTTP 403: restricted key cannot download. | Request vetted-account download access. Administrator write settings cannot grant upstream entitlement. No other key or route was tried. |
| PERMISSION_DENIED | artium-axi | 403 | 1 | HTTP 403: download denied; key level unknown. | Check upstream entitlement and request account vetting where required. Administrator write settings cannot grant upstream entitlement. No other key or route was tried. |
| ARTIFACT_PLATFORM_UNSUPPORTED | artium-axi | 400 | 1 | Saving downloads needs Linux (including WSL). | Run this command from a Linux shell, with a destination whose parent directory is private (mode 0700) and owned by you. |
| ARTIFACT_SAVE_FAILED | artium-axi | 400 | 1 | The archive was not verified and saved. | Check the dedicated private destination directory. Start a fresh preview and confirmation; interrupted transfers cannot be retried. |
| DEV_AUTH_INVALID | artium-axi | 503 | 1 | Development authentication settings are unsupported. | Remove ARTIUM_AXI_DEV and ARTIUM_AXI_DEV_TOKEN_FILE and use local sign-in. |
| PROXY_HEADERS_UNTRUSTED | artium-axi | 400 | 1 | Forwarding headers came from an untrusted address. | Connect through the configured trusted proxy or remove forwarding headers. |
| NOT_FOUND | artium-axi | 404 | 1 | The endpoint does not exist. | Use a supported API endpoint and tool name. |
| AUDIT_UNAVAILABLE | artium-axi | 503 | 1 | The audit event could not be stored. | Ask the administrator to check audit storage capacity and availability. |
| TOKEN_INVALID | artium-axi | 401 | 1 | The token is invalid or revoked. | Sign in again to obtain a valid token. |
| DELEGATED_SCOPE_DENIED | artium-axi | 403 | 1 | This operation is unavailable to delegated sessions. | Use an authorized session for this operation. |
| TOKEN_EXPIRED | artium-axi | 401 | 1 | The token has expired. | Sign in again. |
| USER_DISABLED | artium-axi | 403 | 1 | The user is disabled. | Ask the administrator to enable the user. |
| TOOL_DISABLED | artium-axi | 403 | 1 | The tool is disabled. | Ask the administrator to enable the tool. |
| INSTANCE_REQUIRED | artium-axi | 409 | 1 | The tool has several usable instances and the request named none. | Name the instance to use. |
| INSTANCE_NOT_FOUND | artium-axi | 404 | 1 | The tool has no instance with that name. | Name an existing instance of the tool. |
| INSTANCE_DISABLED | artium-axi | 403 | 1 | The instance is disabled. | Name another instance, or ask the administrator to enable it. |
| TOOL_NOT_GRANTED | artium-axi | 403 | 1 | The user has no role granting this tool. | Ask the administrator to assign a role granting the tool. |
| READ_ONLY_ACCESS | artium-axi | 403 | 1 | Your role gives Read only on this instance. | Ask an administrator for Read/write on this instance through your role. |
| RAW_API_DENIED | artium-axi | 403 | 1 | Raw API access is not permitted for this tool, method or role. | Use a named command, or ask the administrator to enable Raw API for the tool and grant it to a role. |
| MASTER_KEY_INVALID | artium-axi | 503 | 1 | The master key is missing or invalid. | Supply a 32-byte master key file or a base64 master key. |
| CREDENTIAL_INVALID | artium-axi | 503 | 1 | The stored credential is invalid. | Ask an administrator to check the named field, matching master key and credential JSON, then save and test again. |
| CREDENTIAL_EXPIRED | artium-axi | 503 | 1 | The GitHub credential expired or was revoked. | Ask an administrator to reconnect at /admin/tools/gh-axi. Tokens are never refreshed automatically. |
| FLAG_BLOCKED | artium-axi | 400 | 2 | The arguments override the managed tool boundary. | Remove destination, tenant, credential or local configuration overrides. |
| CREDENTIAL_NOT_CONFIGURED | artium-axi | 503 | 1 | No credential is configured for the tool. | Ask an administrator to save a credential and run Test connection. |
| UPSTREAM_AUTH_FAILED | artium-axi | 503 | 1 | The upstream service rejected the credential. | Ask an administrator to check the identity, secret expiry and permissions, then test again. |
| UPSTREAM_NETWORK_FAILED | artium-axi | 503 | 1 | The upstream service could not be reached. | Ask an administrator to check DNS, routing, firewall rules and the diagnostic stage. |
| UPSTREAM_TLS_FAILED | artium-axi | 503 | 1 | The upstream certificate could not be verified. | Ask an administrator to check the host, certificate chain and trusted CA configuration. |
| UPSTREAM_RESPONSE_INVALID | artium-axi | 503 | 1 | The upstream service returned a response the tool could not accept. | Ask an administrator to check the diagnostic stage and reviewed code, service endpoint and API compatibility, then test again. |
| ROUTE_BLOCKED | artium-axi | 403 | 1 | The request route is blocked by instance policy. | Use an allowed method and path, or ask an administrator to review the instance allowPatterns and denyPatterns. |
| UPSTREAM_AUTH_ERROR | artium-axi | 503 | 1 | Upstream authentication failed. | Ask an administrator to check the instance authentication configuration. |
| UPSTREAM_TIMEOUT | artium-axi | 504 | 1 | The upstream REST API did not respond within the timeout. | Retry with a lower payload or higher --timeout within the instance limit. |
| UPSTREAM_UNREACHABLE | artium-axi | 503 | 1 | The upstream REST API could not be reached. | Check the instance baseUrl, network connectivity and TLS trust. |
| TOOL_REJECTED_INPUT | artium-axi | 503 | 1 | The tool rejected its configuration or arguments. | Ask an administrator to correct the field or combination named by the tool and test again. |
| TOOL_FAILED | artium-axi | 503 | 1 | The tool exited unsuccessfully. | Ask an administrator to inspect the diagnostic stage and reviewed code from Test connection. |
| INVALID_INPUT | artium-axi | 400 | 2 | The request input is invalid. | Check the request fields and content type. |
| UNSUPPORTED_INPUT | artium-axi | 400 | 2 | The input file is not a matching upload. | Upload the file using a reviewed input-file flag. |
| SECRET_IN_OUTPUT | artium-axi | 500 | 1 | A known secret was detected in tool output. | Check upstream output redaction before retrying. |
| SPAWN_FAILED | artium-axi | 500 | 1 | The upstream tool could not be started. | Check the configured executable and environment. |
| PROCESS_SIGNAL | artium-axi | 500 | 1 | The upstream tool ended on a signal. | Check the tool status before retrying. |
| TIMEOUT | artium-axi | 504 | 1 | The upstream tool exceeded its timeout. | Check the tool status before retrying. |
| UNKNOWN_OUTCOME | artium-axi | 504 | 1 | The write may have changed state before the tool stopped. | Check current state before trying again. |
| CANCELLED | artium-axi | 500 | 1 | The call was cancelled. | Check the tool status before retrying. |
| OUTPUT_LIMIT | artium-axi | 500 | 1 | The upstream tool exceeded the output limit. | Use a command that produces less output. |
| TOO_MANY_CALLS | artium-axi | 429 | 1 | The concurrent call limit was reached. | Wait for an active call to finish. |
| RUNNER_CLOSED | artium-axi | 503 | 1 | The runner is shutting down. | Wait for the server to become available. |
| TEMP_UNAVAILABLE | artium-axi | 503 | 1 | The private call inputs could not be created. | Check temporary storage capacity and permissions. |
| KEY_VAULT_FAILED | artium-axi | 502 | 1 | The Key Vault secret could not be read. | Run the Key Vault check for the named vault, then verify the secret name and the Key Vault Secrets User role. |
| INTERNAL_ERROR | artium-axi | 500 | 1 | The server could not complete the request. | Contact the administrator with the request ID. |
