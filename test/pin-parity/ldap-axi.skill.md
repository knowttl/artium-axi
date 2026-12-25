---
name: ldap-axi
description: "Read Active Directory and LDAPv3 directories safely with ldap-axi (read-only). Use for directory users, groups, computers, server capabilities, and authentication diagnostics."
user-invocable: false
---

# ldap-axi

Run every command through `artium-axi ldap-axi` after signing in to Artium.
Artium supplies the managed credentials and connection settings on the server.
Do not install the upstream CLI, configure local credentials, select a profile or tenant, or run standalone login/setup commands.
Administrators control tool access and write permissions.
Run `artium-axi tools` for current access and `artium-axi ldap-axi user list --limit 1 --help` for command guidance.

## Investigation reads

Each line is a complete example.
List selectors `--name`, AD-only `--sam`/`--upn`, and LDAPv3-only `--uid` accept patterns; quote wildcard patterns in the shell.
Show and membership commands accept an exact identifier or DN, not a wildcard.

| Task | Example |
| --- | --- |
| Find computers | `artium-axi ldap-axi computer list --name 'workstation*' --fields name,dn --limit 10` |
| Inspect one computer | `artium-axi ldap-axi computer show workstation --fields name,dn --attributes description` |
| Find users | `artium-axi ldap-axi user list --name 'Alice*' --fields name,dn --limit 10` |
| Inspect one user | `artium-axi ldap-axi user show alice --fields name,dn,account_state` |
| Resolve a user's groups | `artium-axi ldap-axi user groups alice --fields name,dn --max-rows 25` |
| Find groups | `artium-axi ldap-axi group list --name 'Engineering*' --fields name,dn --limit 10` |
| Inspect one group | `artium-axi ldap-axi group show engineering --fields name,dn,member_count` |
| Resolve direct members | `artium-axi ldap-axi group members engineering --fields name,dn --max-rows 25` |
| Resolve nested members (AD only) | `artium-axi ldap-axi group members engineering --nested --fields name,dn --max-rows 25` |
| Search arbitrary entries | `artium-axi ldap-axi entry search --filter '(objectClass=person)' --attributes cn,mail --max-rows 25` |
| Read a known DN | `artium-axi ldap-axi entry show CN=Alice,DC=example,DC=test --attributes cn,mail` |
| Read server capabilities/flavor | `artium-axi ldap-axi server` |
| Diagnose authentication | `artium-axi ldap-axi auth status` |
| Inspect auth without binding | `artium-axi ldap-axi auth status --offline` |

AD user identifiers are sAMAccountName or UPN; LDAPv3 uses uid.
Groups use cn or AD sAMAccountName; computers use cn or AD sAMAccountName (include its trailing dollar sign when supplied).
LDAPv3 computer reads use objectClass=device.
User lists also support `--disabled`, `--enabled`, and `--locked`; LDAPv3 lock state is a ppolicy candidate, not proof of a current lock.

## One invocation instead of hand-written loops

Use show directly for known identifiers; no list-first lookup is needed.
Replace list-then-show loops with supported `--fields` or raw `--attributes` on the list itself.
Start with name,dn; AD computer lists also offer dns_host_name,enabled, AD user lists sam,upn,enabled,locked,last_logon, and LDAPv3 user lists uid,mail,account_state.
Computer operating_system and operating_system_version are show fields; request raw operatingSystem,operatingSystemVersion on lists if needed.
User groups handles lookup and membership resolution: AD prefers transitive tokenGroups including the primary group; inspect method/transitive because fallback can be direct.
AD user groups also accepts `--nested` for transitive fallback expansion.
Group members `--nested` expands AD membership; LDAPv3 nesting is unsupported.
AD group members omits primary-group-only members and reports partial results; group show member_count has the same limitation and a 10,000-value cap.
Membership defaults to at most 1000 AD or 500 LDAPv3 rows; set `--max-rows` explicitly.
Reads finish synchronously; there is no start/poll workflow or general batch-show command.

## Keep output bounded

Typed lists default to one page; `--limit N` reads across pages up to N rows.
Alternatively use `--all --max-rows N` on lists or entry search; `--all` requires a bound.
Without `--all`, `--max-rows` alone does not request later list/search pages.
`--page-size` sets LDAP page size (1..1000; defaults AD 1000, LDAPv3 500 unless configured), not total output.
Typed reads use `--fields`; raw entry reads use `--attributes` (default objectClass,cn), not `--fields` or `--limit`.
Attribute wildcards and password attributes are forbidden.
Use `--base DN`, list/search `--scope base|one|sub`, and narrow `--filter` values to constrain searches.
Filters use RFC 4515 syntax; escape literal metacharacters rather than interpolating untrusted values.
TOON data and structured errors appear on stdout.
Check count, partial, incomplete, stop_reason, unresolved, method, and transitive before claiming completeness; exit 0 can contain partial results.
Referrals are reported without being chased; resumable cursors are unsupported.
Empty reads cannot distinguish absent entries from entries hidden by access control.

Use `artium-axi ldap-axi user groups <identifier-or-dn>` for group membership.
For AD user details, request `artium-axi ldap-axi user show <identifier-or-dn> --fields name,description,display_name`; --attributes accepts LDAP attribute names such as displayName.

