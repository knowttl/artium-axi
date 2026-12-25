# Design system

The admin web UI is server-rendered Astryx React views styled by seven hand-written stylesheets that ship in one CSS bundle with the Astryx stylesheets.
Overview, People, the person detail page, the Roles list, the role detail page, Invitations, the Tools list, the tool page, the instance page, the Sign-in & SSO list, the who-matches page, the provider page, Access tokens, the Audit log, the SSH audit, the SSH hosts page, the SSH credentials page and the Account page use the Astryx render seam and page frame.
The sign-in, password, confirmation, CLI approval, result and error pages use the Astryx auth view.
This document describes the stylesheets, their token policy, the render seam, the design rules and the checks that cover them.

## Files

| File | Owns |
| --- | --- |
| [tokens.css](../src/server/admin/design/tokens.css) | Palette custom properties, including `light-dark()` pairs and the fixed `--danger-fg` and `--transparent` values, plus typography, radius, control-size, layout and gutter tokens. The only hand-written stylesheet that defines colour values. |
| [base.css](../src/server/admin/design/base.css) | Global box sizing, page background, body text, focus rings, link colour outside the Astryx root, `code`, `pre` and `kbd` fonts, `[hidden]`, 120ms colour transitions and their reduced-motion override, `svg.i`, `.sr-only` and `.skip`. The plain `h2`, link, label, select, textarea and button fallbacks in `.content`, `.auth-card` and `dialog` exclude descendants of `[data-astryx-root]`. The same exclusion applies to disabled field styles and to default input styles, which cover input types other than checkbox, radio, hidden and file. The `h3`, `details`, `summary`, `label small` and `pre` rules in `.content` and `dialog` can also match inside the Astryx root. The cursor, font size and weight for `.auth-help summary` come from here. The `.inline-edit` disclosure, the `.btn-ghost.danger` and `.astryx-button.revoke` variants, `.status` modifiers, form margin resets and the `.modal-foot` and `.dialog-actions` rules. |
| [frame.css](../src/server/admin/design/frame.css) | The top bar, breadcrumbs, side navigation footer, mobile navigation drawer, header controls, recent-authentication pill (`.unlock`), and the `.logo` brand mark shared with the auth view. See [Menus](#patterns) for panel styles. |
| [forms.css](../src/server/admin/design/forms.css) | Shared `.btn` controls and `.link`, `.field`, `.input` and `.select`, `.check`, `.option` cards and `.tile` tiles, `.switch`, `.switch-row` and `.toggle`, the `.seg` segmented control, `.filters` and `.filter` chips, `.copyfield`, the CLI setup host picker (`.host-command`), the credential editor (`[data-credential-editor]`) and the operation picker (`.ops`, `.ops-group`, `label.op`). Base form, fieldset, legend, checkbox, radio and file input styles in `.content` and `dialog`, `fieldset[data-hydration-gate]` as `display: contents`, and the `.astryx-text-input` border override shared with sign-in. |
| [tables.css](../src/server/admin/design/tables.css) | `.table-wrap`, the `.link-rows` row links, and the people, roles, tools, instances, invitations, providers, rules, tokens, audit, SSH events and session tables with their stacked narrow layouts. In `.content` and `dialog`, the base table, cell, column header and last-row border rules exclude Astryx descendants. Caption styles and body header cell font weights can also apply inside the Astryx root. |
| [cards.css](../src/server/admin/design/cards.css) | `.note` and `.hint`, the `.muted`, `.faint` and `.mono` utilities, `.card-body`, `.card-foot` and `.card-note`, `.list-row`, `.avatar`, `.tool-ico`, `.dot` and `.status`, page grids, the `.split` layout with docked record sheets, shared `.sheet-head` and `.sheet-body` layout for docked and modal sheets, `.kv` lists, `.code` and `.copyblock`, `.vsteps` and `.steps`, `.disclosure` and `.all-fields`, `.tool-grid`, `.audit-toolbar` and `.execution`. Also the Advanced tool tab's JSON validation note colours inside the Astryx root (`.note[data-valid]`). |
| [dialogs.css](../src/server/admin/design/dialogs.css) | The `.message` form error box, modal side sheets (`dialog.sheet`, `.scrim`, `.sheet-foot`) including header and body padding overrides and a flexing, scrollable body, native `dialog` and its `::backdrop`, the certificate inspection dialog text and name-change button, and the auth view (`.auth`, `.auth-wrap`, `.auth-foot`, `.auth-help` container and paragraphs, `.theme-row`, `.ico-circle`). |
| `src/server/admin/chrome.ts` | Builds the typed breadcrumb, brand, navigation, account menu and help panel data for the frame. |
| `src/views/frame.tsx` | Renders the frame, including its account menu and Learn disclosure. |
| `src/views/theme-switch.tsx` | Renders the theme switch shared by the frame and auth views. |
| `src/views/icon.tsx` | Owns the shared inline icon catalog and markup. |
| `src/server/admin/design/status.ts` | The status vocabulary: one word and tone per state, the badge and status-dot helpers, and the product display name and mark of each tool. |

## Stylesheet bundle

Every page links one stylesheet, `/admin/assets/astryx.css?v=<fingerprint>`.
The stylesheet and `hydrate.js` each use the fingerprint from their own ETag so a new build can replace either file while browsers still cache the previous one.
The retired `/admin/assets/style.css` route answers 404.
`scripts/build-admin-client.mjs` writes the bundle at build time by concatenating, in this order, `tokens.css`, `base.css`, `frame.css`, `forms.css`, `tables.css`, `cards.css`, `dialogs.css`, the Astryx reset, the Astryx component stylesheet, the Astryx neutral theme and four self-hosted Figtree `@font-face` rules.
The same script builds the React and Astryx browser bundle, and writes both with the font files to `src/server/admin/client/`, which git ignores.
`registerAdminClientAssets()` in `src/server/admin/client-assets.ts` reads those files when it registers and serves them from `/admin/assets/`, so the server needs the built `client/` directory and none of the stylesheets in `design/`.
`scripts/build.mjs` and the Dockerfile copy `src/server/admin/client` into the built output.

The Astryx files put every rule in the cascade layers `reset`, `astryx-base` and `astryx-theme`.
The hand-written files declare no layer, so their normal author declarations outrank normal author declarations in the Astryx layers.
For `!important` author declarations, layer precedence reverses and earlier layers outrank later layers, which outrank unlayered declarations.
Among the hand-written files, the later declaration wins when the other cascade criteria, including importance and specificity, are tied.

## Tokens

**Two token sources.**
`tokens.css` holds the project's palette, type scale, radii, control heights and layout widths.
The Astryx stylesheets define the `--color-*`, `--font-weight-*`, `--spacing-*`, `--border-width`, `--focus-outline-width`, `--size-element-*` and `--radius-element` tokens.

**Policy.**
Where an Astryx token resolves to the value a rule used before, the rule uses the Astryx token.
The extraction reviews checked this with computed styles, the frame, forms, tables and dialogs reviews at the default and 20px root font sizes (see [Parity archives](#parity-archives)).
The credential editor is the exception to matching the old value.
Its native `.input` and `.select` controls under `[data-credential-field]` or `[data-certificate]` inside the Astryx root use Astryx's surface colour, text colour and element radius to match the surrounding Astryx fields.
Their border colour still uses `--field-border` from `tokens.css`.
Elsewhere, keep the existing pixel or palette value where the Astryx value differs or scales with the browser root font size.
That includes these values:

- Surface, text, border and status colours, because the Astryx palettes yield different values in light or dark mode.
- The popover shadow, because Astryx uses different offsets and opacity.
- Font sizes, corner radii, nonzero spacing, layout dimensions, z-index values and breakpoints.

The hand-written stylesheets reference or override these Astryx tokens:

| Stylesheet | Astryx tokens it uses |
| --- | --- |
| `tokens.css`, `base.css` | None. |
| `frame.css` | `--font-weight-bold`, `--font-weight-medium`, `--font-weight-semibold`, `--border-width` and `--spacing-0`. |
| `forms.css` | `--font-weight-normal`, `--font-weight-medium`, `--font-weight-semibold`, `--border-width`, `--spacing-0`, `--focus-outline-width` and `--size-element-sm` (the height of small buttons and filter chips, and the width of small icon buttons). Also `--radius-element`, `--color-background-surface` and `--color-text-primary` for native controls inside the credential editor's Astryx fields. Overrides `--color-border-emphasized` with `--field-border` on `.astryx-text-input`. |
| `tables.css` | `--font-weight-normal`, `--font-weight-medium`, `--font-weight-semibold`, `--border-width`, `--spacing-0` and `--focus-outline-width`. |
| `cards.css` | `--font-weight-bold`, `--font-weight-medium`, `--font-weight-semibold`, `--border-width` and `--spacing-0`. |
| `dialogs.css` | `--font-weight-semibold`, `--border-width` and `--spacing-0`. |

**Palette.**
The palette is neutral grays plus the status hues and the focus colour.
Every value is a `light-dark()` pair except `--danger-fg` (white) and `--transparent`.

- Surfaces: `--bg`, `--bg-subtle`, `--bg-muted`, `--bg-hover`, `--bg-active`, `--code-bg`.
- Lines: `--border` (decorative), `--border-strong` (labelled buttons and option cards), `--control` (inputs and checkboxes), `--field-border` (the Astryx TextInput border override and the native controls inside the credential editor's Astryx fields).
- Text: `--text`, `--text-muted`, `--text-faint`.
- Actions: `--primary`, `--primary-hover`, `--primary-fg`, `--danger-solid`, `--danger-fg`, `--focus`.
- Status: `--ok`, `--warn`, `--err`, `--info`, each with `-soft` and `-border`.
- Elevation: `--shadow-pop` and `--overlay` for floating layers and `--shadow-sm` for the selected option in Account's Agent host picker.

**Type, shape and layout.**
`--font` is the system sans-serif stack and `--mono` the monospace stack.
Sizes are `--fs-xs` (12px), `--fs-sm` (13px), `--fs-base` (14px), `--fs-md` (16px), `--fs-lg` (20px) and `--fs-xl` (24px).
Radii are `--r-sm` (6px), `--r-md` (8px), `--r-lg` (12px) and `--r-full`.
Control heights are `--ctl-h` (34px) and `--ctl-h-sm` (28px).
Layout tokens are `--side-w`, `--content-max`, `--content-narrow`, `--aside-w`, `--topbar-h` and `--gutter`, which halves from 32px to 16px at the viewport width listed in [Layout breakpoints](#layout-breakpoints).

**Themes.**
The System, Light and Dark switch appears on GET pages, including sign-in and error pages, except under `/auth/sso/`.
It is absent from POST responses, including completion and error pages.
The choice is remembered in the `artium-theme` cookie (`system`, `light` or `dark`; anything else means system).
The server writes explicit Light or Dark choices as `data-theme` on the root element and omits the attribute for System.
The Astryx reset maps `data-theme` to `color-scheme` on `html`, which is `light dark` when the attribute is absent.
The `light-dark()` values in `tokens.css` and in the Astryx theme resolve from that `color-scheme`, so System follows the browser's preference.

**Motion and icons.**
Background, colour and border-colour transitions on links, buttons, summaries and `.btn` last 120ms, as do the switch thumb and the operation group icon.
With reduced motion enabled, the `!important` reset in `base.css` disables these transitions, including the operation group icon transition declared later in `forms.css`.
`base.css` gives `svg.i` icons a default size of 16px by 16px and a stroke width of 1.75 in `currentColor`.
Component styles can override those defaults, as `forms.css` does for filter chips and `cards.css` does for provider and tool setup step markers.

## Layout breakpoints

The hand-written stylesheets switch layouts at these widths:

| Width | Kind | Effect |
| --- | --- | --- |
| 760px and narrower | Viewport | The gutter halves, the top bar padding follows it and the Learn label is hidden. Tiles, operation bodies and the credential editor use one column. List rows wrap, and the tool grid, split layouts and steps stack, with a docked sheet above its list. Side sheets fill the width. |
| 767px and narrower | Viewport | The desktop side navigation is hidden and the header shows the navigation disclosure. |
| 1080px and narrower | Viewport | `.grid2` becomes one column. |
| Narrower than 760px | Container | Every table becomes stacked cards. The first cell is the card's title across its full width. `tbl` supplies column header labels for data cells, excluding the first cell, row headers and visually hidden column headings. The card shows each label before its value. |

## Parity archives

Each extraction compared the new stylesheet with the one it replaced.
These historical captures were taken when pages loaded `/admin/assets/style.css`.
Open each archive's `README.txt` for the revisions, stylesheet checksums, capture coverage and comparison results alongside the before and after screenshots.

- [Frame CSS parity archive](frame-css-parity.zip)
- [Forms CSS parity archive](forms-css-parity.zip)
- [Tables CSS parity archive](tables-css-parity.zip)
- [Cards CSS parity archive](cards-css-parity.zip)
- [Dialogs CSS parity archive](dialogs-css-parity.zip)

## Browser support

The minimum browser versions for the admin palette are Chrome 123, Edge 123, Firefox 120 and Safari 17.5.
These are the first versions of those browsers to support CSS `light-dark()` for colours.
See the [browser compatibility table for `light-dark()`](https://web-platform-dx.github.io/web-features-explorer/features/light-dark/).
In older browsers, declarations that consume unsupported palette values, such as `background: var(--bg)`, become invalid at computed-value time.
Those declarations use the property's inherited or initial value.
The fixed values `--danger-fg` and `--transparent` still apply.

## Render seam

A page on the seam is a React view in `src/views`, registered in `src/views/root.tsx` with the JSON-serializable props type its route builds.
`renderPage()` in `src/server/admin/render-page.tsx` renders a view inside the page frame; `renderAuthPage()` renders the auth view without that frame.
Both use `renderToString` and `hoistInlineStyles()` to move emitted `style` attributes into the response's one nonce'd `<style>` element, then provide the view props and optional frame props as an `application/json` data block and load `hydrate.js`.
`src/client/hydrate.tsx` first writes each hoisted declaration back onto its element through `element.style`, which the policy allows because it is not markup, then reads the root's view name, its theme mode from `data-mode`, and the data block to hydrate the same tree.
The React root passes that mode to `Frame` or `Auth` for the shared `ThemeSwitch`, whose serialized props contain only the form's return path.
React therefore finds the markup it rendered and owns later style changes.
Overview is the first page on the seam, People (`src/views/people.tsx`) is the second, the person detail page (`src/views/person.tsx`) is the third, the Roles list (`src/views/roles.tsx`) is the fourth, the role detail page (`src/views/pages-role.ts`) is the fifth, Invitations (`src/views/invitations.tsx`) is the sixth, the Tools list (`src/views/tools.tsx`) is the seventh, and the tool page (`src/views/tool.tsx` and `src/views/tool-writes.tsx`) is the eighth.
The Tools list offers no action of its own: enabling and disabling a tool is on the tool page.
The tool page frame holds the setup steps, the Enabled switch (a native `button` with `role="switch"` alone in an `ActionForm`, which applies at once after a "Turn on" or "Turn off" confirmation), the shared tab links (see [Navigation](#navigation)) and one panel per tab.
The tool panels are rendered in `src/views/pages-tools.ts`, with the shared tab structure described in [Browser administration](admin-guide.md#browser-administration).
The operation picker in `renderWrites` derives filtered rows and selection counts for server rendering, and the client picker updates them interactively.
The search and view inputs belong to the `ops-filter` GET form through the `form` attribute, and the operation checkboxes belong to the write permissions form.
The write permissions fieldset gates its controls until scripts load, while the native `details` groups can be opened or closed during page load.
The Instances and Hosts tabs use `tbl` and the shared `moreMenu` with the responsive layout described in [Layout breakpoints](#layout-breakpoints).
Their row props carry displayed target details and status, action paths, identity and revision, but no credential values or raw metadata.
The Access grid uses `roleEffectiveAccess` through `accessGrid` in `src/server/admin/tool-page.ts`, so it evaluates the role as a person's role with the same locks and limits.
The Check a call picker uses a GET form, and the tool page route checks that the selected person and target exist before redirecting to the person page.
The Add instance sheet uses the shared `sheet` and `actionForm` helpers in `src/views/ui.ts` and `renderCredentialEditor` in `src/views/credentials.ts`.
`credentialEditor()` in `src/server/admin/credential-form.ts` builds the editor's props once from the credential profile, for the Add instance sheet and the instance page's Connection card, so the profile alone decides which fields are secret and the view never infers it from a name.
The sign-in provider's Credential tab renders the same `CredentialEditor`, built by `credentialEditor()` from the provider credential profile.
Credentials are write-only in the editor: a field the profile marks secret is a native, uncontrolled `textarea` with `autocomplete="off"` and no value, inside an Astryx `Field`, so a typed secret is never in React state, in the hydration data or in the markup, and the editor empties it when the sheet closes.
Other text fields are Astryx inputs, selects and number fields stay native.
`CredentialEditor` uses `evaluateCredentialSchema()` in `src/views/credential-schema.ts` to identify required and forbidden fields and check whether the saved identity still applies.
The editor marks required fields, hides and disables forbidden fields, and makes the separate private key and fingerprint inputs optional when a combined PEM is present.
It renders the initial field state from the server-provided values and reads the current form values during hydration.
The Certificate verification fieldset (`CertificateVerification` in `src/views/certificate-verification.tsx`) is React inside `CredentialEditor`, built from the `TlsSection` that `tlsSection()` in `src/server/admin/tls-fields.ts` derives once from the tool's TLS settings and the saved metadata.
Its text, upload, select and removal controls are native and uncontrolled inside Astryx `Field`.
Once React hydrates, each PEM picker reads its selected file into the corresponding textarea.
The picker clears its selection after copying the PEM, leaving the textarea available for edits.
The pasted trusted certificate and each file upload are emptied when the sheet closes, like the secrets.
The hostname choice defaults to hostname verification, or to keeping the saved setting when a fingerprint is stored, followed by Yes and No; removal checkboxes start unchecked.
The GitHub connection card (`GithubConnection` in `src/views/github-connection.tsx`) is a `Panel` with the shared `ActionForm`, on the gh-axi Instances tab to add an instance and on a gh-axi instance page to connect or reconnect it; `githubConnection()` in `src/server/admin/instances.ts` builds its props once for both.
Its props are the start route, the tool revision, the saved origin, the instance's identity and revision, the connected login and expiry, and whether the credential expired; they carry no token, device code or verification link.
The `data-connect-github` form passes the successful start response from `ActionForm` to `useGithubDevice` through `showDevice`.
The `data-github-authorization` panel stays hidden until a connection starts, and React renders the user code and verification link from the start response.
The server-rendered markup and hydration data omit both values.
The start form uses action confirmation, and start, poll and cancel can request identity confirmation through `artium-reauth-request` and retry once if the administrator confirms.
`submitForm` holds the page-wide submit lock while `useGithubDevice` runs.
The polling loop caps each wait at the time remaining before the code deadline.
If the deadline passes during a poll, the lock stays held while the panel shows that it is checking the result.
Cancel clears any pending poll timer, wakes the polling loop and discards any outstanding poll result.
The card reports cancellation as confirmed only after a successful, non-redirected response with `status: cancelled`.
See [GitHub setup](tool-credentials.md#github) for connection and recovery steps.
The instance page (`src/views/instance.tsx`, route `/admin/tools/:tool/instances/:name`) is the ninth page on the seam.
Its header holds the Test connection form and the Enabled switch, and below it come the failure banner, the setup steps, the optional GitHub card, the AWX controller address, the Connection card, the Trusted certificates panel with its inspection dialog, the Danger zone and two notes, in one column.
The Connection card is `CredentialEditor` with the instance's `configured` state and saved non-secret values, which `credentialEditor()` takes from the instance metadata and only for fields the profile does not mark secret; a secret field is the same empty native textarea as in the Add instance sheet, and the editor empties it, and the pasted or uploaded certificate, when the page is left (`pagehide`) as well as when a sheet closes.
The Connection card uses the shared `ActionForm` for credential saves.
The Test connection form passes the [`TestOutcomeProvider`](../src/views/test-outcome.tsx) callback to `ActionForm` as `showTest`.
`submitForm` reads the response with `readTestResponse` and sends the result through that callback.
On the instance page, the result note displays the outcome message, and any returned health updates the header badge and check time, the failure banner and the Test step of the setup list.
The certificate panel uses the last TLS decision for offers that depend on test results, preserving that decision for request errors such as invalid CSRF, revision conflicts and rejections that leave cached health intact.
On the tool page, only the result note reads the outcome.
Both pages consume their path's `credential-test:` entry from session storage after hydration.
The Inspect certificate form passes `showInspection` to `ActionForm`, so `submitForm` hands the inspection response to the Trusted certificates panel, which opens [`CertificateInspectionDialog`](../src/views/certificate-inspection.tsx) instead of reloading.
The Astryx dialog renders the inspection in React and mounts the applicable forms after the response arrives.
Both forms report through the `onMessage` prop of `ActionForm` to a shared message area that resets when the dialog closes.
See the [certificate trust runbook](runbook.md#trusting-one-tool-from-the-administration-ui) for the available actions and recovery steps.
The GitHub connection card on this page is the same `GithubConnection` view, above the Connection card.
See the shared filter row below and [Browser administration](admin-guide.md#browser-administration) for filter availability and submission behavior.
Invitation creation, resend and linking an existing user use the shared React `ActionForm` with `claimLink`.
After a successful submission, `submitForm` closes the sheet and emits the absolute claim URL with the `artium-claim-link` event.
The React [`ClaimLinkDialog`](../src/views/claim-link.tsx) focuses and selects the URL field when it opens.
See [Sign-in settings](admin-guide.md#sign-in-settings) for copying and dismissing the link.
The provider choice stays a native `select` inside an Astryx `Field`, and the lifetime in days is sent as a number.
The Roles list opens its New role sheet from `?sheet=new-role`, and the earlier `?dialog=new-role` link redirects there.
The role detail page opens its Rename role sheet from `?sheet=rename-role`.
The role editor (`src/views/pages-role.ts`) uses native radio controls for access levels and native checkboxes for raw API and SSH sudo, with a shared save bar labelled Review and save.
Its review sheet uses a server preview and submits the fingerprint with the single role access update.
The edit controls remain disabled before scripts load while the page and tab links remain readable.
`renderPage()` takes an optional heading that replaces the page title in the `h1` and the breadcrumb while the document title and help topic keep the section name.
The Sign-in & SSO list (`SignIn` in `src/views/sign-in.tsx`, route `/admin/settings/sign-in`) is the tenth page on the seam and the who-matches page (`SignInMatches` in `src/views/sign-in-matches.tsx`, route `/admin/settings/sign-in/:id/matches/:ruleId`) is the eleventh.
The list shows the sign-in mode, break-glass readiness and pending invitations as three summary cards, then a Providers panel with each provider's kind, issuer, status and a link to its page; it also opens the Add provider sheets from `?add=choose` (a GET chooser), `?add=entra` and `?add=oidc` (the create form on the shared `Sheet` and `ActionForm`, with its tier 2 confirmation).
Only the requested sheet is rendered, so provider forms never share field IDs on the page.
The chooser carries the empty-state launcher's focus destination into either provider form.
The who-matches page is read-only and shows the people whose last recorded sign-in claims match a role rule.
Their props are provider names, kinds, issuers, a `configured` flag, counts and people an administrator already sees, and carry no credential value.
The provider page (`Provider` in `src/views/provider.tsx`, route `/admin/settings/sign-in/:id`) is the twelfth page on the seam, with a Setup, Credential, Role rules and Settings tab.
It shows the provider's identity, its status and the Enable or Disable sign-in control, the shared `Tabs` strip, and either the setup checklist with its readiness banner and copy fields, the credential form, the role rules or the Provider settings form.
For the setup checklist, the server sends state (whether a credential is saved, whether a break-glass administrator is ready, the readiness problems and the redirect URIs) and the view owns the checklist copy.
Enable and Disable sign-in is an `ActionForm` that patches `/activation` with `expectedRevision` and the opposite `enabled` value; a provider that is not ready shows a disabled button and no form, and the server still refuses activation without a usable credential and break-glass administrator.
The Sign-in & SSO list, provider and who-matches pages display the deferred role mapping notice.
The Role rules tab (`?tab=rules`, `renderRoleRules` in `src/views/pages-access.ts`) lists each rule with its role and its match count, which links to the who-matches page.
Its row menu holds Edit rule, a link to `?tab=rules&rule=<id>`, and Remove rule, an `ActionForm` that sends `DELETE` with `expectedRevision` and needs the rule's value typed to confirm.
Add rule opens the `add-rule` sheet in place and uses `?tab=rules&rule=new` for navigation without JavaScript.
Dismiss Edit rule to return focus to the edited row's menu summary.
Modal promotion removes `rule` while keeping `tab=rules`, and the Add and Edit forms use distinct field IDs.
Both sheets send `providerId`, `claim`, `value` and `roleId` to the role-rules API with a tier 2 confirmation: Add uses POST, and Edit uses PATCH with `expectedRevision`.
The Credential tab (`?tab=credential`, `ProviderCredential` in `src/views/provider-credential.tsx`) is an `ActionForm` that patches `/credential` with `expectedRevision` (the saved credential's revision), `expectedProviderRevision` and the shared `CredentialEditor`, under a tier 2 confirmation that names disabling the provider.
It shows non-secret values (the client ID, tenant, authentication method and thumbprint), a Saved or Needs credential badge and when the credential last changed; a secret field is empty, a blank secret keeps the stored one for the same identity, and a changed tenant, client or authentication method needs a new secret.
The Access tokens page (`Tokens` in `src/views/tokens.tsx`, route `/admin/tokens`) is the thirteenth page on the seam, with a Settings, an All tokens and a Revoke all panel.
Settings is a tracked form that patches `/v1/admin/token-settings` under a tier 2 confirmation; its checkbox and two number inputs stay native and uncontrolled, and its `bodyFrom` converts the hours and days to milliseconds before `submitForm` sends them.
All tokens is an Astryx table with a Revoke `ActionForm` on each token that is not revoked (a tier 2 confirmation, `POST /v1/admin/tokens/<id>/revoke`) and Revoke all is one `ActionForm` that posts to `/v1/admin/tokens/revoke-all`; there is no row menu, so nothing can clip.
The table sits in a `tokens-list` container and gives the Creator column a minimum width in the table layout.
The rows become stacked cards below the container threshold in [Layout breakpoints](#layout-breakpoints).
The status word and tone of a token come from the `token` entry of the status vocabulary in `status.ts`, which the Account token list also uses.
The props carry a token's id, label, creator, access, scope, expiry and status, never its value or hash.

The page frame is `Frame` in `src/views/frame.tsx`, built on Astryx `AppShell`: a header with the breadcrumb, a content area with the page title, description and a row of action links (`FrameAction`: a primary or secondary button that is a link, optionally naming the sheet it opens through `sheetTrigger`), and the side navigation slot.
`adminChrome()` in `src/server/admin/chrome.ts` supplies the breadcrumb, brand, administration links, account menu and help panel data that `Frame` renders.
The side navigation is an Astryx `SideNav` with a `SideNavSection` per group and a `SideNavItem` per link, whose current page is derived from the request path.
The frame renders `AccountMenu`, `HelpPanel` and `ThemeSwitch` from typed data.
`pageHelp` in `src/server/admin/forms.ts` supplies plain-text paragraphs for both the frame's Learn panel and the auth view's Need help? disclosure, with fallback text for unknown topics.
Views render without `dangerouslySetInnerHTML`.
The frame receives the remaining confirmation time as typed data and uses one countdown for both copies of the React pill.
The [pill component](../src/views/reauth.tsx) updates the text, `.unlock.on` or `.unlock.off` class, and lock icon together.
The identity confirmation dialog hands the remaining duration to the frame through `artium-reauth` after password confirmation or verified SSO confirmation.
The SSO completion page uses `/admin/assets/reauth-complete.js` to notify `ReauthDialog` in the original window.
The dialog checks the message's origin and popup source, then verifies recent confirmation for the current session with `/reauth?status=1` before resuming the pending action.
See [browser administration](admin-guide.md#browser-administration) for the refresh cadence and confirmation flow.
Below the Astryx mobile breakpoint a native navigation disclosure remains usable without JavaScript, listing the same `SideNavItem` links without a second `SideNav`, and CSS hides the desktop sidebar.
The frame retains one banner, one main and one navigation landmark, labelled "Administration" for administrators and "Account" for other people.
The root contains the toasts and both confirmation dialogs.
`ActionForm` submits plain forms through [`submitForm`](../src/views/submit.ts), which starts the body from the captured `FormData` or the form's `bodyFrom` result.
It includes the CSRF token, applies conversions from the captured `data-type` controls and sends `expectedRevision` for revision-checked mutations.
For a credential form, `submitForm` reads any pending PEM selection captured by the submit and builds the request's `value` from the captured values of the profile and TLS controls.
When the endpoint changes, it omits an untouched connection IP or certificate name.
After creating or updating an instance with credentials, `submitForm` runs the optional connection test and stores the save message with any normalization notices and test outcome.
`ActionForm` uses `artium-confirm` for action confirmation and `artium-reauth-request` for identity confirmation.
After certificate trust is saved, `submitForm` tests with `X-Artium-Retest: 1` and stores the outcome for the reloaded instance page.
Once React handles a submit, `submitForm` holds a page-wide submit lock and captures the submitted values before waiting for `astryx-hydrated`, when the dialog listeners are ready.
Wrap migrated administration form controls, including submit buttons, in the shared [`HydrationGate`](../src/views/hydrated.tsx).
It renders a disabled `fieldset` (`data-hydration-gate`, shown as `display: contents`) until React hydrates.
`actionForm` and `sheet` in `src/views/ui.ts` apply the gate for API submissions.
For a custom form such as the provider-kind chooser, place the gate inside the form around its controls.
`ActionForm` leaves the fieldset enabled for routes with a `native` entry in `src/shared/confirmation-routes.ts` when no access preview is required, so those forms can post to the server confirmation page without JavaScript.
See [browser administration](admin-guide.md#browser-administration) for the actions that support server confirmation.
The New role and Rename sheets pass no confirmation text, so they submit without a confirmation dialog.
Astryx checkboxes emit inline SVG shapes, so the role and administrator checkboxes stay native.
`actionForm` in `src/views/ui.ts` owns the `data-api` form attributes (method, consequence, title, action, typed name, success URL and success message), and `sheet` builds on it, so a view writes an API form without repeating them.
See [Confirmations](#confirmations) for the rules `actionForm` enforces.
The person detail page's "More actions" overflow menu is the shared [menu](#patterns).
The Sessions card (`Sessions` in `src/views/sessions.tsx`) is also on the Account page; see the Account rendering details below.
The shared list filter, `filterRow` in `src/views/ui.ts`, renders a GET form with the search first, native `select` elements where needed, an Apply button that normally hides once scripts load, Clear when a filter is set and the count last.
It is available before scripts load (see [Browser administration](admin-guide.md#browser-administration)).
Views render timestamps with `Time` in `src/views/time.tsx`.
See [browser administration](admin-guide.md#browser-administration) for the timestamp display behavior.
The CLI approval page's Go back button (`BackButton` in `src/views/auth.tsx`) renders hidden and appears once hydrated when the browser has history.
Views avoid Astryx components that emit inline SVG or style values the hoister rejects (`Avatar`, `ProgressBar`, the default `Stepper` and `Banner` icons, and `Table` without its own `scrollWrapper`).
See the `base.css` and `tables.css` entries under [Files](#files) for which fallback selectors apply inside the Astryx root.
The Audit log (`renderAuditLog` in `src/views/pages-ops.ts`, route `/admin/audit`) is the fourteenth page on the seam.
It is a filter row (Request ID and Token ID search, native `select` elements for Time, Runs, User, Tool, Instance, Event and Outcome, the Error code select that appears only when the query sets it, and the From and To fields of a custom range), an Export menu (the shared [menu](#patterns) with the CSV and JSON lines download links to `/v1/admin/audit/export` for the applied filters), the records table and a cursor pager.
Its props carry what a row displays (time, event, break-glass flag, actor name, tool, instance and outcome word and tone) and no other stored field; the open record is a separate `detail` prop.
The record detail panel (`renderAuditDetail` in `src/views/pages-ops.ts`, opened by `?record=<id>`) is a docked `aside` beside the list with a Close details link, the facts (actor, tool, instance, outcome, a read-only Request ID with a copy button, client address, sign-in method, action and error code), the Settings changes of an admin change, the Failure diagnostic of a run, and a native `details` disclosure listing every stored field.
Its props are exactly what the panel displays: the heading, time, record number, facts, settings changes as text, the diagnostic as text, and each stored field as text (or an ISO time) with `null` for a field that has no value, so no markup string reaches the page or the hydration data.
A record that is gone shows "Record not found" with the same Close link.
The records table uses an inline-size container on `.audit-list`.
Below the container threshold in [Layout breakpoints](#layout-breakpoints), each row becomes a stacked card that wraps its values, so no column is clipped or scrolled.

The SSH audit (`renderSshAudit` in `src/views/pages-ops.ts`, route `/admin/ssh/audit`) is the fifteenth page on the seam.
The header actions link to the SSH tool page's Hosts and to the metadata-only export, which keeps the page's query.
Each retained execution is an article with its outcome and Sudo badges, its facts (host, account, start, finish, remote exit, termination, request ID and output sample state), the command, the diagnostic, the retained standard output and error as text blocks with byte counts, and a native `details` disclosure with the rest of the stored record.
Output is untrusted: it is rendered as text only and its markup characters are escaped in the page and in the hydration data.
Connection events and denials use the `ssh-events` container and set column minimums to keep short values on one line in the table layout.
The rows become stacked cards below the container threshold in [Layout breakpoints](#layout-breakpoints).
Identifiers wrap at their separators and break mid-word only when no other room remains.
The page keeps the SSH help topic Tools, which `renderPage` takes as its last argument.

SSH host management uses `renderSshToolHosts` in `src/views/pages-tools.ts` and the shared instance table (see [SSH setup](tool-credentials.md#ssh)).
The Edit and Add host sheets keep the address, port, server keys, allowed addresses, verification reference and limits in a collapsed Connection details group.
Keys and addresses are one per line and the client sends them as lists. The port and the three limits are native number inputs that the client sends as numbers.
The Accounts sheet saves the ordinary or sudo account with a native credential select.
`test/tool-template-forms.test.ts` posts each of these forms to its route and checks the saved host.

The SSH credentials page (`renderSshCredentials` in `src/views/pages-ops.ts`, route `/admin/ssh/credentials`) is the seventeenth page on the seam and the last SSH page to move there.
Each stored credential is a panel with its revision, the two exclusive native `details` choices "Use a private key" and "Use a password" with their forms, and Delete credential with its typed-name confirmation; New encrypted credential follows with the same two forms and a Credential ID field.
Every form keeps its URL, method, `confirm` and `expectedRevision` fields, field names, ids, `autocomplete` values, required flags, labels, the password hint and the confirmation text; the integration test compares the form contract with a recorded copy of the previous forms, excluding CSS classes and CSRF controls.
The private key, passphrase and password fields are native uncontrolled controls: they are never given a value and are not in React state or in the hydration data; the credential props carry ids and revisions only, and a `pagehide` listener clears the fields when that event fires.

The Account page (`Account` in `src/views/account.tsx`, route `/account`) is the eighteenth page on the seam and the last page to leave the legacy shell.
It is available to every signed-in person: administrators get the usual sidebar, and other people get the same frame with the brand and account menu only and no administration links (the navigation landmark is labelled Account instead of Administration).
The header carries the person's name, sign-in method and roles, and a Change password action for local accounts.
The cards come in this order: Your access, Set up the CLI and Saving files from tools, Temporary access tokens and Sessions.
Your access (`renderYourAccess` in `src/views/access.ts`) uses the shared access table rows with the person’s role, effective access, raw API status and CLI guidance.
Set up the CLI has three steps: the verified download commands for this server, the sign-in commands for a local or SSO account, and a radio group of four agent hosts that shows one setup command at a time with CSS only, each command in a native copy block.
Saving files from tools is a native `details` disclosure shown only when a granted tool saves files, with guidance for exactly those tools and a table of the latest 20 archive transfers.
The guide receives text and `code` fragments rather than markup strings.
The token card keeps the create form that `ActionForm` posts to `/v1/account/tokens`, the React one-time dialog `#created-token` ([`CreatedTokenDialog`](../src/views/created-token.tsx)), and the person's own token list with a Revoke form per token.
The create form's `bodyFrom` builds the scope from the named tool, instance and command checkboxes and turns the duration or the chosen date into `expiresAt`, and `readOnly` and `reusable` are `data-type` booleans.
The token value reaches the browser only in the response to the create request.
The create form's success handler passes the token directly to its dialog, which writes it into its read-only field, keeping the value out of the markup, hydration data and React state.
The dismissal handler clears the field before reloading the Account page, and the `pagehide` handler clears it on navigation away.
The Sessions table sits in a `session-list` container and turns into stacked cards below the container threshold in [Layout breakpoints](#layout-breakpoints), so every column and the Revoke action stay visible beside the sidebar.

## Constraints

- `browserDocument()` in `src/server/auth/browser.ts` wraps the server-rendered views and links the [stylesheet bundle](#stylesheet-bundle).
- The content security policy allows same-origin scripts, styles and fonts and authorizes inline `<style>` elements with the response's nonce.
  Each browser response gets a fresh unpredictable nonce, available to handlers as `reply.styleNonce`.
  The policy never includes `unsafe-inline` or a `style-src-attr` allowance.
- `hoistInlineStyles()` in `src/server/admin/inline-styles.ts` can move supported `style` attributes into a nonce'd element and throws on declarations it cannot prove safe.
  Both render-seam entry points call it on every rendered view. It emits one `<style>` element when there are declarations to hoist.
- The one function-bearing value it accepts beyond the layout functions is `repeat(auto-fit, minmax(220px, 1fr))` on `--x-gridTemplateColumns`, the template emitted by the Overview's Astryx `Grid`.
- Figtree (SIL Open Font License) is self-hosted: the build copies four weights from `@fontsource/figtree` to `/admin/assets/fonts/` and adds the `@font-face` rules to `astryx.css`, which the Astryx neutral `Figtree` font-family tokens already name.
- Reading and navigating work without JavaScript; disclosures use native `<details>`.
- Every mutation keeps its API, CSRF token, `expectedRevision` and recent-auth flow.

## Rules

Use colour tokens for hand-written styles and rendered colour presentation attributes, following the [token policy](#tokens).
`currentColor` uses the element's text colour, and `none` means no paint.
Link the single CSS bundle described in [Stylesheet bundle](#stylesheet-bundle), keep resources same-origin, and follow the [style and CSP constraints](#constraints).
Do not use CSS `@import`, even for same-origin stylesheets.
Render icons through `Icon` in `src/views/icon.tsx`, which uses `svg.i` with inline shapes on a 24px grid.
Use one `h1` per page.

`test/design-system.test.ts` checks the six hand-written stylesheets other than `tokens.css` for colour literals in declarations, including in shorthands, custom properties, nested at-rules and `var()` fallbacks.
The check covers named colours, transparent, hex, rgb/rgba, hsl/hsla, hwb, oklch, oklab, lab, lch and color().
It also checks that `/admin/assets/style.css` returns 404 and scans the served Astryx bundle for `@import` and absolute or protocol-relative resource references, including `data:` URLs.
For its fixed set of route and viewer combinations, it checks the rendered responses for the following:

- Colour presentation attributes (`fill`, `stroke`, `color`, `bgcolor`, `bordercolor`, `text`, `link`, `alink`, `vlink` and any attribute ending in `-color`) contain no colour literals.
- Elements have no `style` attributes, and the response has at most one `<style>` element.
  When present, that element carries the response nonce, contains no colour literals, and passes the same resource checks as the served bundle.
- Resource attributes on elements such as `link`, `script` and `img` have no absolute or protocol-relative references, and the CSP requires same-origin scripts, styles and fonts, permits the style nonce and rejects `unsafe-`, `style-src-attr` and `style-src-elem`.
- Each `<svg>` has `class="i"`, `viewBox="0 0 24 24"` and at least one descendant element, with no `<use>` or `<symbol>` descendants.
- The response has exactly one `h1`.

`test/admin-client-assets.test.ts` checks the [stylesheet and script fingerprints](#stylesheet-bundle) on sign-in, Roles and Account pages against the served files.
It also checks that the served bundle loads only the four Figtree font files and declares the Astryx theme tokens `--color-text-primary`, `--color-background-surface`, `--color-accent` and `--radius-container`.

## Patterns

**Status vocabulary.**
[`status.ts`](../src/server/admin/design/status.ts) owns the words and tones for each state and write-access summary.
Use its helpers instead of defining page-specific status labels.

**Sheets.**
Create and edit flows that need several fields open in a side sheet.
`SheetFrame` in `src/views/sheet.tsx` renders a native `dialog` that can open on the server for a query view, usually `?sheet=<name>`.
Astryx `Drawer` and `Dialog` render closed until hydration, so the server view uses the native dialog.
Close and Cancel link back to the page without JavaScript.
Once React hydrates, `sheetTrigger` opens an already rendered sheet in place when available.
Change role on a person is a plain link instead, so each opening starts on the current role with no earlier preview.
After hydration, `SheetFrame` promotes a server-open sheet to a modal without firing a dismissal event, removes its opening query parameters while preserving unrelated parameters, and hides the server-rendered scrim.
Close, Cancel and Escape dismiss the modal and return focus to the actual in-page launcher or to the associated control for a server-opened sheet.
For a launcher inside a menu, focus returns to the menu summary.
`Sheet` wraps `SheetFrame` with an `ActionForm` and uses `FormMessage` to show and focus plain-form errors inside the open dialog.

**Menus.**
`menu` in `src/views/ui.ts` renders every menu: row and page actions (through `moreMenu`), Export, Learn, the account menu and the phone Navigation menu.
Do not build another one from `details`.
It is a native `details` with a `.menu-panel`, so it opens and its links work before scripts load, with the pointer or the keyboard.
[`admin.css`](../src/server/admin/design/admin.css) styles the panel and its contents.
An action that needs a preview stays disabled until then, as everywhere else.
Until then the panel opens in the page under its button, where no table or card can cut it off, and over the page in the top bar and the sidebar.
`initMenus` in `src/views/menu-client.ts` then makes each panel a `popover`, which the browser draws above everything, and places it below the button if it fits there.
When it does not fit below, the panel opens on the side with more room.
Placement uses an 8px inset from the layout viewport, and the panel scrolls when it is taller than the room it has.
Escape closes the menu and returns focus to its button when no modal dialog is open.
A press or focus elsewhere in the page closes the menu without moving focus, except inside a dialog.
An action confirmation opened from a menu leaves the menu open so focus can return to the action when the dialog closes.
A menu inside another one, as the account menu in the phone Navigation menu, closes first.
Firefox 120 to 124 has no `popover`, so there the panel stays in the page.
Escape closes it in the same way, and a completed click elsewhere closes it, because closing it earlier would move the control being pressed.
CSS anchor positioning is not used, because no supported browser has it at its [minimum version](#browser-support).

**Forms and saving.**
There are two ways to change something.
A switch applies at once, after one confirmation when the change is risky.
Everything else is edited in place in a `trackedForm` and saved with its sticky save bar, which appears only when something changed and shows "N unsaved changes", Discard and Save (Review and save for the new role editor).
While the save bar shows, the page reserves scroll padding below it, so a focused control is never hidden underneath it (WCAG 2.2, 2.4.11).
`trackedForm` rejects a switch at type level, because `html` marks any markup containing an `asSwitch` control, and it throws at render time for a switch the types cannot see.
Save is never enabled when nothing changed, including Save in an edit sheet that sets `trackChanges`.
Leaving a page with unsaved changes through a link asks "Leave without saving?" with "Keep editing" and "Discard changes", and other navigation uses the browser's own prompt.
A tracked edit sheet closed with Cancel keeps its draft, so it counts as unsaved changes too.
Saving one form reloads the page, so when another form on it holds a draft, Save first asks "Discard your other changes?" with the same two choices.
Client-side checks such as valid JSON run before either question.
The other drafts are only discarded, and the saved form only leaves without the browser's prompt, once the save succeeds and the page reloads.
A cancelled confirmation, a cancelled sign-in check or a failed save keeps every draft.
Selection rules such as "at least one operation" are checked next to the field before the confirmation opens.
A failed save keeps the draft and shows the message at the top of the form, with any error code on a separate details line.

**Tables.**
The pager is hidden when the whole list fits on one page.

**Destructive placement.**
Destructive actions live in a danger zone card at the bottom of detail pages, or in an overflow menu, never next to Save.

## Write operation labels and risk

Write permission pages show each operation's plain label, then its exact code.
Reviewed operations take their labels, resource groups and Delete and Bulk tags from `tools/inventories/write-operations.json`, never inferred from the operation name.
Administrator-added Check Point event actions appear by exact code under Other operations, without inferred risk tags.
`test/write-operations.test.ts` fails when an adapter's pinned catalogue gains or loses an operation the map does not list, so each new operation is reviewed before it ships.

## Confirmations

**Confirmation tiers.**
API forms choose their tier:

- Tier 1 has an empty or absent `data-confirm`: the change saves without an action confirmation dialog, and `data-success-message` (default "Change saved.") is shown in the toast after the page reloads.
- Tier 2 sets `data-confirm` to the consequence, `data-confirm-title` to the action as a question, such as "Turn off Vectra?", and `data-confirm-action` to the verb that labels the confirm button, such as "Turn off".
  The `Confirmation` type requires both, and the title must end with a question mark, so the label of the control that opened the dialog never becomes its title or button.
  The title asks the question, so the consequence states only what will happen and what cannot be undone, such as "New calls are blocked. People keep their roles."
  `actionForm` refuses to render a consequence that starts with its title or with the first word of its title or button, asks a question in its first sentence or at its end, or opens with "Are you sure", "You are about to", "This will" or "Do you want".
  Start with a sentence of fixed words, place user-chosen names in later sentences, and end the consequence with a period.
- Tier 3 also sets `data-confirm-name`: the dialog asks for that name and shows a red confirm button, which stays disabled until that exact name is typed.

`data-success-url` sends the person to another page after success; `{id}` in it is replaced with the created record's id.
Recent-auth confirmation and CSRF apply to every tier; revision-checked mutations also include `expectedRevision`.
Confirmed browser requests carry a server-issued confirmation token.
For access mutations, `src/shared/access-change-routes.ts` owns the list of routes and `actionForm` derives the shared dialog preview from that list.
A form with its own preview supplies `previewedOnPage` and `staleUrl`.
See [Browser administration](admin-guide.md#browser-administration) for what the preview displays and how stale effects are handled.

**Interstitials.**
Sign-in, password, identity confirmation, CLI approval, results and error pages use the `Auth` view in `src/views/auth.tsx`, with an Astryx `Card` inside `.auth` and `.auth-wrap` and an optional `.auth-foot`.
`renderAuthPage()` builds the view's props from a list of typed blocks (text, form, buttons, details, banner, code, divider) so a route never writes markup.
The view has one `h1`; the primary action follows cancel or deny in a row of buttons.
Signed-in people also get a sign-out form under the card.
For the optional provider sign-out choice, see [browser administration](admin-guide.md#browser-administration).
Error pages say what happened and what to do, show the code and a copyable request ID, and offer the viewer's home page.

**Dialog views without JavaScript.**
See [sheet behavior](#patterns) for server-rendered add and edit views and [browser administration](admin-guide.md#browser-administration) for actions with a server confirmation page.

## Navigation

The sidebar groups administration into Overview, Access (People, Roles, Invitations), Tools (Tools) and Security (Sign-in & SSO, Key Vaults, Access tokens, Audit log and, while pending, Restore review and Needs review).
Shared `tabsNav` links in `src/views/ui.ts` mark the current tab with `aria-current="page"` and a contrasting underline, and continue to work without JavaScript.
The current section is derived from the request path.
In the render-seam page frame, the sidebar is an Astryx `SideNav` that gives way to a navigation disclosure in the header at the viewport width listed in [Layout breakpoints](#layout-breakpoints).
The header stays one row there, and the recent-auth pill and the colour theme switch move into that disclosure.

## Changing the UI

- Build render-seam views from Astryx components, subject to the constraints above.
- Put each rule in the stylesheet that owns its component family (see [Files](#files)).
  To add a stylesheet, follow the [stylesheet rules](#rules), add it to `designStylesheets` in `scripts/build-admin-client.mjs`, and include it in the colour-literal test in `test/design-system.test.ts`.
- Define new palette colours as `light-dark()` tokens in `tokens.css` and reference them with `var()`.
- Follow the [token policy](#tokens).
