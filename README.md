# ActPasskey - Shopware Plugin

A Shopware 6 plugin that adds Passkey / WebAuthn login for both the storefront and the administration.

Passkeys are additive: the password login keeps working for every account. Anyone without a passkey, without WebAuthn support, or on a domain the shop does not cover simply sees the normal password form.

## Requirements

- Shopware `>=6.7 <6.8`, tested with 6.7.0.0, 6.7.12.2 and 6.7.17.1
- PHP 8.4 or higher

## Features

- Passwordless, phishing-resistant login via Passkeys (WebAuthn) for storefront customers
- Passwordless login via Passkeys (WebAuthn) for administration users
- Usernameless sign-in (discoverable credentials): the browser offers the matching passkey, no username needed
- Configurable maximum number of passkeys per account (default 10)
- Invites customers without a passkey to add one (account overview, can be switched off)
- Customers who remove a passkey are signed out on their other devices
- Self-service management: register, rename and revoke your own passkeys from the admin profile page or the customer account
- Operator revocation: authorised administrators can revoke — never create — the passkeys of other admin users and customers
- Admin and customer passkeys are strictly separated: a customer passkey can never authenticate an administrator
- Multi-domain aware: on a shop serving several storefront domains, each passkey is bound to the domain it was created on, so every domain issues and accepts its own domain-correct passkeys

## Installation

### Via Composer (recommended)

```bash
composer require actualizer/passkey
bin/console plugin:refresh
bin/console plugin:install --activate ActPasskey
bin/console cache:clear
```

### Manual

1. Download or clone this plugin into your `custom/plugins/` directory
2. Install and activate the plugin via CLI:
   ```bash
   bin/console plugin:refresh
   bin/console plugin:install --activate ActPasskey
   bin/console cache:clear
   ```

### Uninstalling

Uninstalling the plugin deletes all passkeys of customers and administrators, unless you choose to keep the plugin data (`bin/console plugin:uninstall --keep-user-data ActPasskey` on the command line). With the data kept, existing passkeys work again after a reinstall. The password login is never affected.

Up to version 1.4.1 an uninstall left the passkey tables behind, and a later installation stopped with `Duplicate column name 'last_used_at'`. To recover, update the plugin files to 1.4.2 or later, run `bin/console plugin:refresh` and install the plugin again. Passkeys still stored in those tables are kept.

## Usage

Passkeys are self-service: every account registers its own passkeys. An administrator cannot create a passkey for another user; the **Passkeys** card in *Users & permissions* and in the customer detail only lets authorised administrators revoke existing ones (see [Revoking passkeys of other accounts](#revoking-passkeys-of-other-accounts)).

### Administration

1. Open the user menu (bottom left) and choose **Your profile**.
2. In the **Passkeys** card, click **Register new passkey** and confirm your password.
3. Follow the browser or device prompt.

From then on, the admin login page offers a passkey sign-in button.

### Storefront

1. Log in and open **Account > Profile** (`/account/profile`).
2. In the **Passkeys** section, click **Register new passkey** and confirm your password.
3. Follow the browser or device prompt.

The storefront login page then offers passkey sign-in.

Deleting your own passkey signs out your other devices; the current one stays signed in.

Like a password change in Shopware core, this gives the current session a new context token (the cart is kept) and ends every other session of the customer, including other devices in the same sales channel. A store-api client receives its new token in the `sw-context-token` response header of the `204` and must use it from then on.

A login challenge is bound to the sales-channel context that requested it. Headless clients using the store-api routes must therefore send the same `sw-context-token` header to `/store-api/act-passkey/challenge` and `/store-api/act-passkey/login`; if the first call has none, reuse the token returned in its response header.

Throttled requests answer `429` with Shopware's own rate-limit error; its `meta.parameters.seconds` states how long to wait before trying again.

If the register button does not appear, the page is not running on a covered HTTPS domain or the browser lacks WebAuthn support (see [Domain coverage](#domain-coverage)).

A passkey that is already registered for the account cannot be registered a second time: the browser or password manager refuses it, usually with a notice of its own, and the **Passkeys** card reports that the passkey is already registered. Some third-party passkey managers instead show their own notice and then hand over to the browser; dismissing that prompt is reported as a cancelled registration. Use another authenticator, or remove the existing passkey first.

#### Add-a-passkey prompt

On the account overview, customers without a passkey see a card that links to the **Passkeys** section of the profile (`/account/profile#act-passkeys`). **Not now** hides it for 30 days in that browser; after the third dismissal it no longer appears in that browser. Nothing is stored on the server for this.

The prompt is switched on by default and stays on after an update to 1.3.0, even though no setting has been saved yet. To switch it off, untick **Invite customers to add a passkey** in the plugin configuration under **Customer prompts**; the setting can be made per sales channel.

### Passkey limit per account

Each account can hold a limited number of passkeys, 10 by default. Change it in the plugin configuration under **Limits**, setting **Maximum passkeys per account** (minimum 1). An unset or invalid value counts as 10, so the limit also applies after an update without saving the setting.

- The limit applies separately to customer and administration accounts. For customers the value of the sales channel they register on applies (set per sales channel as usual); for administration users the value for all sales channels applies.
- All passkeys of the account count, including those bound to other domains and orphaned ones.
- The limit is checked before the browser prompt and again before the passkey is saved. Existing passkeys above the limit are kept; lowering the setting deletes nothing, it only blocks adding more. The storefront and the administration show a message when the limit is reached.
- Headless: `POST /store-api/act-passkey/register-challenge` and `POST /store-api/act-passkey/register` answer `400` with `errors[0].code = ACT_PASSKEY__LIMIT_REACHED` and the limit in `errors[0].meta.parameters.max`.

### Revoking passkeys of other accounts

A password reset lets the owner back into a compromised account, but it does **not** remove a passkey an attacker may have added. An authorised administrator can therefore revoke passkeys of other accounts. Revoking only deletes: nobody can create or rename a passkey for someone else, and the account's password login keeps working.

- **Customers:** *Customers > [customer] > General* tab, **Passkeys** card.
- **Administration users:** *Settings > System > Users & permissions > [user]*, **Passkeys** card. Revoking an administration user's passkey asks for your password, as every change in *Users & permissions* does.

The **Last used** column counts accepted logins only. A login refused because the account is inactive, not yet confirmed or belongs to another user does not update it.

Full administrators can always revoke. For restricted roles, grant **Customer passkeys** (under *Customers*) or **User passkeys** (under *Settings*) with the *Delete* permission in *Users & permissions > Roles*. Every revocation is recorded in the log (see [Logging](#logging)).

Revoking a customer's passkey ends all of that customer's sessions. Revoking another administration user's passkey ends their sessions once their current access token expires (core default: about 10 minutes). Revoking your own passkey ends no session.

### Possibly cloned passkeys

Many authenticators count their signatures, and the count only ever goes up. If a login presents a count that is not higher than the last one seen, another copy of the key may be in use. The login is refused, the event is logged (see [Logging](#logging)), and the passkey is marked **Possibly cloned** in the owner's own list and in the operator's **Passkeys** card. The mark stays until the passkey is removed; the credential listings of the API report the time of the first detection as `cloneWarningAt`.

The passkey is not disabled: a login with a count higher than the last one seen is still accepted — and that may come from either copy. An authenticator whose counter was reset, for example by a firmware update, stays refused until its count passes the last one seen. In either case, if the owner cannot explain the mark, remove the passkey and register a new one. Synced passkeys (iCloud Keychain, Google Password Manager and most password managers) do not count and are never marked.

## Known limitations

### Administration SSO

Registering, renaming or revoking a passkey requires confirming the account password. Shopware only issues the required `user-verified` scope through the password grant, so this step-up is unavailable to administrators who sign in via SSO — on shops where the **administration** login is delegated to an identity provider, the admin self-service routes return HTTP 403.

The passkey **login** itself and the entire storefront side are unaffected — unless the shop is SSO-only. With `shopware.admin_login.use_default: false` (an experimental core YAML setting that disables the password login), the administration refuses the passkey login as well, exactly like the password grant.

This fails closed by design. Shopware core skips its own step-up under SSO, but core uses that check to guard profile edits, whereas this plugin uses it to guard the enrollment of an authentication factor. A passkey enrolled locally would keep working after the account is deprovisioned in the central identity provider — bypassing the very control SSO exists for. Proper support means requiring a fresh SSO re-authentication instead of a password prompt; that is a separate feature, not a configuration toggle.

For the same reason, administrators signed in via SSO cannot revoke other **administration users'** passkeys. Revoking **customer** passkeys asks for no password confirmation and stays available.

### Session end after revocation

An administration access token stays valid until it expires (core default: about 10 minutes), so a revoked administration user can keep working that long; only the refresh is cut off at once.

An administrator who deletes their own passkey, in their profile or through the governance card, ends no sessions. To sign out everywhere, change the password.

### Domain coverage

A passkey is bound to the shop's domain (that is what makes it phishing-resistant). Trusted origins are derived from `APP_URL` and, for customers, the configured sales channel domains — never from the request host. On a domain that is not covered, the browser will not offer the passkey, and both the login button and the account "add a passkey" control stay hidden; the password login remains available.

The administration accepts passkeys only on the exact origin of `APP_URL` (scheme, host and port). Opened on any other address, including a subdomain of `APP_URL`, it shows neither the login button nor **Register new passkey**.

Only domains of sales channels of the type *Storefront* count, next to `APP_URL`. Domains of headless sales channels are not trusted, because they often hold placeholder addresses. A headless frontend can therefore use passkeys only if it runs on `APP_URL` or on a domain that is also assigned to an active storefront sales channel, and if the Store API is called on a host that yields the same passkey domain.

If a covered domain is later retired, or the shared parent domain is changed, a passkey created for it can no longer run a login ceremony. Such a passkey is not silently dropped: it stays listed in the customer account with a note that its domain is no longer active, so it remains renameable and deletable and never becomes stranded.

### Multi-node / clustered setups

A passkey ceremony spans two requests: one issues a challenge, a second redeems it. By default the challenge lives in a dedicated **filesystem** cache pool (`act_passkey.challenge_pool`) and its single-use guarantee is serialized with a `flock` lock — both node-local. The pool is pinned to the filesystem adapter deliberately: Shopware maps `cache.app` to an in-memory adapter in the dev environment, which would break every ceremony locally, so the pool does not follow the global cache configuration.

On a single application server this is correct. Behind a load balancer with more than one node it is not: a challenge issued on node A is absent when the redeem request lands on node B (surfacing as "Invalid or expired challenge"), and the single-use lock only serializes redemptions within one node.

For a clustered deployment, point both at shared backends:

- Override the challenge pool with a shared adapter (for example Redis) via `framework.cache.pools.act_passkey.challenge_pool.adapter` in your own config. Because of the pinning above, the plugin will **not** switch automatically when you move the rest of Shopware to a shared cache.
- Ensure the application lock uses a shared store (`LOCK_DSN`, for example Redis or a database) instead of the default `flock`. A shop already running multiple nodes normally has this configured for Shopware core anyway. On a single server, the default `flock` store also leaves one empty lock file per redeemed challenge in the system temp directory, because the lock component never deletes them; pointing `LOCK_DSN` at `semaphore`, Redis or a database avoids these files. The same applies to one lock file per account that registers a passkey.

Challenges that are never redeemed, for example after a cancelled login, expire after two minutes. The daily scheduled task `act_passkey.prune_challenges` deletes their cache files.

### Credential names

A passkey name is limited to 128 characters. Registering a passkey with a longer name is rejected, and so is a rename beyond that limit: the request fails with a validation error and the existing name stays unchanged. Surrounding whitespace is removed. On rename, a name consisting of whitespace only is rejected and saving an unchanged name sends no request at all; on registration, a blank name falls back to "Passkey".

## Logging

Passkey diagnostics go to a dedicated `act_passkey` log channel, so they can be filtered — or silenced — without touching the rest of the Shopware log. WARNING-level records of that channel go to the plugin's own rotating file, `var/log/act_passkey_<environment>-<date>.log` (kept 30 days); NOTICE-level records follow the shop's normal Shopware log configuration instead. Logging never alters a response: every ceremony stays fail-closed, and the log only records why one failed. No WebAuthn payloads or credential data are written.

Public authentication attempts (storefront login, the administration grant, the profile listing) log at NOTICE. A normal production log level does not write NOTICE, so failed or automated login attempts cannot bloat the log, while the detail becomes available as soon as an operator lowers the level for diagnosis. Operations that run after authentication — enrollment, rename, revoke — log at WARNING, because a failure there is genuinely unexpected. One exception: a login whose signature counter did not go up (see [Possibly cloned passkeys](#possibly-cloned-passkeys)) logs at WARNING with the passkey's row id, realm and owner id. Only a correctly signed login can trigger it, so it cannot be flooded.

Shopware's default production configuration only writes `error` and above, which would otherwise discard these WARNING-level records — this is why the plugin ships its own rotating file handler for the channel (see above). Operator revocations are written there as the audit record — who revoked which passkey of which account — including `sessionsEnded`, which says whether the account's sessions were ended. If ending them fails, the passkey is still removed and a WARNING "Passkey removed but sessions could not be ended" is logged. NOTICE-level diagnostics still require lowering the level.

## Support

For issues and feature requests, please use the GitHub issue tracker. Please report security vulnerabilities privately instead, as described in the [security policy](https://github.com/actualizer/ActPasskey/security/policy).

## License

This plugin is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Credits

Developed by Actualize

---

Made with ❤️ for the Shopware Community
