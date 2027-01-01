# 1.4.3

- Fixed: on Shopware 6.7.0 to 6.7.5 nothing of the plugin worked in the administration: no passkey sign-in on the login page, no **Passkeys** card in the profile, the customer detail or *Users & permissions*. The storefront was not affected.
- Fixed: on Shopware 6.7.0 to 6.7.12 the card for revoking the passkeys of other administration users was missing.
- Fixed: on Shopware 6.7.0 to 6.7.14 a failed passkey sign-in to the administration showed no message since plugin version 1.2.8.
- Fixed: missing or untranslated texts in the administration on Shopware 6.7.0 to 6.7.2, and an unstyled **Possibly cloned** label before 6.7.9.
- The administration no longer offers passkeys on addresses other than `APP_URL`, where they could only fail.
- Parallel registrations can no longer exceed the maximum number of passkeys per account.
- A daily scheduled task deletes the cache files of expired sign-in attempts.
- Tested with Shopware 6.7.0.0, 6.7.12.2 and 6.7.17.1.

# 1.4.2

- Uninstalling the plugin now removes all passkey data, unless you choose to keep the plugin data. **Please note:** without that option, the passkeys of all customers and administrators are deleted for good. The password login is not affected.
- The plugin can be installed again after an uninstall, including in shops where an earlier version left its tables behind. Run `bin/console plugin:refresh` first if the installation failed before.
- The README and the information box now state that removing a passkey ends the other sessions of customers, not those of administrators who remove their own.
- The README now describes which domains a headless frontend can use passkeys on.
- Tested with Shopware 6.7.17.1.

# 1.4.1

- Service and route definitions moved from XML to PHP, because Shopware 6.8 no longer loads XML configuration. Nothing changes in behaviour.
- Tested with Shopware 6.7.17.0.

# 1.4.0

- Added: a configurable maximum number of passkeys per account (setting **Maximum passkeys per account**, default 10, per sales channel for customers). Registering another passkey beyond the limit is refused with a clear message in the storefront, the administration and the Store API (`400`, error code `ACT_PASSKEY__LIMIT_REACHED`). Existing passkeys above the limit are kept.

# 1.3.2

- Fixed: on Shopware 6.7.0 to 6.7.2 the password confirmation in the customer account failed, and on 6.7.0 loading the passkeys of a sales channel failed, because the plugin used Shopware APIs that only exist in later 6.7 releases.

# 1.3.1

- Fixed: version 1.3.0 did not start on Shopware 6.7.0 to 6.7.14 because it required a class that only exists from 6.7.15 on. Shops on those versions should update to 1.3.1. Below 6.7.15 Shopware issues no admin authorization codes, so ending sessions after a passkey removal works as before.
- Tested with Shopware 6.7.16.0.
- Added a changelog in English and German.

Earlier versions: see the [tags on GitHub](https://github.com/actualizer/ActPasskey/tags).
