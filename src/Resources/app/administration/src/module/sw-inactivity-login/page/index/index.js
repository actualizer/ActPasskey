// Snippets live under `sw-login`: a reloaded inactivity screen fetches them
// without a session, and the endpoint then serves only `sw-login` and `global`.
import template from './sw-inactivity-login.html.twig';
import { loginSnippet } from '../../../../util/login-snippet';
import { isPasskeySupported } from '../../../../util/passkey-support';

const { Component } = Shopware;

Component.override('sw-inactivity-login', {
    template,

    data() {
        return {
            isWebAuthnSupported: isPasskeySupported(window),
        };
    },

    methods: {
        passkeyText(name) {
            return loginSnippet(
                (key) => this.$t(key),
                Shopware.Store.get('session').currentLocale,
                name
            );
        },

        // Core moved these snippets below `global` in 6.7.3.
        coreSnippet(key) {
            const current = `global.sw-inactivity-login.${key}`;
            const text = this.$t(current);

            return text === current
                ? this.$t(`sw-inactivity-login.${key}`)
                : text;
        },

        async onPasskeyLogin() {
            this.isLoading = true;
            this.passwordError = null;

            try {
                this.loginService.setRememberMe(this.rememberMe);
                // Core pins the password re-login to lastKnownUser; the usernameless
                // passkey prompt must not let another admin resume this session.
                await this.loginService.loginByPasskey(this.lastKnownUser);
                this.handleLoginSuccess();
            } catch {
                this.passwordError = {
                    detail: this.passkeyText('error'),
                };
            } finally {
                this.isLoading = false;
            }
        },
    },
});
