// Snippets live under `sw-login`: while logged out the snippet endpoint serves
// only the `sw-login` and `global` namespaces.
import template from './sw-login-login.html.twig';
import { loginSnippet } from '../../../../util/login-snippet';
import { isPasskeySupported } from '../../../../util/passkey-support';

const { Component } = Shopware;

Component.override('sw-login-login', {
    template,

    inject: ['loginService'],

    data() {
        return {
            isWebAuthnSupported: isPasskeySupported(window),
            passkeyButtonMargin: null,
        };
    },

    // Up to 6.7.7 the submit container is no flex box and has no gap.
    mounted() {
        const submit = this.$el?.querySelector?.('.sw-login__submit');

        if (submit && getComputedStyle(submit).display !== 'flex') {
            this.passkeyButtonMargin = '16px';
        }
    },

    methods: {
        passkeyText(name) {
            return loginSnippet(
                (key) => this.$t(key),
                Shopware.Store.get('session').currentLocale,
                name
            );
        },

        async onPasskeyLogin() {
            this.loginErrorMessage = '';
            this.$emit('is-loading');

            try {
                this.loginService.setRememberMe(this.rememberMe);
                await this.loginService.loginByPasskey();
                await this.handleLoginSuccess();
            } catch {
                this.showPasskeyError(this.passkeyText('error'));
            } finally {
                this.$emit('is-not-loading');
            }
        },

        // Core reports login errors through the notification mixin up to 6.7.14 and
        // through its own banner since; each version has only one of the two.
        showPasskeyError(message) {
            if (typeof this.createNotificationError === 'function') {
                this.createNotificationError({ message });
                return;
            }

            this.loginErrorMessage = message;
        },
    },
});
