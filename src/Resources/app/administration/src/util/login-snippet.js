// Up to 6.7.2 the core serves plugin snippets to signed-in users only, so the login
// screens would show the raw keys. Has to match `sw-login.act-passkey` in the snippets.
export const LOGIN_TEXTS = {
    de: {
        button: 'Anmeldung mit einem Passkey',
        error: 'Passkey-Anmeldung fehlgeschlagen.',
    },
    en: {
        button: 'Sign in with a passkey',
        error: 'Passkey sign-in failed.',
    },
};

/**
 * @param {(key: string) => string} translate returns the key itself if it has no text
 * @param {string} locale
 * @param {'button'|'error'} name
 */
export function loginSnippet(translate, locale, name) {
    const key = `sw-login.act-passkey.${name}`;
    const text = translate(key);

    if (text !== key) {
        return text;
    }

    return LOGIN_TEXTS[`${locale}`.startsWith('de') ? 'de' : 'en'][name];
}
