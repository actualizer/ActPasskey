/**
 * Whether a passkey ceremony can succeed here: the server accepts admin ceremonies
 * from the APP_URL origin only, not even from its subdomains. Without a known origin
 * only the browser support counts. Pure function: see util/base64url.js for why.
 */
export function isPasskeySupported(win) {
    if (!win.PublicKeyCredential) {
        return false;
    }

    if (!win._actPasskeyAdminOrigin) {
        return true;
    }

    try {
        return (
            new URL(win._actPasskeyAdminOrigin).origin === win.location.origin
        );
    } catch {
        return true;
    }
}
