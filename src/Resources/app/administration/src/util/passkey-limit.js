/**
 * The configured passkey maximum from a limit-reached admin API response, or null.
 * Read from core's error envelope (code + meta.parameters.max). Pure function: see
 * util/base64url.js for why.
 */
export function passkeyLimitMax(error) {
    const first = error?.response?.data?.errors?.[0];

    if (first?.code !== 'ACT_PASSKEY__LIMIT_REACHED') {
        return null;
    }

    const max = first.meta?.parameters?.max;

    return Number.isInteger(max) ? max : null;
}
