import { test } from 'node:test';
import assert from 'node:assert/strict';

const { passkeyLimitMax } = await import(
    new URL('../../src/Resources/app/administration/src/util/passkey-limit.js', import.meta.url)
);

const apiError = (status, errors) => ({ response: { status, data: { errors } } });
const limitError = (max) => apiError(400, [{ code: 'ACT_PASSKEY__LIMIT_REACHED', meta: { parameters: { max } } }]);

test('reads the limit from the limit-reached error envelope', () => {
    assert.equal(passkeyLimitMax(limitError(3)), 3);
});

test('returns null for anything that is not a limit error with a usable max', () => {
    assert.equal(passkeyLimitMax(apiError(400, [{ code: 'OTHER', meta: { parameters: { max: 3 } } }])), null);
    assert.equal(passkeyLimitMax(apiError(400, [{ code: 'ACT_PASSKEY__LIMIT_REACHED', meta: {} }])), null);
    assert.equal(passkeyLimitMax(limitError('3')), null);
    assert.equal(passkeyLimitMax(limitError(2.5)), null);
    assert.equal(passkeyLimitMax(undefined), null);
    assert.equal(passkeyLimitMax(apiError(429, [{ status: '429', meta: { parameters: { seconds: 42 } } }])), null);
    assert.equal(passkeyLimitMax(new Error('network')), null);
});
