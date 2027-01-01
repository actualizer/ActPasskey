import { test } from 'node:test';
import assert from 'node:assert/strict';

const { isPasskeySupported } = await import(
    new URL('../../src/Resources/app/administration/src/util/passkey-support.js', import.meta.url)
);

const win = (origin, adminOrigin, PublicKeyCredential = class {}) => ({
    PublicKeyCredential,
    location: { origin },
    _actPasskeyAdminOrigin: adminOrigin,
});

test('supported on the APP_URL origin, whatever its notation', () => {
    assert.equal(isPasskeySupported(win('https://shop.example', 'https://shop.example')), true);
    assert.equal(isPasskeySupported(win('https://shop.example', 'https://Shop.example:443')), true);
});

test('unsupported on any other origin, including subdomains, scheme and port', () => {
    assert.equal(isPasskeySupported(win('https://other.example', 'https://shop.example')), false);
    assert.equal(isPasskeySupported(win('https://admin.shop.example', 'https://shop.example')), false);
    assert.equal(isPasskeySupported(win('http://shop.example', 'https://shop.example')), false);
    assert.equal(isPasskeySupported(win('https://shop.example:8443', 'https://shop.example')), false);
});

test('without a usable admin origin only the browser decides', () => {
    assert.equal(isPasskeySupported(win('https://shop.example', '')), true);
    assert.equal(isPasskeySupported(win('https://shop.example', undefined)), true);
    assert.equal(isPasskeySupported(win('https://shop.example', 'shop.example')), true);
});

test('never supported without WebAuthn', () => {
    assert.equal(isPasskeySupported(win('https://shop.example', 'https://shop.example', null)), false);
});
