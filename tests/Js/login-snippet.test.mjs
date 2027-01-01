import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const src = (path) => new URL(`../../src/Resources/app/administration/src/${path}`, import.meta.url);
const { LOGIN_TEXTS, loginSnippet } = await import(src('util/login-snippet.js'));
const snippets = (locale) =>
    JSON.parse(readFileSync(src(`snippet/${locale}.json`), 'utf8'))['sw-login']['act-passkey'];

const untranslated = (key) => key;

test('the built-in texts match the snippet files', () => {
    assert.deepEqual(LOGIN_TEXTS.de, snippets('de-DE'));
    assert.deepEqual(LOGIN_TEXTS.en, snippets('en-GB'));
});

test('a served snippet wins', () => {
    assert.equal(loginSnippet(() => 'Own text', 'de-DE', 'button'), 'Own text');
});

test('falls back by language, to English for any other', () => {
    assert.equal(loginSnippet(untranslated, 'de-AT', 'error'), LOGIN_TEXTS.de.error);
    assert.equal(loginSnippet(untranslated, 'fr-FR', 'button'), LOGIN_TEXTS.en.button);
    assert.equal(loginSnippet(untranslated, null, 'button'), LOGIN_TEXTS.en.button);
});
