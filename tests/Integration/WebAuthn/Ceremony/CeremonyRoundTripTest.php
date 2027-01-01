<?php declare(strict_types=1);

namespace Actualize\Passkey\Tests\Integration\WebAuthn\Ceremony;

use Actualize\Passkey\WebAuthn\Ceremony\AuthenticationCeremony;
use Actualize\Passkey\WebAuthn\Ceremony\CeremonyFactory;
use Actualize\Passkey\WebAuthn\Ceremony\RegistrationCeremony;
use Actualize\Passkey\WebAuthn\Ceremony\WebauthnSerializer;
use Actualize\Passkey\WebAuthn\Challenge\ChallengeStore;
use Actualize\Passkey\WebAuthn\Credential\CredentialRepository;
use Actualize\Passkey\WebAuthn\Credential\Realm;
use Actualize\Passkey\WebAuthn\RelyingParty\RelyingPartyIdResolver;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;
use Psr\Log\LogLevel;
use Shopware\Core\Framework\Context;
use Shopware\Core\Framework\DataAbstractionLayer\EntityRepository;
use Shopware\Core\Framework\Test\TestCaseBase\IntegrationTestBehaviour;
use Shopware\Core\Framework\Uuid\Uuid;
use Shopware\Core\Test\TestDefaults;
use Webauthn\Exception\AuthenticatorResponseVerificationException;
use Webauthn\Exception\CounterException;

final class CeremonyRoundTripTest extends TestCase
{
    use IntegrationTestBehaviour;

    private string $host;

    private string $origin;

    protected function setUp(): void
    {
        SoftwareAuthenticator::reset();

        // In APP_ENV=test, %APP_URL% = http://127.0.0.1:8000 (host 127.0.0.1).
        // Derive host + origin from the container parameter so the test stays
        // robust against env changes.
        $appUrl = (string) $this->getContainer()->getParameter('APP_URL');
        $this->host = (string) parse_url($appUrl, PHP_URL_HOST);
        $this->origin = rtrim($appUrl, '/');
    }

    public function testRegisterThenAuthenticateResolvesSameAccount(): void
    {
        $reg = $this->getContainer()->get(RegistrationCeremony::class);
        $auth = $this->getContainer()->get(AuthenticationCeremony::class);
        $ctx = Context::createDefaultContext();
        $accountId = $this->createAdminUser();

        $create = $reg->createOptions(Realm::Admin, $accountId, $this->host, $ctx);
        $attJson = SoftwareAuthenticator::respondToCreate($create['options'], $this->origin);
        $reg->verify(Realm::Admin, $accountId, $attJson, $create['challengeId'], $this->host, 'Test Key', $ctx);

        $req = $auth->createOptions(Realm::Admin, $this->host, $ctx);
        $asgJson = SoftwareAuthenticator::respondToGet($req['options'], $this->origin);
        $resolved = $auth->verify(Realm::Admin, $asgJson, $req['challengeId'], $this->host, $ctx)->accountId;

        self::assertSame($accountId, $resolved);
    }

    public function testCustomerRealmRoundTrip(): void
    {
        $reg = $this->getContainer()->get(RegistrationCeremony::class);
        $auth = $this->getContainer()->get(AuthenticationCeremony::class);
        $ctx = Context::createDefaultContext();
        $accountId = $this->createCustomer();

        $create = $reg->createOptions(Realm::Customer, $accountId, $this->host, $ctx);
        $attJson = SoftwareAuthenticator::respondToCreate($create['options'], $this->origin);
        $reg->verify(Realm::Customer, $accountId, $attJson, $create['challengeId'], $this->host, 'Test Key', $ctx);

        $req = $auth->createOptions(Realm::Customer, $this->host, $ctx);
        $asgJson = SoftwareAuthenticator::respondToGet($req['options'], $this->origin);
        $resolved = $auth->verify(Realm::Customer, $asgJson, $req['challengeId'], $this->host, $ctx)->accountId;

        self::assertSame($accountId, $resolved);
    }

    public function testMaximumLengthCredentialIdRoundTrips(): void
    {
        $reg = $this->getContainer()->get(RegistrationCeremony::class);
        $auth = $this->getContainer()->get(AuthenticationCeremony::class);
        $ctx = Context::createDefaultContext();
        $accountId = $this->createAdminUser();

        // 1023 bytes is the WebAuthn maximum the library accepts.
        $create = $reg->createOptions(Realm::Admin, $accountId, $this->host, $ctx);
        $attJson = SoftwareAuthenticator::respondToCreate($create['options'], $this->origin, 1023);
        $reg->verify(Realm::Admin, $accountId, $attJson, $create['challengeId'], $this->host, 'Test Key', $ctx);

        $credentials = $this->getContainer()->get(CredentialRepository::class);
        $stored = $credentials->listOwned(Realm::Admin, $accountId, $ctx)->first();
        self::assertNotNull($stored);
        self::assertSame(1023, strlen($stored->getCredentialId()), 'the id must be stored untruncated');

        $req = $auth->createOptions(Realm::Admin, $this->host, $ctx);
        $asgJson = SoftwareAuthenticator::respondToGet($req['options'], $this->origin);
        self::assertSame($accountId, $auth->verify(Realm::Admin, $asgJson, $req['challengeId'], $this->host, $ctx)->accountId);
    }

    public function testCustomerCredentialRejectedAtAdminRealm(): void
    {
        $reg = $this->getContainer()->get(RegistrationCeremony::class);
        $auth = $this->getContainer()->get(AuthenticationCeremony::class);
        $ctx = Context::createDefaultContext();
        $customerId = $this->createCustomer();

        $create = $reg->createOptions(Realm::Customer, $customerId, $this->host, $ctx);
        $attJson = SoftwareAuthenticator::respondToCreate($create['options'], $this->origin);
        $reg->verify(Realm::Customer, $customerId, $attJson, $create['challengeId'], $this->host, 'Test Key', $ctx);

        // Present the CUSTOMER credential's assertion at the ADMIN realm. The
        // realm-scoped lookup returns null, so verification must abort.
        $req = $auth->createOptions(Realm::Admin, $this->host, $ctx);
        $asgJson = SoftwareAuthenticator::respondToGet($req['options'], $this->origin);

        $this->expectException(\RuntimeException::class);
        $auth->verify(Realm::Admin, $asgJson, $req['challengeId'], $this->host, $ctx);
    }

    public function testCredentialBoundToForeignRpIdIsRejected(): void
    {
        $reg = $this->getContainer()->get(RegistrationCeremony::class);
        $auth = $this->getContainer()->get(AuthenticationCeremony::class);
        $credentials = $this->getContainer()->get(CredentialRepository::class);
        $ctx = Context::createDefaultContext();
        $accountId = $this->createAdminUser();

        $create = $reg->createOptions(Realm::Admin, $accountId, $this->host, $ctx);
        $attJson = SoftwareAuthenticator::respondToCreate($create['options'], $this->origin);
        $reg->verify(Realm::Admin, $accountId, $attJson, $create['challengeId'], $this->host, 'Test Key', $ctx);

        // Rebind the stored credential to a DIFFERENT relying party, standing in
        // for a key enrolled on another sales-channel domain of the same install.
        // The authenticator still signs for the host's own rp id, so the library's
        // rpIdHash check passes — only the stored-vs-resolved binding can catch it.
        $enrolled = $credentials->listOwned(Realm::Admin, $accountId, $ctx)->first();
        self::assertNotNull($enrolled);
        $this->setStoredRpId($enrolled->getId(), 'foreign.example');

        $req = $auth->createOptions(Realm::Admin, $this->host, $ctx);
        $asgJson = SoftwareAuthenticator::respondToGet($req['options'], $this->origin);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('bound to a different relying party');
        $auth->verify(Realm::Admin, $asgJson, $req['challengeId'], $this->host, $ctx);
    }

    public function testLegacyCredentialWithoutStoredRpIdStillAuthenticates(): void
    {
        $reg = $this->getContainer()->get(RegistrationCeremony::class);
        $auth = $this->getContainer()->get(AuthenticationCeremony::class);
        $credentials = $this->getContainer()->get(CredentialRepository::class);
        $ctx = Context::createDefaultContext();
        $accountId = $this->createAdminUser();

        $create = $reg->createOptions(Realm::Admin, $accountId, $this->host, $ctx);
        $attJson = SoftwareAuthenticator::respondToCreate($create['options'], $this->origin);
        $reg->verify(Realm::Admin, $accountId, $attJson, $create['challengeId'], $this->host, 'Test Key', $ctx);

        // A pre-Migration1752624300 row carries no stored rp id; the binding check
        // must skip NULL so those users are not locked out of their passkey.
        $enrolled = $credentials->listOwned(Realm::Admin, $accountId, $ctx)->first();
        self::assertNotNull($enrolled);
        $this->setStoredRpId($enrolled->getId(), null);

        $req = $auth->createOptions(Realm::Admin, $this->host, $ctx);
        $asgJson = SoftwareAuthenticator::respondToGet($req['options'], $this->origin);

        self::assertSame($accountId, $auth->verify(Realm::Admin, $asgJson, $req['challengeId'], $this->host, $ctx)->accountId);
    }

    public function testRegistrationRejectsAnOverlongCredentialName(): void
    {
        $reg = $this->getContainer()->get(RegistrationCeremony::class);
        $ctx = Context::createDefaultContext();

        // The name guard runs before challenge/attestation handling, so no real
        // ceremony is needed — an over-long name aborts verify() immediately.
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('exceeds the maximum allowed length');
        $reg->verify(
            Realm::Admin,
            Uuid::randomHex(),
            '{}',
            Uuid::randomHex(),
            $this->host,
            str_repeat('a', CredentialRepository::MAX_NAME_LENGTH + 1),
            $ctx,
        );
    }

    public function testCounterRegressionRejected(): void
    {
        $reg = $this->getContainer()->get(RegistrationCeremony::class);
        $auth = $this->getContainer()->get(AuthenticationCeremony::class);
        $ctx = Context::createDefaultContext();
        $accountId = $this->createAdminUser();

        $create = $reg->createOptions(Realm::Admin, $accountId, $this->host, $ctx);
        $attJson = SoftwareAuthenticator::respondToCreate($create['options'], $this->origin);
        $reg->verify(Realm::Admin, $accountId, $attJson, $create['challengeId'], $this->host, 'Test Key', $ctx);

        // First auth advances the stored counter to 5.
        $req1 = $auth->createOptions(Realm::Admin, $this->host, $ctx);
        $asg1 = SoftwareAuthenticator::respondToGet($req1['options'], $this->origin, 5);
        self::assertSame($accountId, $auth->verify(Realm::Admin, $asg1, $req1['challengeId'], $this->host, $ctx)->accountId);

        // Replay with a non-increasing counter -> library CheckCounter throws.
        $req2 = $auth->createOptions(Realm::Admin, $this->host, $ctx);
        $asg2 = SoftwareAuthenticator::respondToGet($req2['options'], $this->origin, 5);

        $this->expectException(CounterException::class);
        $auth->verify(Realm::Admin, $asg2, $req2['challengeId'], $this->host, $ctx);
    }

    public function testCounterRegressionMarksTheCredentialAndKeepsItUsable(): void
    {
        $logger = $this->spyLogger();
        $auth = $this->authenticationCeremony($logger);
        $credentials = $this->getContainer()->get(CredentialRepository::class);
        $ctx = Context::createDefaultContext();
        $accountId = $this->createAdminUser();
        $this->enrollAndReturnCredentialId($this->getContainer()->get(RegistrationCeremony::class), $ctx, $accountId, 'Test Key');
        $entityId = $credentials->listOwned(Realm::Admin, $accountId, $ctx)->first()?->getId();
        self::assertIsString($entityId);

        $this->authenticate($auth, $ctx, 5);

        try {
            $this->authenticate($auth, $ctx, 5);
            self::fail('a counter regression must refuse the login');
        } catch (CounterException) {
        }

        $marked = $credentials->listOwned(Realm::Admin, $accountId, $ctx)->first();
        self::assertNotNull($marked?->getCloneWarningAt(), 'a counter regression must mark the credential');
        self::assertSame(5, $marked->getSignCount(), 'the refused assertion must not move the counter');

        $warnings = array_values(array_filter($logger->records, static fn (array $record): bool => $record['level'] === LogLevel::WARNING));
        self::assertCount(1, $warnings);
        self::assertSame(
            ['credentialId' => $entityId, 'realm' => Realm::Admin->value, 'ownerId' => $accountId],
            $warnings[0]['context'],
            'row id, realm and owner only — never key material'
        );

        // The owner or an operator decides; the key itself keeps working.
        self::assertSame($accountId, $this->authenticate($auth, $ctx, 6));
        $after = $credentials->listOwned(Realm::Admin, $accountId, $ctx)->first();
        self::assertSame(
            $marked->getCloneWarningAt()?->getTimestamp(),
            $after?->getCloneWarningAt()?->getTimestamp(),
            'a later valid login must not clear the warning'
        );
    }

    public function testASecondRegressionKeepsTheFirstStamp(): void
    {
        $auth = $this->authenticationCeremony($this->spyLogger());
        $credentials = $this->getContainer()->get(CredentialRepository::class);
        $ctx = Context::createDefaultContext();
        $accountId = $this->createAdminUser();
        $this->enrollAndReturnCredentialId($this->getContainer()->get(RegistrationCeremony::class), $ctx, $accountId, 'Test Key');
        $entityId = $credentials->listOwned(Realm::Admin, $accountId, $ctx)->first()?->getId();
        self::assertIsString($entityId);

        $this->authenticate($auth, $ctx, 5);
        $first = new \DateTimeImmutable('2020-01-01T00:00:00+00:00');
        $credentials->markPossiblyCloned($entityId, $ctx, $first);

        try {
            $this->authenticate($auth, $ctx, 5);
            self::fail('a counter regression must refuse the login');
        } catch (CounterException) {
        }

        $after = $credentials->listOwned(Realm::Admin, $accountId, $ctx)->first();
        self::assertSame($first->getTimestamp(), $after?->getCloneWarningAt()?->getTimestamp());
    }

    /**
     * Synced passkeys report a sign count of 0 on every use. The library skips the
     * counter check when both sides are 0, so they must never be marked.
     */
    public function testSyncedPasskeysWithoutACounterAreNeverMarked(): void
    {
        $auth = $this->authenticationCeremony($this->spyLogger());
        $credentials = $this->getContainer()->get(CredentialRepository::class);
        $ctx = Context::createDefaultContext();
        $accountId = $this->createAdminUser();
        $this->enrollAndReturnCredentialId($this->getContainer()->get(RegistrationCeremony::class), $ctx, $accountId, 'Synced Key');

        self::assertSame($accountId, $this->authenticate($auth, $ctx, 0));
        self::assertSame($accountId, $this->authenticate($auth, $ctx, 0));

        self::assertNull($credentials->listOwned(Realm::Admin, $accountId, $ctx)->first()?->getCloneWarningAt());
    }

    /**
     * A credential id is no secret. If an assertion with a low counter and a broken
     * signature could mark a key, anyone could plant warnings. It cannot, because
     * webauthn-lib checks the signature before the counter — this pins that order.
     */
    public function testAnUnsignedCounterRegressionMarksNothing(): void
    {
        $logger = $this->spyLogger();
        $auth = $this->authenticationCeremony($logger);
        $credentials = $this->getContainer()->get(CredentialRepository::class);
        $ctx = Context::createDefaultContext();
        $accountId = $this->createAdminUser();
        $this->enrollAndReturnCredentialId($this->getContainer()->get(RegistrationCeremony::class), $ctx, $accountId, 'Test Key');
        $this->authenticate($auth, $ctx, 5);

        $request = $auth->createOptions(Realm::Admin, $this->host, $ctx);
        $forged = $this->withBrokenSignature(SoftwareAuthenticator::respondToGet($request['options'], $this->origin, 1));

        // Captured, not asserted inside the try: a catch (\Throwable) would swallow self::fail().
        $refusal = null;
        try {
            $auth->verify(Realm::Admin, $forged, $request['challengeId'], $this->host, $ctx);
        } catch (\Throwable $caught) {
            $refusal = $caught;
        }

        self::assertNotNull($refusal, 'a broken signature must refuse the login');
        self::assertNotInstanceOf(CounterException::class, $refusal, 'the counter must not be checked before the signature');
        self::assertNull($credentials->listOwned(Realm::Admin, $accountId, $ctx)->first()?->getCloneWarningAt());
        self::assertSame([], $logger->records);
    }

    public function testWrongOriginRejected(): void
    {
        $reg = $this->getContainer()->get(RegistrationCeremony::class);
        $auth = $this->getContainer()->get(AuthenticationCeremony::class);
        $ctx = Context::createDefaultContext();
        $accountId = $this->createAdminUser();

        $create = $reg->createOptions(Realm::Admin, $accountId, $this->host, $ctx);
        $attJson = SoftwareAuthenticator::respondToCreate($create['options'], $this->origin);
        $reg->verify(Realm::Admin, $accountId, $attJson, $create['challengeId'], $this->host, 'Test Key', $ctx);

        $req = $auth->createOptions(Realm::Admin, $this->host, $ctx);
        $asgJson = SoftwareAuthenticator::respondToGet($req['options'], 'https://evil.test');

        $this->expectException(AuthenticatorResponseVerificationException::class);
        $auth->verify(Realm::Admin, $asgJson, $req['challengeId'], $this->host, $ctx);
    }

    public function testAssertionCanTargetAnEarlierEnrolledCredential(): void
    {
        $reg = $this->getContainer()->get(RegistrationCeremony::class);
        $auth = $this->getContainer()->get(AuthenticationCeremony::class);
        $ctx = Context::createDefaultContext();
        $accountId = $this->createAdminUser();

        $first = $this->enrollAndReturnCredentialId($reg, $ctx, $accountId, 'First key');
        $this->enrollAndReturnCredentialId($reg, $ctx, $accountId, 'Second key');

        $request = $auth->createOptions(Realm::Admin, $this->host, $ctx);
        $assertion = SoftwareAuthenticator::respondToGet($request['options'], $this->origin, 1, $first);

        $resolved = $auth->verify(
            Realm::Admin,
            $assertion,
            $request['challengeId'],
            $this->host,
            $ctx
        )->accountId;

        self::assertSame($accountId, $resolved);

        /** @var array{id: string} $decodedAssertion */
        $decodedAssertion = json_decode($assertion, true, 512, JSON_THROW_ON_ERROR);
        self::assertSame($first, $decodedAssertion['id']);
    }

    public function testCreateOptionsCarriesTheHumanReadableDisplayName(): void
    {
        $reg = $this->getContainer()->get(RegistrationCeremony::class);
        $ctx = Context::createDefaultContext();
        $accountId = $this->createAdminUser();

        $create = $reg->createOptions(
            Realm::Admin,
            $accountId,
            $this->host,
            $ctx,
            'Ada Lovelace',
            'ada@example.com'
        );

        $options = json_decode($create['options'], true, 512, JSON_THROW_ON_ERROR);

        self::assertSame('ada@example.com', $options['user']['name']);
        self::assertSame('Ada Lovelace', $options['user']['displayName']);
        // The user handle must stay opaque random bytes — never the email/name.
        self::assertNotSame('ada@example.com', $options['user']['id']);
    }

    public function testVerifyAdvancesTheSignCountButLeavesLastUsedAtToTheCaller(): void
    {
        $reg = $this->getContainer()->get(RegistrationCeremony::class);
        $auth = $this->getContainer()->get(AuthenticationCeremony::class);
        $credentials = $this->getContainer()->get(CredentialRepository::class);
        $ctx = Context::createDefaultContext();
        $accountId = $this->createAdminUser();

        $create = $reg->createOptions(Realm::Admin, $accountId, $this->host, $ctx);
        $attJson = SoftwareAuthenticator::respondToCreate($create['options'], $this->origin);
        $reg->verify(Realm::Admin, $accountId, $attJson, $create['challengeId'], $this->host, 'Test Key', $ctx);

        $enrolled = $credentials->listOwned(Realm::Admin, $accountId, $ctx)->first();
        self::assertNotNull($enrolled);
        self::assertNull($enrolled->getLastUsedAt(), 'registration must not stamp last_used_at');

        $req = $auth->createOptions(Realm::Admin, $this->host, $ctx);
        $asgJson = SoftwareAuthenticator::respondToGet($req['options'], $this->origin);
        $result = $auth->verify(Realm::Admin, $asgJson, $req['challengeId'], $this->host, $ctx);

        self::assertSame($accountId, $result->accountId);
        self::assertSame($enrolled->getId(), $result->credentialEntityId);

        $after = $credentials->listOwned(Realm::Admin, $accountId, $ctx)->first();
        self::assertNotNull($after);
        self::assertSame(1, $after->getSignCount(), 'clone detection needs the counter before any account check');
        self::assertNull($after->getLastUsedAt(), 'only a caller that accepted the login may stamp it');
    }

    public function testCreateOptionsExcludeTheAccountsEnrolledCredentials(): void
    {
        $reg = $this->getContainer()->get(RegistrationCeremony::class);
        $ctx = Context::createDefaultContext();
        $accountId = $this->createAdminUser();

        $fresh = json_decode($reg->createOptions(Realm::Admin, $accountId, $this->host, $ctx)['options'], true, 512, JSON_THROW_ON_ERROR);
        self::assertSame([], $fresh['excludeCredentials'] ?? [], 'nothing enrolled yet, nothing to exclude');

        $enrolled = $this->enrollAndReturnCredentialId($reg, $ctx, $accountId, 'First key');

        $options = json_decode($reg->createOptions(Realm::Admin, $accountId, $this->host, $ctx)['options'], true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($options['excludeCredentials'] ?? null);
        self::assertSame([$enrolled], array_column($options['excludeCredentials'], 'id'));
        self::assertSame('public-key', $options['excludeCredentials'][0]['type']);
    }

    public function testExcludeCredentialsNeverListAnotherAccountsKeys(): void
    {
        $reg = $this->getContainer()->get(RegistrationCeremony::class);
        $ctx = Context::createDefaultContext();
        $owner = $this->createAdminUser();
        $other = $this->createAdminUser();

        $this->enrollAndReturnCredentialId($reg, $ctx, $owner, 'Owner key');

        // The options go to the browser: another account's credential ids must not leak.
        $options = json_decode($reg->createOptions(Realm::Admin, $other, $this->host, $ctx)['options'], true, 512, JSON_THROW_ON_ERROR);
        self::assertSame([], $options['excludeCredentials'] ?? []);
    }

    public function testPackedSelfAttestationRegistersAndAuthenticates(): void
    {
        $reg = $this->getContainer()->get(RegistrationCeremony::class);
        $auth = $this->getContainer()->get(AuthenticationCeremony::class);
        $credentials = $this->getContainer()->get(CredentialRepository::class);
        $ctx = Context::createDefaultContext();
        $accountId = $this->createAdminUser();

        // Some platform authenticators answer `attestation: none` with a packed
        // self-attestation anyway; registration must not fail on them.
        $create = $reg->createOptions(Realm::Admin, $accountId, $this->host, $ctx);
        $attJson = SoftwareAuthenticator::respondToCreate($create['options'], $this->origin, 32, 'packed');
        $reg->verify(Realm::Admin, $accountId, $attJson, $create['challengeId'], $this->host, 'Packed Key', $ctx);

        self::assertCount(1, $credentials->listOwned(Realm::Admin, $accountId, $ctx));

        $req = $auth->createOptions(Realm::Admin, $this->host, $ctx);
        $asgJson = SoftwareAuthenticator::respondToGet($req['options'], $this->origin);
        self::assertSame($accountId, $auth->verify(Realm::Admin, $asgJson, $req['challengeId'], $this->host, $ctx)->accountId);
    }

    public function testPackedAttestationWithABadSignatureIsRejected(): void
    {
        $reg = $this->getContainer()->get(RegistrationCeremony::class);
        $credentials = $this->getContainer()->get(CredentialRepository::class);
        $ctx = Context::createDefaultContext();
        $accountId = $this->createAdminUser();

        $create = $reg->createOptions(Realm::Admin, $accountId, $this->host, $ctx);
        $attJson = SoftwareAuthenticator::respondToCreate($create['options'], $this->origin, 32, 'packed-invalid');

        try {
            $reg->verify(Realm::Admin, $accountId, $attJson, $create['challengeId'], $this->host, 'Bad Key', $ctx);
            self::fail('a packed attestation with a bad signature must be refused');
        } catch (AuthenticatorResponseVerificationException $exception) {
            self::assertStringContainsString('Invalid attestation statement', $exception->getMessage());
        }

        self::assertCount(0, $credentials->listOwned(Realm::Admin, $accountId, $ctx));
    }

    /**
     * One full login with the newest enrolled key and the given sign count.
     */
    private function authenticate(AuthenticationCeremony $auth, Context $ctx, int $signCount): string
    {
        $request = $auth->createOptions(Realm::Admin, $this->host, $ctx);
        $assertion = SoftwareAuthenticator::respondToGet($request['options'], $this->origin, $signCount);

        return $auth->verify(Realm::Admin, $assertion, $request['challengeId'], $this->host, $ctx)->accountId;
    }

    /**
     * The container's ceremony with only the logger swapped for a spy.
     */
    private function authenticationCeremony(AbstractLogger $logger): AuthenticationCeremony
    {
        $container = $this->getContainer();

        return new AuthenticationCeremony(
            $container->get(CeremonyFactory::class),
            $container->get(ChallengeStore::class),
            $container->get(CredentialRepository::class),
            $container->get(RelyingPartyIdResolver::class),
            $container->get(WebauthnSerializer::class),
            $logger,
        );
    }

    /**
     * @return AbstractLogger&object{records: list<array{level: mixed, message: string, context: array<mixed>}>}
     */
    private function spyLogger(): AbstractLogger
    {
        return new class extends AbstractLogger {
            /** @var list<array{level: mixed, message: string, context: array<mixed>}> */
            public array $records = [];

            public function log($level, $message, array $context = []): void
            {
                $this->records[] = ['level' => $level, 'message' => (string) $message, 'context' => $context];
            }
        };
    }

    /**
     * Flips the last byte of the assertion's signature: the id, counter and client
     * data stay intact, only the proof of key possession is gone.
     */
    private function withBrokenSignature(string $assertionJson): string
    {
        /** @var array{response: array{signature: string}} $assertion */
        $assertion = json_decode($assertionJson, true, 512, JSON_THROW_ON_ERROR);
        $signature = (string) base64_decode(strtr($assertion['response']['signature'], '-_', '+/'), true);
        $signature[\strlen($signature) - 1] = \chr(\ord($signature[\strlen($signature) - 1]) ^ 0x01);
        $assertion['response']['signature'] = rtrim(strtr(base64_encode($signature), '+/', '-_'), '=');

        return json_encode($assertion, JSON_THROW_ON_ERROR);
    }

    /**
     * Enrolls a credential for the given account via a real create+verify round
     * trip and returns its base64url credential id, so a later assertion can
     * target this specific key instead of whichever one was enrolled last.
     */
    private function enrollAndReturnCredentialId(
        RegistrationCeremony $reg,
        Context $ctx,
        string $accountId,
        string $name
    ): string {
        $create = $reg->createOptions(Realm::Admin, $accountId, $this->host, $ctx);
        $attestation = SoftwareAuthenticator::respondToCreate($create['options'], $this->origin);
        $reg->verify(Realm::Admin, $accountId, $attestation, $create['challengeId'], $this->host, $name, $ctx);

        return SoftwareAuthenticator::lastCredentialId();
    }

    /**
     * Directly rewrites the stored rp id of a credential, standing in for a key
     * enrolled on a different domain (foreign value) or before the rp-id
     * migration (null). Writes open the system scope — the definition denies
     * rp-id writes on the plain /api scope.
     */
    private function setStoredRpId(string $id, ?string $rpId): void
    {
        /** @var EntityRepository<\Actualize\Passkey\Entity\PasskeyCredential\PasskeyCredentialCollection> $repository */
        $repository = $this->getContainer()->get('act_passkey_credential.repository');

        Context::createCLIContext()->scope(Context::SYSTEM_SCOPE, function (Context $systemContext) use ($repository, $id, $rpId): void {
            $repository->update([['id' => $id, 'rpId' => $rpId]], $systemContext);
        });
    }

    /**
     * `customer_id` has a real FK to `customer`, so owner ids must be real rows.
     */
    private function createCustomer(): string
    {
        $customerId = Uuid::randomHex();
        $addressId = Uuid::randomHex();

        /** @var EntityRepository $customerRepository */
        $customerRepository = $this->getContainer()->get('customer.repository');
        $customerRepository->create([[
            'id' => $customerId,
            'salesChannelId' => TestDefaults::SALES_CHANNEL,
            'defaultShippingAddress' => [
                'id' => $addressId,
                'firstName' => 'Max',
                'lastName' => 'Mustermann',
                'street' => 'Musterstraße 1',
                'city' => 'Schöppingen',
                'zipcode' => '12345',
                'salutationId' => $this->getValidSalutationId(),
                'countryId' => $this->getValidCountryId(),
            ],
            'defaultBillingAddressId' => $addressId,
            'groupId' => TestDefaults::FALLBACK_CUSTOMER_GROUP,
            'email' => Uuid::randomHex() . '@example.test',
            'password' => TestDefaults::HASHED_PASSWORD,
            'firstName' => 'Max',
            'lastName' => 'Mustermann',
            'salutationId' => $this->getValidSalutationId(),
            'customerNumber' => Uuid::randomHex(),
        ]], Context::createDefaultContext());

        return $customerId;
    }

    /**
     * `user_id` has a real FK to `user`, so owner ids must be real rows.
     */
    private function createAdminUser(): string
    {
        $userId = Uuid::randomHex();

        /** @var EntityRepository $userRepository */
        $userRepository = $this->getContainer()->get('user.repository');
        $userRepository->create([[
            'id' => $userId,
            'localeId' => $this->getLocaleIdOfSystemLanguage(),
            'username' => Uuid::randomHex(),
            'password' => TestDefaults::HASHED_PASSWORD,
            'firstName' => 'Max',
            'lastName' => 'Mustermann',
            'email' => Uuid::randomHex() . '@example.test',
            'admin' => true,
            'active' => true,
        ]], Context::createDefaultContext());

        return $userId;
    }
}
