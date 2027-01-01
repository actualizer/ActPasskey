<?php declare(strict_types=1);

namespace Actualize\Passkey\Tests\Integration\WebAuthn\Ceremony;

use Actualize\Passkey\WebAuthn\Ceremony\CeremonyFactory;
use Actualize\Passkey\WebAuthn\Ceremony\RegistrationCeremony;
use Actualize\Passkey\WebAuthn\Ceremony\WebauthnSerializer;
use Actualize\Passkey\WebAuthn\Challenge\ChallengeStore;
use Actualize\Passkey\WebAuthn\Credential\CredentialRepository;
use Actualize\Passkey\WebAuthn\Credential\PasskeyLimit;
use Actualize\Passkey\WebAuthn\Credential\PasskeyLimitReachedException;
use Actualize\Passkey\WebAuthn\Credential\Realm;
use Actualize\Passkey\WebAuthn\Credential\UserHandleProvider;
use Actualize\Passkey\WebAuthn\RelyingParty\RelyingPartyIdResolver;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Framework\Context;
use Shopware\Core\Framework\DataAbstractionLayer\EntityRepository;
use Shopware\Core\Framework\Test\TestCaseBase\IntegrationTestBehaviour;
use Shopware\Core\Framework\Uuid\Uuid;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Shopware\Core\Test\TestDefaults;
use Symfony\Component\Lock\Key;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\Store\InMemoryStore;

/**
 * @internal
 */
final class RegistrationLimitTest extends TestCase
{
    use IntegrationTestBehaviour;

    private string $host;

    private string $origin;

    protected function setUp(): void
    {
        SoftwareAuthenticator::reset();

        $appUrl = (string) static::getContainer()->getParameter('APP_URL');
        $this->host = (string) parse_url($appUrl, PHP_URL_HOST);
        $this->origin = rtrim($appUrl, '/');

        $config = static::getContainer()->get(SystemConfigService::class);
        static::assertInstanceOf(SystemConfigService::class, $config);
        $config->set(PasskeyLimit::CONFIG_KEY, 2);
    }

    public function testCreateOptionsRefusesAtTheLimit(): void
    {
        $ctx = Context::createDefaultContext();
        $userId = $this->createAdminUser();
        $this->insertCredentials(Realm::Admin, $userId, 2, $this->host, $ctx);

        try {
            $this->registration()->createOptions(Realm::Admin, $userId, $this->host, $ctx);
            static::fail('Expected the limit exception.');
        } catch (PasskeyLimitReachedException $e) {
            static::assertSame(2, $e->max);
            static::assertSame(['max' => 2], $e->getParameters());
            static::assertSame('ACT_PASSKEY__LIMIT_REACHED', $e->getErrorCode());
        }
        // "No challenge issued" is not observable: ChallengeStore exposes no listing or
        // count and the limit check runs before issue(), so the exception is asserted.
    }

    public function testCreateOptionsAllowsBelowTheLimit(): void
    {
        $ctx = Context::createDefaultContext();
        $userId = $this->createAdminUser();
        $this->insertCredentials(Realm::Admin, $userId, 1, $this->host, $ctx);

        $create = $this->registration()->createOptions(Realm::Admin, $userId, $this->host, $ctx);

        static::assertNotSame('', $create['options']);
        static::assertNotSame('', $create['challengeId']);
    }

    public function testVerifyRefusesAtTheLimit(): void
    {
        $ctx = Context::createDefaultContext();
        $userId = $this->createAdminUser();
        $this->insertCredentials(Realm::Admin, $userId, 1, $this->host, $ctx);

        $reg = $this->registration();
        $create = $reg->createOptions(Realm::Admin, $userId, $this->host, $ctx);
        $attJson = SoftwareAuthenticator::respondToCreate($create['options'], $this->origin);

        // A second tab fills the last slot between challenge and verify.
        $this->insertCredentials(Realm::Admin, $userId, 1, $this->host, $ctx);

        try {
            $reg->verify(Realm::Admin, $userId, $attJson, $create['challengeId'], $this->host, 'Late', $ctx);
            static::fail('Expected the limit exception.');
        } catch (PasskeyLimitReachedException $e) {
            static::assertSame(2, $e->max);
        }

        static::assertCount(2, $this->credentials()->listOwned(Realm::Admin, $userId, $ctx));
    }

    /**
     * The rival finishes between this request's first limit check and its save: it
     * takes the last slot while this one waits for the account lock.
     */
    public function testParallelRegistrationCannotExceedTheLimit(): void
    {
        $ctx = Context::createDefaultContext();
        $userId = $this->createAdminUser();
        $this->insertCredentials(Realm::Admin, $userId, 1, $this->host, $ctx);

        $rival = function () use ($userId, $ctx): void {
            $this->insertCredentials(Realm::Admin, $userId, 1, $this->host, $ctx);
        };
        $store = new class($rival) extends InMemoryStore {
            public function __construct(private ?\Closure $beforeFirstLock)
            {
            }

            public function save(Key $key): void
            {
                $callback = $this->beforeFirstLock;
                $this->beforeFirstLock = null;
                if ($callback !== null) {
                    $callback();
                }

                parent::save($key);
            }
        };

        $container = static::getContainer();
        $reg = new RegistrationCeremony(
            $container->get(CeremonyFactory::class),
            $container->get(ChallengeStore::class),
            $this->credentials(),
            $container->get(UserHandleProvider::class),
            $container->get(RelyingPartyIdResolver::class),
            $container->get(WebauthnSerializer::class),
            new PasskeyLimit($container->get(SystemConfigService::class)),
            new LockFactory($store),
        );

        $create = $reg->createOptions(Realm::Admin, $userId, $this->host, $ctx);
        $attJson = SoftwareAuthenticator::respondToCreate($create['options'], $this->origin);

        try {
            $reg->verify(Realm::Admin, $userId, $attJson, $create['challengeId'], $this->host, 'Late', $ctx);
            static::fail('Expected the limit exception.');
        } catch (PasskeyLimitReachedException $e) {
            static::assertSame(2, $e->max);
        }

        static::assertCount(2, $this->credentials()->listOwned(Realm::Admin, $userId, $ctx));
        static::assertFalse($store->exists(new Key('act_passkey_registration.admin.' . $userId)));
    }

    public function testCredentialsOfOtherRpIdsCount(): void
    {
        $ctx = Context::createDefaultContext();
        $userId = $this->createAdminUser();
        $this->insertCredentials(Realm::Admin, $userId, 2, 'retired.example.test', $ctx);

        $this->expectException(PasskeyLimitReachedException::class);

        $this->registration()->createOptions(Realm::Admin, $userId, $this->host, $ctx);
    }

    public function testLimitIsPerRealm(): void
    {
        $ctx = Context::createDefaultContext();
        $userId = $this->createAdminUser();
        $customerId = $this->createCustomer();
        $this->insertCredentials(Realm::Admin, $userId, 2, $this->host, $ctx);

        // Admin at the limit does not block a customer.
        $create = $this->registration()->createOptions(Realm::Customer, $customerId, $this->host, $ctx);
        static::assertNotSame('', $create['challengeId']);

        // And a customer at the limit does not block another admin.
        $otherCustomer = $this->createCustomer();
        $otherAdmin = $this->createAdminUser();
        $this->insertCredentials(Realm::Customer, $otherCustomer, 2, $this->host, $ctx);
        $create = $this->registration()->createOptions(Realm::Admin, $otherAdmin, $this->host, $ctx);
        static::assertNotSame('', $create['challengeId']);

        $this->expectException(PasskeyLimitReachedException::class);
        $this->registration()->createOptions(Realm::Customer, $otherCustomer, $this->host, $ctx);
    }

    private function registration(): RegistrationCeremony
    {
        $reg = static::getContainer()->get(RegistrationCeremony::class);
        static::assertInstanceOf(RegistrationCeremony::class, $reg);

        return $reg;
    }

    private function credentials(): CredentialRepository
    {
        $repo = static::getContainer()->get(CredentialRepository::class);
        static::assertInstanceOf(CredentialRepository::class, $repo);

        return $repo;
    }

    private function insertCredentials(Realm $realm, string $accountId, int $count, string $rpId, Context $ctx): void
    {
        for ($i = 0; $i < $count; ++$i) {
            $this->credentials()->save([
                'id' => Uuid::randomHex(),
                'realm' => $realm->value,
                'rpId' => $rpId,
                'userId' => $realm === Realm::Admin ? $accountId : null,
                'customerId' => $realm === Realm::Customer ? $accountId : null,
                'credentialId' => random_bytes(32),
                'publicKey' => random_bytes(32),
                'signCount' => 0,
                'userHandle' => random_bytes(32),
                'aaguid' => Uuid::randomHex(),
                'transports' => [],
                'name' => 'Seed ' . $i,
            ], $ctx);
        }
    }

    private function createAdminUser(): string
    {
        $userId = Uuid::randomHex();

        /** @var EntityRepository $userRepository */
        $userRepository = static::getContainer()->get('user.repository');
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

    private function createCustomer(): string
    {
        $customerId = Uuid::randomHex();
        $addressId = Uuid::randomHex();

        /** @var EntityRepository $customerRepository */
        $customerRepository = static::getContainer()->get('customer.repository');
        $customerRepository->create([[
            'id' => $customerId,
            'active' => true,
            'boundSalesChannelId' => null,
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
}
