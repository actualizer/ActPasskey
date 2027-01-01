<?php declare(strict_types=1);

namespace Actualize\Passkey\Tests\Integration\Store;

use Actualize\Passkey\Controller\Store\PasskeyStoreApiController;
use Actualize\Passkey\Tests\Integration\WebAuthn\Ceremony\SoftwareAuthenticator;
use Actualize\Passkey\WebAuthn\Ceremony\AuthenticationCeremony;
use Actualize\Passkey\WebAuthn\Ceremony\RegistrationCeremony;
use Actualize\Passkey\WebAuthn\Credential\CredentialRepository;
use Actualize\Passkey\WebAuthn\Credential\Realm;
use Actualize\Passkey\WebAuthn\Customer\CustomerEligibilityGuard;
use Actualize\Passkey\WebAuthn\Customer\CustomerPasskeyLoginService;
use Doctrine\DBAL\Connection;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;
use Psr\Log\LogLevel;
use Shopware\Core\Checkout\Customer\CustomerException;
use Shopware\Core\Checkout\Customer\SalesChannel\AccountService;
use Shopware\Core\Framework\Context;
use Shopware\Core\Framework\DataAbstractionLayer\EntityRepository;
use Shopware\Core\Framework\Test\TestCaseBase\IntegrationTestBehaviour;
use Shopware\Core\Framework\Uuid\Uuid;
use Shopware\Core\Framework\Validation\DataBag\RequestDataBag;
use Shopware\Core\System\SalesChannel\ContextTokenResponse;
use Shopware\Core\System\SalesChannel\Context\SalesChannelContextFactory;
use Shopware\Core\System\SalesChannel\SalesChannelContext;
use Shopware\Core\Test\TestDefaults;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Exception\UnauthorizedHttpException;

/**
 * Behavioural proof of storefront passkey login: a real ACTIVE customer
 * registers a passkey, authenticates with it against the store-api login
 * route, and receives a genuine ContextTokenResponse (customer session
 * established via AccountService::loginById — no password involved).
 *
 * Also proves the realm boundary (an ADMIN credential must not resolve at
 * the customer login route) and rejects a bogus challenge id.
 */
final class CustomerPasskeyLoginRouteTest extends TestCase
{
    use IntegrationTestBehaviour;

    private string $host;

    private string $origin;

    protected function setUp(): void
    {
        SoftwareAuthenticator::reset();

        // In APP_ENV=test, %APP_URL% = http://127.0.0.1:8000 (host 127.0.0.1).
        // Derive host + origin from the container parameter so the test stays
        // robust against env changes, and so it lines up with the credential's
        // rpId resolved at registration time.
        $appUrl = (string) $this->getContainer()->getParameter('APP_URL');
        $this->host = (string) parse_url($appUrl, PHP_URL_HOST);
        $this->origin = rtrim($appUrl, '/');
    }

    public function testCustomerCanLoginWithRegisteredPasskey(): void
    {
        $controller = $this->getContainer()->get(PasskeyStoreApiController::class);
        $ctx = Context::createDefaultContext();
        $customerId = $this->createCustomer();

        $this->registerPasskey(Realm::Customer, $customerId, $ctx);

        $salesChannelContext = $this->createStorefrontContext();
        $requestDataBag = $this->buildLoginRequestDataBag(Realm::Customer, $ctx, $salesChannelContext);
        $request = $this->buildHostRequest();

        $response = $controller->login($request, $requestDataBag, $salesChannelContext);

        self::assertInstanceOf(ContextTokenResponse::class, $response);
        self::assertNotSame('', $response->getToken());

        $stored = $this->getContainer()->get(CredentialRepository::class)
            ->listOwned(Realm::Customer, $customerId, $ctx)
            ->first();
        self::assertNotNull($stored);
        self::assertNotNull($stored->getLastUsedAt(), 'an accepted login stamps the credential');
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function ineligibleCustomerProvider(): iterable
    {
        yield 'inactive' => [['active' => false]];
        yield 'double opt-in not confirmed' => [['doubleOptInRegistration' => true, 'doubleOptInConfirmDate' => null]];
    }

    /**
     * @param array<string, mixed> $overrides
     */
    #[DataProvider('ineligibleCustomerProvider')]
    public function testRefusedLoginDoesNotStampLastUsedAt(array $overrides): void
    {
        $controller = $this->getContainer()->get(PasskeyStoreApiController::class);
        $ctx = Context::createDefaultContext();
        $customerId = $this->createCustomer($overrides);

        $this->registerPasskey(Realm::Customer, $customerId, $ctx);

        $salesChannelContext = $this->createStorefrontContext();
        $requestDataBag = $this->buildLoginRequestDataBag(Realm::Customer, $ctx, $salesChannelContext);

        try {
            $controller->login($this->buildHostRequest(), $requestDataBag, $salesChannelContext);
            self::fail('the eligibility guard must refuse this login');
        } catch (CustomerException) {
            // expected
        }

        $stored = $this->getContainer()->get(CredentialRepository::class)
            ->listOwned(Realm::Customer, $customerId, $ctx)
            ->first();
        self::assertNotNull($stored);
        self::assertNull($stored->getLastUsedAt(), 'a refused login must not look like a recent use');
        self::assertSame(1, $stored->getSignCount(), 'the counter still advances for clone detection');
    }

    public function testAdminCredentialIsRejectedAtCustomerLoginRoute(): void
    {
        $controller = $this->getContainer()->get(PasskeyStoreApiController::class);
        $ctx = Context::createDefaultContext();
        $adminUserId = $this->createAdminUser();

        // Register an ADMIN-realm credential, then present its assertion at
        // the CUSTOMER login route — the realm-scoped lookup must reject it.
        $this->registerPasskey(Realm::Admin, $adminUserId, $ctx);

        $salesChannelContext = $this->createStorefrontContext();
        $requestDataBag = $this->buildLoginRequestDataBag(Realm::Admin, $ctx, $salesChannelContext);
        $request = $this->buildHostRequest();

        $this->expectException(UnauthorizedHttpException::class);
        $controller->login($request, $requestDataBag, $salesChannelContext);
    }

    public function testUnconfirmedDoubleOptInCustomerCannotLoginWithPasskey(): void
    {
        $controller = $this->getContainer()->get(PasskeyStoreApiController::class);
        $ctx = Context::createDefaultContext();
        $customerId = $this->createCustomer([
            'doubleOptInRegistration' => true,
            'doubleOptInConfirmDate' => null,
        ]);

        $this->registerPasskey(Realm::Customer, $customerId, $ctx);

        $salesChannelContext = $this->createStorefrontContext();
        $requestDataBag = $this->buildLoginRequestDataBag(Realm::Customer, $ctx, $salesChannelContext);
        $request = $this->buildHostRequest();

        // On the store-api route, the eligibility guard's CustomerException
        // propagates unwrapped (same as a rejected password login) — only the
        // storefront controller catches it and turns it into a loginError forward.
        $this->expectException(CustomerException::class);
        $controller->login($request, $requestDataBag, $salesChannelContext);
    }

    public function testInactiveCustomerCannotLoginWithPasskey(): void
    {
        $controller = $this->getContainer()->get(PasskeyStoreApiController::class);
        $ctx = Context::createDefaultContext();
        $customerId = $this->createCustomer(['active' => false]);

        $this->registerPasskey(Realm::Customer, $customerId, $ctx);

        $salesChannelContext = $this->createStorefrontContext();
        $requestDataBag = $this->buildLoginRequestDataBag(Realm::Customer, $ctx, $salesChannelContext);
        $request = $this->buildHostRequest();

        $this->expectException(CustomerException::class);
        $controller->login($request, $requestDataBag, $salesChannelContext);
    }

    public function testBogusChallengeIdIsRejected(): void
    {
        $controller = $this->getContainer()->get(PasskeyStoreApiController::class);
        $ctx = Context::createDefaultContext();
        $customerId = $this->createCustomer();

        $this->registerPasskey(Realm::Customer, $customerId, $ctx);

        // Build a valid assertion, but pair it with a challenge id that was
        // never issued by the ChallengeStore.
        $auth = $this->getContainer()->get(AuthenticationCeremony::class);
        $req = $auth->createOptions(Realm::Customer, $this->host, $ctx);
        $assertion = SoftwareAuthenticator::respondToGet($req['options'], $this->origin);

        $requestDataBag = new RequestDataBag([
            'passkey_response' => $assertion,
            'passkey_challenge_id' => Uuid::randomHex(),
        ]);

        $salesChannelContext = $this->createStorefrontContext();
        $request = $this->buildHostRequest();

        $this->expectException(UnauthorizedHttpException::class);
        $controller->login($request, $requestDataBag, $salesChannelContext);
    }

    public function testChallengeFromAnotherContextIsRejected(): void
    {
        $controller = $this->getContainer()->get(PasskeyStoreApiController::class);
        $ctx = Context::createDefaultContext();
        $customerId = $this->createCustomer();
        $this->registerPasskey(Realm::Customer, $customerId, $ctx);

        // A cross-site POST: the challenge belongs to the context that fetched it,
        // the redeeming request carries a different one.
        $challengeResponse = $controller->challenge($this->buildHostRequest(), $this->createStorefrontContext());
        $requestDataBag = $this->loginDataFromChallengeResponse($challengeResponse);

        $this->expectException(UnauthorizedHttpException::class);
        $controller->login($this->buildHostRequest(), $requestDataBag, $this->createStorefrontContext());
    }

    public function testChallengeRouteBindsToTheCallersContext(): void
    {
        $controller = $this->getContainer()->get(PasskeyStoreApiController::class);
        $ctx = Context::createDefaultContext();
        $customerId = $this->createCustomer();
        $this->registerPasskey(Realm::Customer, $customerId, $ctx);

        $salesChannelContext = $this->createStorefrontContext();
        $challengeResponse = $controller->challenge($this->buildHostRequest(), $salesChannelContext);
        $requestDataBag = $this->loginDataFromChallengeResponse($challengeResponse);

        $response = $controller->login($this->buildHostRequest(), $requestDataBag, $salesChannelContext);

        self::assertInstanceOf(ContextTokenResponse::class, $response);
    }

    /**
     * The eligibility guard lets this customer through; only AccountService::loginById()
     * refuses it, because the account is bound to another sales channel. Pins that the
     * stamp runs after loginById(), not merely after the guard.
     */
    public function testLoginRefusedByTheAccountServiceDoesNotStampLastUsedAt(): void
    {
        $otherSalesChannelId = $this->getContainer()->get(Connection::class)->fetchOne(
            'SELECT LOWER(HEX(`id`)) FROM `sales_channel` WHERE `id` != :id LIMIT 1',
            ['id' => Uuid::fromHexToBytes(TestDefaults::SALES_CHANNEL)]
        );
        self::assertIsString($otherSalesChannelId, 'the test database needs a second sales channel');

        $controller = $this->getContainer()->get(PasskeyStoreApiController::class);
        $ctx = Context::createDefaultContext();
        $customerId = $this->createCustomer(['boundSalesChannelId' => $otherSalesChannelId]);

        $this->registerPasskey(Realm::Customer, $customerId, $ctx);

        $salesChannelContext = $this->createStorefrontContext();
        $requestDataBag = $this->buildLoginRequestDataBag(Realm::Customer, $ctx, $salesChannelContext);

        try {
            $controller->login($this->buildHostRequest(), $requestDataBag, $salesChannelContext);
            self::fail('loginById() must refuse a customer bound to another sales channel');
        } catch (CustomerException) {
            // expected
        }

        $stored = $this->getContainer()->get(CredentialRepository::class)
            ->listOwned(Realm::Customer, $customerId, $ctx)
            ->first();
        self::assertNotNull($stored);
        self::assertNull($stored->getLastUsedAt(), 'a refused login must not look like a recent use');
        self::assertSame(1, $stored->getSignCount(), 'the counter still advances for clone detection');
    }

    public function testAFailedLastUsedStampDoesNotFailAnAcceptedLogin(): void
    {
        $spy = new class extends AbstractLogger {
            /** @var list<array{level: mixed, message: string}> */
            public array $records = [];

            public function log($level, $message, array $context = []): void
            {
                $this->records[] = ['level' => $level, 'message' => (string) $message];
            }
        };

        // The stamp runs after loginById(): the session already exists, so a failing
        // write (database hiccup, credential revoked a moment ago) must not report
        // the accepted login as failed.
        $failingRepository = $this->createMock(EntityRepository::class);
        $failingRepository->method('update')->willThrowException(new \RuntimeException('database unavailable'));

        $service = new CustomerPasskeyLoginService(
            $this->getContainer()->get(AuthenticationCeremony::class),
            $this->getContainer()->get(CustomerEligibilityGuard::class),
            $this->getContainer()->get(AccountService::class),
            $this->getContainer()->get('customer.repository'),
            $spy,
            new CredentialRepository($failingRepository),
        );

        $ctx = Context::createDefaultContext();
        $customerId = $this->createCustomer();
        $this->registerPasskey(Realm::Customer, $customerId, $ctx);
        $salesChannelContext = $this->createStorefrontContext();
        $data = $this->buildLoginRequestDataBag(Realm::Customer, $ctx, $salesChannelContext);

        $token = $service->login(
            (string) $data->get('passkey_response'),
            (string) $data->get('passkey_challenge_id'),
            $this->host,
            $salesChannelContext
        );

        self::assertNotSame('', $token);
        self::assertSame([['level' => LogLevel::WARNING, 'message' => 'Passkey last-used stamp failed']], $spy->records);
    }

    public function testFailedLoginIsRecordedOnThePasskeyChannel(): void
    {
        $spy = new class extends AbstractLogger {
            /** @var list<array{level: mixed, message: string}> */
            public array $records = [];

            public function log($level, $message, array $context = []): void
            {
                $this->records[] = ['level' => $level, 'message' => (string) $message];
            }
        };

        // Real collaborators from the container, only the logger swapped for a spy —
        // AuthenticationCeremony is final and cannot be mocked (see PasskeyGrantIdentifierTest).
        $service = new CustomerPasskeyLoginService(
            $this->getContainer()->get(AuthenticationCeremony::class),
            $this->getContainer()->get(CustomerEligibilityGuard::class),
            $this->getContainer()->get(AccountService::class),
            $this->getContainer()->get('customer.repository'),
            $spy,
            $this->getContainer()->get(CredentialRepository::class),
        );

        // A challenge id that was never issued makes the ceremony throw, which the
        // service catches: the public response stays a generic 401, but the failure
        // must now be recorded internally for diagnosis.
        try {
            $service->login('not-a-valid-assertion', Uuid::randomHex(), $this->host, $this->createStorefrontContext());
            self::fail('expected the failed login to throw UnauthorizedHttpException');
        } catch (UnauthorizedHttpException) {
            // expected — the generic public response is unchanged.
        }

        self::assertCount(1, $spy->records, 'a failed login must leave exactly one internal record');
        self::assertSame('Passkey authentication failed', $spy->records[0]['message']);
        self::assertSame(LogLevel::NOTICE, $spy->records[0]['level'], 'public auth failures log at NOTICE, not warning');
    }

    private function registerPasskey(Realm $realm, string $accountId, Context $ctx): void
    {
        $reg = $this->getContainer()->get(RegistrationCeremony::class);
        $create = $reg->createOptions($realm, $accountId, $this->host, $ctx);
        $attJson = SoftwareAuthenticator::respondToCreate($create['options'], $this->origin);
        $reg->verify($realm, $accountId, $attJson, $create['challengeId'], $this->host, 'Test Key', $ctx);
    }

    private function buildLoginRequestDataBag(Realm $realm, Context $ctx, SalesChannelContext $salesChannelContext): RequestDataBag
    {
        $auth = $this->getContainer()->get(AuthenticationCeremony::class);
        $req = $auth->createOptions($realm, $this->host, $ctx, $salesChannelContext->getToken());
        $assertion = SoftwareAuthenticator::respondToGet($req['options'], $this->origin);

        return new RequestDataBag([
            'passkey_response' => $assertion,
            'passkey_challenge_id' => $req['challengeId'],
        ]);
    }

    private function loginDataFromChallengeResponse(JsonResponse $challengeResponse): RequestDataBag
    {
        self::assertSame(200, $challengeResponse->getStatusCode(), (string) $challengeResponse->getContent());
        $data = json_decode((string) $challengeResponse->getContent(), true);
        self::assertIsArray($data);
        self::assertIsArray($data['options'] ?? null);
        self::assertIsString($data['challengeId'] ?? null);

        return new RequestDataBag([
            'passkey_response' => SoftwareAuthenticator::respondToGet(
                json_encode($data['options'], JSON_THROW_ON_ERROR),
                $this->origin
            ),
            'passkey_challenge_id' => $data['challengeId'],
        ]);
    }

    private function buildHostRequest(): Request
    {
        return Request::create('/store-api/act-passkey/login', 'POST', [], [], [], [
            'HTTP_HOST' => $this->host . ':8000',
        ]);
    }

    private function createStorefrontContext(): SalesChannelContext
    {
        return $this->getContainer()->get(SalesChannelContextFactory::class)
            ->create(Uuid::randomHex(), TestDefaults::SALES_CHANNEL);
    }

    /**
     * `customer_id` has a real FK to `customer`, so owner ids must be real
     * rows. Mirrors CeremonyRoundTripTest::createCustomer(), but explicitly
     * `active` (required for AccountService::loginById -> fetchCustomer to
     * accept it) and `boundSalesChannelId=null` (unbound, so it resolves
     * under the storefront sales-channel context built for the login call).
     *
     * @param array<string, mixed> $overrides merged over the default row,
     *     e.g. `['active' => false]` or the double-opt-in columns, so
     *     eligibility-guard tests can build a non-eligible customer.
     */
    private function createCustomer(array $overrides = []): string
    {
        $customerId = Uuid::randomHex();
        $addressId = Uuid::randomHex();

        /** @var EntityRepository $customerRepository */
        $customerRepository = $this->getContainer()->get('customer.repository');
        $customerRepository->create([array_merge([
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
        ], $overrides)], Context::createDefaultContext());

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
