<?php declare(strict_types=1);

namespace Actualize\Passkey\Tests\Integration\Store;

use Actualize\Passkey\Controller\Store\PasskeyManageStoreApiController;
use Actualize\Passkey\Session\SessionRevoker;
use Actualize\Passkey\Tests\Integration\WebAuthn\Ceremony\SoftwareAuthenticator;
use Actualize\Passkey\WebAuthn\Ceremony\RegistrationCeremony;
use Actualize\Passkey\WebAuthn\Credential\CredentialRepository;
use Actualize\Passkey\WebAuthn\Credential\PasskeyLimit;
use Actualize\Passkey\WebAuthn\Credential\PasskeyLimitReachedException;
use Actualize\Passkey\WebAuthn\Credential\Realm;
use Actualize\Passkey\WebAuthn\Customer\CustomerEligibilityGuard;
use Actualize\Passkey\WebAuthn\RelyingParty\RelyingPartyIdResolver;
use Doctrine\DBAL\Connection;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Clock\ClockInterface;
use Psr\Log\AbstractLogger;
use Psr\Log\LogLevel;
use Psr\Log\NullLogger;
use Shopware\Core\Checkout\Customer\CustomerCollection;
use Shopware\Core\Checkout\Customer\CustomerEntity;
use Shopware\Core\Checkout\Customer\Exception\CustomerNotFoundByIdException;
use Shopware\Core\Checkout\Customer\Exception\CustomerOptinNotCompletedException;
use Shopware\Core\Framework\Api\OAuth\AuthCodeRepository;
use Shopware\Core\Framework\Api\OAuth\RefreshTokenRepository;
use Shopware\Core\Framework\Context;
use Shopware\Core\Framework\DataAbstractionLayer\EntityRepository;
use Shopware\Core\Framework\DataAbstractionLayer\Search\Criteria;
use Shopware\Core\Framework\RateLimiter\Exception\RateLimitExceededException;
use Shopware\Core\Framework\RateLimiter\RateLimiter;
use Shopware\Core\Framework\RateLimiter\RateLimiterFactory;
use Shopware\Core\Framework\Routing\RoutingException;
use Shopware\Core\Framework\Test\TestCaseBase\IntegrationTestBehaviour;
use Shopware\Core\Framework\Test\TestCaseBase\SalesChannelApiTestBehaviour;
use Shopware\Core\Framework\Util\Random;
use Shopware\Core\Framework\Uuid\Uuid;
use Shopware\Core\Framework\Validation\DataBag\RequestDataBag;
use Shopware\Core\Framework\Validation\DataValidator;
use Shopware\Core\Framework\Validation\Exception\ConstraintViolationException;
use Shopware\Core\System\SalesChannel\Context\AbstractSalesChannelContextFactory;
use Shopware\Core\System\SalesChannel\Context\SalesChannelContextFactory;
use Shopware\Core\System\SalesChannel\Context\SalesChannelContextPersister;
use Shopware\Core\System\SalesChannel\Context\SalesChannelContextService;
use Shopware\Core\System\SalesChannel\SalesChannelContext;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Shopware\Core\Test\TestDefaults;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\RateLimiter\Storage\InMemoryStorage;

/**
 * Proves the customer self-service store-api: enrollment is only possible for an
 * active, opt-in-confirmed, logged-in (non-guest) customer, ownership always comes
 * from the session customer, and foreign rows are untouchable and indistinguishable
 * from missing ones.
 *
 * @internal
 */
final class PasskeyManageStoreApiControllerTest extends TestCase
{
    use IntegrationTestBehaviour;
    use SalesChannelApiTestBehaviour;

    private const PLAIN_PASSWORD = 'shopware';

    private string $host;

    private string $origin;

    protected function setUp(): void
    {
        SoftwareAuthenticator::reset();

        // In APP_ENV=test, %APP_URL% = http://127.0.0.1:8000 (host 127.0.0.1).
        $appUrl = (string) $this->getContainer()->getParameter('APP_URL');
        $this->host = (string) parse_url($appUrl, PHP_URL_HOST);
        $this->origin = rtrim($appUrl, '/');
    }

    /**
     * The `_loginRequired` route default is only enforced by the real request
     * pipeline, so this case goes through the kernel: a genuine guest session
     * (registered via the core's own guest registration) must never reach the
     * controller at all.
     */
    public function testGuestSessionCannotEnroll(): void
    {
        $browser = $this->getSalesChannelBrowser();
        $browser->request('POST', '/store-api/account/register', $this->guestRegistrationPayload());
        self::assertSame(
            Response::HTTP_OK,
            $browser->getResponse()->getStatusCode(),
            (string) $browser->getResponse()->getContent()
        );

        $contextToken = $browser->getResponse()->headers->get('sw-context-token');
        self::assertIsString($contextToken);
        $browser->setServerParameter('HTTP_SW_CONTEXT_TOKEN', $contextToken);

        $browser->request('POST', '/store-api/act-passkey/register-challenge', ['password' => self::PLAIN_PASSWORD]);

        $response = $browser->getResponse();
        self::assertSame(Response::HTTP_FORBIDDEN, $response->getStatusCode(), (string) $response->getContent());

        $data = json_decode((string) $response->getContent(), true);
        self::assertIsArray($data);
        self::assertSame(
            RoutingException::CUSTOMER_NOT_LOGGED_IN_CODE,
            $data['errors'][0]['code'] ?? null,
            (string) $response->getContent()
        );
    }

    /**
     * THE hard Phase-4 requirement: AccountService::loginById() does not re-check
     * double opt-in, so a session may exist for an unconfirmed account. Enrollment
     * must still be refused — and refused by the eligibility guard, not by some
     * incidental ceremony failure, hence the specific exception assertion.
     *
     * NOTE: this is a valid end-to-end negative, but NOT a regression lock on the
     * guard specifically — registerChallenge() also runs the password step-up
     * (CustomerPasswordMatches -> AccountService::getCustomerByLogin()), which
     * throws the identical CustomerOptinNotCompletedException for the same
     * unconfirmed account. This test supplies the correct password and would still
     * pass if CustomerEligibilityGuard::assertEligible() were deleted entirely. The
     * guard-specific regression locks are testUnconfirmedDoubleOptInCustomerCannotList
     * and testUnconfirmedDoubleOptInCustomerCannotRename below, on routes with no
     * step-up where the guard is the sole defense.
     */
    public function testUnconfirmedDoubleOptInCustomerCannotEnroll(): void
    {
        $customerId = $this->createCustomerRow([
            'doubleOptInRegistration' => true,
            'doubleOptInConfirmDate' => null,
        ]);
        $context = $this->createCustomerContext($customerId);

        $this->expectException(CustomerOptinNotCompletedException::class);
        $this->controller()->registerChallenge(
            $this->buildHostRequest(),
            new RequestDataBag(['password' => self::PLAIN_PASSWORD]),
            $context,
            $this->customerOf($context)
        );
    }

    /**
     * Regression lock on the guard itself: list() has no password step-up, so
     * assertEligible() is the ONLY thing that can produce this exception here.
     */
    public function testUnconfirmedDoubleOptInCustomerCannotList(): void
    {
        $customerId = $this->createCustomerRow([
            'doubleOptInRegistration' => true,
            'doubleOptInConfirmDate' => null,
        ]);
        $context = $this->createCustomerContext($customerId);

        $this->expectException(CustomerOptinNotCompletedException::class);
        $this->controller()->list($this->buildHostRequest(), $context, $this->customerOf($context));
    }

    /**
     * Regression lock on the guard itself: rename() has no password step-up, so
     * assertEligible() is the ONLY thing that can produce this exception here.
     */
    public function testUnconfirmedDoubleOptInCustomerCannotRename(): void
    {
        $customerId = $this->createCustomerRow([
            'doubleOptInRegistration' => true,
            'doubleOptInConfirmDate' => null,
        ]);
        $context = $this->createCustomerContext($customerId);

        $this->expectException(CustomerOptinNotCompletedException::class);
        $this->controller()->rename(
            Uuid::randomHex(),
            new RequestDataBag(['name' => 'Should not matter']),
            $context,
            $this->customerOf($context)
        );
    }

    /**
     * Regression lock on the guard's other branch: list() has no password step-up
     * and nothing else in the route checks `active`, so assertEligible() is the
     * ONLY thing that can produce this exception here.
     *
     * Note: SalesChannelContextFactory::loadCustomer() itself drops an inactive
     * customer (returns null instead of the entity), so createCustomerContext() +
     * customerOf() can't be used to obtain the CustomerEntity here — that path
     * would never reach the controller at all in production. This test targets the
     * guard specifically, so the CustomerEntity is loaded directly, exactly like
     * CustomerValueResolver would hand it to the controller.
     */
    public function testInactiveCustomerCannotList(): void
    {
        $customerId = $this->createCustomerRow(['active' => false]);
        $context = $this->createCustomerContext($customerId);

        $this->expectException(CustomerNotFoundByIdException::class);
        $this->controller()->list($this->buildHostRequest(), $context, $this->customerById($customerId));
    }

    public function testRegisterWithoutPasswordIsRejected(): void
    {
        $customerId = $this->createCustomerRow();
        $context = $this->createCustomerContext($customerId);

        $this->expectException(ConstraintViolationException::class);
        $this->controller()->register(
            $this->buildHostRequest(),
            new RequestDataBag([
                'passkey_response' => '{}',
                'passkey_challenge_id' => Uuid::randomHex(),
                'name' => 'Should not be created',
            ]),
            $context,
            $this->customerOf($context)
        );
    }

    public function testRegisterWithWrongPasswordIsRejected(): void
    {
        $customerId = $this->createCustomerRow();
        $context = $this->createCustomerContext($customerId);

        try {
            $this->controller()->register(
                $this->buildHostRequest(),
                new RequestDataBag([
                    'password' => 'definitely-not-the-password',
                    'passkey_response' => '{}',
                    'passkey_challenge_id' => Uuid::randomHex(),
                    'name' => 'Should not be created',
                ]),
                $context,
                $this->customerOf($context)
            );
            self::fail('Expected a ConstraintViolationException for a wrong step-up password.');
        } catch (ConstraintViolationException $exception) {
            $codes = [];
            foreach ($exception->getViolations() as $violation) {
                $codes[] = $violation->getCode();
            }

            // The specific code matters: a NotBlank violation would also satisfy a
            // bare ConstraintViolationException assertion. The DataValidator maps the
            // raw uuid code to the constraint's error NAME before it surfaces.
            self::assertContains(
                'VIOLATION::CUSTOMER_PASSWORD_NOT_CORRECT',
                $codes,
                (string) json_encode($codes)
            );
        }

        self::assertCount(0, $this->credentials()->listOwned(Realm::Customer, $customerId, Context::createDefaultContext()));
    }

    public function testRegisterPersistsCredentialForTheSessionCustomer(): void
    {
        $customerId = $this->createCustomerRow();
        $context = $this->createCustomerContext($customerId);
        $customer = $this->customerOf($context);
        $controller = $this->controller();

        $challengeResponse = $controller->registerChallenge(
            $this->buildHostRequest(),
            new RequestDataBag(['password' => self::PLAIN_PASSWORD]),
            $context,
            $customer
        );
        self::assertSame(Response::HTTP_OK, $challengeResponse->getStatusCode(), (string) $challengeResponse->getContent());

        $challenge = json_decode((string) $challengeResponse->getContent(), true);
        self::assertIsArray($challenge);
        self::assertIsArray($challenge['options'] ?? null);
        self::assertIsString($challenge['challengeId'] ?? null);

        $attestation = SoftwareAuthenticator::respondToCreate((string) json_encode($challenge['options']), $this->origin);

        $registerResponse = $controller->register(
            $this->buildHostRequest(),
            new RequestDataBag([
                'password' => self::PLAIN_PASSWORD,
                'passkey_response' => $attestation,
                'passkey_challenge_id' => $challenge['challengeId'],
                'name' => 'My Phone',
            ]),
            $context,
            $customer
        );

        self::assertSame(Response::HTTP_NO_CONTENT, $registerResponse->getStatusCode());

        $owned = $this->credentials()->listOwned(Realm::Customer, $customerId, Context::createDefaultContext());
        self::assertCount(1, $owned);
        self::assertSame('My Phone', $owned->first()?->getName());
    }

    public function testRegisterChallengeAtTheLimitReturnsTheLimitError(): void
    {
        $customerId = $this->createCustomerRow();
        $this->enrollPasskey($customerId, 'First');
        $this->setPasskeyLimit(1);
        $context = $this->createCustomerContext($customerId);

        try {
            $this->controller()->registerChallenge(
                $this->buildHostRequest(),
                new RequestDataBag(['password' => self::PLAIN_PASSWORD]),
                $context,
                $this->customerOf($context)
            );
            self::fail('Expected the limit exception.');
        } catch (PasskeyLimitReachedException $e) {
            self::assertSame(1, $e->max);
            self::assertSame(Response::HTTP_BAD_REQUEST, $e->getStatusCode());
            self::assertSame(PasskeyLimitReachedException::ERROR_CODE, $e->getErrorCode());
        }
    }

    /**
     * The limit is reached between challenge and register (second tab): the core
     * error must come through, not the generic 403.
     */
    public function testRegisterAtTheLimitReturnsTheLimitError(): void
    {
        $customerId = $this->createCustomerRow();
        $context = $this->createCustomerContext($customerId);
        $customer = $this->customerOf($context);
        $controller = $this->controller();

        $challengeResponse = $controller->registerChallenge(
            $this->buildHostRequest(),
            new RequestDataBag(['password' => self::PLAIN_PASSWORD]),
            $context,
            $customer
        );
        $challenge = json_decode((string) $challengeResponse->getContent(), true);
        self::assertIsArray($challenge);
        self::assertIsArray($challenge['options'] ?? null);
        $attestation = SoftwareAuthenticator::respondToCreate((string) json_encode($challenge['options']), $this->origin);

        $this->enrollPasskey($customerId, 'Second tab');
        $this->setPasskeyLimit(1);

        try {
            $controller->register(
                $this->buildHostRequest(),
                new RequestDataBag([
                    'password' => self::PLAIN_PASSWORD,
                    'passkey_response' => $attestation,
                    'passkey_challenge_id' => $challenge['challengeId'],
                    'name' => 'Too many',
                ]),
                $context,
                $customer
            );
            self::fail('Expected the limit exception.');
        } catch (AccessDeniedHttpException $e) {
            self::fail('The generic 403 must not replace the limit error.');
        } catch (PasskeyLimitReachedException $e) {
            self::assertSame(1, $e->max);
            self::assertSame(Response::HTTP_BAD_REQUEST, $e->getStatusCode());
            self::assertSame(PasskeyLimitReachedException::ERROR_CODE, $e->getErrorCode());
        }

        self::assertCount(1, $this->credentials()->listOwned(Realm::Customer, $customerId, Context::createDefaultContext()));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function registerNameProvider(): iterable
    {
        yield 'surrounding whitespace is removed' => ["  My Key\u{00A0} ", 'My Key'];
        yield 'whitespace only falls back to the default' => [" \u{00A0}\t ", 'Passkey'];
    }

    #[DataProvider('registerNameProvider')]
    public function testRegisterNormalisesTheName(string $name, string $expected): void
    {
        $customerId = $this->createCustomerRow();
        $context = $this->createCustomerContext($customerId);
        $customer = $this->customerOf($context);
        $controller = $this->controller();

        $challengeResponse = $controller->registerChallenge(
            $this->buildHostRequest(),
            new RequestDataBag(['password' => self::PLAIN_PASSWORD]),
            $context,
            $customer
        );
        $challenge = json_decode((string) $challengeResponse->getContent(), true);
        self::assertIsArray($challenge);

        $controller->register(
            $this->buildHostRequest(),
            new RequestDataBag([
                'password' => self::PLAIN_PASSWORD,
                'passkey_response' => SoftwareAuthenticator::respondToCreate((string) json_encode($challenge['options']), $this->origin),
                'passkey_challenge_id' => $challenge['challengeId'],
                'name' => $name,
            ]),
            $context,
            $customer
        );

        $owned = $this->credentials()->listOwned(Realm::Customer, $customerId, Context::createDefaultContext());
        self::assertSame($expected, $owned->first()?->getName());
    }

    public function testListReturnsOnlyOwnCredentials(): void
    {
        $customerA = $this->createCustomerRow();
        $customerB = $this->createCustomerRow();

        $credentialA = $this->enrollPasskey($customerA, 'A Key');
        $this->enrollPasskey($customerB, 'B Key');

        $context = $this->createCustomerContext($customerA);
        $response = $this->controller()->list($this->buildHostRequest(), $context, $this->customerOf($context));

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        $data = json_decode((string) $response->getContent(), true);
        self::assertIsArray($data);
        self::assertIsArray($data['credentials'] ?? null);
        self::assertCount(1, $data['credentials']);
        // Exactly these keys, in this order — never key material.
        self::assertSame(
            ['id', 'name', 'aaguid', 'transports', 'createdAt', 'lastUsedAt', 'cloneWarningAt'],
            array_keys($data['credentials'][0])
        );
        self::assertSame($credentialA, $data['credentials'][0]['id']);
        self::assertSame('A Key', $data['credentials'][0]['name']);
        // Never used yet — the account page renders this as "never".
        self::assertNull($data['credentials'][0]['lastUsedAt']);
        self::assertNull($data['credentials'][0]['cloneWarningAt']);
    }

    public function testDeleteOfAForeignCredentialIsANoOp(): void
    {
        $customerA = $this->createCustomerRow();
        $customerB = $this->createCustomerRow();
        $credentialB = $this->enrollPasskey($customerB, 'B Key');

        $context = $this->createCustomerContext($customerA);
        $customer = $this->customerOf($context);
        $controller = $this->controller();

        $foreign = $controller->delete(
            $credentialB,
            $this->buildHostRequest(),
            new RequestDataBag(['password' => self::PLAIN_PASSWORD]),
            $context,
            $customer
        );
        $missing = $controller->delete(
            Uuid::randomHex(),
            $this->buildHostRequest(),
            new RequestDataBag(['password' => self::PLAIN_PASSWORD]),
            $context,
            $customer
        );

        // No existence oracle: "not yours" and "does not exist" must look identical.
        self::assertSame(Response::HTTP_NO_CONTENT, $foreign->getStatusCode());
        self::assertSame($missing->getStatusCode(), $foreign->getStatusCode());
        self::assertSame((string) $missing->getContent(), (string) $foreign->getContent());

        $ownedByB = $this->credentials()->listOwned(Realm::Customer, $customerB, Context::createDefaultContext());
        self::assertCount(1, $ownedByB);
        self::assertSame($credentialB, $ownedByB->first()?->getId());
    }

    public function testDeleteRotatesTheCallersTokenAndEndsEveryOtherSession(): void
    {
        $customerId = $this->createCustomerRow();
        $credentialId = $this->enrollPasskey($customerId, 'Own Key');
        $context = $this->createCustomerContext($customerId);
        $callerToken = $context->getToken();
        $otherToken = $this->persistSessions($context, $customerId);

        $response = $this->controller()->delete(
            $credentialId,
            $this->buildHostRequest(),
            new RequestDataBag(['password' => self::PLAIN_PASSWORD]),
            $context,
            $this->customerOf($context)
        );

        self::assertSame(Response::HTTP_NO_CONTENT, $response->getStatusCode());
        self::assertCount(0, $this->credentials()->listOwned(Realm::Customer, $customerId, Context::createDefaultContext()));
        $newToken = $response->headers->get('sw-context-token');
        self::assertIsString($newToken);
        self::assertNotSame($callerToken, $newToken);
        self::assertSame($customerId, $this->sessionCustomerId($newToken));
        // Another device sharing the caller's old token is logged out.
        self::assertFalse($this->sessionRowExists($callerToken));
        self::assertNull($this->sessionCustomerId($otherToken));
    }

    public function testDeleteStillSucceedsWhenEndingTheSessionsFails(): void
    {
        $customerId = $this->createCustomerRow();
        $credentialId = $this->enrollPasskey($customerId, 'Own Key');
        $context = $this->createCustomerContext($customerId);
        $callerToken = $context->getToken();
        $spy = new class extends AbstractLogger {
            /** @var list<array{level: mixed, message: string}> */
            public array $records = [];

            public function log($level, $message, array $context = []): void
            {
                $this->records[] = ['level' => $level, 'message' => (string) $message];
            }
        };
        $persister = $this->createMock(SalesChannelContextPersister::class);
        $persister->method('replace')->willThrowException(new \RuntimeException('db down'));
        $revoker = new SessionRevoker(
            $persister,
            $this->getContainer()->get(RefreshTokenRepository::class),
            $this->getContainer()->get(AuthCodeRepository::class),
            $spy,
        );

        $response = $this->controllerWithRealLimiters($revoker)->delete(
            $credentialId,
            $this->buildHostRequest(),
            new RequestDataBag(['password' => self::PLAIN_PASSWORD]),
            $context,
            $this->customerOf($context)
        );

        self::assertSame(Response::HTTP_NO_CONTENT, $response->getStatusCode());
        self::assertCount(0, $this->credentials()->listOwned(Realm::Customer, $customerId, Context::createDefaultContext()));
        self::assertSame($callerToken, $response->headers->get('sw-context-token'));
        self::assertCount(1, $spy->records);
        self::assertSame(LogLevel::WARNING, $spy->records[0]['level']);
        self::assertSame('Passkey removed but sessions could not be ended', $spy->records[0]['message']);
    }

    public function testForeignDeleteEndsNoSession(): void
    {
        $customerId = $this->createCustomerRow();
        $context = $this->createCustomerContext($customerId);
        $callerToken = $context->getToken();
        $otherToken = $this->persistSessions($context, $customerId);

        $response = $this->controller()->delete(
            Uuid::randomHex(),
            $this->buildHostRequest(),
            new RequestDataBag(['password' => self::PLAIN_PASSWORD]),
            $context,
            $this->customerOf($context)
        );

        self::assertSame(Response::HTTP_NO_CONTENT, $response->getStatusCode());
        self::assertSame($callerToken, $response->headers->get('sw-context-token'));
        self::assertSame($customerId, $this->sessionCustomerId($callerToken));
        self::assertSame($customerId, $this->sessionCustomerId($otherToken));
    }

    public function testRenameOfAForeignCredentialIsANoOp(): void
    {
        $customerA = $this->createCustomerRow();
        $customerB = $this->createCustomerRow();
        $credentialB = $this->enrollPasskey($customerB, 'B Key');

        $context = $this->createCustomerContext($customerA);
        $customer = $this->customerOf($context);
        $controller = $this->controller();

        $foreign = $controller->rename($credentialB, new RequestDataBag(['name' => 'Hijacked']), $context, $customer);
        $missing = $controller->rename(Uuid::randomHex(), new RequestDataBag(['name' => 'Hijacked']), $context, $customer);

        self::assertSame(Response::HTTP_NO_CONTENT, $foreign->getStatusCode());
        self::assertSame($missing->getStatusCode(), $foreign->getStatusCode());
        self::assertSame((string) $missing->getContent(), (string) $foreign->getContent());

        $ownedByB = $this->credentials()->listOwned(Realm::Customer, $customerB, Context::createDefaultContext());
        self::assertSame('B Key', $ownedByB->first()?->getName());
    }

    public function testWhitespaceOnlyRenameIsRejectedAndKeepsTheName(): void
    {
        $customerId = $this->createCustomerRow();
        $credential = $this->enrollPasskey($customerId, 'Old Key');
        $context = $this->createCustomerContext($customerId);

        try {
            $this->controller()->rename($credential, new RequestDataBag(['name' => " \u{00A0}\t "]), $context, $this->customerOf($context));
            self::fail('a name of only whitespace must be rejected');
        } catch (AccessDeniedHttpException) {
            // expected — same refusal as an empty name
        }

        $owned = $this->credentials()->listOwned(Realm::Customer, $customerId, Context::createDefaultContext());
        self::assertSame('Old Key', $owned->first()?->getName());
    }

    public function testRenameTrimsSurroundingWhitespace(): void
    {
        $customerId = $this->createCustomerRow();
        $credential = $this->enrollPasskey($customerId, 'Old Key');
        $context = $this->createCustomerContext($customerId);

        $this->controller()->rename($credential, new RequestDataBag(['name' => "  New Key\u{00A0} "]), $context, $this->customerOf($context));

        $owned = $this->credentials()->listOwned(Realm::Customer, $customerId, Context::createDefaultContext());
        self::assertSame('New Key', $owned->first()?->getName());
    }

    public function testOverLongRenameIsRejectedAndKeepsTheName(): void
    {
        $customerId = $this->createCustomerRow();
        $credential = $this->enrollPasskey($customerId, 'Old Key');
        $context = $this->createCustomerContext($customerId);

        try {
            $this->controller()->rename(
                $credential,
                new RequestDataBag(['name' => str_repeat('a', CredentialRepository::MAX_NAME_LENGTH + 1)]),
                $context,
                $this->customerOf($context)
            );
            self::fail('an over-long name must be rejected');
        } catch (ConstraintViolationException $exception) {
            self::assertSame(Response::HTTP_BAD_REQUEST, $exception->getStatusCode());
        }

        $owned = $this->credentials()->listOwned(Realm::Customer, $customerId, Context::createDefaultContext());
        self::assertSame('Old Key', $owned->first()?->getName());
    }

    public function testOverLongRenameIsRejectedTheSameForAnyId(): void
    {
        $customerA = $this->createCustomerRow();
        $customerB = $this->createCustomerRow();
        $credentialB = $this->enrollPasskey($customerB, 'B Key');

        $context = $this->createCustomerContext($customerA);
        $customer = $this->customerOf($context);
        $tooLong = new RequestDataBag(['name' => str_repeat('a', CredentialRepository::MAX_NAME_LENGTH + 1)]);

        // Validation runs before the ownership lookup: foreign and missing ids get the
        // same 400, so the error is no existence oracle.
        foreach ([$credentialB, Uuid::randomHex()] as $id) {
            try {
                $this->controller()->rename($id, $tooLong, $context, $customer);
                self::fail('an over-long name must be rejected for any id');
            } catch (ConstraintViolationException $exception) {
                self::assertSame(Response::HTTP_BAD_REQUEST, $exception->getStatusCode());
            }
        }

        $ownedByB = $this->credentials()->listOwned(Realm::Customer, $customerB, Context::createDefaultContext());
        self::assertSame('B Key', $ownedByB->first()?->getName());
    }

    public function testListSurfacesAnOrphanedCredential(): void
    {
        $customerId = $this->createCustomerRow();
        $this->enrollPasskey($customerId, 'Live Key');            // app-host rp id, reachable
        $this->insertCredentialRow($customerId, 'retired.invalid', 'Old Key'); // orphaned

        $context = $this->createCustomerContext($customerId);
        $response = $this->controller()->list($this->buildHostRequest(), $context, $this->customerOf($context));

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        $data = json_decode((string) $response->getContent(), true);
        self::assertIsArray($data);
        $names = array_map(static fn (array $c): string => $c['name'], $data['credentials']);
        // The orphaned row is surfaced alongside the current-channel row.
        self::assertContains('Old Key', $names);
        self::assertContains('Live Key', $names);
    }

    private function insertCredentialRow(string $customerId, string $rpId, string $name): void
    {
        $repository = $this->getContainer()->get('act_passkey_credential.repository');
        self::assertInstanceOf(EntityRepository::class, $repository);

        Context::createDefaultContext()->scope(
            Context::SYSTEM_SCOPE,
            function (Context $systemContext) use ($repository, $customerId, $rpId, $name): void {
                $repository->create([[
                    'id' => Uuid::randomHex(),
                    'realm' => Realm::Customer->value,
                    'rpId' => $rpId,
                    'customerId' => $customerId,
                    'credentialId' => random_bytes(32),
                    'publicKey' => random_bytes(64),
                    'signCount' => 0,
                    'userHandle' => random_bytes(32),
                    'name' => $name,
                ]], $systemContext);
            }
        );
    }

    /**
     * A customer who dismisses the browser prompt has already proven the password;
     * those attempts must not use up the budget that throttles password guesses.
     */
    public function testCancelledRegistrationsDoNotUseUpTheRegisterBudget(): void
    {
        $customerId = $this->createCustomerRow();
        $context = $this->createCustomerContext($customerId);
        $controller = $this->controllerWithRealLimiters();

        for ($i = 1; $i <= 3 * $this->limit('act_passkey_register'); ++$i) {
            $response = $controller->registerChallenge(
                $this->buildHostRequest(),
                new RequestDataBag(['password' => self::PLAIN_PASSWORD]),
                $context,
                $this->customerOf($context)
            );
            self::assertSame(Response::HTTP_OK, $response->getStatusCode(), "attempt {$i}");
        }
    }

    /**
     * The password check is an oracle: wrong guesses must still pile up, and once the
     * bucket refuses, even the right password gets no answer until it has cooled down.
     */
    public function testWrongPasswordsStillAccumulateUntilTheChallengeIsRefused(): void
    {
        $customerId = $this->createCustomerRow();
        $context = $this->createCustomerContext($customerId);
        $controller = $this->controllerWithRealLimiters();

        for ($i = 1; $i <= $this->limit('act_passkey_register'); ++$i) {
            try {
                $controller->registerChallenge(
                    $this->buildHostRequest(),
                    new RequestDataBag(['password' => 'wrong-' . $i]),
                    $context,
                    $this->customerOf($context)
                );
                self::fail('a wrong password must not yield a challenge');
            } catch (ConstraintViolationException) {
                // expected: counted, then rejected
            }
        }

        $this->expectException(RateLimitExceededException::class);
        $controller->registerChallenge(
            $this->buildHostRequest(),
            new RequestDataBag(['password' => self::PLAIN_PASSWORD]),
            $context,
            $this->customerOf($context)
        );
    }

    /**
     * Knowing one's own password must not open an unlimited supply of challenges:
     * each one is a cache entry. The public challenge bucket bounds issuance.
     */
    public function testChallengeIssuanceStaysBoundedWithTheRightPassword(): void
    {
        $customerId = $this->createCustomerRow();
        $context = $this->createCustomerContext($customerId);
        $controller = $this->controllerWithRealLimiters();
        $limit = $this->limit('act_passkey_challenge');

        for ($i = 1; $i <= $limit; ++$i) {
            $response = $controller->registerChallenge(
                $this->buildHostRequest(),
                new RequestDataBag(['password' => self::PLAIN_PASSWORD]),
                $context,
                $this->customerOf($context)
            );
            self::assertSame(Response::HTTP_OK, $response->getStatusCode(), "attempt {$i}");
        }

        $this->expectException(RateLimitExceededException::class);
        $controller->registerChallenge(
            $this->buildHostRequest(),
            new RequestDataBag(['password' => self::PLAIN_PASSWORD]),
            $context,
            $this->customerOf($context)
        );
    }

    /**
     * Under APP_ENV=test the core swaps every limiter for a NoLimiter, so the real
     * buckets are built by hand from the plugin's own configuration.
     */
    private function controllerWithRealLimiters(?SessionRevoker $revoker = null): PasskeyManageStoreApiController
    {
        $rateLimiter = new RateLimiter();
        foreach (['act_passkey_register', 'act_passkey_challenge', 'act_passkey_delete'] as $name) {
            $rateLimiter->registerLimiterFactory($name, new RateLimiterFactory(
                $this->bucketConfig($name) + ['id' => $name],
                new InMemoryStorage(),
                $this->getContainer()->get(SystemConfigService::class),
                $this->getContainer()->get(ClockInterface::class),
            ));
        }

        return new PasskeyManageStoreApiController(
            $this->getContainer()->get(RegistrationCeremony::class),
            $this->credentials(),
            $this->getContainer()->get(CustomerEligibilityGuard::class),
            $this->getContainer()->get(DataValidator::class),
            $rateLimiter,
            $this->getContainer()->get(RelyingPartyIdResolver::class),
            new NullLogger(),
            $revoker ?? $this->getContainer()->get(SessionRevoker::class),
        );
    }

    /**
     * @return array<string, mixed>
     */
    private function bucketConfig(string $name): array
    {
        $config = $this->getContainer()->getParameter('shopware.api.rate_limiter');
        self::assertIsArray($config);
        self::assertIsArray($config[$name] ?? null);

        return $config[$name];
    }

    /**
     * The first burst: `limit` for a fixed window, the first tier for a time backoff.
     */
    private function limit(string $name): int
    {
        $bucket = $this->bucketConfig($name);
        $limit = $bucket['limits'][0]['limit'] ?? $bucket['limit'] ?? null;
        self::assertIsInt($limit);

        return $limit;
    }

    private function setPasskeyLimit(int $max): void
    {
        $config = $this->getContainer()->get(SystemConfigService::class);
        self::assertInstanceOf(SystemConfigService::class, $config);
        $config->set(PasskeyLimit::CONFIG_KEY, $max);
    }

    private function controller(): PasskeyManageStoreApiController
    {
        $controller = $this->getContainer()->get(PasskeyManageStoreApiController::class);
        self::assertInstanceOf(PasskeyManageStoreApiController::class, $controller);

        return $controller;
    }

    private function credentials(): CredentialRepository
    {
        $service = $this->getContainer()->get(CredentialRepository::class);
        self::assertInstanceOf(CredentialRepository::class, $service);

        return $service;
    }

    /**
     * Enrolls a passkey straight through the ceremony (no HTTP), so list/rename/
     * delete tests start from a real, fully valid credential row.
     */
    private function enrollPasskey(string $customerId, string $name): string
    {
        $context = Context::createDefaultContext();

        $ceremony = $this->getContainer()->get(RegistrationCeremony::class);
        self::assertInstanceOf(RegistrationCeremony::class, $ceremony);

        $create = $ceremony->createOptions(Realm::Customer, $customerId, $this->host, $context);
        $ceremony->verify(
            Realm::Customer,
            $customerId,
            SoftwareAuthenticator::respondToCreate($create['options'], $this->origin),
            $create['challengeId'],
            $this->host,
            $name,
            $context
        );

        $credential = $this->credentials()->listOwned(Realm::Customer, $customerId, $context)->first();
        self::assertNotNull($credential);

        return $credential->getId();
    }

    /**
     * The controller's `CustomerEntity $customer` argument is what
     * CustomerValueResolver yields at runtime: the context's customer.
     */
    private function customerOf(SalesChannelContext $context): CustomerEntity
    {
        $customer = $context->getCustomer();
        self::assertInstanceOf(CustomerEntity::class, $customer);

        return $customer;
    }

    /**
     * Loads the CustomerEntity directly by id, bypassing
     * SalesChannelContextFactory::loadCustomer() — which silently drops an
     * inactive customer instead of returning it. Only used where the test
     * targets the eligibility guard for a customer the context factory itself
     * would never resolve.
     */
    private function customerById(string $customerId): CustomerEntity
    {
        /** @var EntityRepository<CustomerCollection> $customerRepository */
        $customerRepository = $this->getContainer()->get('customer.repository');
        $customer = $customerRepository->search(new Criteria([$customerId]), Context::createDefaultContext())
            ->getEntities()
            ->first();
        self::assertInstanceOf(CustomerEntity::class, $customer);

        return $customer;
    }

    /**
     * Persists the calling context's token and a second session of the same customer
     * (another sales channel: the table is unique per sales channel and customer).
     */
    private function persistSessions(SalesChannelContext $context, string $customerId): string
    {
        $persister = $this->getContainer()->get(SalesChannelContextPersister::class);
        self::assertInstanceOf(SalesChannelContextPersister::class, $persister);

        $persister->save($context->getToken(), [], TestDefaults::SALES_CHANNEL, $customerId);
        $otherToken = Random::getAlphanumericString(32);
        $persister->save($otherToken, [], $this->createSalesChannel()['id'], $customerId);

        return $otherToken;
    }

    private function sessionRowExists(string $token): bool
    {
        $connection = $this->getContainer()->get(Connection::class);
        self::assertInstanceOf(Connection::class, $connection);

        return (int) $connection->fetchOne(
            'SELECT COUNT(*) FROM sales_channel_api_context WHERE token = :token',
            ['token' => $token]
        ) > 0;
    }

    private function sessionCustomerId(string $token): ?string
    {
        $connection = $this->getContainer()->get(Connection::class);
        self::assertInstanceOf(Connection::class, $connection);
        $value = $connection->fetchOne(
            'SELECT LOWER(HEX(customer_id)) FROM sales_channel_api_context WHERE token = :token',
            ['token' => $token]
        );
        self::assertNotFalse($value, 'token row must exist');

        return $value === null ? null : (string) $value;
    }

    private function createCustomerContext(string $customerId): SalesChannelContext
    {
        // The `SalesChannelContextFactory` id is an alias for the cached decorator,
        // so assert against the abstract base rather than the concrete class.
        $factory = $this->getContainer()->get(SalesChannelContextFactory::class);
        self::assertInstanceOf(AbstractSalesChannelContextFactory::class, $factory);

        return $factory->create(Uuid::randomHex(), TestDefaults::SALES_CHANNEL, [
            SalesChannelContextService::CUSTOMER_ID => $customerId,
        ]);
    }

    private function buildHostRequest(): Request
    {
        return Request::create('/store-api/act-passkey/register', 'POST', [], [], [], [
            'HTTP_HOST' => $this->host . ':8000',
        ]);
    }

    /**
     * @return array<string, mixed>
     */
    private function guestRegistrationPayload(): array
    {
        return [
            'guest' => true,
            'salutationId' => $this->getValidSalutationId(),
            'firstName' => 'Gast',
            'lastName' => 'Nutzer',
            'email' => Uuid::randomHex() . '@example.test',
            'storefrontUrl' => 'http://localhost',
            'billingAddress' => [
                'countryId' => $this->getValidCountryId(),
                'street' => 'Musterstraße 1',
                'zipcode' => '12345',
                'city' => 'Schöppingen',
            ],
        ];
    }

    /**
     * `customer_id` has a real FK to `customer`, so owner ids must be real rows.
     * Explicitly `active` and `boundSalesChannelId=null` so the customer resolves
     * under the storefront sales-channel context built for the controller calls.
     *
     * @param array<string, mixed> $overrides merged over the default row, e.g. the
     *     double-opt-in columns, so eligibility-guard tests can build a
     *     non-eligible customer.
     */
    private function createCustomerRow(array $overrides = []): string
    {
        $customerId = Uuid::randomHex();
        $addressId = Uuid::randomHex();

        /** @var EntityRepository<CustomerCollection> $customerRepository */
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
}
