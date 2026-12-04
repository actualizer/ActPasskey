<?php declare(strict_types=1);

namespace Actualize\Passkey\Controller\Store;

use Actualize\Passkey\Controller\CredentialListPayload;
use Actualize\Passkey\Controller\CredentialNameValidation;
use Actualize\Passkey\Session\SessionRevoker;
use Actualize\Passkey\WebAuthn\Ceremony\RegistrationCeremony;
use Actualize\Passkey\WebAuthn\Credential\CredentialRepository;
use Actualize\Passkey\WebAuthn\Credential\PasskeyLimitReachedException;
use Actualize\Passkey\WebAuthn\Credential\Realm;
use Actualize\Passkey\WebAuthn\Customer\CustomerEligibilityGuard;
use Actualize\Passkey\WebAuthn\RelyingParty\RelyingPartyIdResolver;
use Actualize\Passkey\WebAuthn\RelyingParty\UnsupportedHostException;
use Psr\Log\LoggerInterface;
use Shopware\Core\Checkout\Customer\CustomerEntity;
use Shopware\Core\Checkout\Customer\Validation\Constraint\CustomerPasswordMatches;
use Shopware\Core\Framework\RateLimiter\RateLimiter;
use Shopware\Core\Framework\Validation\DataBag\RequestDataBag;
use Shopware\Core\Framework\Validation\DataValidationDefinition;
use Shopware\Core\Framework\Validation\DataValidator;
use Shopware\Core\PlatformRequest;
use Shopware\Core\System\SalesChannel\SalesChannelContext;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Validator\Constraints\NotBlank;

/**
 * Customer passkey self-service.
 *
 * `_loginRequiredAllowGuest` is deliberately NOT set: guests must be rejected.
 * Ownership always comes from the session customer, never from the request —
 * that, combined with CredentialRepository's id + realm + owner filter, is the
 * IDOR defense. Password step-up guards every route that adds or removes an
 * authentication factor (register-challenge, register, delete); listing and
 * renaming stay step-up free.
 */
#[Route(defaults: [
    '_routeScope' => ['store-api'],
    PlatformRequest::ATTRIBUTE_CONTEXT_TOKEN_REQUIRED => true,
])]
class PasskeyManageStoreApiController
{
    public function __construct(
        private readonly RegistrationCeremony $registrationCeremony,
        private readonly CredentialRepository $credentials,
        private readonly CustomerEligibilityGuard $guard,
        private readonly DataValidator $validator,
        private readonly RateLimiter $rateLimiter,
        private readonly RelyingPartyIdResolver $rpIdResolver,
        private readonly LoggerInterface $logger,
        private readonly SessionRevoker $sessionRevoker,
    ) {
    }

    #[Route(
        path: '/store-api/act-passkey/credentials',
        name: 'store-api.act-passkey.credentials.list',
        defaults: [PlatformRequest::ATTRIBUTE_LOGIN_REQUIRED => true],
        methods: ['POST'],
    )]
    public function list(Request $request, SalesChannelContext $context, CustomerEntity $customer): JsonResponse
    {
        $this->guard->assertEligible($customer);

        $rpId = null;
        try {
            $rpId = $this->rpIdResolver->resolve(Realm::Customer, $request->getHost(), $context->getContext());
        } catch (UnsupportedHostException) {
            // Unresolvable host: list everything rather than hide manageable credentials.
        }

        $reachable = $this->rpIdResolver->reachableRpIds($context->getContext());

        return new JsonResponse([
            'credentials' => CredentialListPayload::fromCollection(
                $this->credentials->listOwned(Realm::Customer, $customer->getId(), $context->getContext(), $rpId, $reachable)
            ),
        ]);
    }

    #[Route(
        path: '/store-api/act-passkey/register-challenge',
        name: 'store-api.act-passkey.register_challenge',
        defaults: [PlatformRequest::ATTRIBUTE_LOGIN_REQUIRED => true],
        methods: ['POST'],
    )]
    public function registerChallenge(
        Request $request,
        RequestDataBag $data,
        SalesChannelContext $context,
        CustomerEntity $customer
    ): JsonResponse {
        $this->guard->assertEligible($customer);

        $rateLimitKey = $customer->getId() . '-' . (string) $request->getClientIp();

        // Bounds challenge issuance as such: every challenge is a cache entry, and
        // the reset below would otherwise leave a customer who knows the password
        // an unlimited supply. Same bucket as the public login challenges.
        $this->rateLimiter->ensureAccepted('act_passkey_challenge', $rateLimitKey);
        // ensureAccepted() before validatePassword(): see register() for why the
        // password check must never run unthrottled.
        $this->rateLimiter->ensureAccepted('act_passkey_register', $rateLimitKey);

        $this->validatePassword($data, $context);

        // Only reached with the right password — validatePassword() throws otherwise,
        // so wrong guesses keep accumulating. Without the reset, a customer who
        // dismisses the browser prompt a few times would be locked out for minutes
        // by a budget meant for password guessing.
        $this->rateLimiter->reset('act_passkey_register', $rateLimitKey);

        try {
            $result = $this->registrationCeremony->createOptions(
                Realm::Customer,
                $customer->getId(),
                $request->getHost(),
                $context->getContext(),
                $this->displayNameFor($customer),
                (string) $customer->getEmail(),
            );
        } catch (UnsupportedHostException) {
            return new JsonResponse(['error' => 'unsupported_host'], Response::HTTP_BAD_REQUEST);
        }

        return new JsonResponse([
            'options' => json_decode($result['options'], true),
            'challengeId' => $result['challengeId'],
        ]);
    }

    #[Route(
        path: '/store-api/act-passkey/register',
        name: 'store-api.act-passkey.register',
        defaults: [PlatformRequest::ATTRIBUTE_LOGIN_REQUIRED => true],
        methods: ['POST'],
    )]
    public function register(
        Request $request,
        RequestDataBag $data,
        SalesChannelContext $context,
        CustomerEntity $customer
    ): Response {
        $this->guard->assertEligible($customer);

        // ensureAccepted() before validatePassword(): the password check is a
        // pass/fail oracle, so it must be rate-limited before it runs, not after —
        // otherwise a hijacked context token lets an attacker guess the account
        // password with no throttle at all.
        $rateLimitKey = $customer->getId() . '-' . (string) $request->getClientIp();

        $this->rateLimiter->ensureAccepted('act_passkey_register', $rateLimitKey);

        $this->validatePassword($data, $context);

        $response = $data->get('passkey_response');
        $challengeId = $data->get('passkey_challenge_id');
        $name = $data->get('name');
        if (!is_string($response) || $response === '' || !is_string($challengeId) || $challengeId === '') {
            throw new AccessDeniedHttpException('Passkey registration failed');
        }

        // displayName/userName are derived server-side and are purely cosmetic (the
        // label the browser's passkey manager shows). They are NOT part of what the
        // authenticator signs, so they are never accepted from the request body.
        try {
            $this->registrationCeremony->verify(
                Realm::Customer,
                $customer->getId(),
                $response,
                $challengeId,
                $request->getHost(),
                $this->registrationName($name),
                $context->getContext(),
                $this->displayNameFor($customer),
                (string) $customer->getEmail(),
            );
        } catch (PasskeyLimitReachedException $exception) {
            // An expected refusal: let the core error envelope (400 + max) through.
            throw $exception;
        } catch (\Throwable $exception) {
            // \Throwable, not the library's verification exception: webauthn-lib's
            // CounterException does not extend it, so a narrower catch would leak a 500.
            // WARNING: enrollment runs after a password step-up, so a failure here is
            // unexpected rather than routine login noise.
            $this->logger->warning('Passkey customer enrollment failed', ['exception' => $exception]);
            throw new AccessDeniedHttpException('Passkey registration failed', $exception);
        }

        // reset() is correct here (unlike delete): verify() throws on every failure
        // path, so this line is only reached after a genuinely successful enrollment.
        $this->rateLimiter->reset('act_passkey_register', $rateLimitKey);

        return new Response(null, Response::HTTP_NO_CONTENT);
    }

    #[Route(
        path: '/store-api/act-passkey/credentials/{id}',
        name: 'store-api.act-passkey.credentials.rename',
        defaults: [PlatformRequest::ATTRIBUTE_LOGIN_REQUIRED => true],
        methods: ['PATCH'],
        requirements: ['id' => '[0-9a-f]{32}'],
    )]
    public function rename(
        string $id,
        RequestDataBag $data,
        SalesChannelContext $context,
        CustomerEntity $customer
    ): Response {
        $this->guard->assertEligible($customer);

        $name = $data->get('name');
        // Surrounding whitespace is never part of a name, and a name of nothing but
        // whitespace is no name at all.
        $name = is_string($name) ? mb_trim($name) : null;
        if ($name === null || $name === '') {
            throw new AccessDeniedHttpException('Passkey rename failed');
        }

        // renameOwned() drops an over-long name silently; validate first, and for
        // any id, so the error is no existence oracle.
        $this->validateName($name);

        // Return value intentionally ignored: "not yours" and "does not exist"
        // must be indistinguishable to the caller.
        $this->credentials->renameOwned($id, Realm::Customer, $customer->getId(), $name, $context->getContext());

        return new Response(null, Response::HTTP_NO_CONTENT);
    }

    #[Route(
        path: '/store-api/act-passkey/credentials/{id}',
        name: 'store-api.act-passkey.credentials.delete',
        defaults: [PlatformRequest::ATTRIBUTE_LOGIN_REQUIRED => true],
        methods: ['DELETE'],
        requirements: ['id' => '[0-9a-f]{32}'],
    )]
    public function delete(
        string $id,
        Request $request,
        RequestDataBag $data,
        SalesChannelContext $context,
        CustomerEntity $customer
    ): Response {
        $this->guard->assertEligible($customer);

        // ensureAccepted() before validatePassword(): see register() for why the
        // password check must never run unthrottled.
        $rateLimitKey = $customer->getId() . '-' . (string) $request->getClientIp();

        $this->rateLimiter->ensureAccepted('act_passkey_delete', $rateLimitKey);

        $this->validatePassword($data, $context);

        // The result is never surfaced (no existence oracle); it only gates the session end,
        // so a no-op delete ends nothing.
        $deleted = $this->credentials->deleteOwned($id, Realm::Customer, $customer->getId(), $context->getContext());
        if ($deleted) {
            $this->sessionRevoker->endOtherCustomerSessions($context, $request, $id);
        }

        // Deliberately NO reset() here, unlike register(): deleteOwned() has no
        // throwing path (foreign/missing rows both just return false), so a reset
        // would run unconditionally on every call and the bucket could never
        // accumulate — the throttle against mass-revocation would be inert. Let
        // it decay on its configured interval instead.

        $response = new Response(null, Response::HTTP_NO_CONTENT);
        // Set on every call (the unchanged token on a no-op) so the header is no existence oracle.
        $response->headers->set(PlatformRequest::HEADER_CONTEXT_TOKEN, $context->getToken());

        return $response;
    }

    /**
     * Same contract as core's ChangePasswordRoute::validatePasswordFields(): an
     * authentication factor may only be added or removed after a fresh password
     * confirmation. Never hand-roll the comparison — CustomerPasswordMatches goes
     * through AccountService and keeps the account checks in one place.
     */
    private function validatePassword(RequestDataBag $data, SalesChannelContext $context): void
    {
        $definition = new DataValidationDefinition('act_passkey.step_up');
        $definition->add('password', new NotBlank(), new CustomerPasswordMatches(['context' => $context]));

        $this->validator->validate(['password' => $data->get('password')], $definition);
    }

    /**
     * The name is optional at registration: surrounding whitespace is dropped, and an
     * absent or blank name falls back to the default label.
     */
    private function registrationName(mixed $name): string
    {
        $name = is_string($name) ? mb_trim($name) : '';

        return $name !== '' ? $name : 'Passkey';
    }

    private function validateName(string $name): void
    {
        $this->validator->validate(['name' => $name], CredentialNameValidation::definition());
    }

    private function displayNameFor(CustomerEntity $customer): string
    {
        // The `?? ''` guards stay: they are belt-and-braces against a future
        // signature change to `?string` (the getters are currently natively typed
        // `string`, so PHPStan sees the coalesce as dead code today, hence the
        // ignore), and this value is only a cosmetic label — it must never be the
        // reason a request blows up.
        /** @phpstan-ignore nullCoalesce.expr, nullCoalesce.expr */
        return trim(($customer->getFirstName() ?? '') . ' ' . ($customer->getLastName() ?? ''));
    }
}
