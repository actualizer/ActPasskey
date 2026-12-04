<?php declare(strict_types=1);

namespace Actualize\Passkey\Controller\Admin;

use Actualize\Passkey\Controller\CredentialListPayload;
use Actualize\Passkey\Controller\CredentialNameValidation;
use Actualize\Passkey\WebAuthn\Ceremony\RegistrationCeremony;
use Actualize\Passkey\WebAuthn\Credential\CredentialRepository;
use Actualize\Passkey\WebAuthn\Credential\PasskeyLimitReachedException;
use Actualize\Passkey\WebAuthn\Credential\Realm;
use Actualize\Passkey\WebAuthn\RelyingParty\UnsupportedHostException;
use Psr\Log\LoggerInterface;
use Shopware\Core\Framework\Context;
use Shopware\Core\Framework\RateLimiter\RateLimiter;
use Shopware\Core\Framework\Validation\DataValidator;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Admin passkey self-service. Every route derives ownership from the access
 * token (AdminApiSource::getUserId()), never from the request body — combined
 * with CredentialRepository's id+realm+owner filter this is the IDOR defense.
 *
 * Mutations additionally require the `user-verified` scope (fresh password
 * confirmation), mirroring core's UserController::validateScope(). Listing is
 * deliberately NOT gated: it only reads the caller's own rows and carries no
 * secrets, and gating it would force a password prompt just to render the
 * overview a passkey-logged-in admin needs in order to reach the step-up.
 */
#[Route(defaults: ['_routeScope' => ['api']])]
class PasskeyAdminManageController
{
    public function __construct(
        private readonly RegistrationCeremony $registrationCeremony,
        private readonly CredentialRepository $credentials,
        private readonly RateLimiter $rateLimiter,
        private readonly LoggerInterface $logger,
        private readonly DataValidator $validator,
    ) {
    }

    #[Route(
        path: '/api/_action/act-passkey/admin/credentials',
        name: 'api.action.act_passkey.admin.credentials.list',
        methods: ['POST'],
    )]
    public function list(Context $context): JsonResponse
    {
        $userId = $this->userId($context);

        return new JsonResponse([
            'credentials' => CredentialListPayload::fromCollection(
                $this->credentials->listOwned(Realm::Admin, $userId, $context)
            ),
        ]);
    }

    #[Route(
        path: '/api/_action/act-passkey/admin/register-challenge',
        name: 'api.action.act_passkey.admin.register_challenge',
        methods: ['POST'],
    )]
    public function registerChallenge(Request $request, Context $context): JsonResponse
    {
        UserVerifiedScopeGuard::assert($request);
        $userId = $this->userId($context);

        // Each call writes a challenge into the cache. There is no password here to
        // throttle (the step-up is the token scope), so this is the challenge bucket,
        // keyed by user and IP like the customer route, and not the register bucket.
        $this->rateLimiter->ensureAccepted('act_passkey_challenge', $userId . '-' . (string) $request->getClientIp());

        try {
            $result = $this->registrationCeremony->createOptions(
                Realm::Admin,
                $userId,
                $request->getHost(),
                $context,
                $this->displayName($request),
                $this->userName($request),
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
        path: '/api/_action/act-passkey/admin/register',
        name: 'api.action.act_passkey.admin.register',
        methods: ['POST'],
    )]
    public function register(Request $request, Context $context): Response
    {
        UserVerifiedScopeGuard::assert($request);
        $userId = $this->userId($context);
        $rateLimitKey = $userId . '-' . (string) $request->getClientIp();

        $this->rateLimiter->ensureAccepted('act_passkey_register', $rateLimitKey);

        $response = $request->request->get('passkey_response');
        $challengeId = $request->request->get('passkey_challenge_id');
        $name = $request->request->get('name');
        if (!is_string($response) || $response === '' || !is_string($challengeId) || $challengeId === '') {
            throw new AccessDeniedHttpException('Passkey registration failed');
        }

        // displayName/userName only label the credential in the browser's
        // passkey manager; they are not part of what the assertion signs, so
        // they cannot affect whether verification succeeds.
        try {
            $this->registrationCeremony->verify(
                Realm::Admin,
                $userId,
                $response,
                $challengeId,
                $request->getHost(),
                $this->registrationName($name),
                $context,
                $this->displayName($request),
                $this->userName($request),
            );
        } catch (PasskeyLimitReachedException $exception) {
            // An expected refusal: let the core error envelope (400 + max) through.
            throw $exception;
        } catch (\Throwable $exception) {
            // \Throwable, not the library's verification exception: webauthn-lib's
            // CounterException does not extend it, so a narrower catch would leak a 500.
            // WARNING: enrollment runs after a password step-up, so a failure here is
            // unexpected rather than routine login noise.
            $this->logger->warning('Passkey admin enrollment failed', ['exception' => $exception]);
            throw new AccessDeniedHttpException('Passkey registration failed', $exception);
        }

        // reset() is correct here (unlike delete): verify() throws on every failure
        // path, so this line is only reached after a genuinely successful enrollment.
        $this->rateLimiter->reset('act_passkey_register', $rateLimitKey);

        return new Response(null, Response::HTTP_NO_CONTENT);
    }

    #[Route(
        path: '/api/_action/act-passkey/admin/credentials/{id}',
        name: 'api.action.act_passkey.admin.credentials.rename',
        methods: ['PATCH'],
        requirements: ['id' => '[0-9a-f]{32}'],
    )]
    public function rename(string $id, Request $request, Context $context): Response
    {
        UserVerifiedScopeGuard::assert($request);
        $name = $request->request->get('name');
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
        $this->credentials->renameOwned($id, Realm::Admin, $this->userId($context), $name, $context);

        return new Response(null, Response::HTTP_NO_CONTENT);
    }

    #[Route(
        path: '/api/_action/act-passkey/admin/credentials/{id}',
        name: 'api.action.act_passkey.admin.credentials.delete',
        methods: ['DELETE'],
        requirements: ['id' => '[0-9a-f]{32}'],
    )]
    public function delete(string $id, Request $request, Context $context): Response
    {
        UserVerifiedScopeGuard::assert($request);
        $userId = $this->userId($context);
        $rateLimitKey = $userId . '-' . (string) $request->getClientIp();

        $this->rateLimiter->ensureAccepted('act_passkey_delete', $rateLimitKey);

        // Same as rename: no existence oracle, so the result is not surfaced.
        $this->credentials->deleteOwned($id, Realm::Admin, $userId, $context);

        // Deliberately NO reset() here, unlike register(): deleteOwned() has no
        // throwing path (foreign/missing rows both just return false), so a reset
        // would run unconditionally on every call and the bucket could never
        // accumulate — the throttle against mass-revocation would be inert. Let
        // it decay on its configured interval instead.

        return new Response(null, Response::HTTP_NO_CONTENT);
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

    private function userId(Context $context): string
    {
        return AdminActor::userId($context, 'Passkey self-service');
    }

    private function displayName(Request $request): string
    {
        $value = $request->request->get('displayName');

        return is_string($value) ? $value : '';
    }

    private function userName(Request $request): string
    {
        $value = $request->request->get('userName');

        return is_string($value) ? $value : '';
    }
}
