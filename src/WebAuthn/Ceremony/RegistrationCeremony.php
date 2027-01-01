<?php declare(strict_types=1);

namespace Actualize\Passkey\WebAuthn\Ceremony;

use Actualize\Passkey\WebAuthn\Challenge\ChallengePurpose;
use Actualize\Passkey\WebAuthn\Challenge\ChallengeStore;
use Actualize\Passkey\WebAuthn\Credential\CredentialRepository;
use Actualize\Passkey\WebAuthn\Credential\PasskeyLimit;
use Actualize\Passkey\WebAuthn\Credential\PasskeyLimitReachedException;
use Actualize\Passkey\WebAuthn\Credential\Realm;
use Actualize\Passkey\WebAuthn\Credential\UserHandleProvider;
use Actualize\Passkey\WebAuthn\RelyingParty\RelyingPartyIdResolver;
use Cose\Algorithms;
use Shopware\Core\Framework\Context;
use Shopware\Core\Framework\Uuid\Uuid;
use Symfony\Component\Lock\LockFactory;
use Webauthn\AuthenticatorAttestationResponse;
use Webauthn\AuthenticatorAttestationResponseValidator;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\PublicKeyCredentialParameters;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;

/**
 * Registration ("attestation") ceremony: builds the creation options and
 * verifies the returned attestation before persisting the credential.
 */
final class RegistrationCeremony
{
    private const LOCK_PREFIX = 'act_passkey_registration.';

    public function __construct(
        private readonly CeremonyFactory $ceremonyFactory,
        private readonly ChallengeStore $challengeStore,
        private readonly CredentialRepository $credentials,
        private readonly UserHandleProvider $userHandles,
        private readonly RelyingPartyIdResolver $rpIdResolver,
        private readonly WebauthnSerializer $serializer,
        private readonly PasskeyLimit $limit,
        private readonly LockFactory $lockFactory,
    ) {
    }

    /**
     * @return array{options: string, challengeId: string}
     */
    public function createOptions(
        Realm $realm,
        string $accountId,
        string $host,
        Context $context,
        string $displayName = '',
        string $userName = ''
    ): array {
        $this->assertBelowLimit($realm, $accountId, $context);

        $challenge = random_bytes(32);
        $challengeId = $this->challengeStore->issue($challenge, ChallengePurpose::Registration, $realm);
        $options = $this->buildOptions($realm, $accountId, $host, $challenge, $context, $displayName, $userName);

        return [
            'options' => $this->serializer->serializeOptions($options),
            'challengeId' => $challengeId,
        ];
    }

    public function verify(
        Realm $realm,
        string $accountId,
        string $rawResponseJson,
        string $challengeId,
        string $host,
        string $name,
        Context $context,
        string $displayName = '',
        string $userName = ''
    ): void {
        if (mb_strlen($name) > CredentialRepository::MAX_NAME_LENGTH) {
            throw new \RuntimeException('Credential name exceeds the maximum allowed length.');
        }

        $this->assertBelowLimit($realm, $accountId, $context);

        $challenge = $this->challengeStore->consume($challengeId, ChallengePurpose::Registration, $realm);
        if ($challenge === null) {
            throw new \RuntimeException('Invalid or expired registration challenge.');
        }

        // Rebuild the options with the SAME challenge that was just consumed, so
        // CheckChallenge compares against the exact issued value.
        $options = $this->buildOptions($realm, $accountId, $host, $challenge, $context, $displayName, $userName);

        $credential = $this->serializer->deserializeCredential($rawResponseJson);
        $response = $credential->response;
        if (!$response instanceof AuthenticatorAttestationResponse) {
            throw new \RuntimeException('The response is not an attestation response.');
        }

        $validator = AuthenticatorAttestationResponseValidator::create(
            $this->ceremonyFactory->creation($realm, $context)
        );
        $record = $validator->check($response, $options, $host);

        // Counting and saving must not interleave with a parallel registration of the
        // same account, or both pass the check and exceed the limit.
        $lock = $this->lockFactory->createLock(self::LOCK_PREFIX . $realm->value . '.' . $accountId);
        $lock->acquire(true);

        try {
            $this->assertBelowLimit($realm, $accountId, $context);

            $this->credentials->save([
                'id' => Uuid::randomHex(),
                'realm' => $realm->value,
                // Taken from the options actually used, never re-resolved: the stored and
                // the signed value must not be able to drift apart.
                'rpId' => $options->rp->id,
                'userId' => $realm === Realm::Admin ? $accountId : null,
                'customerId' => $realm === Realm::Customer ? $accountId : null,
                'credentialId' => $record->publicKeyCredentialId,
                'publicKey' => $record->credentialPublicKey,
                'signCount' => $record->counter,
                'userHandle' => $options->user->id,
                'aaguid' => $record->aaguid->toRfc4122(),
                'transports' => $record->transports,
                'name' => $name,
            ], $context);
        } finally {
            $lock->release();
        }
    }

    /**
     * Counts every credential of the account, whatever its rp id: they all occupy a
     * slot. Checked again in verify() because the limit can be reached between the
     * challenge and the attestation.
     */
    private function assertBelowLimit(Realm $realm, string $accountId, Context $context): void
    {
        $max = $this->limit->for($realm, $context);

        if ($this->credentials->listOwned($realm, $accountId, $context)->count() >= $max) {
            throw new PasskeyLimitReachedException($max);
        }
    }

    private function buildOptions(
        Realm $realm,
        string $accountId,
        string $host,
        string $challenge,
        Context $context,
        string $displayName = '',
        string $userName = ''
    ): PublicKeyCredentialCreationOptions {
        $rpId = $this->rpIdResolver->resolve($realm, $host, $context);
        $userHandle = $this->userHandles->getOrCreate($realm, $accountId, $context);

        // Cosmetic only: the label the browser's passkey manager shows. The user
        // handle stays random bytes and must never carry these values.
        $userName = $userName !== '' ? $userName : $accountId;
        $displayName = $displayName !== '' ? $displayName : $accountId;

        return PublicKeyCredentialCreationOptions::create(
            new PublicKeyCredentialRpEntity($rpId, $rpId),
            PublicKeyCredentialUserEntity::create($userName, $userHandle, $displayName),
            $challenge,
            [
                PublicKeyCredentialParameters::createPk(Algorithms::COSE_ALGORITHM_ES256),
                PublicKeyCredentialParameters::createPk(Algorithms::COSE_ALGORITHM_RS256),
            ],
            new AuthenticatorSelectionCriteria(
                userVerification: AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED,
                residentKey: AuthenticatorSelectionCriteria::RESIDENT_KEY_REQUIREMENT_REQUIRED,
            ),
            PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            $this->excludeCredentials($realm, $accountId, $context),
        );
    }

    /**
     * Every key the account already owns, so an authenticator refuses to enroll the
     * same one twice. Deliberately not filtered by rp id: the browser ignores
     * descriptors of other relying parties. Both createOptions() and verify() build
     * through here, so the two option sets stay identical.
     *
     * @return list<PublicKeyCredentialDescriptor>
     */
    private function excludeCredentials(Realm $realm, string $accountId, Context $context): array
    {
        $descriptors = [];
        foreach ($this->credentials->listOwned($realm, $accountId, $context) as $credential) {
            $descriptors[] = PublicKeyCredentialDescriptor::create(
                PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
                $credential->getCredentialId(),
                $credential->getTransports() ?? []
            );
        }

        return $descriptors;
    }
}
