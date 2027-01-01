<?php declare(strict_types=1);

use Actualize\Passkey\Controller\Admin\PasskeyAdminChallengeController;
use Actualize\Passkey\Controller\Admin\PasskeyAdminManageController;
use Actualize\Passkey\Controller\Admin\PasskeyGovernanceController;
use Actualize\Passkey\Controller\Store\PasskeyManageStoreApiController;
use Actualize\Passkey\Controller\Store\PasskeyStoreApiController;
use Actualize\Passkey\Controller\Storefront\PasskeyManageStorefrontController;
use Actualize\Passkey\Controller\Storefront\PasskeyStorefrontController;
use Actualize\Passkey\Entity\PasskeyCredential\PasskeyCredentialDefinition;
use Actualize\Passkey\Entity\PasskeyUserHandle\PasskeyUserHandleDefinition;
use Actualize\Passkey\OAuth\AdminLoginPolicy;
use Actualize\Passkey\OAuth\PasskeyGrant;
use Actualize\Passkey\OAuth\PasskeyGrantSubscriber;
use Actualize\Passkey\ScheduledTask\PruneChallengesTask;
use Actualize\Passkey\ScheduledTask\PruneChallengesTaskHandler;
use Actualize\Passkey\Session\SessionRevoker;
use Actualize\Passkey\Subscriber\Storefront\AccountOverviewEnrollmentPromptSubscriber;
use Actualize\Passkey\Subscriber\Storefront\AccountProfilePasskeysSubscriber;
use Actualize\Passkey\Subscriber\Storefront\LoginPagePasskeySupportSubscriber;
use Actualize\Passkey\Subscriber\UserHandleCleanupSubscriber;
use Actualize\Passkey\Twig\AdministrationLoginScriptsExtension;
use Actualize\Passkey\WebAuthn\Ceremony\AuthenticationCeremony;
use Actualize\Passkey\WebAuthn\Ceremony\CeremonyFactory;
use Actualize\Passkey\WebAuthn\Ceremony\RegistrationCeremony;
use Actualize\Passkey\WebAuthn\Ceremony\WebauthnSerializer;
use Actualize\Passkey\WebAuthn\Challenge\ChallengeStore;
use Actualize\Passkey\WebAuthn\Credential\CredentialRepository;
use Actualize\Passkey\WebAuthn\Credential\PasskeyLimit;
use Actualize\Passkey\WebAuthn\Credential\UserHandleProvider;
use Actualize\Passkey\WebAuthn\Customer\CustomerEligibilityGuard;
use Actualize\Passkey\WebAuthn\Customer\CustomerPasskeyLoginService;
use Actualize\Passkey\WebAuthn\RelyingParty\OriginAllowlistProvider;
use Actualize\Passkey\WebAuthn\RelyingParty\RelyingPartyIdResolver;
use Actualize\Passkey\WebAuthn\RelyingParty\SalesChannelDomainProvider;
use Doctrine\DBAL\Connection;
use Psr\Clock\ClockInterface;
use Shopware\Core\Checkout\Customer\SalesChannel\AccountService;
use Shopware\Core\Framework\Api\OAuth\RefreshTokenRepository;
use Shopware\Core\Framework\RateLimiter\RateLimiter;
use Shopware\Core\Framework\Validation\DataValidator;
use Shopware\Core\System\SalesChannel\Context\SalesChannelContextPersister;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;

use function Symfony\Component\DependencyInjection\Loader\Configurator\service;

return static function (ContainerConfigurator $containerConfigurator): void {
    $services = $containerConfigurator->services();

    $services->set(PasskeyCredentialDefinition::class)
        ->tag('shopware.entity.definition', ['entity' => 'act_passkey_credential']);

    $services->set(PasskeyUserHandleDefinition::class)
        ->tag('shopware.entity.definition', ['entity' => 'act_passkey_user_handle']);

    $services->set(UserHandleProvider::class)
        ->public()
        ->args([service('act_passkey_user_handle.repository')]);

    $services->set(CredentialRepository::class)
        ->public()
        ->args([service('act_passkey_credential.repository')]);

    $services->set(ChallengeStore::class)
        ->public()
        ->args([
            service('act_passkey.challenge_pool'),
            service(ClockInterface::class),
            service('lock.factory'),
        ]);

    $services->set(PruneChallengesTask::class)
        ->tag('shopware.scheduled.task');

    $services->set(PruneChallengesTaskHandler::class)
        ->args([
            service('scheduled_task.repository'),
            service('monolog.logger.act_passkey'),
            service('act_passkey.challenge_pool'),
        ])
        ->tag('messenger.message_handler');

    $services->set(RelyingPartyIdResolver::class)
        ->public()
        ->args([
            '%env(APP_URL)%',
            service(SalesChannelDomainProvider::class),
            service(SystemConfigService::class),
        ]);

    $services->set(SalesChannelDomainProvider::class)
        ->public()
        ->args([service('sales_channel_domain.repository')]);

    $services->set(OriginAllowlistProvider::class)
        ->public()
        ->args([
            '%APP_URL%',
            service(SalesChannelDomainProvider::class),
        ]);

    $services->set(CeremonyFactory::class)
        ->public()
        ->args([service(OriginAllowlistProvider::class)]);

    $services->set(WebauthnSerializer::class)
        ->public();

    $services->set(PasskeyLimit::class)
        ->args([service(SystemConfigService::class)]);

    $services->set(RegistrationCeremony::class)
        ->public()
        ->args([
            service(CeremonyFactory::class),
            service(ChallengeStore::class),
            service(CredentialRepository::class),
            service(UserHandleProvider::class),
            service(RelyingPartyIdResolver::class),
            service(WebauthnSerializer::class),
            service(PasskeyLimit::class),
            service('lock.factory'),
        ]);

    $services->set(AuthenticationCeremony::class)
        ->public()
        ->args([
            service(CeremonyFactory::class),
            service(ChallengeStore::class),
            service(CredentialRepository::class),
            service(RelyingPartyIdResolver::class),
            service(WebauthnSerializer::class),
            service('monolog.logger.act_passkey'),
        ]);

    $services->set(PasskeyAdminChallengeController::class)
        ->public()
        ->args([
            service(AuthenticationCeremony::class),
            service(RateLimiter::class),
        ]);

    $services->set(PasskeyAdminManageController::class)
        ->public()
        ->args([
            service(RegistrationCeremony::class),
            service(CredentialRepository::class),
            service(RateLimiter::class),
            service('monolog.logger.act_passkey'),
            service(DataValidator::class),
        ])
        ->tag('controller.service_arguments');

    $services->set(PasskeyGovernanceController::class)
        ->public()
        ->args([
            service(CredentialRepository::class),
            service(RateLimiter::class),
            service('monolog.logger.act_passkey'),
            service(SessionRevoker::class),
        ])
        ->tag('controller.service_arguments');

    $services->set(CustomerEligibilityGuard::class)
        ->public();

    $services->set(CustomerPasskeyLoginService::class)
        ->public()
        ->args([
            service(AuthenticationCeremony::class),
            service(CustomerEligibilityGuard::class),
            service(AccountService::class),
            service('customer.repository'),
            service('monolog.logger.act_passkey'),
            service(CredentialRepository::class),
        ]);

    $services->set(PasskeyStoreApiController::class)
        ->public()
        ->args([
            service(AuthenticationCeremony::class),
            service(CustomerPasskeyLoginService::class),
            service(RateLimiter::class),
        ])
        ->tag('controller.service_arguments');

    $services->set(SessionRevoker::class)
        ->args([
            service(SalesChannelContextPersister::class),
            service(RefreshTokenRepository::class),
            service('Shopware\\Core\\Framework\\Api\\OAuth\\AuthCodeRepository')->nullOnInvalid(),
            service('monolog.logger.act_passkey'),
        ]);

    $services->set(PasskeyManageStoreApiController::class)
        ->public()
        ->args([
            service(RegistrationCeremony::class),
            service(CredentialRepository::class),
            service(CustomerEligibilityGuard::class),
            service(DataValidator::class),
            service(RateLimiter::class),
            service(RelyingPartyIdResolver::class),
            service('monolog.logger.act_passkey'),
            service(SessionRevoker::class),
        ])
        ->tag('controller.service_arguments');

    $services->set(PasskeyStorefrontController::class)
        ->public()
        ->args([
            service(AuthenticationCeremony::class),
            service(CustomerPasskeyLoginService::class),
            service(RateLimiter::class),
        ])
        ->call('setContainer', [service('service_container')])
        ->tag('controller.service_arguments');

    $services->set(PasskeyManageStorefrontController::class)
        ->public()
        ->args([
            service(PasskeyManageStoreApiController::class),
            service('monolog.logger.act_passkey'),
        ])
        ->call('setContainer', [service('service_container')])
        ->tag('controller.service_arguments');

    $services->set(AccountProfilePasskeysSubscriber::class)
        ->public()
        ->args([
            service(CredentialRepository::class),
            service(CustomerEligibilityGuard::class),
            service(RelyingPartyIdResolver::class),
            service('monolog.logger.act_passkey'),
        ])
        ->tag('kernel.event_subscriber');

    $services->set(LoginPagePasskeySupportSubscriber::class)
        ->args([service(RelyingPartyIdResolver::class)])
        ->tag('kernel.event_subscriber');

    $services->set(AccountOverviewEnrollmentPromptSubscriber::class)
        ->public()
        ->args([
            service(CredentialRepository::class),
            service(CustomerEligibilityGuard::class),
            service(RelyingPartyIdResolver::class),
            service(SystemConfigService::class),
        ])
        ->tag('kernel.event_subscriber');

    $services->set(UserHandleCleanupSubscriber::class)
        ->args([service(Connection::class)])
        ->tag('kernel.event_subscriber');

    $services->set(AdministrationLoginScriptsExtension::class)
        ->args([
            service('kernel'),
            service(OriginAllowlistProvider::class),
        ])
        ->tag('twig.extension');

    $services->set(PasskeyGrant::class)
        ->args([
            service(RefreshTokenRepository::class),
            service(AuthenticationCeremony::class),
            service('monolog.logger.act_passkey'),
            service(AdminLoginPolicy::class),
            service(Connection::class),
            service(CredentialRepository::class),
        ]);

    $services->set(AdminLoginPolicy::class)
        ->factory([AdminLoginPolicy::class, 'fromParameters'])
        ->args([service('parameter_bag')]);

    $services->set(PasskeyGrantSubscriber::class)
        ->public()
        ->args([
            service('shopware.api.authorization_server'),
            service(PasskeyGrant::class),
            '%shopware.api.access_token_ttl%',
            '%shopware.api.refresh_token_ttl%',
        ])
        ->tag('kernel.event_subscriber');
};
