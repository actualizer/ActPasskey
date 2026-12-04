<?php declare(strict_types=1);

namespace Actualize\Passkey\WebAuthn\Credential;

use Shopware\Core\Framework\Api\Context\SalesChannelApiSource;
use Shopware\Core\Framework\Context;
use Shopware\Core\System\SystemConfig\SystemConfigService;

/**
 * Resolves the maximum number of passkeys one account may hold.
 */
final class PasskeyLimit
{
    public const CONFIG_KEY = 'ActPasskey.config.maxPasskeysPerAccount';

    public const DEFAULT = 10;

    public function __construct(private readonly SystemConfigService $systemConfig)
    {
    }

    /**
     * Customers use the value of their sales channel, admins the global one. The
     * config.xml default is not written on plugin:update, so anything that is not
     * an integer >= 1 falls back to DEFAULT.
     */
    public function for(Realm $realm, Context $context): int
    {
        $source = $context->getSource();
        $salesChannelId = $realm === Realm::Customer && $source instanceof SalesChannelApiSource
            ? $source->getSalesChannelId()
            : null;

        $value = $this->systemConfig->get(self::CONFIG_KEY, $salesChannelId);

        if (\is_string($value) && preg_match('/^[0-9]+$/', $value) === 1) {
            $value = (int) $value;
        }

        return \is_int($value) && $value >= 1 ? $value : self::DEFAULT;
    }
}
