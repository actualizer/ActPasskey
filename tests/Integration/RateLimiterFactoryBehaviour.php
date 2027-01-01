<?php declare(strict_types=1);

namespace Actualize\Passkey\Tests\Integration;

use Shopware\Core\Framework\RateLimiter\RateLimiterFactory;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Symfony\Component\Clock\NativeClock;
use Symfony\Component\RateLimiter\Storage\InMemoryStorage;

/**
 * Builds a working limiter from a shipped bucket: APP_ENV=test replaces the container's.
 */
trait RateLimiterFactoryBehaviour
{
    /**
     * @param array<string, mixed> $config
     */
    private function rateLimiterFactory(array $config): RateLimiterFactory
    {
        $arguments = [$config, new InMemoryStorage(), static::getContainer()->get(SystemConfigService::class)];

        // Early 6.7 releases take no clock.
        $parameters = (new \ReflectionMethod(RateLimiterFactory::class, '__construct'))->getParameters();
        if ($parameters[3]->getName() === 'clock') {
            $arguments[] = new NativeClock();
        }

        return new RateLimiterFactory(...$arguments);
    }
}
