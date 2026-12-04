<?php declare(strict_types=1);

namespace Actualize\Passkey\Tests\Unit\WebAuthn\Credential;

use Actualize\Passkey\WebAuthn\Credential\PasskeyLimit;
use Actualize\Passkey\WebAuthn\Credential\Realm;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Framework\Api\Context\AdminApiSource;
use Shopware\Core\Framework\Api\Context\SalesChannelApiSource;
use Shopware\Core\Framework\Context;
use Shopware\Core\Test\Stub\SystemConfigService\StaticSystemConfigService;

/**
 * @internal
 */
final class PasskeyLimitTest extends TestCase
{
    private const KEY = PasskeyLimit::CONFIG_KEY;

    public function testFallsBackToTenWhenUnset(): void
    {
        $limit = new PasskeyLimit(new StaticSystemConfigService());

        self::assertSame(10, $limit->for(Realm::Customer, Context::createDefaultContext()));
    }

    #[DataProvider('invalidValues')]
    public function testFallsBackToTenForInvalidValues(mixed $value): void
    {
        $limit = new PasskeyLimit(new StaticSystemConfigService([self::KEY => $value]));

        self::assertSame(10, $limit->for(Realm::Customer, Context::createDefaultContext()));
        self::assertSame(10, $limit->for(Realm::Admin, Context::createDefaultContext()));
    }

    /**
     * @return iterable<string, array{mixed}>
     */
    public static function invalidValues(): iterable
    {
        yield 'zero' => [0];
        yield 'negative' => [-3];
        yield 'text' => ['abc'];
        yield 'null' => [null];
        yield 'float' => [2.5];
        yield 'bool' => [true];
    }

    public function testReturnsTheConfiguredValue(): void
    {
        $limit = new PasskeyLimit(new StaticSystemConfigService([self::KEY => 5]));

        self::assertSame(5, $limit->for(Realm::Customer, Context::createDefaultContext()));
        self::assertSame(5, $limit->for(Realm::Admin, Context::createDefaultContext()));
    }

    public function testAcceptsANumericString(): void
    {
        $limit = new PasskeyLimit(new StaticSystemConfigService([self::KEY => '7']));

        self::assertSame(7, $limit->for(Realm::Customer, Context::createDefaultContext()));
    }

    public function testCustomerUsesTheSalesChannelValue(): void
    {
        $channelA = 'a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1';
        $channelB = 'b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2';
        $limit = new PasskeyLimit(new StaticSystemConfigService([
            self::KEY => 10,
            $channelA => [self::KEY => 3],
        ]));

        self::assertSame(3, $limit->for(Realm::Customer, $this->channelContext($channelA)));
        self::assertSame(10, $limit->for(Realm::Customer, $this->channelContext($channelB)));
    }

    public function testAdminIgnoresSalesChannelValues(): void
    {
        $channelA = 'a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1';
        $limit = new PasskeyLimit(new StaticSystemConfigService([
            self::KEY => 10,
            $channelA => [self::KEY => 3],
        ]));

        self::assertSame(10, $limit->for(Realm::Admin, $this->channelContext($channelA)));
        self::assertSame(10, $limit->for(Realm::Admin, new Context(new AdminApiSource(null))));
    }

    private function channelContext(string $salesChannelId): Context
    {
        return new Context(new SalesChannelApiSource($salesChannelId));
    }
}
