<?php declare(strict_types=1);

namespace Actualize\Passkey\Tests\Unit\ScheduledTask;

use Actualize\Passkey\ScheduledTask\PruneChallengesTaskHandler;
use PHPUnit\Framework\TestCase;
use Psr\Cache\CacheItemPoolInterface;
use Psr\Log\NullLogger;
use Shopware\Core\Framework\DataAbstractionLayer\EntityRepository;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Cache\Adapter\FilesystemAdapter;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\Finder\Finder;

/**
 * @internal
 */
final class PruneChallengesTaskHandlerTest extends TestCase
{
    private string $directory;

    protected function setUp(): void
    {
        $this->directory = sys_get_temp_dir() . '/act-passkey-prune-' . bin2hex(random_bytes(6));
    }

    protected function tearDown(): void
    {
        (new Filesystem())->remove($this->directory);
    }

    public function testRemovesExpiredChallengesAndKeepsValidOnes(): void
    {
        $pool = new FilesystemAdapter('', 0, $this->directory);
        $pool->save($pool->getItem('valid')->set('b')->expiresAfter(300));
        // An item already expired when saved is never written, so let one expire on disk.
        $pool->save($pool->getItem('stale')->set('c')->expiresAfter(1));
        sleep(2);
        static::assertSame(2, $this->fileCount());

        $this->handler($pool)->run();

        static::assertSame(1, $this->fileCount());
        static::assertTrue($pool->hasItem('valid'));
    }

    public function testIgnoresPoolsThatCannotBePruned(): void
    {
        $pool = new ArrayAdapter();
        $pool->save($pool->getItem('valid')->set('b')->expiresAfter(300));

        $this->handler($pool)->run();

        static::assertTrue($pool->hasItem('valid'));
    }

    private function handler(CacheItemPoolInterface $pool): PruneChallengesTaskHandler
    {
        return new PruneChallengesTaskHandler(
            $this->createStub(EntityRepository::class),
            new NullLogger(),
            $pool
        );
    }

    private function fileCount(): int
    {
        return (new Finder())->files()->in($this->directory)->count();
    }
}
