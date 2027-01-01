<?php declare(strict_types=1);

namespace Actualize\Passkey\Tests\Integration\ScheduledTask;

use Actualize\Passkey\ScheduledTask\PruneChallengesTask;
use Actualize\Passkey\ScheduledTask\PruneChallengesTaskHandler;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Framework\Context;
use Shopware\Core\Framework\MessageQueue\ScheduledTask\Registry\TaskRegistry;
use Shopware\Core\Framework\Test\TestCaseBase\IntegrationTestBehaviour;
use Symfony\Component\Cache\PruneableInterface;
use Symfony\Component\Messenger\Envelope;
use Symfony\Component\Messenger\Handler\HandlersLocatorInterface;

/**
 * @internal
 */
final class PruneChallengesTaskRegisteredTest extends TestCase
{
    use IntegrationTestBehaviour;

    public function testTaskIsScheduledAndHandledOnce(): void
    {
        $registry = static::getContainer()->get(TaskRegistry::class);
        static::assertInstanceOf(TaskRegistry::class, $registry);
        $registry->registerTasks();

        $locator = static::getContainer()->get('messenger.bus.default.messenger.handlers_locator');
        static::assertInstanceOf(HandlersLocatorInterface::class, $locator);
        $handlers = [...$locator->getHandlers(new Envelope(new PruneChallengesTask()))];

        static::assertCount(1, $handlers);
        static::assertStringContainsString(PruneChallengesTaskHandler::class, $handlers[0]->getName());
        static::assertContains(PruneChallengesTask::getTaskName(), array_map(
            static fn ($task): string => $task->getName(),
            array_values($registry->getAllTasks(Context::createDefaultContext())->getElements())
        ));
    }

    public function testTheShippedPoolCanBePruned(): void
    {
        static::assertInstanceOf(
            PruneableInterface::class,
            static::getContainer()->get('act_passkey.challenge_pool')
        );
    }
}
