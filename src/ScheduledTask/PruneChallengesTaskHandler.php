<?php declare(strict_types=1);

namespace Actualize\Passkey\ScheduledTask;

use Psr\Cache\CacheItemPoolInterface;
use Psr\Log\LoggerInterface;
use Shopware\Core\Framework\DataAbstractionLayer\EntityRepository;
use Shopware\Core\Framework\MessageQueue\ScheduledTask\ScheduledTaskCollection;
use Shopware\Core\Framework\MessageQueue\ScheduledTask\ScheduledTaskHandler;
use Symfony\Component\Cache\PruneableInterface;
use Symfony\Component\Messenger\Attribute\AsMessageHandler;

/**
 * The filesystem adapter never deletes an expired item on its own, so every
 * challenge that is not redeemed would leave a file behind.
 */
#[AsMessageHandler(handles: PruneChallengesTask::class)]
final class PruneChallengesTaskHandler extends ScheduledTaskHandler
{
    /**
     * @param EntityRepository<ScheduledTaskCollection> $scheduledTaskRepository
     */
    public function __construct(
        EntityRepository $scheduledTaskRepository,
        LoggerInterface $exceptionLogger,
        private readonly CacheItemPoolInterface $challengePool,
    ) {
        parent::__construct($scheduledTaskRepository, $exceptionLogger);
    }

    public function run(): void
    {
        // Other adapters, such as Redis, expire items themselves.
        if ($this->challengePool instanceof PruneableInterface) {
            $this->challengePool->prune();
        }
    }
}
