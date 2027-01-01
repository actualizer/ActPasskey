<?php declare(strict_types=1);

namespace Actualize\Passkey\ScheduledTask;

use Shopware\Core\Framework\MessageQueue\ScheduledTask\ScheduledTask;

final class PruneChallengesTask extends ScheduledTask
{
    public static function getTaskName(): string
    {
        return 'act_passkey.prune_challenges';
    }

    public static function getDefaultInterval(): int
    {
        return self::DAILY;
    }

    public static function shouldRescheduleOnFailure(): bool
    {
        return true;
    }
}
