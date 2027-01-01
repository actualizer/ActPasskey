<?php declare(strict_types=1);

namespace Actualize\Passkey;

use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Plugin;
use Shopware\Core\Framework\Plugin\Context\UninstallContext;
use Symfony\Component\DependencyInjection\ContainerBuilder;

class ActPasskey extends Plugin
{
    public function executeComposerCommands(): bool
    {
        return true;
    }

    public function uninstall(UninstallContext $uninstallContext): void
    {
        parent::uninstall($uninstallContext);

        if ($uninstallContext->keepUserData()) {
            return;
        }

        $connection = $this->container?->get(Connection::class);
        if (!$connection instanceof Connection) {
            throw new \RuntimeException('The passkey tables could not be removed: no database connection.');
        }

        $connection->executeStatement('DROP TABLE IF EXISTS `act_passkey_credential`');
        $connection->executeStatement('DROP TABLE IF EXISTS `act_passkey_user_handle`');
    }

    public function build(ContainerBuilder $container): void
    {
        parent::build($container);

        // Plugin::build() does not read Resources/config/packages — only Framework,
        // Administration and Storefront call this. Needed for our rate_limiter keys.
        $this->buildDefaultConfig($container);
    }
}
