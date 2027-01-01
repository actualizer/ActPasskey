<?php declare(strict_types=1);

namespace Actualize\Passkey\Tests\Integration;

use PHPUnit\Framework\TestCase;
use Shopware\Core\Framework\Context;
use Shopware\Core\Framework\Test\TestCaseBase\IntegrationTestBehaviour;
use Shopware\Core\System\SystemConfig\Service\ConfigurationService;
use Shopware\Core\System\SystemConfig\SystemConfigService;

/**
 * @internal
 */
final class ConfigXmlTest extends TestCase
{
    use IntegrationTestBehaviour;

    public function testBroadenParentDomainDefaultsToUnset(): void
    {
        $config = static::getContainer()->get(SystemConfigService::class);
        static::assertInstanceOf(SystemConfigService::class, $config);

        // config.xml defaults are NOT written to system_config on install, so an
        // untouched key reads as null and the code must treat that as "no broadening".
        $value = $config->get('ActPasskey.config.broadenParentDomain');

        static::assertTrue($value === null || $value === '');
    }

    public function testConfigXmlDeclaresBroadenParentDomainField(): void
    {
        $configurationService = static::getContainer()->get(ConfigurationService::class);
        static::assertInstanceOf(ConfigurationService::class, $configurationService);

        // Reads src/Resources/config/config.xml through Shopware's own bundle config
        // reader, the same path the admin config screen uses to build its form. Throws
        // BundleConfigNotFoundException while the file does not exist yet.
        $cards = $configurationService->getConfiguration('ActPasskey.config', Context::createDefaultContext());

        $fieldNames = [];
        foreach ($cards as $card) {
            foreach ($card['elements'] ?? [] as $element) {
                $fieldNames[] = $element['name'];
            }
        }

        static::assertContains('ActPasskey.config.broadenParentDomain', $fieldNames);
    }

    /**
     * A public suffix such as co.uk gives an rp id every browser rejects, so every
     * registration would fail. There is no PSL check; the help text has to say it.
     */
    public function testBroadenParentDomainHelpTextWarnsAgainstPublicSuffixes(): void
    {
        $configurationService = static::getContainer()->get(ConfigurationService::class);
        static::assertInstanceOf(ConfigurationService::class, $configurationService);

        $cards = $configurationService->getConfiguration('ActPasskey.config', Context::createDefaultContext());

        $helpText = null;
        foreach ($cards as $card) {
            foreach ($card['elements'] ?? [] as $element) {
                if ($element['name'] === 'ActPasskey.config.broadenParentDomain') {
                    $helpText = $element['config']['helpText'] ?? null;
                }
            }
        }

        static::assertIsArray($helpText);
        static::assertStringContainsString(
            'Only enter a domain you own, never a public suffix such as co.uk or github.io',
            (string) ($helpText['en-GB'] ?? '')
        );
        static::assertStringContainsString(
            'Nur eine eigene Domain eintragen, niemals eine öffentliche Endung wie co.uk oder github.io',
            (string) ($helpText['de-DE'] ?? '')
        );
    }

    public function testConfigXmlDeclaresEnrollmentPromptField(): void
    {
        $element = $this->findElement('ActPasskey.config.enrollmentPrompt');

        static::assertNotNull($element);
        static::assertSame('bool', $element['type']);
    }

    public function testEnrollmentPromptDefaultsToOn(): void
    {
        $element = $this->findElement('ActPasskey.config.enrollmentPrompt');

        static::assertNotNull($element);
        // Early 6.7 releases return the default as a string.
        static::assertTrue(filter_var($element['config']['defaultValue'] ?? null, \FILTER_VALIDATE_BOOL));
    }

    public function testConfigXmlDeclaresMaxPasskeysPerAccountField(): void
    {
        $element = $this->findElement('ActPasskey.config.maxPasskeysPerAccount');

        static::assertNotNull($element);
        static::assertSame('int', $element['type']);
        static::assertSame(1, (int) ($element['config']['min'] ?? 0)); // XML reader yields a string
        foreach (['label', 'helpText'] as $key) {
            static::assertNotEmpty($element['config'][$key]['en-GB'] ?? null, $key . ' en-GB');
            static::assertNotEmpty($element['config'][$key]['de-DE'] ?? null, $key . ' de-DE');
        }
    }

    public function testMaxPasskeysPerAccountDefaultsToTen(): void
    {
        $element = $this->findElement('ActPasskey.config.maxPasskeysPerAccount');

        static::assertNotNull($element);
        static::assertSame('10', (string) ($element['config']['defaultValue'] ?? '')); // string in early 6.7 releases
    }

    /**
     * @return array<string, mixed>|null
     */
    private function findElement(string $name): ?array
    {
        $configurationService = static::getContainer()->get(ConfigurationService::class);
        static::assertInstanceOf(ConfigurationService::class, $configurationService);

        $cards = $configurationService->getConfiguration('ActPasskey.config', Context::createDefaultContext());

        foreach ($cards as $card) {
            foreach ($card['elements'] ?? [] as $element) {
                if ($element['name'] === $name) {
                    return $element;
                }
            }
        }

        return null;
    }
}
