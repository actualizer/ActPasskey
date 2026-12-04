<?php declare(strict_types=1);

namespace Actualize\Passkey\WebAuthn\Credential;

use Shopware\Core\Framework\HttpException;
use Symfony\Component\HttpFoundation\Response;

final class PasskeyLimitReachedException extends HttpException
{
    public const ERROR_CODE = 'ACT_PASSKEY__LIMIT_REACHED';

    public function __construct(public readonly int $max)
    {
        parent::__construct(
            Response::HTTP_BAD_REQUEST,
            self::ERROR_CODE,
            'An account can hold at most {{ max }} passkeys.',
            ['max' => $max]
        );
    }
}
