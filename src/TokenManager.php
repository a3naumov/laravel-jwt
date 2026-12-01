<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel;

use A3Naumov\JwtAuth\Laravel\Internal\AccessTokens;
use Illuminate\Contracts\Auth\Authenticatable;
use InvalidArgumentException;

final readonly class TokenManager
{
    public function __construct(private AccessTokens $accessTokens)
    {
    }

    public function issue(Authenticatable $user): IssuedTokens
    {
        $identifier = $user->getAuthIdentifier();
        if ((!is_int($identifier) && !is_string($identifier)) || (string) $identifier === '') {
            throw new InvalidArgumentException('The JWT subject must be a nonempty string or integer user identifier.');
        }

        return $this->accessTokens->issue((string) $identifier);
    }
}
