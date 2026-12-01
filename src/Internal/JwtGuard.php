<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Internal;

use Illuminate\Auth\GuardHelpers;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Guard;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Http\Request;
use SensitiveParameter;

/** @internal */
final class JwtGuard implements Guard
{
    use GuardHelpers;

    public function __construct(
        private Request $request,
        UserProvider $provider,
        private readonly AccessTokens $accessTokens,
    ) {
        $this->setProvider($provider);
    }

    public function setRequest(Request $request): void
    {
        $this->request = $request;
        $this->forgetUser();
    }

    public function user(): ?Authenticatable
    {
        if ($this->user !== null) {
            return $this->user;
        }

        $header = $this->request->headers->get('Authorization', '');
        if (!preg_match('/\ABearer +([A-Za-z0-9_.-]+)\z/i', $header, $matches)) {
            return null;
        }

        $subject = $this->accessTokens->subject($matches[1]);

        return $subject === null ? null : $this->user = $this->provider->retrieveById($subject);
    }

    public function validate(#[SensitiveParameter] array $credentials = []): bool
    {
        return $this->verifiedUser($credentials) !== null;
    }

    public function verifiedUser(#[SensitiveParameter] array $credentials, bool $rehashPassword = false): ?Authenticatable
    {
        if (!is_string($credentials['password'] ?? null)) {
            return null;
        }

        $user = $this->provider->retrieveByCredentials($credentials);
        if ($user === null || !$this->provider->validateCredentials($user, $credentials)) {
            return null;
        }
        if ($rehashPassword) {
            $this->provider->rehashPasswordIfRequired($user, $credentials);
        }

        return $user;
    }
}
