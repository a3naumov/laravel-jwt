<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Internal;

use Illuminate\Auth\GuardHelpers;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Factory;
use Illuminate\Contracts\Auth\Guard;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Http\Request;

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

    public static function configured(Factory $auth, Repository $config): self
    {
        $name = $config->get('jwt-auth.guard');
        $guard = is_string($name) ? $auth->guard($name) : null;
        if (!$guard instanceof self) {
            throw new \InvalidArgumentException('Set jwt-auth.guard to the name of a guard using the jwt driver.');
        }

        return $guard;
    }

    public function setRequest(Request $request): void
    {
        $this->request = $request;
        $this->forgetUser();
    }

    public function user(): ?Authenticatable
    {
        if (null !== $this->user) {
            return $this->user;
        }

        $header = $this->request->headers->get('Authorization');
        if (null === $header || !preg_match('/\ABearer +([A-Za-z0-9_.-]+)\z/i', $header, $matches)) {
            return null;
        }

        $subject = $this->accessTokens->subject($matches[1]);

        return null === $subject ? null : $this->user = $this->provider->retrieveById($subject);
    }

    /**
     * @param array<array-key, mixed> $credentials
     */
    public function validate(#[\SensitiveParameter] array $credentials = []): bool
    {
        return null !== $this->verifiedUser($credentials);
    }

    /**
     * @param array<array-key, mixed> $credentials
     */
    public function verifiedUser(#[\SensitiveParameter] array $credentials, bool $rehashPassword = false): ?Authenticatable
    {
        if (!is_string($credentials['password'] ?? null)) {
            return null;
        }

        $user = $this->provider->retrieveByCredentials($credentials);
        if (null === $user || !$this->provider->validateCredentials($user, $credentials)) {
            return null;
        }
        if ($rehashPassword) {
            $this->provider->rehashPasswordIfRequired($user, $credentials);
        }

        return $user;
    }
}
