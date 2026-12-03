<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Guard;

use A3Naumov\JwtAuth\Laravel\Authenticatable;
use A3Naumov\JwtAuth\Laravel\AuthenticatableProvider;
use A3Naumov\JwtAuth\Laravel\Config\GuardConfig;
use A3Naumov\JwtAuth\Laravel\Credentials\LoginCredentials;
use A3Naumov\JwtAuth\Laravel\Credentials\LoginCredentialsFactory;
use A3Naumov\JwtAuth\Laravel\Exception\Auth\UserProviderFailed;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\Exception\Token\TokenVerificationFailed;
use A3Naumov\JwtAuth\Laravel\Token\Access\AccessTokenVerifier;
use Illuminate\Contracts\Auth\Authenticatable as LaravelAuthenticatable;
use Illuminate\Contracts\Auth\Factory;
use Illuminate\Contracts\Auth\Guard;
use Illuminate\Http\Request;

final class JwtGuard implements Guard
{
    private ?LaravelAuthenticatable $user = null;

    public function __construct(
        private Request $request,
        private readonly AuthenticatableProvider $provider,
        private readonly AccessTokenVerifier $accessTokenVerifier,
        private readonly LoginCredentialsFactory $credentialsFactory,
    ) {
    }

    /**
     * @throws InvalidConfiguration
     */
    public static function configured(Factory $auth, GuardConfig $config): self
    {
        $name = $config->name();

        try {
            $guard = $auth->guard($name);
        } catch (\Throwable $exception) {
            if ($exception instanceof InvalidConfiguration) {
                throw $exception;
            }

            throw new InvalidConfiguration('Could not resolve the configured JWT guard.', previous: $exception);
        }

        if (!$guard instanceof self) {
            throw new InvalidConfiguration('Set jwt-auth.guard to the name of a guard using the jwt driver.');
        }

        return $guard;
    }

    public function setRequest(Request $request): void
    {
        $this->request = $request;
        $this->forgetUser();
    }

    public function getProvider(): AuthenticatableProvider
    {
        return $this->provider;
    }

    public function hasUser(): bool
    {
        return null !== $this->user;
    }

    public function setUser(LaravelAuthenticatable $user): self
    {
        $this->user = $user;

        return $this;
    }

    public function forgetUser(): self
    {
        $this->user = null;

        return $this;
    }

    /**
     * @throws InvalidConfiguration
     * @throws TokenVerificationFailed
     * @throws UserProviderFailed
     */
    public function check(): bool
    {
        return null !== $this->user();
    }

    /**
     * @throws InvalidConfiguration
     * @throws TokenVerificationFailed
     * @throws UserProviderFailed
     */
    public function guest(): bool
    {
        return !$this->check();
    }

    /**
     * @throws InvalidConfiguration
     * @throws TokenVerificationFailed
     * @throws UserProviderFailed
     */
    public function id(): string|int|null
    {
        $identifier = $this->user()?->getAuthIdentifier();

        return is_string($identifier) || is_int($identifier) ? $identifier : null;
    }

    /**
     * @throws InvalidConfiguration
     * @throws TokenVerificationFailed
     * @throws UserProviderFailed
     */
    public function jwtUser(): ?Authenticatable
    {
        $user = $this->user();

        return $user instanceof LaravelJwtUserAdapter ? $user->jwtUser() : null;
    }

    /**
     * @throws InvalidConfiguration
     * @throws TokenVerificationFailed
     * @throws UserProviderFailed
     */
    public function user(): ?LaravelAuthenticatable
    {
        if (null !== $this->user) {
            return $this->user;
        }

        $header = $this->request->headers->get('Authorization');

        if (null === $header || !preg_match('/\ABearer +([A-Za-z0-9_.-]+)\z/i', $header, $matches)) {
            return null;
        }

        $subject = $this->accessTokenVerifier->verifiedSubject($matches[1]);

        if (null === $subject) {
            return null;
        }

        try {
            $user = $this->provider->findByIdentifier($subject);

            if (null === $user) {
                return null;
            }

            $identifier = $user->jwtIdentifier();

            if ($subject !== (string) $identifier) {
                throw new UserProviderFailed('The JWT user provider returned a user with a different identifier.');
            }

            return $this->user = new LaravelJwtUserAdapter($user, $identifier);
        } catch (UserProviderFailed $exception) {
            throw $exception;
        } catch (\Throwable $exception) {
            throw new UserProviderFailed('Could not retrieve the JWT user.', previous: $exception);
        }
    }

    /**
     * @param array<array-key, mixed> $credentials
     *
     * @throws InvalidConfiguration
     * @throws UserProviderFailed
     */
    public function validate(#[\SensitiveParameter] array $credentials = []): bool
    {
        $login = $this->credentialsFactory->fromArray($credentials);

        return null !== $login && null !== $this->verifiedUser($login);
    }

    /**
     * @throws UserProviderFailed
     */
    public function verifiedUser(#[\SensitiveParameter] LoginCredentials $credentials, bool $rehashPassword = false): ?Authenticatable
    {
        try {
            return $this->provider->verifyCredentials($credentials, $rehashPassword);
        } catch (UserProviderFailed $exception) {
            throw $exception;
        } catch (\Throwable $exception) {
            throw new UserProviderFailed('Could not verify the JWT user credentials.', previous: $exception);
        }
    }
}
