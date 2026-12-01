<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Http;

use A3Naumov\JwtAuth\Laravel\IssuedTokens;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Http\Request;
use Psr\Clock\ClockInterface;
use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\Response;

final readonly class RefreshTokenTransport
{
    public function __construct(
        private Repository $config,
        private ClockInterface $clock,
    ) {
    }

    public function usesCookie(): bool
    {
        return match ($this->config->get('jwt-auth.refresh.transport')) {
            'json' => false,
            'cookie' => true,
            default => throw new \InvalidArgumentException('JWT refresh transport must be json or cookie.'),
        };
    }

    public function read(Request $request): ?string
    {
        if ($this->usesCookie()) {
            $value = $request->cookies->all()[$this->cookieName()] ?? null;

            return is_string($value) ? $value : null;
        }

        $field = $this->config->get('jwt-auth.refresh.request_field');
        if (!is_string($field) || '' === $field) {
            throw new \InvalidArgumentException('The JWT refresh request field must be a nonempty name.');
        }

        $data = $request->isJson() ? json_decode($request->getContent(), associative: true) : null;
        $value = is_array($data) ? ($data[$field] ?? null) : null;

        return is_string($value) ? $value : null;
    }

    public function write(Response $response, IssuedTokens $tokens): void
    {
        if (null === $tokens->refreshToken || !$this->usesCookie()) {
            return;
        }

        $expiresAt = $tokens->refreshExpiresAt?->getTimestamp()
            ?? throw new \LogicException('A refresh token must have an expiration.');
        $ttl = $this->config->get('jwt-auth.refresh.cookie.ttl');
        if (null !== $ttl) {
            if (!is_int($ttl) || $ttl < 1) {
                throw new \InvalidArgumentException('The refresh cookie TTL must be positive, in whole seconds.');
            }

            $expiresAt = min($expiresAt, $this->clock->now()->getTimestamp() + $ttl);
        }

        $response->headers->setCookie($this->cookie($tokens->refreshToken, $expiresAt));
    }

    public function clear(Response $response): void
    {
        if ($this->usesCookie()) {
            $response->headers->setCookie($this->cookie('', 1));
        }
    }

    private function cookie(#[\SensitiveParameter] string $value, int $expiresAt): Cookie
    {
        $secure = $this->config->get('jwt-auth.refresh.cookie.secure');
        $sameSite = $this->config->get('jwt-auth.refresh.cookie.same_site');
        $path = $this->config->get('jwt-auth.refresh.cookie.path');
        $domain = $this->config->get('jwt-auth.refresh.cookie.domain');
        if (!is_bool($secure) || !in_array($sameSite, ['lax', 'strict', 'none'], true)) {
            throw new \InvalidArgumentException('Set a boolean Secure flag and a supported SameSite value for the JWT cookie.');
        }
        if (!$secure && 'none' === $sameSite) {
            throw new \InvalidArgumentException('A JWT cookie with SameSite=None must be Secure.');
        }
        if ((null !== $path && !is_string($path)) || (null !== $domain && !is_string($domain))) {
            throw new \InvalidArgumentException('The JWT cookie path and domain must be strings or null.');
        }

        return new Cookie(
            name: $this->cookieName(),
            value: $value,
            expire: $expiresAt,
            path: $path,
            domain: $domain,
            secure: $secure,
            httpOnly: true,
            sameSite: $sameSite,
        );
    }

    private function cookieName(): string
    {
        $name = $this->config->get('jwt-auth.refresh.cookie.name');
        if (!is_string($name) || '' === $name) {
            throw new \InvalidArgumentException('The JWT cookie name must be a nonempty string.');
        }

        return $name;
    }
}
