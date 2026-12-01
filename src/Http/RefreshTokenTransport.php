<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Http;

use A3Naumov\JwtAuth\Laravel\IssuedTokens;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Http\Request;
use InvalidArgumentException;
use LogicException;
use Psr\Clock\ClockInterface;
use SensitiveParameter;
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
            default => throw new InvalidArgumentException('JWT refresh transport must be json or cookie.'),
        };
    }

    public function read(Request $request): ?string
    {
        if ($this->usesCookie()) {
            $value = $request->cookies->all()[$this->config->get('jwt-auth.refresh.cookie.name')] ?? null;

            return is_string($value) ? $value : null;
        }

        $field = $this->config->get('jwt-auth.refresh.request_field');
        if (!is_string($field) || $field === '') {
            throw new InvalidArgumentException('The JWT refresh request field must be a nonempty name.');
        }

        $data = $request->isJson() ? json_decode($request->getContent(), associative: true) : null;
        $value = is_array($data) ? ($data[$field] ?? null) : null;

        return is_string($value) ? $value : null;
    }

    public function write(Response $response, IssuedTokens $tokens): void
    {
        if ($tokens->refreshToken === null || !$this->usesCookie()) {
            return;
        }

        $expiresAt = $tokens->refreshExpiresAt?->getTimestamp()
            ?? throw new LogicException('A refresh token must have an expiration.');
        $ttl = $this->config->get('jwt-auth.refresh.cookie.ttl');
        if ($ttl !== null) {
            if (!is_int($ttl) || $ttl < 1) {
                throw new InvalidArgumentException('The refresh cookie TTL must be positive, in whole seconds.');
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

    private function cookie(#[SensitiveParameter] string $value, int $expiresAt): Cookie
    {
        $settings = $this->config->get('jwt-auth.refresh.cookie');
        $secure = $settings['secure'];
        $sameSite = $settings['same_site'];
        if (!is_bool($secure) || !in_array($sameSite, ['lax', 'strict', 'none'], true)) {
            throw new InvalidArgumentException('Set a boolean Secure flag and a supported SameSite value for the JWT cookie.');
        }
        if (!$secure && $sameSite === 'none') {
            throw new InvalidArgumentException('A JWT cookie with SameSite=None must be Secure.');
        }

        return new Cookie(
            name: $settings['name'],
            value: $value,
            expire: $expiresAt,
            path: $settings['path'],
            domain: $settings['domain'],
            secure: $secure,
            httpOnly: true,
            sameSite: $sameSite,
        );
    }
}
