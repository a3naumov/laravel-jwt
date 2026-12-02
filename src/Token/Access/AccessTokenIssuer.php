<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Token\Access;

use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\Exception\Token\TokenIssuanceFailed;
use A3Naumov\JwtAuth\Laravel\Token\AccessToken;
use Psr\Clock\ClockInterface;

final readonly class AccessTokenIssuer
{
    public function __construct(
        private AccessTokenConfiguration $configuration,
        private ClockInterface $clock,
    ) {
    }

    /**
     * @param non-empty-string $subject
     *
     * @throws InvalidConfiguration
     * @throws TokenIssuanceFailed
     */
    public function issue(string $subject): AccessToken
    {
        $jwt = $this->configuration->jwt();
        $issuer = $this->configuration->issuer();
        $audience = $this->configuration->audience();
        $ttl = $this->configuration->ttl();

        try {
            $now = $this->clock->now();
            $issuedAt = $now->setTimestamp($now->getTimestamp());
            $expiresAt = $issuedAt->add(new \DateInterval('PT'.$ttl.'S'));
            $token = $jwt->builder()
                ->withHeader('typ', AccessTokenConfiguration::JWT_TYPE)
                ->issuedBy($issuer)
                ->permittedFor($audience)
                ->relatedTo($subject)
                ->identifiedBy(bin2hex(random_bytes(16)))
                ->issuedAt($issuedAt)
                ->canOnlyBeUsedAfter($issuedAt)
                ->expiresAt($expiresAt)
                ->getToken($jwt->signer(), $jwt->signingKey());

            return new AccessToken($token->toString(), $expiresAt, $ttl);
        } catch (\Throwable $exception) {
            throw new TokenIssuanceFailed('Could not issue a JWT access token.', previous: $exception);
        }
    }
}
