<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Token\Access;

use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\Exception\Token\TokenVerificationFailed;
use Lcobucci\JWT\Encoding\CannotDecodeContent;
use Lcobucci\JWT\Token\InvalidTokenStructure;
use Lcobucci\JWT\Token\UnsupportedHeaderFound;
use Lcobucci\JWT\UnencryptedToken;
use Lcobucci\JWT\Validation\Constraint\IssuedBy;
use Lcobucci\JWT\Validation\Constraint\PermittedFor;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use Lcobucci\JWT\Validation\Constraint\StrictValidAt;
use Psr\Clock\ClockInterface;

final readonly class AccessTokenVerifier
{
    public function __construct(
        private AccessTokenConfiguration $configuration,
        private ClockInterface $clock,
    ) {
    }

    /**
     * @return non-empty-string|null
     *
     * @throws InvalidConfiguration
     * @throws TokenVerificationFailed
     */
    public function verifiedSubject(#[\SensitiveParameter] string $token): ?string
    {
        if ('' === $token) {
            return null;
        }

        $jwt = $this->configuration->jwt();
        $issuer = $this->configuration->issuer();
        $audience = $this->configuration->audience();
        $leeway = $this->configuration->leeway();

        try {
            $parsed = $jwt->parser()->parse($token);

            if (!$parsed instanceof UnencryptedToken || AccessTokenConfiguration::JWT_TYPE !== $parsed->headers()->get('typ')
                || !$jwt->validator()->validate(
                    $parsed,
                    new SignedWith($jwt->signer(), $jwt->verificationKey()),
                    new StrictValidAt($this->clock, new \DateInterval('PT'.$leeway.'S')),
                    new IssuedBy($issuer),
                    new PermittedFor($audience),
                )) {
                return null;
            }

            $subject = $parsed->claims()->get('sub');

            return is_string($subject) && '' !== $subject ? $subject : null;
        } catch (CannotDecodeContent|InvalidTokenStructure|UnsupportedHeaderFound) {
            return null;
        } catch (\Throwable $exception) {
            throw new TokenVerificationFailed('Could not verify the JWT access token.', previous: $exception);
        }
    }
}
