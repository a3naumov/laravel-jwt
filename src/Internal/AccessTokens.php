<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Internal;

use A3Naumov\JwtAuth\Laravel\IssuedTokens;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Encoding\CannotDecodeContent;
use Lcobucci\JWT\Signer\Hmac\Sha256 as HmacSha256;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256 as RsaSha256;
use Lcobucci\JWT\Token\InvalidTokenStructure;
use Lcobucci\JWT\Token\UnsupportedHeaderFound;
use Lcobucci\JWT\UnencryptedToken;
use Lcobucci\JWT\Validation\Constraint\IssuedBy;
use Lcobucci\JWT\Validation\Constraint\PermittedFor;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use Lcobucci\JWT\Validation\Constraint\StrictValidAt;
use Psr\Clock\ClockInterface;

/** @internal */
final readonly class AccessTokens
{
    private const string TYPE = 'jwt-auth-access+jwt';

    /**
     * @param non-empty-string $issuer
     * @param non-empty-string $audience
     */
    private function __construct(
        private Configuration $jwt,
        private ClockInterface $clock,
        private string $issuer,
        private string $audience,
        private int $ttl,
        private int $leeway,
    ) {
    }

    /**
     * @param array<array-key, mixed> $settings
     */
    public static function fromConfig(#[\SensitiveParameter] array $settings, ClockInterface $clock): self
    {
        $issuer = $settings['issuer'] ?? null;
        $audience = $settings['audience'] ?? null;
        $ttl = $settings['ttl'] ?? null;
        $leeway = $settings['leeway'] ?? null;
        if (!is_string($issuer) || '' === $issuer || !is_string($audience) || '' === $audience) {
            throw new \InvalidArgumentException('JWT issuer and audience must be nonempty strings.');
        }
        if (!is_int($ttl) || $ttl < 1 || !is_int($leeway) || $leeway < 0) {
            throw new \InvalidArgumentException('JWT access TTL must be positive and leeway nonnegative, in whole seconds.');
        }

        $jwt = match ($settings['algorithm'] ?? null) {
            'HS256' => self::hmacConfiguration($settings['secret'] ?? null),
            'RS256' => self::rsaConfiguration($settings),
            default => throw new \InvalidArgumentException('JWT access algorithm must be HS256 or RS256.'),
        };

        return new self($jwt, $clock, $issuer, $audience, $ttl, $leeway);
    }

    /**
     * @param non-empty-string $subject
     */
    public function issue(string $subject): IssuedTokens
    {
        $now = $this->clock->now();
        $issuedAt = $now->setTimestamp($now->getTimestamp());
        $expiresAt = $issuedAt->add(new \DateInterval('PT'.$this->ttl.'S'));
        $token = $this->jwt->builder()
            ->withHeader('typ', self::TYPE)
            ->issuedBy($this->issuer)
            ->permittedFor($this->audience)
            ->relatedTo($subject)
            ->identifiedBy(bin2hex(random_bytes(16)))
            ->issuedAt($issuedAt)
            ->canOnlyBeUsedAfter($issuedAt)
            ->expiresAt($expiresAt)
            ->getToken($this->jwt->signer(), $this->jwt->signingKey());

        return new IssuedTokens($token->toString(), $expiresAt, $this->ttl);
    }

    public function subject(#[\SensitiveParameter] string $encoded): ?string
    {
        if ('' === $encoded) {
            return null;
        }

        try {
            $token = $this->jwt->parser()->parse($encoded);
        } catch (CannotDecodeContent|InvalidTokenStructure|UnsupportedHeaderFound) {
            return null;
        }

        if (!$token instanceof UnencryptedToken || self::TYPE !== $token->headers()->get('typ')
            || !$this->jwt->validator()->validate(
                $token,
                new SignedWith($this->jwt->signer(), $this->jwt->verificationKey()),
                new StrictValidAt($this->clock, new \DateInterval('PT'.$this->leeway.'S')),
                new IssuedBy($this->issuer),
                new PermittedFor($this->audience),
            )) {
            return null;
        }

        $subject = $token->claims()->get('sub');

        return is_string($subject) && '' !== $subject ? $subject : null;
    }

    private static function hmacConfiguration(#[\SensitiveParameter] mixed $secret): Configuration
    {
        $decoded = is_string($secret) ? base64_decode($secret, strict: true) : false;
        if (false === $decoded || strlen($decoded) < 32) {
            throw new \InvalidArgumentException('JWT_AUTH_SECRET must be a base64-encoded secret of at least 32 bytes.');
        }

        return Configuration::forSymmetricSigner(new HmacSha256(), InMemory::plainText($decoded));
    }

    /**
     * @param array<array-key, mixed> $settings
     */
    private static function rsaConfiguration(#[\SensitiveParameter] array $settings): Configuration
    {
        $privatePath = $settings['private_key'] ?? null;
        $publicPath = $settings['public_key'] ?? null;
        $passphrase = $settings['passphrase'] ?? '';
        if (!is_string($privatePath) || !is_file($privatePath) || !is_readable($privatePath)
            || !is_string($publicPath) || !is_file($publicPath) || !is_readable($publicPath)
            || !is_string($passphrase)) {
            throw new \InvalidArgumentException('RS256 requires readable JWT private and public PEM key files.');
        }

        $privateKey = InMemory::file($privatePath, $passphrase);
        $publicKey = InMemory::file($publicPath);
        $private = openssl_pkey_get_private($privateKey->contents(), $privateKey->passphrase());
        $public = openssl_pkey_get_public($publicKey->contents());
        $privateDetails = false === $private ? false : openssl_pkey_get_details($private);
        $publicDetails = false === $public ? false : openssl_pkey_get_details($public);
        if (false === $privateDetails || false === $publicDetails || OPENSSL_KEYTYPE_RSA !== $privateDetails['type']
            || $privateDetails['bits'] < 2048 || $privateDetails['key'] !== $publicDetails['key']) {
            throw new \InvalidArgumentException('JWT signing and verification require a matching RSA key pair of at least 2048 bits.');
        }

        return Configuration::forAsymmetricSigner(new RsaSha256(), $privateKey, $publicKey);
    }
}
