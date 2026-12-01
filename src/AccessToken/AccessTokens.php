<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\AccessToken;

use A3Naumov\JwtAuth\Laravel\Config\AccessConfig;
use A3Naumov\JwtAuth\Laravel\Enum\SigningAlgorithm;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\Exception\Token\TokenIssuanceFailed;
use A3Naumov\JwtAuth\Laravel\Exception\Token\TokenVerificationFailed;
use A3Naumov\JwtAuth\Laravel\Token\AccessToken;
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

final class AccessTokens
{
    private const string TYPE = 'jwt-auth-access+jwt';

    private ?Configuration $jwt = null;

    /** @var non-empty-string */
    private string $issuer;

    /** @var non-empty-string */
    private string $audience;

    private int $ttl;

    private int $leeway;

    public function __construct(
        private readonly AccessConfig $config,
        private readonly ClockInterface $clock,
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
        $jwt = $this->configuration();

        try {
            $now = $this->clock->now();
            $issuedAt = $now->setTimestamp($now->getTimestamp());
            $expiresAt = $issuedAt->add(new \DateInterval('PT'.$this->ttl.'S'));
            $token = $jwt->builder()
                ->withHeader('typ', self::TYPE)
                ->issuedBy($this->issuer)
                ->permittedFor($this->audience)
                ->relatedTo($subject)
                ->identifiedBy(bin2hex(random_bytes(16)))
                ->issuedAt($issuedAt)
                ->canOnlyBeUsedAfter($issuedAt)
                ->expiresAt($expiresAt)
                ->getToken($jwt->signer(), $jwt->signingKey());

            return new AccessToken($token->toString(), $expiresAt, $this->ttl);
        }
        catch (\Throwable $exception) {
            throw new TokenIssuanceFailed('Could not issue a JWT access token.', previous: $exception);
        }
    }

    /**
     * @throws InvalidConfiguration
     * @throws TokenVerificationFailed
     */
    public function subject(#[\SensitiveParameter] string $encoded): ?string
    {
        if ('' === $encoded) {
            return null;
        }

        $jwt = $this->configuration();

        try {
            $token = $jwt->parser()->parse($encoded);

            if (!$token instanceof UnencryptedToken || self::TYPE !== $token->headers()->get('typ')
                || !$jwt->validator()->validate(
                    $token,
                    new SignedWith($jwt->signer(), $jwt->verificationKey()),
                    new StrictValidAt($this->clock, new \DateInterval('PT'.$this->leeway.'S')),
                    new IssuedBy($this->issuer),
                    new PermittedFor($this->audience),
                )) {
                return null;
            }

            $subject = $token->claims()->get('sub');

            return is_string($subject) && '' !== $subject ? $subject : null;
        }
        catch (CannotDecodeContent|InvalidTokenStructure|UnsupportedHeaderFound) {
            return null;
        }
        catch (\Throwable $exception) {
            throw new TokenVerificationFailed('Could not verify the JWT access token.', previous: $exception);
        }
    }

    /**
     * @throws InvalidConfiguration
     */
    private function configuration(): Configuration
    {
        if (null !== $this->jwt) {
            return $this->jwt;
        }

        $issuer = $this->config->issuer();
        $audience = $this->config->audience();
        $ttl = $this->config->ttl();
        $leeway = $this->config->leeway();
        $jwt = match ($this->config->algorithm()) {
            SigningAlgorithm::HS256 => Configuration::forSymmetricSigner(new HmacSha256(), InMemory::plainText($this->config->secret())),
            SigningAlgorithm::RS256 => self::rsaConfiguration($this->config),
        };

        $this->issuer = $issuer;
        $this->audience = $audience;
        $this->ttl = $ttl;
        $this->leeway = $leeway;

        return $this->jwt = $jwt;
    }

    /**
     * @throws InvalidConfiguration
     */
    private static function rsaConfiguration(AccessConfig $config): Configuration
    {
        $privatePath = $config->privateKeyPath();
        $publicPath = $config->publicKeyPath();
        $passphrase = $config->passphrase();

        try {
            $privateKey = InMemory::file($privatePath, $passphrase);
            $publicKey = InMemory::file($publicPath);
            $private = openssl_pkey_get_private($privateKey->contents(), $privateKey->passphrase());
            $public = openssl_pkey_get_public($publicKey->contents());
            $privateDetails = false === $private ? false : openssl_pkey_get_details($private);
            $publicDetails = false === $public ? false : openssl_pkey_get_details($public);
        }
        catch (\Throwable $exception) {
            throw new InvalidConfiguration('Could not load the JWT signing and verification keys.', previous: $exception);
        }

        if (false === $privateDetails || false === $publicDetails || OPENSSL_KEYTYPE_RSA !== $privateDetails['type']
            || $privateDetails['bits'] < 2048 || $privateDetails['key'] !== $publicDetails['key']) {
            throw new InvalidConfiguration('JWT signing and verification require a matching RSA key pair of at least 2048 bits.');
        }

        return Configuration::forAsymmetricSigner(new RsaSha256(), $privateKey, $publicKey);
    }
}
