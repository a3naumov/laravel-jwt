<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Token\Access;

use A3Naumov\JwtAuth\Laravel\Config\AccessConfig;
use A3Naumov\JwtAuth\Laravel\Enum\SigningAlgorithm;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Hmac\Sha256 as HmacSha256;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256 as RsaSha256;

final class AccessTokenConfiguration
{
    public const string JWT_TYPE = 'jwt-auth-access+jwt';

    private ?Configuration $jwt = null;

    /** @var non-empty-string */
    private string $issuer;

    /** @var non-empty-string */
    private string $audience;

    private int $ttl;

    private int $leeway;

    public function __construct(private readonly AccessConfig $config)
    {
    }

    /**
     * @return non-empty-string
     *
     * @throws InvalidConfiguration
     */
    public function issuer(): string
    {
        $this->jwt();

        return $this->issuer;
    }

    /**
     * @return non-empty-string
     *
     * @throws InvalidConfiguration
     */
    public function audience(): string
    {
        $this->jwt();

        return $this->audience;
    }

    /**
     * @throws InvalidConfiguration
     */
    public function ttl(): int
    {
        $this->jwt();

        return $this->ttl;
    }

    /**
     * @throws InvalidConfiguration
     */
    public function leeway(): int
    {
        $this->jwt();

        return $this->leeway;
    }

    /**
     * @throws InvalidConfiguration
     */
    public function jwt(): Configuration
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
        } catch (\Throwable $exception) {
            throw new InvalidConfiguration('Could not load the JWT signing and verification keys.', previous: $exception);
        }

        if (false === $privateDetails || false === $publicDetails || OPENSSL_KEYTYPE_RSA !== $privateDetails['type']
            || $privateDetails['bits'] < 2048 || $privateDetails['key'] !== $publicDetails['key']) {
            throw new InvalidConfiguration('JWT signing and verification require a matching RSA key pair of at least 2048 bits.');
        }

        return Configuration::forAsymmetricSigner(new RsaSha256(), $privateKey, $publicKey);
    }
}
