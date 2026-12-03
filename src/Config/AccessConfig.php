<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Config;

use A3Naumov\JwtAuth\Laravel\Enum\SigningAlgorithm;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;

final readonly class AccessConfig
{
    public function __construct(private ConfigReader $reader)
    {
    }

    /**
     * @throws InvalidConfiguration
     */
    public function algorithm(): SigningAlgorithm
    {
        return $this->reader->enum('jwt-auth.access.algorithm', SigningAlgorithm::class);
    }

    /**
     * @return non-empty-string
     *
     * @throws InvalidConfiguration
     */
    public function issuer(): string
    {
        return $this->reader->nonEmptyString('jwt-auth.access.issuer', fallbackKey: 'app.url');
    }

    /**
     * @return non-empty-string
     *
     * @throws InvalidConfiguration
     */
    public function audience(): string
    {
        return $this->reader->nonEmptyString('jwt-auth.access.audience', fallbackKey: 'app.url');
    }

    /**
     * @throws InvalidConfiguration
     */
    public function ttl(): int
    {
        return $this->reader->integer('jwt-auth.access.ttl', min: 1);
    }

    /**
     * @throws InvalidConfiguration
     */
    public function leeway(): int
    {
        return $this->reader->integer('jwt-auth.access.leeway', min: 0);
    }

    /**
     * @return non-empty-string
     *
     * @throws InvalidConfiguration
     */
    public function secret(): string
    {
        $secret = $this->reader->value('jwt-auth.access.secret');
        $decoded = is_string($secret) ? base64_decode($secret, strict: true) : false;

        if (false === $decoded || strlen($decoded) < 32) {
            throw new InvalidConfiguration('JWT_AUTH_SECRET must be a base64-encoded secret of at least 32 bytes.');
        }

        return $decoded;
    }

    /**
     * @return non-empty-string
     *
     * @throws InvalidConfiguration
     */
    public function privateKeyPath(bool $mustExist = true): string
    {
        return $this->keyPath('jwt-auth.access.private_key', $mustExist);
    }

    /**
     * @return non-empty-string
     *
     * @throws InvalidConfiguration
     */
    public function publicKeyPath(bool $mustExist = true): string
    {
        return $this->keyPath('jwt-auth.access.public_key', $mustExist);
    }

    /**
     * @throws InvalidConfiguration
     */
    public function passphrase(): string
    {
        return $this->reader->nullableString('jwt-auth.access.passphrase') ?? '';
    }

    /**
     * @return non-empty-string
     *
     * @throws InvalidConfiguration
     */
    private function keyPath(string $key, bool $mustExist): string
    {
        $path = $this->reader->nonEmptyString($key);

        if ($mustExist && (!is_file($path) || !is_readable($path))) {
            throw new InvalidConfiguration("The configuration value \"$key\" must point to a readable PEM file.");
        }

        return $path;
    }
}
