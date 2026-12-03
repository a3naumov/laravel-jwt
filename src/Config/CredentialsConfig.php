<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Config;

use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;

final readonly class CredentialsConfig
{
    private const string FIELD_PATTERN = '/\A[A-Za-z_][A-Za-z0-9_-]*\z/';

    public function __construct(private ConfigReader $reader)
    {
    }

    /**
     * @throws InvalidConfiguration
     */
    public function identifierField(): string
    {
        return $this->fieldName('jwt-auth.credentials.identifier_field');
    }

    /**
     * @throws InvalidConfiguration
     */
    public function passwordField(): string
    {
        $passwordField = $this->fieldName('jwt-auth.credentials.password_field');

        if ($passwordField === $this->identifierField()) {
            throw new InvalidConfiguration('JWT credential field names must be distinct top-level fields.');
        }

        return $passwordField;
    }

    /**
     * @throws InvalidConfiguration
     */
    public function identifierKey(): string
    {
        $identifierKey = $this->reader->nonEmptyString('jwt-auth.credentials.identifier_key');

        if ($this->passwordField() === $identifierKey) {
            throw new InvalidConfiguration('The JWT credential identifier key must differ from the password key.');
        }

        return $identifierKey;
    }

    /**
     * @throws InvalidConfiguration
     */
    private function fieldName(string $key): string
    {
        $field = $this->reader->string($key);

        if (!preg_match(self::FIELD_PATTERN, $field)) {
            throw new InvalidConfiguration("The configuration value \"$key\" must name a top-level JSON field.");
        }

        return $field;
    }
}
