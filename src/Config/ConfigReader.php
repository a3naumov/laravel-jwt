<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Config;

use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use Illuminate\Contracts\Config\Repository;

final readonly class ConfigReader
{
    public function __construct(private Repository $config)
    {
    }

    public function value(string $key): mixed
    {
        return $this->config->get($key);
    }

    public function flag(string $key): bool
    {
        return (bool) $this->value($key);
    }

    /**
     * @throws InvalidConfiguration
     */
    public function string(string $key): string
    {
        $value = $this->value($key);

        if (!is_string($value)) {
            throw new InvalidConfiguration("The configuration value \"$key\" must be a string.");
        }

        return $value;
    }

    /**
     * @return non-empty-string
     *
     * @throws InvalidConfiguration
     */
    public function nonEmptyString(string $key, ?string $fallbackKey = null): string
    {
        $value = $this->value($key) ?? (null === $fallbackKey ? null : $this->value($fallbackKey));

        if (!is_string($value) || '' === $value) {
            throw new InvalidConfiguration("The configuration value \"$key\" must be a nonempty string.");
        }

        return $value;
    }

    /**
     * @throws InvalidConfiguration
     */
    public function nullableString(string $key): ?string
    {
        $value = $this->value($key);

        if (null !== $value && !is_string($value)) {
            throw new InvalidConfiguration("The configuration value \"$key\" must be a string or null.");
        }

        return $value;
    }

    /**
     * @throws InvalidConfiguration
     */
    public function integer(string $key, int $min): int
    {
        $value = $this->value($key);

        if (!is_int($value) || $value < $min) {
            throw new InvalidConfiguration("The configuration value \"$key\" must be an integer of at least $min.");
        }

        return $value;
    }

    /**
     * @template T of \BackedEnum
     *
     * @param class-string<T> $enum
     *
     * @return T
     *
     * @throws InvalidConfiguration
     */
    public function enum(string $key, string $enum): \BackedEnum
    {
        $value = $this->value($key);

        if ($value instanceof $enum) {
            return $value;
        }

        $cases = $enum::cases();

        foreach ($cases as $case) {
            if ($case->value === $value) {
                return $case;
            }
        }

        $options = implode(', ', array_column($cases, 'value'));

        throw new InvalidConfiguration("The configuration value \"$key\" must be one of: $options.");
    }
}
