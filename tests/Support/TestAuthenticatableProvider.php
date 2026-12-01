<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Support;

use A3Naumov\JwtAuth\Laravel\AuthenticatableProvider;
use Illuminate\Contracts\Hashing\Hasher;
use Illuminate\Database\Connection;

final readonly class TestAuthenticatableProvider implements AuthenticatableProvider
{
    public function __construct(
        private Connection $database,
        private Hasher $hasher,
    ) {
    }

    public function findByIdentifier(string $identifier): ?TestCustomer
    {
        $record = $this->database->table('users')->where('id', $identifier)->first();

        return null === $record ? null : new TestCustomer($record->id, $record->email);
    }

    public function verifyCredentials(#[\SensitiveParameter] array $credentials, bool $rehashPassword = false): ?TestCustomer
    {
        $email = $credentials['email'] ?? null;
        $password = $credentials['password'] ?? null;

        if (!is_string($email) || !is_string($password)) {
            return null;
        }
        $record = $this->database->table('users')->where('email', $email)->first();

        if (null === $record || !$this->hasher->check($password, $record->password)) {
            return null;
        }

        if ($rehashPassword && $this->hasher->needsRehash($record->password)) {
            $this->database->table('users')->where('id', $record->id)->update([
                'password' => $this->hasher->make($password),
            ]);
        }

        return new TestCustomer($record->id, $record->email);
    }
}
