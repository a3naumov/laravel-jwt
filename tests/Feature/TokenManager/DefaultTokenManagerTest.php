<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Feature\TokenManager;

use A3Naumov\JwtAuth\Laravel\Exception\Refresh\RefreshDisabled;
use A3Naumov\JwtAuth\Laravel\Exception\Token\TokenIssuanceFailed;
use A3Naumov\JwtAuth\Laravel\Tests\Support\HttpTestCase;
use A3Naumov\JwtAuth\Laravel\Tests\Support\TestCustomer;
use A3Naumov\JwtAuth\Laravel\TokenManager;
use PHPUnit\Framework\Attributes\Medium;
use PHPUnit\Framework\Attributes\TestWith;

#[Medium]
final class DefaultTokenManagerTest extends HttpTestCase
{
    public function testTokenIssuanceRejectsAnEmptyUserIdentifier(): void
    {
        $this->expectException(TokenIssuanceFailed::class);

        app(TokenManager::class)->issue(new TestCustomer('', 'user@example.test'));
    }

    #[TestWith(['refresh'])]
    #[TestWith(['revoke'])]
    public function testRefreshOperationsAreDisabledByDefault(string $operation): void
    {
        $this->expectException(RefreshDisabled::class);

        app(TokenManager::class)->{$operation}(str_repeat('a', 64));
    }
}
