<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Feature\TokenManager;

use A3Naumov\JwtAuth\Laravel\Exception\Refresh\RefreshDisabled;
use A3Naumov\JwtAuth\Laravel\Exception\Token\TokenIssuanceFailed;
use A3Naumov\JwtAuth\Laravel\RefreshSession\RefreshSessionManager;
use A3Naumov\JwtAuth\Laravel\Tests\Support\HttpTestCase;
use A3Naumov\JwtAuth\Laravel\Tests\Support\TestCustomer;
use A3Naumov\JwtAuth\Laravel\Token\AccessToken;
use A3Naumov\JwtAuth\Laravel\Token\IssuedTokens;
use A3Naumov\JwtAuth\Laravel\Token\RefreshToken;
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

    public function testTokenIssuanceUsesTheConfiguredRefreshSessionManager(): void
    {
        config()->set('jwt-auth.refresh.enabled', true);
        $customer = new TestCustomer('customer-id', 'user@example.test');
        $now = $this->clock->now();
        $tokens = new IssuedTokens(
            new AccessToken('access-token', $now->modify('+15 minutes'), 900),
            new RefreshToken('refresh-token', $now->modify('+1 day'), 86_400),
        );
        $manager = $this->createMock(RefreshSessionManager::class);
        $manager->expects(self::once())->method('start')->with($customer->jwtIdentifier())->willReturn($tokens);
        $this->app->instance(RefreshSessionManager::class, $manager);

        self::assertSame($tokens, app(TokenManager::class)->issue($customer));
    }

    #[TestWith(['refresh'])]
    #[TestWith(['revoke'])]
    public function testRefreshOperationsAreDisabledByDefault(string $operation): void
    {
        $this->expectException(RefreshDisabled::class);

        app(TokenManager::class)->{$operation}(str_repeat('a', 64));
    }
}
