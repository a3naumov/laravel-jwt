<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Feature;

use A3Naumov\JwtAuth\Laravel\AuthenticatableProvider;
use A3Naumov\JwtAuth\Laravel\Exception\Auth\UserProviderFailed;
use A3Naumov\JwtAuth\Laravel\Exception\Refresh\RefreshDisabled;
use A3Naumov\JwtAuth\Laravel\Exception\Token\TokenIssuanceFailed;
use A3Naumov\JwtAuth\Laravel\Tests\Support\HttpTestCase;
use A3Naumov\JwtAuth\Laravel\Tests\Support\TestCustomer;
use A3Naumov\JwtAuth\Laravel\TokenManager;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Exceptions;
use PHPUnit\Framework\Attributes\TestWith;

final class AccessTokenTest extends HttpTestCase
{
    public function testACustomRouteAuthenticatesWithTheConfiguredUserProvider(): void
    {
        $user = $this->user();
        $issued = app(TokenManager::class)->issue($user);

        self::assertSame(900, $issued->accessToken->ttl);
        self::assertNull($issued->refreshToken);
        $this->getJson('/protected', ['Authorization' => 'Bearer '.$issued->accessToken->value])
            ->assertOk()
            ->assertJsonPath('id', $user->jwtIdentifier());
        $this->getJson('/protected')->assertUnauthorized();
    }

    public function testAnExpiredTokenCannotAuthenticate(): void
    {
        $issued = app(TokenManager::class)->issue($this->user());
        $this->clock->current = $issued->accessToken->expiresAt;

        $this->getJson('/protected', ['Authorization' => 'Bearer '.$issued->accessToken->value])
            ->assertUnauthorized();
    }

    public function testADeletedUserCannotAuthenticate(): void
    {
        $user = $this->user();
        $issued = app(TokenManager::class)->issue($user);
        DB::table('users')->where('id', $user->id)->delete();

        $this->getJson('/protected', ['Authorization' => 'Bearer '.$issued->accessToken->value])
            ->assertUnauthorized();
    }

    public function testTheAuthorizationHeaderIsTheOnlyTokenSource(): void
    {
        $issued = app(TokenManager::class)->issue($this->user());

        $this->getJson('/protected?token='.$issued->accessToken->value, ['Authorization' => 'Basic '.$issued->accessToken->value])
            ->assertUnauthorized();
    }

    public function testTheGuardRejectsADifferentIdentityReturnedByTheProvider(): void
    {
        $user = $this->user();
        $issued = app(TokenManager::class)->issue($user);
        $provider = $this->createMock(AuthenticatableProvider::class);
        $provider->expects(self::once())->method('findByIdentifier')->with($user->id)
            ->willReturn(new TestCustomer('different-customer', 'other@example.test'));
        $this->app->instance(AuthenticatableProvider::class, $provider);
        Exceptions::fake();

        $this->getJson('/protected', ['Authorization' => 'Bearer '.$issued->accessToken->value])
            ->assertInternalServerError();
        Exceptions::assertReported(UserProviderFailed::class);
    }

    public function testValidatingCredentialsDoesNotAuthenticateTheCurrentRequest(): void
    {
        $user = $this->user();
        $guard = Auth::guard('jwt');

        self::assertFalse($guard->validate(['email' => $user->email]));
        self::assertTrue($guard->validate(['email' => $user->email, 'password' => 'test-password']));
        self::assertTrue($guard->guest());
        self::assertFalse($guard->hasUser());
    }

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
