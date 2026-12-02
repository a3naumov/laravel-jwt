<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Feature\RefreshSession;

use A3Naumov\JwtAuth\Laravel\AuthenticatableProvider;
use A3Naumov\JwtAuth\Laravel\Exception\Auth\UserProviderFailed;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\Exception\Refresh\RefreshSessionOperationFailed;
use A3Naumov\JwtAuth\Laravel\Tests\Support\RefreshTestCase;
use A3Naumov\JwtAuth\Laravel\Token\Access\AccessTokenConfiguration;
use A3Naumov\JwtAuth\Laravel\TokenManager;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Medium;

#[Medium]
final class RefreshSessionManagerTest extends RefreshTestCase
{
    public function testJsonRefreshRotatesTheTokenAndRepeatUseRevokesItsSession(): void
    {
        $user = $this->user();
        $login = $this->postJson('/api/auth/login', ['email' => $user->email, 'password' => 'test-password'])
            ->assertOk()
            ->assertCookieMissing('jwt_refresh')
            ->assertJsonPath('refresh_expires_in', 1_209_600);
        $first = $login->json('refresh_token');
        self::assertSame(hash('sha256', $first), DB::table('jwt_refresh_tokens')->value('digest'));
        $secondSession = app(TokenManager::class)->issue($user);

        $this->clock->current = $this->clock->current->modify('+60 seconds');
        $rotated = $this->postJson('/api/auth/refresh', ['refresh_token' => $first])
            ->assertOk()
            ->assertJsonPath('refresh_expires_in', 1_209_540);
        $second = $rotated->json('refresh_token');
        self::assertNotSame($first, $second);
        $this->getJson('/protected', ['Authorization' => 'Bearer '.$rotated->json('access_token')])
            ->assertOk();

        $this->postJson('/api/auth/refresh', ['refresh_token' => $first])->assertUnauthorized();
        $this->postJson('/api/auth/refresh', ['refresh_token' => $second])->assertUnauthorized();
        $this->postJson('/api/auth/refresh', ['refresh_token' => $secondSession->refreshToken->value])->assertOk();
    }

    public function testLogoutIsIdempotentAndLeavesTheAccessTokenValidUntilExpiration(): void
    {
        $issued = app(TokenManager::class)->issue($this->user());
        $body = ['refresh_token' => $issued->refreshToken->value];

        $this->postJson('/api/auth/logout', $body)->assertNoContent();
        $this->postJson('/api/auth/logout', $body)->assertNoContent();
        $this->postJson('/api/auth/refresh', $body)->assertUnauthorized();
        $this->getJson('/protected', ['Authorization' => 'Bearer '.$issued->accessToken->value])->assertOk();
    }

    public function testDatabaseFailureUsesAPackageExceptionAndRollsBackTheSession(): void
    {
        $user = $this->user();
        Schema::drop('jwt_refresh_tokens');

        try {
            app(TokenManager::class)->issue($user);
            self::fail('Expected refresh session creation to fail.');
        } catch (RefreshSessionOperationFailed $exception) {
            self::assertInstanceOf(QueryException::class, $exception->getPrevious());
            $this->assertDatabaseCount('jwt_refresh_sessions', 0);
        }
    }

    public function testProviderFailureRollsBackRefreshAndLeavesTheTokenUsable(): void
    {
        $customer = $this->user();
        $issued = app(TokenManager::class)->issue($customer);
        $token = $issued->refreshToken->value;
        $provider = $this->createMock(AuthenticatableProvider::class);
        $failure = new UserProviderFailed('Users are temporarily unavailable.');
        $provider->expects(self::once())->method('findByIdentifier')->with($customer->id)->willThrowException($failure);
        $this->app->instance(AuthenticatableProvider::class, $provider);
        Exceptions::fake();

        $this->postJson('/api/auth/refresh', ['refresh_token' => $token])
            ->assertInternalServerError()
            ->assertExactJson(['message' => 'Server Error']);
        Exceptions::assertReported(static fn (RefreshSessionOperationFailed $reported): bool => $reported->getPrevious() === $failure);
        $this->assertDatabaseHas('jwt_refresh_tokens', ['digest' => hash('sha256', $token), 'consumed_at' => null]);
        $this->assertDatabaseHas('jwt_refresh_sessions', ['subject' => $customer->id, 'revoked_at' => null]);

        $this->app->forgetInstance(AuthenticatableProvider::class);
        Auth::forgetGuards();
        $this->postJson('/api/auth/refresh', ['refresh_token' => $token])->assertOk();
    }

    public function testSlidingExpirationIsCappedAndPruningKeepsActiveSessions(): void
    {
        config()->set([
            'jwt-auth.refresh.ttl' => 60,
            'jwt-auth.refresh.sliding' => true,
            'jwt-auth.refresh.max_ttl' => 90,
        ]);
        $user = $this->user();
        $tokens = app(TokenManager::class);
        $issued = $tokens->issue($user);
        $this->clock->current = $this->clock->current->modify('+50 seconds');

        $rotated = $this->postJson('/api/auth/refresh', ['refresh_token' => $issued->refreshToken->value])
            ->assertOk()->assertJsonPath('refresh_expires_in', 40);
        $this->clock->current = $this->clock->current->modify('+40 seconds');
        $this->postJson('/api/auth/refresh', ['refresh_token' => $rotated->json('refresh_token')])
            ->assertUnauthorized();

        $active = $tokens->issue($user);
        $this->artisan('jwt-auth:prune')->expectsOutput('Removed 1 expired refresh sessions.')->assertSuccessful();
        $this->assertDatabaseCount('jwt_refresh_sessions', 1);
        $this->assertDatabaseCount('jwt_refresh_tokens', 1);
        $this->postJson('/api/auth/refresh', ['refresh_token' => $active->refreshToken->value])->assertOk();
    }

    public function testSigningFailureRollsBackTokenConsumptionAndSessionExtension(): void
    {
        config()->set([
            'jwt-auth.refresh.ttl' => 90,
            'jwt-auth.refresh.sliding' => true,
            'jwt-auth.refresh.max_ttl' => 180,
        ]);
        $issued = app(TokenManager::class)->issue($this->user());
        $token = $issued->refreshToken->value;
        $expiresAt = $issued->refreshToken->expiresAt->getTimestamp();
        $this->clock->current = $this->clock->current->modify('+30 seconds');

        $secret = config('jwt-auth.access.secret');
        config()->set('jwt-auth.access.secret', 'invalid-secret');
        $this->app->forgetInstance(AccessTokenConfiguration::class);
        Exceptions::fake();

        $this->postJson('/api/auth/refresh', ['refresh_token' => $token])->assertInternalServerError();
        Exceptions::assertReported(InvalidConfiguration::class);
        $this->assertDatabaseHas('jwt_refresh_tokens', ['digest' => hash('sha256', $token), 'consumed_at' => null]);
        $this->assertDatabaseCount('jwt_refresh_tokens', 1);
        $this->assertDatabaseHas('jwt_refresh_sessions', ['expires_at' => $expiresAt]);

        config()->set('jwt-auth.access.secret', $secret);
        $this->postJson('/api/auth/refresh', ['refresh_token' => $token])->assertOk();
    }

    public function testMissingOrDeletedUsersCannotRefresh(): void
    {
        $user = $this->user();
        $issued = app(TokenManager::class)->issue($user);
        DB::table('users')->where('id', $user->id)->delete();

        $this->postJson('/api/auth/refresh')->assertUnauthorized();
        $this->postJson('/api/auth/refresh', ['refresh_token' => $issued->refreshToken->value])->assertUnauthorized();
        self::assertNotNull(DB::table('jwt_refresh_sessions')->value('revoked_at'));
    }

    public function testUnknownAndMalformedRefreshTokensLeaveActiveSessionsUsable(): void
    {
        $issued = app(TokenManager::class)->issue($this->user());

        foreach (['invalid', str_repeat('0', 64)] as $unknown) {
            $body = ['refresh_token' => $unknown];
            $this->postJson('/api/auth/refresh', $body)->assertUnauthorized();
            $this->postJson('/api/auth/logout', $body)->assertNoContent();
        }

        $this->postJson('/api/auth/refresh', ['refresh_token' => $issued->refreshToken->value])->assertOk();
    }

    public function testReducingTheSlidingLifetimeCanRevokeAnExistingSession(): void
    {
        config()->set([
            'jwt-auth.refresh.sliding' => true,
            'jwt-auth.refresh.ttl' => 120,
            'jwt-auth.refresh.max_ttl' => 180,
        ]);
        $issued = app(TokenManager::class)->issue($this->user());
        $this->clock->current = $this->clock->current->modify('+70 seconds');
        config()->set([
            'jwt-auth.refresh.ttl' => 60,
            'jwt-auth.refresh.max_ttl' => 60,
        ]);

        $this->postJson('/api/auth/refresh', ['refresh_token' => $issued->refreshToken->value])->assertUnauthorized();
        $this->assertDatabaseHas('jwt_refresh_sessions', [
            'expires_at' => $issued->refreshToken->expiresAt->getTimestamp(),
            'revoked_at' => $this->clock->current->getTimestamp(),
        ]);
        $this->assertDatabaseHas('jwt_refresh_tokens', [
            'digest' => hash('sha256', $issued->refreshToken->value),
            'consumed_at' => null,
        ]);
    }
}
