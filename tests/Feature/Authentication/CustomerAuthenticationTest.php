<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Feature\Authentication;

use A3Naumov\JwtAuth\Laravel\Guard\JwtGuard;
use A3Naumov\JwtAuth\Laravel\Guard\LaravelJwtUserAdapter;
use A3Naumov\JwtAuth\Laravel\Tests\Support\RefreshTestCase;
use A3Naumov\JwtAuth\Laravel\Tests\Support\TestCustomer;
use A3Naumov\JwtAuth\Laravel\TokenManager;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use PHPUnit\Framework\Attributes\Medium;

#[Medium]
final class CustomerAuthenticationTest extends RefreshTestCase
{
    protected function defineRoutes($router): void
    {
        parent::defineRoutes($router);

        Route::get('/customer', static function (): array {
            $guard = Auth::guard('jwt');
            $adapter = request()->user();
            self::assertInstanceOf(JwtGuard::class, $guard);
            self::assertInstanceOf(LaravelJwtUserAdapter::class, $adapter);

            $customer = $guard->jwtUser();
            self::assertInstanceOf(TestCustomer::class, $customer);
            self::assertSame($customer, $adapter->jwtUser());
            self::assertSame($customer->id, $guard->id());

            return ['id' => $adapter->getAuthIdentifier(), 'email' => $customer->email];
        })->middleware('auth:jwt');
    }

    public function testPlainCustomerCanAuthenticateFromIssuanceThroughRefresh(): void
    {
        $customer = $this->user();
        $identity = ['id' => $customer->id, 'email' => $customer->email];
        $issued = app(TokenManager::class)->issue($customer);
        $this->getJson('/customer', ['Authorization' => 'Bearer '.$issued->accessToken->value])
            ->assertOk()
            ->assertExactJson($identity);

        $login = $this->postJson('/api/auth/login', ['email' => $customer->email, 'password' => 'test-password'])
            ->assertOk();
        $rotated = $this->postJson('/api/auth/refresh', ['refresh_token' => $login->json('refresh_token')])
            ->assertOk();
        self::assertNotSame($login->json('refresh_token'), $rotated->json('refresh_token'));
        $headers = ['Authorization' => 'Bearer '.$rotated->json('access_token')];
        $this->getJson('/customer', $headers)->assertOk()->assertExactJson($identity);

        DB::table('users')->where('id', $customer->id)->delete();
        $this->getJson('/customer', $headers)->assertUnauthorized();
        $this->postJson('/api/auth/refresh', ['refresh_token' => $rotated->json('refresh_token')])
            ->assertUnauthorized();
        self::assertSame(1, DB::table('jwt_refresh_sessions')->whereNotNull('revoked_at')->count());
    }
}
