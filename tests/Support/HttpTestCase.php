<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Support;

use A3Naumov\JwtAuth\Laravel\AuthenticatableProvider;
use A3Naumov\JwtAuth\Laravel\Enum\SigningAlgorithm;
use A3Naumov\JwtAuth\Laravel\JwtAuthServiceProvider;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Orchestra\Testbench\TestCase;
use Psr\Clock\ClockInterface;

abstract class HttpTestCase extends TestCase
{
    protected const bool USE_HS256 = true;

    protected TestClock $clock;

    protected function getPackageProviders($app): array
    {
        return [JwtAuthServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set([
            'app.key' => 'base64:'.base64_encode(str_repeat('k', 32)),
            'app.url' => 'https://api.example.test',
            'auth.guards.jwt' => ['driver' => 'jwt'],
            'database.default' => 'testing',
            'database.connections.testing' => [
                'driver' => 'sqlite',
                'database' => ':memory:',
                'foreign_key_constraints' => true,
            ],
            'hashing.bcrypt.rounds' => 4,
            'cache.default' => 'array',
        ]);

        if (static::USE_HS256) {
            $app['config']->set([
                'jwt-auth.access.algorithm' => SigningAlgorithm::HS256->value,
                'jwt-auth.access.secret' => base64_encode(str_repeat('a', 32)),
            ]);
        }

        $this->clock = new TestClock(new \DateTimeImmutable('now', new \DateTimeZone('UTC')));
        $app->instance(ClockInterface::class, $this->clock);
        $app->bind(AuthenticatableProvider::class, TestAuthenticatableProvider::class);
    }

    protected function defineDatabaseMigrations(): void
    {
        Schema::create('users', static function (Blueprint $table): void {
            $table->uuid('id')->primary();
            $table->string('email')->unique();
            $table->string('password');
        });
    }

    protected function defineRoutes($router): void
    {
        Route::get('/protected', static fn () => ['id' => request()->user()->getAuthIdentifier()])
            ->middleware('auth:jwt');
    }

    protected function user(): TestCustomer
    {
        $customer = new TestCustomer('6ad1a6d3-6804-4fb3-b6bc-1102ffcca153', 'user@example.test');
        DB::table('users')->insert([
            'id' => $customer->id,
            'email' => $customer->email,
            'password' => Hash::make('test-password'),
        ]);

        return $customer;
    }
}
