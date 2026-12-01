<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Feature;

use A3Naumov\JwtAuth\Laravel\Tests\Support\Postgres;
use A3Naumov\JwtAuth\Laravel\Tests\Support\RefreshTestCase;
use A3Naumov\JwtAuth\Laravel\TokenManager;
use Illuminate\Support\Facades\DB;
use Symfony\Component\Process\Process;

final class PostgresRotationTest extends RefreshTestCase
{
    private ?string $schema = null;

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        if (getenv('JWT_TEST_PGSQL_HOST')) {
            $this->schema = 'jwt_test_'.bin2hex(random_bytes(6));
            $app['config']->set('database.connections.testing', Postgres::connection($this->schema, $this->schema));
        }
    }

    protected function defineDatabaseMigrations(): void
    {
        if ($this->schema !== null) {
            DB::statement('CREATE SCHEMA "'.$this->schema.'"');
            parent::defineDatabaseMigrations();
        }
    }

    protected function destroyDatabaseMigrations(): void
    {
        if ($this->schema !== null) {
            DB::statement('DROP SCHEMA IF EXISTS "'.$this->schema.'" CASCADE');
        }
    }

    public function test_concurrent_rotation_has_one_winner_and_revokes_the_replayed_session(): void
    {
        if ($this->schema === null) {
            self::markTestSkipped('Set JWT_TEST_PGSQL_HOST to run the PostgreSQL concurrency test.');
        }

        $issued = app(TokenManager::class)->issue($this->user());
        $command = [PHP_BINARY, __DIR__.'/../Support/rotate-refresh.php', $this->schema];
        $workers = [
            new Process($command, input: $issued->refreshToken, timeout: 15),
            new Process($command, input: $issued->refreshToken, timeout: 15),
        ];
        $connection = DB::connection();

        try {
            $connection->beginTransaction();
            try {
                $connection->table('jwt_refresh_sessions')->lockForUpdate()->first();
                foreach ($workers as $worker) {
                    $worker->start();
                }

                // Hold the session lock until both independent connections contend for it.
                $deadline = microtime(true) + 8;
                do {
                    $connection->selectOne('select pg_stat_clear_snapshot()');
                    $blocked = $connection->selectOne(
                        "select count(*) as count from pg_stat_activity where application_name = ? and wait_event_type = 'Lock'",
                        [$this->schema.'-rotate'],
                    )->count;
                    usleep(20_000);
                } while ((int) $blocked < 2 && microtime(true) < $deadline);
                self::assertSame(2, (int) $blocked);
            } finally {
                $connection->rollBack();
            }

            $outputs = [];
            foreach ($workers as $worker) {
                self::assertSame(0, $worker->wait(), $worker->getErrorOutput());
                $outputs[] = $worker->getOutput();
            }
        } finally {
            foreach ($workers as $worker) {
                $worker->stop();
            }
        }

        self::assertContains('rejected', $outputs);
        $rotated = $outputs[0] === 'rejected' ? $outputs[1] : $outputs[0];
        self::assertMatchesRegularExpression('/\A[0-9a-f]{64}\z/', $rotated);
        $this->postJson('/api/auth/refresh', ['refresh_token' => $rotated])->assertUnauthorized();
    }
}
