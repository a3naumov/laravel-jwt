<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Feature\RefreshSession;

use A3Naumov\JwtAuth\Laravel\Tests\Support\RefreshTestCase;
use A3Naumov\JwtAuth\Laravel\TokenManager;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\Large;
use Symfony\Component\Process\Process;

#[Large]
final class ConcurrentRotationTest extends RefreshTestCase
{
    private ?string $databaseFile = null;

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $databaseFile = tempnam(sys_get_temp_dir(), 'jwt-rotation-');

        if (false === $databaseFile) {
            throw new \RuntimeException('Could not create the SQLite test database.');
        }
        $this->databaseFile = $databaseFile;

        $app['config']->set('database.connections.testing.database', $databaseFile);
    }

    protected function destroyDatabaseMigrations(): void
    {
        DB::disconnect('testing');
    }

    protected function tearDown(): void
    {
        try {
            parent::tearDown();
        }
        finally {
            if (null !== $this->databaseFile) {
                unlink($this->databaseFile);
            }
        }
    }

    public function testConcurrentRotationHasOneWinnerAndRevokesTheReplayedSession(): void
    {
        $issued = app(TokenManager::class)->issue($this->user());
        $command = [PHP_BINARY, dirname(__DIR__, 2).'/Support/rotate-refresh.php', $this->databaseFile];
        $workers = [
            new Process($command, input: $issued->refreshToken->value, timeout: 15),
            new Process($command, input: $issued->refreshToken->value, timeout: 15),
        ];
        $connection = DB::connection();

        try {
            $connection->beginTransaction();

            try {
                // Keep the SQLite write lock until both child processes reach their rotation query.
                $connection->table('jwt_refresh_sessions')->update(['id' => $connection->raw('id')]);

                foreach ($workers as $worker) {
                    $worker->start();
                }

                foreach ($workers as $worker) {
                    $signal = '';
                    $started = $worker->waitUntil(static function (string $channel, string $output) use (&$signal): bool {
                        if (Process::ERR === $channel) {
                            $signal .= $output;
                        }

                        return str_contains($signal, "rotating\n");
                    });
                    self::assertTrue($started, $worker->getErrorOutput());
                }
            }
            finally {
                $connection->rollBack();
            }

            $outputs = [];

            foreach ($workers as $worker) {
                self::assertSame(0, $worker->wait(), $worker->getErrorOutput());
                $outputs[] = $worker->getOutput();
            }
        }
        finally {
            foreach ($workers as $worker) {
                $worker->stop();
            }
        }

        self::assertContains('rejected', $outputs);
        $rotated = 'rejected' === $outputs[0] ? $outputs[1] : $outputs[0];
        self::assertMatchesRegularExpression('/\A[0-9a-f]{64}\z/', $rotated);
        $this->postJson('/api/auth/refresh', ['refresh_token' => $rotated])->assertUnauthorized();
    }
}
