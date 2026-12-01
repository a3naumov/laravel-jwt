<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Console;

use Illuminate\Console\Command;
use Illuminate\Database\DatabaseManager;
use Psr\Clock\ClockInterface;

final class PruneRefreshSessions extends Command
{
    protected $signature = 'jwt-auth:prune';

    protected $description = 'Remove expired JWT refresh sessions and their token history';

    public function handle(DatabaseManager $database, ClockInterface $clock): int
    {
        $count = $database->connection()->table('jwt_refresh_sessions')
            ->where('expires_at', '<=', $clock->now()->getTimestamp())
            ->delete();

        $this->info(sprintf('Removed %d expired refresh sessions.', $count));

        return self::SUCCESS;
    }
}
