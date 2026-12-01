<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Console\Command;

use A3Naumov\JwtAuth\Laravel\RefreshSessionPruner\RefreshSessionPruner;
use Illuminate\Console\Command;

final class PruneRefreshSessions extends Command
{
    protected $signature = 'jwt-auth:prune';

    protected $description = 'Remove expired JWT refresh sessions and their token history';

    public function handle(RefreshSessionPruner $pruner): int
    {
        try {
            $count = $pruner->prune();
            $this->info(sprintf('Removed %d expired refresh sessions.', $count));

            return self::SUCCESS;
        }
        catch (\Throwable $exception) {
            rescue(static function () use ($exception): void {
                report($exception);
            }, report: false);
            $this->error('Could not prune expired JWT refresh sessions.');

            return self::FAILURE;
        }
    }
}
