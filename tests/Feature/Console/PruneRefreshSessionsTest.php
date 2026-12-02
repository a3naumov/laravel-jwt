<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Feature\Console;

use A3Naumov\JwtAuth\Laravel\Exception\Refresh\RefreshSessionOperationFailed;
use A3Naumov\JwtAuth\Laravel\Tests\Support\RefreshTestCase;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Medium;

#[Medium]
final class PruneRefreshSessionsTest extends RefreshTestCase
{
    public function testPruneCommandReportsZeroWhenThereAreNoExpiredSessions(): void
    {
        $this->artisan('jwt-auth:prune')->expectsOutput('Removed 0 expired refresh sessions.')->assertSuccessful();
    }

    public function testPruneReportsDatabaseFailure(): void
    {
        Schema::drop('jwt_refresh_sessions');
        Exceptions::fake();

        $this->artisan('jwt-auth:prune')
            ->expectsOutput('Could not prune expired JWT refresh sessions.')
            ->assertFailed();

        Exceptions::assertReported(static fn (RefreshSessionOperationFailed $reported): bool => $reported->getPrevious() instanceof QueryException);
    }
}
