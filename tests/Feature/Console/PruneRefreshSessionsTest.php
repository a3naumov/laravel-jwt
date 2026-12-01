<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Feature\Console;

use A3Naumov\JwtAuth\Laravel\Exception\Refresh\RefreshSessionOperationFailed;
use A3Naumov\JwtAuth\Laravel\RefreshSessionPruner\RefreshSessionPruner;
use A3Naumov\JwtAuth\Laravel\Tests\Support\RefreshTestCase;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Medium;

#[Medium]
final class PruneRefreshSessionsTest extends RefreshTestCase
{
    public function testPruneCommandUsesTheConfiguredPruner(): void
    {
        $pruner = $this->createMock(RefreshSessionPruner::class);
        $pruner->expects(self::once())->method('prune')->willReturn(3);
        $this->app->instance(RefreshSessionPruner::class, $pruner);

        $this->artisan('jwt-auth:prune')->expectsOutput('Removed 3 expired refresh sessions.')->assertSuccessful();
    }

    public function testPruneCommandReportsFailureAndReturnsANonzeroExitCode(): void
    {
        Exceptions::fake();
        $exception = new RefreshSessionOperationFailed('Storage unavailable.');
        $pruner = $this->createMock(RefreshSessionPruner::class);
        $pruner->expects(self::once())->method('prune')->willThrowException($exception);
        $this->app->instance(RefreshSessionPruner::class, $pruner);

        $this->artisan('jwt-auth:prune')
            ->expectsOutput('Could not prune expired JWT refresh sessions.')
            ->assertFailed();

        Exceptions::assertReported(static fn (RefreshSessionOperationFailed $reported): bool => $reported === $exception);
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
