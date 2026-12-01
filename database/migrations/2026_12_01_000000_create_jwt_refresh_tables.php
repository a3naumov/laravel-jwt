<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('jwt_refresh_sessions', static function (Blueprint $table): void {
            $table->uuid('id')->primary();
            $table->text('subject');
            $table->bigInteger('started_at');
            $table->bigInteger('expires_at')->index();
            $table->bigInteger('revoked_at')->nullable();
        });

        Schema::create('jwt_refresh_tokens', static function (Blueprint $table): void {
            $table->char('digest', 64)->primary();
            $table->foreignUuid('session_id')->constrained('jwt_refresh_sessions')->cascadeOnDelete();
            $table->index('session_id');
            $table->bigInteger('consumed_at')->nullable();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('jwt_refresh_tokens');
        Schema::dropIfExists('jwt_refresh_sessions');
    }
};
