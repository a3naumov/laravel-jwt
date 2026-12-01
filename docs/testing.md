# Running tests

Enable PHP's `pdo_sqlite` extension and run PHPUnit from the package root.

```bash
composer install
composer test
```

The functional suite boots Laravel through Testbench and uses SQLite in memory. The concurrent rotation test runs two PHP processes against a shared temporary SQLite file, then removes the file. The suite uses its own database settings.

## Code coverage

Enable the Xdebug extension and run the suite in coverage mode to measure executable lines in `src/`.

```bash
XDEBUG_MODE=coverage composer test -- --coverage-text
```

For branch and path coverage, run PHPUnit with `--path-coverage` and a higher memory limit.

```bash
XDEBUG_MODE=coverage php -d memory_limit=768M vendor/bin/phpunit --path-coverage --coverage-text
```

## Code checks

Run PHPStan at its maximum level and check the Symfony coding standard.

PHPStan requires `@throws` for uncaught exceptions it can identify in the package code or in the declared exception types of called methods.

```bash
composer analyse
composer cs:check
```

Run `composer cs:fix` to apply the coding standard.

The fixer uses `@Symfony` and the built-in `blank_line_before_statement` and `control_structure_continuation_position` rules. Continuations such as `else` and `catch` start on the next line.
