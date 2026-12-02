# Running tests

Enable PHP's `pdo_sqlite` extension and run PHPUnit from the package root.

```bash
composer install
composer test
```

`composer test` runs both suites. To run one suite at a time, pass its name to PHPUnit.

```bash
composer test -- --testsuite Unit
composer test -- --testsuite Feature
```

## Test layout

- `tests/Unit` mirrors `src/`. For example, the tests for `src/Token/Access/AccessTokenIssuer.php` live in `tests/Unit/Token/Access/AccessTokenIssuerTest.php`.
- `tests/Feature` groups scenarios by behavior. Use `Authentication` for complete login-to-refresh flows, `Guard` for guard integration, `Token` for token manager behavior, `Http` for request and response behavior, `RefreshSession` for the session lifecycle, `Console` for pruning, and `Package` for bootstrapping and bindings.
- `tests/Support` contains Testbench fixtures, the test clock, and the worker used by the concurrent rotation test.

Feature tests boot Laravel through Testbench and use SQLite in memory. The concurrent rotation test runs two PHP processes against a shared temporary SQLite file, then removes the file.

## Code coverage

Enable the Xdebug extension and run the suite in coverage mode to measure executable lines in `src/`.

```bash
XDEBUG_MODE=coverage composer test -- --coverage-text --fail-on-risky
```

For successful PHPUnit runs on `main`, CI uploads a Clover report as a workflow artifact and updates the README coverage badge with the percentage of executable lines covered. The badge reads its value from the `coverage-badge` branch.

For branch and path coverage, run PHPUnit with `--path-coverage` and a higher memory limit.

```bash
XDEBUG_MODE=coverage php -d memory_limit=768M vendor/bin/phpunit --path-coverage --coverage-text --fail-on-risky
```

Use `#[Small]` and `#[CoversClass(...)]` on unit test classes. Add `#[UsesClass(...)]` for each package dependency that the test executes alongside its target. Only the coverage target contributes to the unit test's coverage. PHPUnit checks for coverage metadata on small tests and checks the declared targets and dependencies when collecting coverage.

Feature tests use `#[Medium]`, and concurrent rotation uses `#[Large]`. Their coverage includes all package code executed in the PHPUnit process. The worker processes in the concurrency test exercise the shared database but do not report coverage back to PHPUnit.

## Code checks

Run PHPStan at its maximum level and check the Symfony coding standard.

PHPStan requires `@throws` for uncaught exceptions it can identify in the package code or in the declared exception types of called methods.

```bash
composer analyse
composer cs:check
```

Run `composer cs:fix` to apply the coding standard.

The fixer uses `@Symfony` with a custom list of statements for `blank_line_before_statement`. Continuations such as `else`, `catch` and `finally` follow the closing brace on the same line.
