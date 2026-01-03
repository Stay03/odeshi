# Phase 1: Core Scanner - Architecture

## System Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                        Laravel Application                       │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────────┐  │
│  │   Facade     │    │  Middleware  │    │  DI Container    │  │
│  │   Odeshi::   │    │ OdeshiGuard  │    │  Scanner inject  │  │
│  └──────┬───────┘    └──────┬───────┘    └────────┬─────────┘  │
│         │                   │                      │            │
│         └───────────────────┼──────────────────────┘            │
│                             ▼                                    │
│  ┌──────────────────────────────────────────────────────────┐   │
│  │                    Scanner Service                        │   │
│  │  ┌─────────────────────────────────────────────────────┐ │   │
│  │  │                   scan($content)                     │ │   │
│  │  │                                                      │ │   │
│  │  │  1. Run PatternMatcher (threats)                    │ │   │
│  │  │  2. Run PiiDetector (pii)                           │ │   │
│  │  │  3. Calculate severity                               │ │   │
│  │  │  4. Build ScanResult                                 │ │   │
│  │  │  5. Log to database                                  │ │   │
│  │  │  6. Return result or throw exception                 │ │   │
│  │  └─────────────────────────────────────────────────────┘ │   │
│  └──────────────────────────────────────────────────────────┘   │
│                             │                                    │
│         ┌───────────────────┼───────────────────┐               │
│         ▼                   ▼                   ▼               │
│  ┌─────────────┐    ┌─────────────┐    ┌─────────────────┐     │
│  │  Pattern    │    │    PII      │    │    ScanLog      │     │
│  │  Matcher    │    │  Detector   │    │    Repository   │     │
│  └─────────────┘    └─────────────┘    └─────────────────┘     │
│         │                   │                   │               │
│         ▼                   ▼                   ▼               │
│  ┌─────────────┐    ┌─────────────┐    ┌─────────────────┐     │
│  │  Patterns   │    │ PII Regex   │    │    Database     │     │
│  │  (config)   │    │  (config)   │    │  (host/sqlite)  │     │
│  └─────────────┘    └─────────────┘    └─────────────────┘     │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

## Component Details

### 1. OdeshiServiceProvider

Responsibilities:
- Register Scanner as singleton
- Register Facade
- Load configuration
- Load migrations
- Register middleware alias
- Compile and cache patterns on boot

```php
namespace Relucid\Odeshi;

class OdeshiServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/odeshi.php', 'odeshi');

        $this->app->singleton(Scanner::class, function ($app) {
            return new Scanner(
                new PatternMatcher(config('odeshi.patterns')),
                new PiiDetector(config('odeshi.pii')),
                new ScanLogRepository(config('odeshi.database'))
            );
        });
    }

    public function boot(): void
    {
        $this->publishes([...]);
        $this->loadMigrationsFrom(__DIR__.'/../database/migrations');

        $router = $this->app['router'];
        $router->aliasMiddleware('odeshi', OdeshiGuard::class);
    }
}
```

### 2. Scanner Service

The core orchestrator. Coordinates detection and logging.

```php
namespace Relucid\Odeshi\Services;

class Scanner
{
    public function __construct(
        private PatternMatcher $patternMatcher,
        private PiiDetector $piiDetector,
        private ScanLogRepository $logRepository
    ) {}

    public function scan(string $content): ScanResult
    {
        $startTime = microtime(true);

        // Run detectors
        $threats = $this->patternMatcher->detect($content);
        $piiFindings = $this->piiDetector->detect($content);

        // Build result
        $result = new ScanResult(
            content: $content,
            threats: $threats,
            piiFindings: $piiFindings,
            config: config('odeshi')
        );

        // Log
        $latencyMs = (microtime(true) - $startTime) * 1000;
        $this->logRepository->log($result, $latencyMs);

        // Handle based on config
        if ($result->isBlocked() && config('odeshi.throw_on_block')) {
            throw new PromptBlockedException($result);
        }

        return $result;
    }
}
```

### 3. PatternMatcher

Regex-based threat detection with compiled patterns.

```php
namespace Relucid\Odeshi\Services;

class PatternMatcher
{
    private array $compiledPatterns = [];

    public function __construct(array $patterns)
    {
        $this->compilePatterns($patterns);
    }

    public function detect(string $content): array
    {
        $threats = [];

        foreach ($this->compiledPatterns as $category => $patterns) {
            foreach ($patterns as $name => $pattern) {
                if (preg_match($pattern['regex'], $content, $matches)) {
                    $threats[] = new Threat(
                        category: $category,
                        name: $name,
                        severity: $pattern['severity'],
                        matchedText: $matches[0]
                    );
                }
            }
        }

        return $threats;
    }
}
```

### 4. PiiDetector

PII-specific detection with redaction support.

```php
namespace Relucid\Odeshi\Services;

class PiiDetector
{
    public function detect(string $content): array
    {
        $findings = [];

        foreach ($this->piiPatterns as $type => $config) {
            if (!$config['enabled']) continue;

            preg_match_all($config['regex'], $content, $matches, PREG_OFFSET_CAPTURE);

            foreach ($matches[0] as $match) {
                $findings[] = new PiiFinding(
                    type: $type,
                    value: $match[0],
                    position: $match[1],
                    action: $config['action'] // block, redact, alert, ignore
                );
            }
        }

        return $findings;
    }

    public function redact(string $content, array $findings): string
    {
        // Replace PII with placeholders, working backwards to preserve positions
        // ...
    }
}
```

### 5. ScanResult

Immutable result object with fluent interface.

```php
namespace Relucid\Odeshi;

class ScanResult
{
    public function __construct(
        private string $content,
        private array $threats,
        private array $piiFindings,
        private array $config
    ) {
        $this->severity = $this->calculateSeverity();
        $this->blocked = $this->determineIfBlocked();
    }

    public function isBlocked(): bool;
    public function isSafe(): bool;
    public function getSeverity(): Severity;
    public function getThreats(): array;
    public function getPiiFindings(): array;
    public function getRedactedContent(): string;
    public function getOriginalContent(): string;
    public function toArray(): array;
}
```

### 6. OdeshiGuard Middleware

Auto-scans incoming requests.

```php
namespace Relucid\Odeshi\Middleware;

class OdeshiGuard
{
    public function handle(Request $request, Closure $next)
    {
        $contentFields = config('odeshi.middleware.scan_fields', ['prompt', 'message', 'content']);

        foreach ($contentFields as $field) {
            if ($content = $request->input($field)) {
                $result = app(Scanner::class)->scan($content);

                if ($result->isBlocked()) {
                    return response()->json([
                        'error' => $this->getErrorMessage($result),
                        'code' => 'ODESHI_BLOCKED'
                    ], 403);
                }
            }
        }

        return $next($request);
    }
}
```

### 7. ScanLogRepository

Handles database abstraction for logging.

```php
namespace Relucid\Odeshi\Repositories;

class ScanLogRepository
{
    public function __construct(private array $config) {}

    public function log(ScanResult $result, float $latencyMs): void
    {
        if (!$this->config['logging_enabled']) return;

        $connection = $this->getConnection();

        ScanLog::on($connection)->create([
            'id' => Str::uuid(),
            'content_hash' => hash('sha256', $result->getOriginalContent()),
            'content_preview' => Str::limit($result->getOriginalContent(), 200),
            'result' => $result->isBlocked() ? 'blocked' : 'allowed',
            'severity' => $result->getSeverity()->value,
            'threats' => $result->getThreats(),
            'latency_ms' => round($latencyMs, 2),
            'metadata' => $this->gatherMetadata(),
        ]);
    }

    private function getConnection(): string
    {
        return $this->config['use_standalone_database']
            ? 'odeshi_sqlite'
            : config('database.default');
    }
}
```

## Configuration Structure

```php
// config/odeshi.php

return [
    /*
    |--------------------------------------------------------------------------
    | Strictness Mode
    |--------------------------------------------------------------------------
    | strict, balanced, permissive
    */
    'strictness' => env('ODESHI_STRICTNESS', 'balanced'),

    /*
    |--------------------------------------------------------------------------
    | Response Behavior
    |--------------------------------------------------------------------------
    */
    'throw_on_block' => env('ODESHI_THROW_ON_BLOCK', false),
    'verbose_errors' => env('ODESHI_VERBOSE_ERRORS', env('APP_DEBUG', false)),

    /*
    |--------------------------------------------------------------------------
    | Database
    |--------------------------------------------------------------------------
    */
    'database' => [
        'logging_enabled' => env('ODESHI_LOGGING', true),
        'use_standalone_database' => env('ODESHI_STANDALONE_DB', false),
        'sqlite_path' => storage_path('odeshi/odeshi.sqlite'),
    ],

    /*
    |--------------------------------------------------------------------------
    | Patterns
    |--------------------------------------------------------------------------
    */
    'patterns' => [
        'prompt_injection' => [...],
        'jailbreak' => [...],
        // ...
    ],

    /*
    |--------------------------------------------------------------------------
    | PII Detection
    |--------------------------------------------------------------------------
    */
    'pii' => [
        'email' => [
            'enabled' => true,
            'action' => 'redact', // block, redact, alert, ignore
        ],
        // ...
    ],

    /*
    |--------------------------------------------------------------------------
    | Middleware
    |--------------------------------------------------------------------------
    */
    'middleware' => [
        'scan_fields' => ['prompt', 'message', 'content', 'text'],
    ],
];
```

## File Structure

```
packages/relucid/odeshi/
├── src/
│   ├── OdeshiServiceProvider.php
│   ├── ScanResult.php
│   ├── Severity.php (enum)
│   ├── Facades/
│   │   └── Odeshi.php
│   ├── Services/
│   │   ├── Scanner.php
│   │   ├── PatternMatcher.php
│   │   └── PiiDetector.php
│   ├── Middleware/
│   │   └── OdeshiGuard.php
│   ├── Models/
│   │   └── ScanLog.php
│   ├── Repositories/
│   │   └── ScanLogRepository.php
│   ├── Data/
│   │   ├── Threat.php (DTO)
│   │   └── PiiFinding.php (DTO)
│   └── Exceptions/
│       └── PromptBlockedException.php
├── config/
│   └── odeshi.php
├── database/
│   └── migrations/
│       └── 2024_01_01_000000_create_odeshi_scan_logs_table.php
├── tests/
│   ├── Feature/
│   │   ├── ScannerTest.php
│   │   ├── MiddlewareTest.php
│   │   └── FacadeTest.php
│   ├── Unit/
│   │   ├── PatternMatcherTest.php
│   │   ├── PiiDetectorTest.php
│   │   └── ScanResultTest.php
│   └── Fixtures/
│       ├── malicious/
│       └── benign/
└── composer.json
```

## Design Decisions

### DD-1: Singleton Scanner

The Scanner is registered as a singleton to:
- Compile patterns once at boot
- Share cached state across requests
- Ensure consistent configuration

### DD-2: Separate PatternMatcher and PiiDetector

Separated for:
- Single responsibility
- Independent testing
- Future: different detectors can be swapped (ML-based)

### DD-3: ScanResult as Immutable DTO

Immutable because:
- Thread-safe
- Predictable behavior
- Clear contract

### DD-4: Repository Pattern for Logging

Repository abstraction because:
- Easy to swap between host DB and SQLite
- Testable with mocks
- Future: could log to external service

### DD-5: Middleware Scans Configurable Fields

Rather than scanning entire request body:
- More targeted, faster
- Less false positives
- Developers control what's scanned

## Performance Considerations

1. **Pattern Compilation**: All regex patterns compiled at boot, not per-scan
2. **Early Exit**: In strict mode, stop on first threat found
3. **Lazy Logging**: Log asynchronously if queue available
4. **Content Hashing**: SHA-256 for deduplication in logs
5. **Preview Truncation**: Only store first 200 chars to limit DB size
