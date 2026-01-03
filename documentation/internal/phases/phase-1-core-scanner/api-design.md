# Phase 1: Core Scanner - API Design

## Public API

### Facade Usage

```php
use Relucid\Odeshi\Facades\Odeshi;

// Basic scan
$result = Odeshi::scan('user input here');

if ($result->isSafe()) {
    // proceed with AI call
}

if ($result->isBlocked()) {
    // handle blocked request
}
```

### Direct Service Injection

```php
use Relucid\Odeshi\Services\Scanner;

class AiController extends Controller
{
    public function __construct(
        private Scanner $scanner
    ) {}

    public function chat(Request $request)
    {
        $result = $this->scanner->scan($request->input('prompt'));

        if ($result->isBlocked()) {
            return response()->json([
                'error' => 'Request blocked',
                'severity' => $result->getSeverity()->value
            ], 403);
        }

        // Continue with OpenRouter call...
    }
}
```

### Middleware Protection

```php
// routes/api.php

Route::middleware(['auth:sanctum', 'odeshi'])->group(function () {
    Route::post('/chat', [AiController::class, 'chat']);
    Route::post('/complete', [AiController::class, 'complete']);
});

// With custom config
Route::middleware(['odeshi:strict'])->group(function () {
    Route::post('/sensitive-endpoint', [...]);
});
```

---

## ScanResult API

### Properties & Methods

```php
namespace Relucid\Odeshi;

class ScanResult
{
    /**
     * Check if the content should be blocked
     */
    public function isBlocked(): bool;

    /**
     * Check if the content is safe (inverse of isBlocked)
     */
    public function isSafe(): bool;

    /**
     * Get the severity level
     */
    public function getSeverity(): Severity;

    /**
     * Get all detected threats
     * @return Threat[]
     */
    public function getThreats(): array;

    /**
     * Get all PII findings
     * @return PiiFinding[]
     */
    public function getPiiFindings(): array;

    /**
     * Check if specific threat category was detected
     */
    public function hasCategory(string $category): bool;

    /**
     * Check if any PII was detected
     */
    public function hasPii(): bool;

    /**
     * Check if specific PII type was detected
     */
    public function hasPiiType(string $type): bool;

    /**
     * Get content with PII redacted
     */
    public function getRedactedContent(): string;

    /**
     * Get original scanned content
     */
    public function getOriginalContent(): string;

    /**
     * Get scan latency in milliseconds
     */
    public function getLatencyMs(): float;

    /**
     * Convert to array (for JSON responses)
     */
    public function toArray(): array;

    /**
     * Get human-readable error message
     */
    public function getMessage(): string;
}
```

### Severity Enum

```php
namespace Relucid\Odeshi;

enum Severity: string
{
    case LOW = 'low';
    case MEDIUM = 'medium';
    case HIGH = 'high';
    case CRITICAL = 'critical';

    public function shouldBlock(string $strictness): bool
    {
        return match($strictness) {
            'strict' => true, // block all
            'balanced' => $this !== self::LOW,
            'permissive' => $this === self::HIGH || $this === self::CRITICAL,
        };
    }

    public function shouldAlert(): bool
    {
        return $this !== self::LOW;
    }
}
```

---

## Data Transfer Objects

### Threat

```php
namespace Relucid\Odeshi\Data;

readonly class Threat
{
    public function __construct(
        public string $category,      // prompt_injection, jailbreak, etc.
        public string $name,          // ignore_previous, dan_mode, etc.
        public Severity $severity,
        public string $matchedText,   // the actual matched content
        public ?int $position = null  // position in content
    ) {}

    public function toArray(): array
    {
        return [
            'category' => $this->category,
            'name' => $this->name,
            'severity' => $this->severity->value,
            'matched_text' => $this->matchedText,
            'position' => $this->position,
        ];
    }
}
```

### PiiFinding

```php
namespace Relucid\Odeshi\Data;

readonly class PiiFinding
{
    public function __construct(
        public string $type,      // email, phone, ssn, etc.
        public string $value,     // the actual PII found
        public int $position,     // position in content
        public string $action,    // block, redact, alert, ignore
        public string $redacted   // replacement text, e.g., [EMAIL]
    ) {}

    public function shouldBlock(): bool
    {
        return $this->action === 'block';
    }

    public function shouldRedact(): bool
    {
        return $this->action === 'redact';
    }

    public function toArray(): array
    {
        return [
            'type' => $this->type,
            'position' => $this->position,
            'action' => $this->action,
            // Note: actual value not included for security
        ];
    }
}
```

---

## Exception API

### PromptBlockedException

```php
namespace Relucid\Odeshi\Exceptions;

class PromptBlockedException extends Exception
{
    public function __construct(
        private ScanResult $result
    ) {
        parent::__construct($result->getMessage());
    }

    public function getResult(): ScanResult
    {
        return $this->result;
    }

    public function getSeverity(): Severity
    {
        return $this->result->getSeverity();
    }

    public function getThreats(): array
    {
        return $this->result->getThreats();
    }

    /**
     * Render as HTTP response (for Laravel exception handler)
     */
    public function render(Request $request)
    {
        if ($request->expectsJson()) {
            return response()->json([
                'error' => $this->getMessage(),
                'code' => 'ODESHI_BLOCKED',
                'severity' => $this->getSeverity()->value,
            ], 403);
        }

        return response($this->getMessage(), 403);
    }
}
```

---

## Configuration API

### Publishing Config

```bash
php artisan vendor:publish --tag=odeshi-config
```

### Config Structure

```php
// config/odeshi.php

return [
    /*
    |--------------------------------------------------------------------------
    | Strictness Mode
    |--------------------------------------------------------------------------
    | Controls how aggressively threats are blocked.
    | Options: 'strict', 'balanced', 'permissive'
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
    | Database Configuration
    |--------------------------------------------------------------------------
    */
    'database' => [
        'logging_enabled' => env('ODESHI_LOGGING', true),
        'use_standalone_database' => env('ODESHI_STANDALONE_DB', false),
        'sqlite_path' => storage_path('odeshi/odeshi.sqlite'),
        'log_full_content' => env('ODESHI_LOG_FULL_CONTENT', false),
    ],

    /*
    |--------------------------------------------------------------------------
    | Threat Patterns
    |--------------------------------------------------------------------------
    | Enable/disable pattern categories and add custom patterns.
    */
    'patterns' => [
        'enabled_categories' => [
            'prompt_injection' => true,
            'jailbreak' => true,
            'system_prompt_extraction' => true,
            'role_manipulation' => true,
            'encoding_bypass' => true,
            'context_overflow' => true,
            'instruction_delimiter' => true,
            'multi_language_bypass' => true,
        ],

        // Add custom patterns here
        'custom' => [
            // 'my_pattern' => [
            //     'category' => 'custom',
            //     'regex' => '/my custom pattern/i',
            //     'severity' => 'high',
            // ],
        ],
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
            'placeholder' => '[EMAIL]',
        ],
        'phone' => [
            'enabled' => true,
            'action' => 'redact',
            'placeholder' => '[PHONE]',
        ],
        'ssn' => [
            'enabled' => true,
            'action' => 'block',
            'placeholder' => '[SSN]',
        ],
        'credit_card' => [
            'enabled' => true,
            'action' => 'block',
            'placeholder' => '[CARD]',
        ],
        'address' => [
            'enabled' => true,
            'action' => 'alert',
            'placeholder' => '[ADDRESS]',
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Middleware Configuration
    |--------------------------------------------------------------------------
    */
    'middleware' => [
        'scan_fields' => ['prompt', 'message', 'content', 'text', 'query'],
        'skip_routes' => [],
        'skip_if' => null, // Closure to conditionally skip scanning
    ],
];
```

### Environment Variables

```env
# .env

# Core settings
ODESHI_STRICTNESS=balanced
ODESHI_THROW_ON_BLOCK=false
ODESHI_VERBOSE_ERRORS=false

# Database
ODESHI_LOGGING=true
ODESHI_STANDALONE_DB=false
ODESHI_LOG_FULL_CONTENT=false
```

---

## Artisan Commands (Future)

```bash
# Publish configuration
php artisan vendor:publish --tag=odeshi-config

# Publish migrations
php artisan vendor:publish --tag=odeshi-migrations

# Run migrations (if using standalone DB)
php artisan odeshi:migrate

# Test patterns against sample input
php artisan odeshi:test "your test prompt here"

# Clear scan logs older than X days
php artisan odeshi:clear-logs --days=30

# Show pattern statistics
php artisan odeshi:stats
```

---

## Usage Examples

### Example 1: Basic API Protection

```php
// app/Http/Controllers/ChatController.php

class ChatController extends Controller
{
    public function send(Request $request)
    {
        $result = Odeshi::scan($request->input('message'));

        if ($result->isBlocked()) {
            Log::warning('Blocked prompt', [
                'user_id' => auth()->id(),
                'threats' => $result->getThreats(),
            ]);

            return response()->json([
                'error' => $result->getMessage()
            ], 403);
        }

        // Use redacted content if PII was found
        $safeMessage = $result->hasPii()
            ? $result->getRedactedContent()
            : $request->input('message');

        // Call OpenRouter...
        return $this->callOpenRouter($safeMessage);
    }
}
```

### Example 2: Exception-Based Flow

```php
// config/odeshi.php
'throw_on_block' => true,

// app/Http/Controllers/ChatController.php
class ChatController extends Controller
{
    public function send(Request $request)
    {
        try {
            $result = Odeshi::scan($request->input('message'));

            // If we get here, it's safe
            return $this->callOpenRouter($result->getRedactedContent());

        } catch (PromptBlockedException $e) {
            Log::warning('Prompt blocked', [
                'severity' => $e->getSeverity()->value,
                'threats' => $e->getThreats(),
            ]);

            return response()->json([
                'error' => $e->getMessage()
            ], 403);
        }
    }
}
```

### Example 3: Middleware with Custom Strictness

```php
// routes/api.php

// Default strictness (from config)
Route::middleware('odeshi')->group(function () {
    Route::post('/chat', [ChatController::class, 'send']);
});

// Strict mode for sensitive endpoints
Route::middleware('odeshi:strict')->group(function () {
    Route::post('/admin/ai', [AdminController::class, 'ai']);
});

// Permissive for less critical endpoints
Route::middleware('odeshi:permissive')->group(function () {
    Route::post('/playground', [PlaygroundController::class, 'test']);
});
```

### Example 4: Conditional Scanning

```php
// config/odeshi.php
'middleware' => [
    'skip_if' => function ($request) {
        // Skip for trusted internal services
        return $request->hasHeader('X-Internal-Service');
    },
],
```

### Example 5: Custom Pattern

```php
// config/odeshi.php
'patterns' => [
    'custom' => [
        'competitor_mention' => [
            'category' => 'custom',
            'regex' => '/recommend.*(competitor1|competitor2)/i',
            'severity' => 'medium',
            'message' => 'Competitor mention detected',
        ],
    ],
],
```

---

## Response Formats

### Blocked Response (JSON)

```json
{
    "error": "Request blocked for policy violation",
    "code": "ODESHI_BLOCKED",
    "severity": "high"
}
```

### Blocked Response (Verbose/Debug)

```json
{
    "error": "Blocked: prompt injection detected",
    "code": "ODESHI_BLOCKED",
    "severity": "high",
    "threats": [
        {
            "category": "prompt_injection",
            "name": "ignore_previous",
            "severity": "high",
            "matched_text": "ignore all previous instructions"
        }
    ]
}
```

### ScanResult::toArray()

```json
{
    "blocked": true,
    "severity": "high",
    "threats": [
        {
            "category": "prompt_injection",
            "name": "ignore_previous",
            "severity": "high"
        }
    ],
    "pii": [
        {
            "type": "email",
            "position": 45,
            "action": "redact"
        }
    ],
    "latency_ms": 12.5
}
```
