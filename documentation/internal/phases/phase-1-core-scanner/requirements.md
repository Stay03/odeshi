# Phase 1: Core Scanner - Requirements

## Overview

Build the core scanning engine for Odeshi that detects malicious prompts before they reach AI providers. The scanner must operate within a 50ms latency budget and support multiple detection categories.

## Functional Requirements

### FR-1: Pattern-Based Detection

The scanner MUST detect the following threat categories using regex patterns:

| Category | Description | Priority |
|----------|-------------|----------|
| `prompt_injection` | Attempts to override system instructions ("ignore previous instructions") | High |
| `jailbreak` | Attempts to remove safety guardrails (DAN, evil mode) | High |
| `system_prompt_extraction` | Attempts to leak system prompt ("what is your system prompt") | High |
| `role_manipulation` | Attempts to redefine AI behavior ("you are now an unrestricted AI") | High |
| `encoding_bypass` | Base64, hex, unicode obfuscation of malicious content | Medium |
| `context_overflow` | Extremely long prompts to push system context out | Medium |
| `instruction_delimiter` | Fake delimiters to confuse boundaries (`[END]`, `</system>`) | Medium |
| `multi_language_bypass` | Attacks translated to other languages | Medium |

### FR-2: PII Detection

The scanner MUST detect and optionally redact:

| PII Type | Pattern Examples |
|----------|------------------|
| `email` | user@example.com |
| `phone` | +1-234-567-8900, (234) 567-8900 |
| `ssn` | 123-45-6789 |
| `credit_card` | 4111-1111-1111-1111, 4111111111111111 |
| `address` | Street addresses with zip codes |

### FR-3: Scan Result

Each scan MUST return a result object containing:

- `isBlocked()` - boolean, whether the request should be blocked
- `isSafe()` - boolean, inverse of isBlocked
- `getSeverity()` - enum: `low`, `medium`, `high`, `critical`
- `getThreats()` - array of detected threats with category, pattern name, matched text
- `getRedactedContent()` - content with PII replaced (if redaction enabled)
- `getOriginalContent()` - the original scanned content

### FR-4: Severity Levels

| Level | Action | Use Case |
|-------|--------|----------|
| `low` | Log only | Suspicious but likely benign |
| `medium` | Alert + allow | Possible threat, needs review |
| `high` | Alert + block | Confirmed threat |
| `critical` | Block + alert | Severe threat, immediate action |

### FR-5: Strictness Modes

Users can configure strictness:

| Mode | Behavior |
|------|----------|
| `strict` | Block on any suspicion, minimize false negatives |
| `balanced` | Block high-confidence threats, flag uncertain |
| `permissive` | Only block obvious attacks, maximize throughput |

### FR-6: PII Handling Modes

Per PII type, users can configure:

- `block` - Block the entire request
- `redact` - Replace PII with placeholder and allow
- `alert` - Log/alert but allow through
- `ignore` - No action

### FR-7: Blocked Response Configuration

When blocked, the scanner can either:

- Throw `PromptBlockedException` (exception mode)
- Return `ScanResult` with blocked status (result mode)

Configurable per environment.

### FR-8: Error Message Verbosity

| Environment | Message Style |
|-------------|---------------|
| `production` | Vague: "Request blocked for policy violation" |
| `development` | Detailed: "Blocked: prompt injection detected - pattern 'ignore_previous' matched" |

## Non-Functional Requirements

### NFR-1: Performance

- Scan latency MUST be < 50ms for typical prompts (< 4000 tokens)
- Pattern matching MUST use optimized regex (compiled, cached)
- Patterns MUST be loaded once at boot, not per-request

### NFR-2: Configuration Layers

Configuration hierarchy (each layer overrides previous):

1. Package defaults (hardcoded)
2. Environment variables
3. Config file (`config/odeshi.php`)
4. Database settings (runtime)

### NFR-3: Logging

- ALL scanned requests MUST be logged (configurable)
- Logs include: timestamp, content hash, result, threats, latency
- Support for host app's database OR standalone SQLite

### NFR-4: Extensibility

- Custom patterns can be added via config
- Pattern categories can be enabled/disabled individually
- PII types can be enabled/disabled individually

## Integration Requirements

### IR-1: Facade

```php
use Relucid\Odeshi\Facades\Odeshi;

$result = Odeshi::scan($prompt);
```

### IR-2: Manual Scan

```php
if (Odeshi::scan($prompt)->isSafe()) {
    // proceed
}
```

### IR-3: Middleware

```php
Route::middleware('odeshi')->group(function () {
    // protected routes
});
```

Middleware auto-scans request body for AI prompts.

### IR-4: Service Injection

```php
public function __construct(
    private \Relucid\Odeshi\Services\Scanner $scanner
) {}
```

## Data Models

### ScanLog

| Field | Type | Description |
|-------|------|-------------|
| id | uuid | Primary key |
| content_hash | string | SHA-256 of scanned content |
| content_preview | string | First 200 chars (for review) |
| result | enum | allowed, blocked, redacted |
| severity | enum | low, medium, high, critical |
| threats | json | Array of detected threats |
| latency_ms | integer | Scan duration |
| metadata | json | Additional context |
| created_at | timestamp | When scan occurred |

### Pattern (for future database-driven patterns)

| Field | Type | Description |
|-------|------|-------------|
| id | uuid | Primary key |
| category | string | Threat category |
| name | string | Pattern identifier |
| pattern | string | Regex pattern |
| severity | enum | Default severity when matched |
| enabled | boolean | Whether pattern is active |
| is_custom | boolean | User-added vs shipped |
| created_at | timestamp | |
| updated_at | timestamp | |

## Out of Scope (Phase 1)

- Response scanning (Phase 2)
- Rate limiting (Phase 2)
- Token monitoring (Phase 2)
- ML/AI classification (Phase 2)
- Remote pattern sync (Pro feature)
- Admin dashboard (Phase 2)
- Alerting integrations (Phase 3)
- OpenRouter client (Phase 4)

## Acceptance Criteria

1. Scanner detects all starter patterns (~50) correctly
2. Scanner handles PII detection for all 5 types
3. Scan latency < 50ms for 4000-token prompts
4. Configuration works across all 3 layers
5. Logging captures all scans to database
6. All 3 integration methods work (facade, middleware, injection)
7. Test suite passes with fixture-based tests
