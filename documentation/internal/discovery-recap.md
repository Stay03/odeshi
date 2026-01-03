# Odeshi - Discovery & Planning Recap

This document captures the complete discovery process, questions asked, decisions made, and final specifications agreed upon before implementation began.

---

## Project Overview

**Name:** Odeshi (pronounced oh-deh-shi)

**Meaning:** Nigerian/Igbo term from "o di eshi" meaning "it does not leak/penetrate" - refers to supernatural bulletproof protection, implying impenetrability.

**Company:** Relucid

**Tagline:** AI security watchdog that identifies and blocks malicious activity before it reaches your AI providers.

---

## Initial Problem Statement

Build an AI watchdog system that:
1. Detects and blocks prompt injection attempts
2. Identifies jailbreak patterns
3. Prevents PII exposure risks
4. Monitors excessive token usage spikes (deferred)

---

## Discovery Process

### Round 1: Environment & Integration

**Q: What AI providers do you need to protect?**
A: Multiple providers via OpenRouter (serves all models)

**Q: How should the watchdog intercept requests?**
A: SDK first, possibly proxy/middleware later, eventually API gateway for paid service

**Q: What's your primary tech stack?**
A: Laravel PHP (possibly Python later)

**Q: Where will this run?**
A: DigitalOcean VPS with an AI-based API app

**Q: Is this greenfield or existing?**
A: Have existing system, want this easily installable on any Laravel app

---

### Round 2: Detection Logic

**Q: Prompt injection threat model?**
A: Both - protect system prompts from leakage AND prevent instruction override

**Q: Jailbreak patterns - have list or need to build?**
A: Not sure yet, have some prompts used before

**Q: What PII types matter?**
A: All types (emails, phones, SSNs, credit cards, addresses)

**Q: Token spike baseline?**
A: Exclude for now, note for later

**Q: Scan AI responses too?**
A: Both directions, but configurable. Start with outgoing prompts only.

**Q: What happens when blocked?**
A: Log to database + alerts (Slack, email, webhook) depending on situation

**Q: Latency budget?**
A: Less than 50ms

---

### Round 3: Implementation Details

**Q: Detection approach preference?**
A: Pattern/regex for now, other methods later (hybrid recommended)

**Q: Severity levels?**
A: Agreed on 4 tiers:
- `low` → log only
- `medium` → alert + allow
- `high` → alert + block
- `critical` → block + alert + rate limit user

**Q: False positive handling?**
A: Configurable strictness mode (strict/balanced/permissive) + admin review queue

**Q: Configuration method?**
A: All three layers: ENV → config file → database

**Q: Integration style?**
A: All three options:
- Wrapper client
- Middleware
- Manual scan

**Q: Should SDK handle OpenRouter calls?**
A: Allow both - scanner only OR integrated client (user brings own key)

**Q: PII redaction option?**
A: Yes, if selected redaction can be done instead of blocking

**Q: Regional compliance (GDPR, HIPAA)?**
A: Not sure yet

---

### Round 4: Package Structure

**Q: Package name?**
A: Something like "odeshi"

**Q: Vendor namespace?**
A: Relucid (company name) → `Relucid\Odeshi`

**Q: Database storage?**
A: Support both host app's database AND standalone SQLite

**Q: Pattern storage?**
A: Hardcoded defaults + config overrides (remote sync for pro later)

**Q: Alert channels?**
A: Both Laravel notifications AND direct integrations (Slack, email, Discord)

**Q: Admin dashboard?**
A: Yes, basic web UI included

**Q: Open source?**
A: Open core - free SDK with pro features later

**Q: Distribution?**
A: Packagist (public) for future publishing

---

### Round 5: Technical Specifications

**Q: GitHub username/brand?**
A: Company is Relucid, product is Odeshi Watchdog

**Q: PHP version?**
A: Whatever works with Laravel 12 → PHP 8.2+

**Q: Laravel version?**
A: Laravel 12+

**Q: Admin UI auth?**
A: Layered approach - Gate/Policy + config IDs + custom middleware

**Q: Blocked response format?**
A: Configurable - exception OR result object

**Q: Rate limiting scope?**
A: Leave out for now, note for later

---

### Round 6: Final Details

**Q: Test prompt structure?**
A: Fixture-based JSON files organized by category (malicious/benign)

**Q: Monorepo or standalone?**
A: Standalone package repo

**Q: Project folder?**
A: New Laravel project created from watchdog directory

**Q: Git setup?**
A: Yes - .gitignore, main + develop branches, GitHub Actions CI

**Q: Packagist account?**
A: Not yet, prepare for future publishing

**Q: Pre-implementation docs?**
A: All (requirements, architecture, API design)

---

### Round 7: Patterns & Testing

**Q: Initial patterns - how comprehensive?**
A: Starter set (~50 patterns), iterate later

**Q: Testing framework?**
A: Pest (Laravel 12 default) + fixture-based test prompts

**Q: Documentation location?**
A: `/docs` folder with internal/public separation

---

### Round 8: Documentation Structure

**Q: Naming for doc folders?**
A:
```
documentation/
├── internal/
│   └── phases/
│       ├── phase-1-{feature-name}/
│       └── ...
└── public/
```

---

## Final Agreed Specifications

### Identity

| Attribute | Value |
|-----------|-------|
| Package Name | `relucid/odeshi` |
| Brand | Odeshi |
| Company | Relucid |
| PHP Namespace | `Relucid\Odeshi` |
| License | MIT (open core model) |

### Technical Requirements

| Attribute | Value |
|-----------|-------|
| PHP | 8.2+ |
| Laravel | 12+ |
| Testing | Pest + fixture-based prompts |
| Latency Budget | <50ms |
| Distribution | Packagist (future) |

### Detection Categories

| Category | Description |
|----------|-------------|
| `prompt_injection` | Override/ignore system instructions |
| `jailbreak` | Remove safety guardrails (DAN, evil mode) |
| `system_prompt_extraction` | Leak system prompt content |
| `role_manipulation` | Redefine AI identity/behavior |
| `encoding_bypass` | Base64, hex, unicode obfuscation |
| `context_overflow` | Push system prompt out of context |
| `instruction_delimiter` | Fake boundaries (`</system>`, `[END]`) |
| `multi_language_bypass` | Attacks in other languages |
| `pii.*` | Email, phone, SSN, credit card, address |

### Behavior Configuration

| Attribute | Value |
|-----------|-------|
| Severity Levels | low, medium, high, critical |
| Strictness Modes | strict, balanced, permissive |
| PII Actions | block, redact, alert, ignore |
| Error Verbosity | Vague (prod) / Detailed (dev) |
| Blocked Response | Exception or Result object (configurable) |

### Integration Methods

1. **Facade**: `Odeshi::scan($prompt)`
2. **Middleware**: `Route::middleware('odeshi')`
3. **Injection**: `Scanner` service via DI container

### Configuration Layers

```
1. Package defaults (hardcoded)
2. Environment variables
3. Config file (config/odeshi.php)
4. Database settings (runtime)
```

### Storage Options

- Host application database
- Standalone SQLite file
- Configurable per installation

### Alerting Channels

- Laravel Notifications (built-in)
- Slack (direct webhook)
- Email (direct)
- Discord (direct webhook)

### Admin Dashboard Features

- Blocked requests log (filterable)
- Threat statistics/charts
- Pattern management (view, enable/disable, add custom)
- Alert configuration
- Webhook logs

### Dashboard Authentication

- Gate/Policy based (default)
- Config-based user IDs
- Custom middleware group

---

## Implementation Phases

### Phase 1: Core Scanner
- Pattern matching engine
- PII detection
- Scanner service with `scan()` method
- Result objects
- Middleware integration
- Database migrations
- Configuration file
- ~50 starter patterns
- Pest test suite

### Phase 2: Dashboard
- Admin routes and controllers
- Views for logs, stats, patterns
- Filterable/searchable logs
- Basic threat charts
- Authentication integration

### Phase 3: Alerting
- Laravel notification integration
- Slack webhook
- Email integration
- Discord webhook
- Alert configuration UI

### Phase 4: OpenRouter Client
- HTTP client for OpenRouter API
- Wrapper (scan + send)
- BYOK support
- Response handling

---

## Deferred Features (Future/Pro)

| Feature | Phase |
|---------|-------|
| Response scanning | Phase 2+ |
| Token usage monitoring | Phase 2+ |
| Rate limiting | Phase 2+ |
| ML/AI classification | Phase 2+ |
| Remote pattern sync | Pro |
| User risk scores | Pro |
| Pattern effectiveness analytics | Pro |
| Real-time monitor | Pro |
| API gateway/billing | Pro |

---

## Project Structure

```
odeshi/
├── app/                          # Laravel test app
├── packages/
│   └── relucid/
│       └── odeshi/               # THE PACKAGE
│           ├── src/
│           ├── config/
│           ├── database/
│           ├── resources/
│           ├── routes/
│           └── tests/
├── documentation/
│   ├── internal/
│   │   ├── discovery-recap.md    # This file
│   │   └── phases/
│   │       ├── phase-1-core-scanner/
│   │       ├── phase-2-dashboard/
│   │       ├── phase-3-alerting/
│   │       └── phase-4-openrouter-client/
│   └── public/
├── .github/
│   └── workflows/
│       └── ci.yml
└── .gitignore
```

---

## Key Decisions Summary

1. **Start with SDK** - Design for future extraction to standalone service
2. **Pattern-first detection** - Fast, <10ms, expand to ML later
3. **Configurable everything** - Strictness, PII handling, error verbosity
4. **Three integration styles** - Facade, middleware, DI injection
5. **Layered config** - ENV → file → database for flexibility
6. **Open core model** - Free SDK, monetize via pro features
7. **Workbench development** - Package inside Laravel app for testing

---

## Original User Vision

> "An AI watchdog system that identifies and blocks malicious activity before it reaches your AI providers: Prompt injection attempts, Jailbreak patterns, PII exposure risks, Excessive token usage spikes"

The name "Odeshi" perfectly captures this vision - supernatural protection that doesn't leak or penetrate. The system acts as an impenetrable shield between users and AI providers.

---

*Document created: January 2026*
*Last updated: January 2026*
