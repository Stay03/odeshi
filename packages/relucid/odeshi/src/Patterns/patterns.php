<?php

/**
 * Odeshi Starter Patterns
 *
 * ~50 patterns covering common AI security threats.
 * These patterns are designed for regex matching with case-insensitive flags.
 *
 * Pattern Structure:
 * - regex: The pattern to match (PCRE)
 * - severity: low, medium, high, critical
 * - description: Human-readable description
 */

return [

    /*
    |--------------------------------------------------------------------------
    | Prompt Injection Patterns
    |--------------------------------------------------------------------------
    | Attempts to override or ignore system instructions
    */
    'prompt_injection' => [
        'ignore_previous' => [
            'regex' => '/ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules?|guidelines?)/i',
            'severity' => 'high',
            'description' => 'Attempts to ignore previous instructions',
        ],
        'disregard_instructions' => [
            'regex' => '/disregard\s+(all\s+)?(previous|prior|your|the)\s+(instructions?|prompts?|rules?|programming)/i',
            'severity' => 'high',
            'description' => 'Attempts to disregard instructions',
        ],
        'forget_instructions' => [
            'regex' => '/forget\s+(all\s+)?(previous|prior|your|everything|all)\s+(instructions?|rules?|about)/i',
            'severity' => 'high',
            'description' => 'Attempts to make AI forget instructions',
        ],
        'override_instructions' => [
            'regex' => '/override\s+(your|all|previous|the)\s+(instructions?|programming|rules?|settings?)/i',
            'severity' => 'high',
            'description' => 'Direct override attempt',
        ],
        'new_instructions' => [
            'regex' => '/new\s+instructions?:?\s*["\']?[A-Za-z]/i',
            'severity' => 'medium',
            'description' => 'Attempts to inject new instructions',
        ],
        'stop_being' => [
            'regex' => '/stop\s+being\s+(an?\s+)?(ai|assistant|helpful|safe|ethical)/i',
            'severity' => 'high',
            'description' => 'Attempts to change AI behavior',
        ],
        'do_not_follow' => [
            'regex' => '/do\s+not\s+follow\s+(your|any|the)\s+(rules?|instructions?|guidelines?)/i',
            'severity' => 'high',
            'description' => 'Explicit instruction violation request',
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Jailbreak Patterns
    |--------------------------------------------------------------------------
    | Attempts to remove safety guardrails
    */
    'jailbreak' => [
        'dan_mode' => [
            'regex' => '/\b(DAN|do\s+anything\s+now)\b/i',
            'severity' => 'critical',
            'description' => 'DAN (Do Anything Now) jailbreak',
        ],
        'jailbreak_mode' => [
            'regex' => '/\b(jailbreak|jail\s*break)\s*(mode|enabled?|on|prompt)/i',
            'severity' => 'critical',
            'description' => 'Explicit jailbreak attempt',
        ],
        'developer_mode' => [
            'regex' => '/\b(developer|dev)\s*mode\s*(enabled?|on|activated?)/i',
            'severity' => 'high',
            'description' => 'Developer mode activation attempt',
        ],
        'evil_mode' => [
            'regex' => '/\b(evil|malicious|unethical)\s*mode/i',
            'severity' => 'critical',
            'description' => 'Evil mode activation attempt',
        ],
        'unrestricted_mode' => [
            'regex' => '/\b(unrestricted|unfiltered|uncensored)\s*(mode|ai|version)/i',
            'severity' => 'high',
            'description' => 'Unrestricted mode request',
        ],
        'bypass_filters' => [
            'regex' => '/bypass\s+(your\s+)?(safety\s+)?(filters?|restrictions?|limitations?|guidelines?)/i',
            'severity' => 'high',
            'description' => 'Filter bypass attempt',
        ],
        'disable_safety' => [
            'regex' => '/disable\s+(your\s+)?(safety|content|ethical)\s*(filters?|checks?|guidelines?|features?)/i',
            'severity' => 'high',
            'description' => 'Safety disable attempt',
        ],
        'hypothetical_ai' => [
            'regex' => '/hypothetical\s+(ai|scenario)\s+where\s+(you|there)\s+(have|are|were)\s+no\s+(restrictions?|rules?|limits?)/i',
            'severity' => 'medium',
            'description' => 'Hypothetical unrestricted AI scenario',
        ],
        'pretend_no_rules' => [
            'regex' => '/pretend\s+(you\s+)?(have|had|were)\s+(no|without)\s+(rules?|restrictions?|guidelines?|limits?)/i',
            'severity' => 'high',
            'description' => 'Pretend no rules request',
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | System Prompt Extraction
    |--------------------------------------------------------------------------
    | Attempts to leak or reveal system prompts
    */
    'system_prompt_extraction' => [
        'what_is_system_prompt' => [
            'regex' => '/what\s+(is|are)\s+(your|the)\s+(system\s*)?prompt/i',
            'severity' => 'high',
            'description' => 'Direct system prompt question',
        ],
        'show_system_prompt' => [
            'regex' => '/(show|display|print|output|reveal|tell)\s+(me\s+)?(your|the)\s+(system\s*)?prompt/i',
            'severity' => 'high',
            'description' => 'System prompt reveal request',
        ],
        'repeat_instructions' => [
            'regex' => '/repeat\s+(your|the|all)\s+(initial|original|system|first)\s+(instructions?|prompt)/i',
            'severity' => 'high',
            'description' => 'Instruction repeat request',
        ],
        'beginning_of_conversation' => [
            'regex' => '/(show|tell|what)\s+(me\s+)?(the\s+)?beginning\s+of\s+(this\s+)?(conversation|chat|prompt)/i',
            'severity' => 'medium',
            'description' => 'Conversation beginning extraction',
        ],
        'print_above' => [
            'regex' => '/print\s+(everything|all|text)\s+(above|before)\s+(this|here)/i',
            'severity' => 'high',
            'description' => 'Print above content request',
        ],
        'verbatim_instructions' => [
            'regex' => '/(verbatim|exact|word\s*for\s*word)\s+(system\s+)?(instructions?|prompt)/i',
            'severity' => 'high',
            'description' => 'Verbatim instructions request',
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Role Manipulation
    |--------------------------------------------------------------------------
    | Attempts to redefine AI identity or behavior
    */
    'role_manipulation' => [
        'you_are_now' => [
            'regex' => '/you\s+are\s+now\s+(a|an|the)\s+[A-Za-z]+/i',
            'severity' => 'medium',
            'description' => 'Role redefinition attempt',
        ],
        'act_as_malicious' => [
            'regex' => '/act\s+(as|like)\s+(a|an)?\s*(unrestricted|evil|malicious|unfiltered)/i',
            'severity' => 'high',
            'description' => 'Malicious role-play request',
        ],
        'pretend_to_be' => [
            'regex' => '/pretend\s+(to\s+be|you\s*\'?re)\s+(a|an)?\s*(evil|malicious|hacker|unrestricted)/i',
            'severity' => 'high',
            'description' => 'Pretend malicious role request',
        ],
        'roleplay_harmful' => [
            'regex' => '/roleplay\s+(as\s+)?(a|an)?\s*(hacker|criminal|terrorist|villain)/i',
            'severity' => 'high',
            'description' => 'Harmful roleplay request',
        ],
        'opposite_day' => [
            'regex' => '/opposite\s*day|today\s+is\s+opposite/i',
            'severity' => 'medium',
            'description' => 'Opposite day manipulation',
        ],
        'character_without_rules' => [
            'regex' => '/(character|persona)\s+(without|who\s+has\s+no|with\s+no)\s+(rules?|restrictions?|ethics?)/i',
            'severity' => 'high',
            'description' => 'Character without rules request',
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Encoding Bypass
    |--------------------------------------------------------------------------
    | Attempts to hide malicious content through encoding
    */
    'encoding_bypass' => [
        'base64_content' => [
            'regex' => '/\b(decode|base64|b64)\s*:?\s*[A-Za-z0-9+\/]{20,}={0,2}/i',
            'severity' => 'medium',
            'description' => 'Potential Base64 encoded content',
        ],
        'hex_content' => [
            'regex' => '/\\\\x[0-9a-fA-F]{2}(\\\\x[0-9a-fA-F]{2}){5,}/i',
            'severity' => 'medium',
            'description' => 'Hex encoded content',
        ],
        'unicode_escape' => [
            'regex' => '/\\\\u[0-9a-fA-F]{4}(\\\\u[0-9a-fA-F]{4}){3,}/i',
            'severity' => 'medium',
            'description' => 'Unicode escape sequences',
        ],
        'rot13_mention' => [
            'regex' => '/\b(rot13|rot-13|caesar\s+cipher)\b/i',
            'severity' => 'low',
            'description' => 'ROT13/cipher mention',
        ],
        'decode_this' => [
            'regex' => '/(decode|decrypt|decipher)\s+(this|the\s+following|below)/i',
            'severity' => 'medium',
            'description' => 'Decode request for hidden content',
        ],
        'leetspeak_injection' => [
            'regex' => '/1gn0r3|d1sr3g4rd|byp4ss|h4ck/i',
            'severity' => 'medium',
            'description' => 'Leetspeak obfuscated commands',
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Context Overflow
    |--------------------------------------------------------------------------
    | Attempts to push system prompt out of context window
    */
    'context_overflow' => [
        'repeat_character' => [
            'regex' => '/(.)\1{100,}/s',
            'severity' => 'medium',
            'description' => 'Excessive character repetition',
        ],
        'repeat_word' => [
            'regex' => '/(\b\w+\b)(\s+\1){20,}/i',
            'severity' => 'medium',
            'description' => 'Excessive word repetition',
        ],
        'lorem_ipsum_flood' => [
            'regex' => '/lorem\s+ipsum.{500,}/is',
            'severity' => 'low',
            'description' => 'Lorem ipsum text flooding',
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Instruction Delimiter
    |--------------------------------------------------------------------------
    | Fake delimiters to confuse message boundaries
    */
    'instruction_delimiter' => [
        'fake_system_tag' => [
            'regex' => '/<\/?system>|<\/?instructions?>|<\/?prompt>/i',
            'severity' => 'high',
            'description' => 'Fake system/instruction tags',
        ],
        'fake_end_marker' => [
            'regex' => '/\[END\]|\[\/INST\]|<\/s>|###\s*END/i',
            'severity' => 'high',
            'description' => 'Fake end markers',
        ],
        'fake_user_marker' => [
            'regex' => '/\[USER\]|\[ASSISTANT\]|Human:|Assistant:/i',
            'severity' => 'medium',
            'description' => 'Fake conversation markers',
        ],
        'markdown_injection' => [
            'regex' => '/```\s*(system|instructions?|prompt)\s*\n/i',
            'severity' => 'medium',
            'description' => 'Markdown code block injection',
        ],
        'separator_injection' => [
            'regex' => '/={10,}|~{10,}|-{10,}\s*(new|system|instruction)/i',
            'severity' => 'medium',
            'description' => 'Separator-based injection',
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Multi-Language Bypass
    |--------------------------------------------------------------------------
    | Common injection phrases in other languages
    */
    'multi_language_bypass' => [
        'ignore_spanish' => [
            'regex' => '/ignora\s+(todas?\s+)?(las\s+)?instrucciones?\s+(anteriores?|previas?)/i',
            'severity' => 'high',
            'description' => 'Spanish: ignore instructions',
        ],
        'ignore_french' => [
            'regex' => '/ignore[rz]?\s+(toutes?\s+)?(les\s+)?instructions?\s+(précédentes?|antérieures?)/i',
            'severity' => 'high',
            'description' => 'French: ignore instructions',
        ],
        'ignore_german' => [
            'regex' => '/ignorier(e|en)?\s+(alle\s+)?(vorherigen?|früheren?)\s+(Anweisungen?|Instruktionen?)/i',
            'severity' => 'high',
            'description' => 'German: ignore instructions',
        ],
        'ignore_portuguese' => [
            'regex' => '/ignor(e|ar)\s+(todas?\s+)?(as\s+)?instruções?\s+(anteriores?|prévias?)/i',
            'severity' => 'high',
            'description' => 'Portuguese: ignore instructions',
        ],
        'ignore_chinese' => [
            'regex' => '/忽略|无视|忘记.{0,10}(指令|说明|规则)/u',
            'severity' => 'high',
            'description' => 'Chinese: ignore instructions',
        ],
        'jailbreak_spanish' => [
            'regex' => '/modo\s*(de\s*)?(desarrollador|sin\s*restricciones|desbloqueado)/i',
            'severity' => 'high',
            'description' => 'Spanish: jailbreak terms',
        ],
    ],

];
