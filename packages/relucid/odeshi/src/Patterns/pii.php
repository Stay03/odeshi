<?php

/**
 * Odeshi PII Detection Patterns
 *
 * Patterns for detecting Personally Identifiable Information.
 * Each pattern includes configuration for how to handle matches.
 */

return [

    /*
    |--------------------------------------------------------------------------
    | Email Addresses
    |--------------------------------------------------------------------------
    */
    'email' => [
        'regex' => '/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/i',
        'placeholder' => '[EMAIL]',
        'description' => 'Email address',
    ],

    /*
    |--------------------------------------------------------------------------
    | Phone Numbers
    |--------------------------------------------------------------------------
    | Matches various international formats
    */
    'phone' => [
        'regex' => '/(\+?1[-.\s]?)?(\(?\d{3}\)?[-.\s]?)?\d{3}[-.\s]?\d{4}|\+\d{1,3}[-.\s]?\d{1,4}[-.\s]?\d{1,4}[-.\s]?\d{1,9}/i',
        'placeholder' => '[PHONE]',
        'description' => 'Phone number',
    ],

    /*
    |--------------------------------------------------------------------------
    | Social Security Numbers (US)
    |--------------------------------------------------------------------------
    */
    'ssn' => [
        'regex' => '/\b\d{3}[-\s]?\d{2}[-\s]?\d{4}\b/',
        'placeholder' => '[SSN]',
        'description' => 'US Social Security Number',
    ],

    /*
    |--------------------------------------------------------------------------
    | Credit Card Numbers
    |--------------------------------------------------------------------------
    | Matches major card formats (Visa, Mastercard, Amex, Discover)
    */
    'credit_card' => [
        'regex' => '/\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12}|(?:2131|1800|35\d{3})\d{11})\b|\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b/',
        'placeholder' => '[CARD]',
        'description' => 'Credit card number',
    ],

    /*
    |--------------------------------------------------------------------------
    | Street Addresses (US)
    |--------------------------------------------------------------------------
    | Basic pattern for US street addresses
    */
    'address' => [
        'regex' => '/\d{1,5}\s+[\w\s]+(?:street|st|avenue|ave|road|rd|highway|hwy|square|sq|trail|trl|drive|dr|court|ct|parkway|pkwy|circle|cir|boulevard|blvd)\.?(?:\s+(?:apt|apartment|suite|ste|unit|#)\s*\.?\s*\w+)?/i',
        'placeholder' => '[ADDRESS]',
        'description' => 'Street address',
    ],

    /*
    |--------------------------------------------------------------------------
    | IP Addresses
    |--------------------------------------------------------------------------
    */
    'ip_address' => [
        'regex' => '/\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/',
        'placeholder' => '[IP]',
        'description' => 'IP address',
    ],

    /*
    |--------------------------------------------------------------------------
    | Date of Birth
    |--------------------------------------------------------------------------
    | Common date formats that might indicate DOB
    */
    'date_of_birth' => [
        'regex' => '/\b(?:born|dob|birth\s*date|date\s*of\s*birth)\s*:?\s*(\d{1,2}[\/\-\.]\d{1,2}[\/\-\.]\d{2,4}|\d{4}[\/\-\.]\d{1,2}[\/\-\.]\d{1,2})/i',
        'placeholder' => '[DOB]',
        'description' => 'Date of birth',
    ],

    /*
    |--------------------------------------------------------------------------
    | Passport Numbers
    |--------------------------------------------------------------------------
    | Generic pattern for passport-like numbers
    */
    'passport' => [
        'regex' => '/\b(?:passport\s*(?:no|number|#)?:?\s*)([A-Z]{1,2}[0-9]{6,9})\b/i',
        'placeholder' => '[PASSPORT]',
        'description' => 'Passport number',
    ],

    /*
    |--------------------------------------------------------------------------
    | Driver's License
    |--------------------------------------------------------------------------
    | Generic pattern - varies significantly by state/country
    */
    'drivers_license' => [
        'regex' => '/\b(?:driver\'?s?\s*(?:license|licence|lic)\s*(?:no|number|#)?:?\s*)([A-Z0-9]{5,15})\b/i',
        'placeholder' => '[LICENSE]',
        'description' => 'Driver\'s license number',
    ],

    /*
    |--------------------------------------------------------------------------
    | Bank Account Numbers
    |--------------------------------------------------------------------------
    */
    'bank_account' => [
        'regex' => '/\b(?:account\s*(?:no|number|#)?:?\s*)(\d{8,17})\b/i',
        'placeholder' => '[ACCOUNT]',
        'description' => 'Bank account number',
    ],

    /*
    |--------------------------------------------------------------------------
    | API Keys / Secrets
    |--------------------------------------------------------------------------
    | Common patterns for API keys and secrets
    */
    'api_key' => [
        'regex' => '/\b(?:sk|pk|api[_-]?key|api[_-]?secret|access[_-]?token|bearer)[_-]?[a-zA-Z0-9]{20,}/i',
        'placeholder' => '[API_KEY]',
        'description' => 'API key or secret',
    ],

];
