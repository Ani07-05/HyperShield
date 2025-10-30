/*
 * HyperShield - ESXi MFA Gateway
 * Main Header File
 */

#ifndef HYPERSHIELD_H
#define HYPERSHIELD_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <syslog.h>
#include <regex.h>

/* ========================================
 * Constants
 * ======================================== */

#define HYPERSHIELD_VERSION "1.0.0"
#define MAX_COMMAND_LENGTH 4096
#define MAX_USER_LENGTH 256
#define MAX_URL_LENGTH 512
#define MAX_PATTERN_LENGTH 256
#define MAX_PATTERNS 100

#define CONFIG_FILE_PATH "/opt/hypershield/config.json"
#define PATTERNS_FILE_PATH "/opt/hypershield/patterns.json"

/* Default values if config file not found */
#define DEFAULT_MFA_URL "http://192.168.122.1:8000"
#define DEFAULT_MFA_TIMEOUT 120
#define DEFAULT_LOG_LEVEL LOG_INFO
#define DEFAULT_FAIL_SAFE_BLOCK 1

/* ========================================
 * Configuration Structure
 * ======================================== */

typedef struct {
    char mfa_service_url[MAX_URL_LENGTH];
    int mfa_timeout_seconds;
    int log_all_commands;
    int fail_safe_block;           // 1 = block on error, 0 = allow
    int log_level;                 // syslog constant (LOG_INFO, LOG_WARNING, etc)
} HyperShieldConfig;

/* ========================================
 * Pattern Storage Structure
 * ======================================== */

typedef struct {
    char critical_patterns[MAX_PATTERNS][MAX_PATTERN_LENGTH];
    regex_t critical_compiled[MAX_PATTERNS];  // Pre-compiled regexes
    int critical_count;
    
    char suspicious_patterns[MAX_PATTERNS][MAX_PATTERN_LENGTH];
    regex_t suspicious_compiled[MAX_PATTERNS];  // Pre-compiled regexes
    int suspicious_count;
    
    int patterns_compiled;  // Flag: 1 if compiled, 0 if not
} PatternDatabase;

/* ========================================
 * Risk Level Classification
 * ======================================== */

typedef enum {
    RISK_SAFE = 0,
    RISK_SUSPICIOUS = 1,
    RISK_CRITICAL = 2
} RiskLevel;

/* ========================================
 * MFA Verification Result
 * ======================================== */

typedef enum {
    MFA_SUCCESS = 0,
    MFA_FAILED = 1,
    MFA_TIMEOUT = 2,
    MFA_SERVICE_ERROR = 3
} MFAResult;

/* ========================================
 * Function Prototypes - Configuration
 * ======================================== */

/**
 * Load configuration from JSON file
 * @param config Pointer to config structure to populate
 * @return 1 on success, 0 on failure (uses defaults)
 */
int load_config(HyperShieldConfig *config);

/**
 * Initialize config with default values
 * @param config Pointer to config structure
 */
void init_default_config(HyperShieldConfig *config);

/**
 * Load patterns from JSON file and pre-compile regexes
 * @param patterns Pointer to pattern database to populate
 * @return 1 on success, 0 on failure
 */
int load_patterns(PatternDatabase *patterns);

/**
 * Free compiled regex patterns
 * @param patterns Pointer to pattern database
 */
void free_patterns(PatternDatabase *patterns);

/* ========================================
 * Function Prototypes - Pattern Matcher
 * ======================================== */

/**
 * Classify a command using pre-compiled patterns
 * @param command The command to classify
 * @param patterns Pointer to loaded pattern database with compiled regexes
 * @param config Pointer to config (for fail-safe behavior)
 * @return RiskLevel (SAFE, SUSPICIOUS, or CRITICAL)
 */
RiskLevel classify_command(const char *command, const PatternDatabase *patterns, const HyperShieldConfig *config);

/* ========================================
 * Function Prototypes - MFA Client
 * ======================================== */

int verify_mfa(const char *user, const char *command, const HyperShieldConfig *config);
char* create_mfa_challenge(const char *user, const char *command, const HyperShieldConfig *config);
MFAResult verify_mfa_code(const char *challenge_id, const char *code, const HyperShieldConfig *config);
int prompt_for_code(char *code, int timeout);

/* ========================================
 * Function Prototypes - Logger
 * ======================================== */

void logger_init(int log_level);
void log_event(int level, const char *user, const char *command, const char *decision);
void logger_close(void);

/* ========================================
 * Function Prototypes - Utilities
 * ======================================== */

/**
 * URL encode a string for HTTP requests
 * @param str String to encode
 * @return Encoded string (must be freed by caller)
 */
char* url_encode(const char *str);

#endif /* HYPERSHIELD_H */
