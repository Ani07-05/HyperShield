/*
 * HyperShield - Main Interceptor (SHARED LIBRARY VERSION)
 * This version is compiled as a .so file and called by a Python launcher.
 */

#include "../include/hypershield.h"
#include <errno.h>

// CRITICAL CHANGE: This is the function that Python will call.
// It is "exported" so it's visible outside the library.
__attribute__((visibility("default")))
int hypershield_entry_point(const char *user, const char *command) {
    
    HyperShieldConfig config;
    load_config(&config);
    logger_init(config.log_level);
    
    PatternDatabase patterns;
    if (!load_patterns(&patterns)) {
        syslog(LOG_WARNING, "HyperShield: Pattern loading failed");
        if (config.fail_safe_block) {
            syslog(LOG_CRIT, "HyperShield: Patterns unavailable and fail_safe_block=1, denying access");
            fprintf(stderr, "[HyperShield] Configuration Error: Pattern database not loaded. Access denied (fail-safe mode).\n");
            logger_close();
            return 1; // DENY
        }
    }
    
    // CRITICAL CHANGE: We no longer check for an empty command here.
    // The Python launcher will handle that.
    
    if (config.log_all_commands) {
        syslog(LOG_DEBUG, "HyperShield: Command received from user %s: %s", user, command);
    }
    
    RiskLevel risk = classify_command(command, &patterns, &config);
    
    int final_decision = 1; // Default to DENY

    switch (risk) {
        case RISK_SAFE:
            log_event(LOG_INFO, user, command, "ALLOWED-SAFE");
            final_decision = 0; // ALLOW
            break;
            
        case RISK_SUSPICIOUS:
            log_event(LOG_WARNING, user, command, "ALLOWED-SUSPICIOUS");
            fprintf(stderr, "[HyperShield] WARNING: Suspicious command will be executed but has been logged.\n");
            final_decision = 0; // ALLOW
            break;
            
        case RISK_CRITICAL:
            log_event(LOG_NOTICE, user, command, "MFA-REQUIRED");
            
            fprintf(stderr, "\n========================================\n CRITICAL COMMAND DETECTED\n========================================\n Command: %s\n User: %s\n\n Multi-Factor Authentication Required\n========================================\n", command, user);
            
            if (verify_mfa(user, command, &config)) {
                log_event(LOG_INFO, user, command, "ALLOWED-MFA-VERIFIED");
                fprintf(stderr, "\n[OK] MFA verification successful. Executing command...\n");
                final_decision = 0; // ALLOW
            } else {
                log_event(LOG_ERR, user, command, "DENIED-MFA-FAILED");
                fprintf(stderr, "\n[BLOCKED] MFA verification failed. Command denied.\n");
                final_decision = 1; // DENY
            }
            break;
            
        default:
            log_event(LOG_ERR, user, command, "DENIED-UNKNOWN-RISK");
            final_decision = 1; // DENY
            break;
    }

    // Cleanup before returning
    if (patterns.patterns_compiled) {
        free_patterns(&patterns);
    }
    logger_close();
    
    // CRITICAL CHANGE: Return 0 for ALLOW, 1 for DENY.
    // We no longer call execl() here.
    return final_decision;
}
