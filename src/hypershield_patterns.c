/*
 * HyperShield - Pattern Matcher (Optimized)
 * Classifies commands using pre-compiled regex patterns
 */

#include "../include/hypershield.h"

RiskLevel classify_command(const char *command, const PatternDatabase *patterns, const HyperShieldConfig *config) {
    if (!command) {
        return RISK_SAFE;
    }

    // Check if patterns are loaded and compiled
    if (!patterns || !patterns->patterns_compiled) {
        // No patterns loaded - respect fail_safe_block setting
        if (config && config->fail_safe_block) {
            // Fail-safe: BLOCK - treat unknown as critical
            syslog(LOG_CRIT, "HyperShield: No patterns loaded, fail-safe mode BLOCK - treating as CRITICAL");
            return RISK_CRITICAL;
        } else {
            // Fail-safe: ALLOW - treat unknown as safe
            syslog(LOG_WARNING, "HyperShield: No patterns loaded, fail-safe mode ALLOW - treating as SAFE");
            return RISK_SAFE;
        }
    }

    // Check critical patterns first (highest priority)
    // Use pre-compiled regexes - just regexec(), no regcomp()
    for (int i = 0; i < patterns->critical_count; i++) {
        int ret = regexec(&patterns->critical_compiled[i], command, 0, NULL, 0);

        if (ret == 0) {
            // Match found
            syslog(LOG_NOTICE, "HyperShield: Command matched critical pattern: %s", 
                   patterns->critical_patterns[i]);
            return RISK_CRITICAL;
        }
    }

    // Check suspicious patterns (medium priority)
    // Again, using pre-compiled regexes
    for (int i = 0; i < patterns->suspicious_count; i++) {
        int ret = regexec(&patterns->suspicious_compiled[i], command, 0, NULL, 0);

        if (ret == 0) {
            // Match found
            syslog(LOG_NOTICE, "HyperShield: Command matched suspicious pattern: %s", 
                   patterns->suspicious_patterns[i]);
            return RISK_SUSPICIOUS;
        }
    }

    // No matches - command is safe
    return RISK_SAFE;
}
