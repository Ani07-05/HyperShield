/*
 * HyperShield - Logger (Bulletproof)
 * Structured logging with untrusted data last
 */

#include "../include/hypershield.h"

void logger_init(int log_level) {
    // Open syslog connection
    openlog("HyperShield", LOG_PID | LOG_CONS, LOG_AUTH);
    
    // Set log level mask
    setlogmask(LOG_UPTO(log_level));
    
    syslog(LOG_INFO, "HyperShield v%s initialized", HYPERSHIELD_VERSION);
}

void log_event(int level, const char *user, const char *command, const char *decision) {
    if (!user || !command || !decision) {
        syslog(LOG_ERR, "HyperShield: log_event called with NULL parameter");
        return;
    }
    
    /*
     * Log format: user=<user> | decision=<decision> | command=<FULL_COMMAND>
     * 
     * Why this specific order?
     * 
     * 1. Trusted fields FIRST (user, decision):
     *    - These are controlled strings from our code
     *    - No special characters, no user input
     *    - Parser reads these normally with key=value logic
     * 
     * 2. Untrusted field LAST (command):
     *    - This contains arbitrary user input
     *    - Can have ANY characters including | and =
     *    - Parser reads everything after "command=" as the command
     *    - No escaping needed, no truncation, no ambiguity
     * 
     * Example log entry:
     *   user=root | decision=DENIED | command=echo "fake | user=attacker" && rm -rf /
     * 
     * Parser logic:
     *   1. Read "user=root" (simple key=value)
     *   2. Read "decision=DENIED" (simple key=value)
     *   3. Read everything after "command=" as the full command string
     * 
     * This is the standard format for structured logging with free-form fields.
     * Used by: Splunk, ELK, Datadog, and other enterprise SIEM systems.
     */
    
    syslog(level, "user=%s | decision=%s | command=%s", 
           user, decision, command);
}

void logger_close(void) {
    syslog(LOG_INFO, "HyperShield shutting down");
    closelog();
}
