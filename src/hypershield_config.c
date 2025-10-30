/*
 * HyperShield - Configuration Loader
 * Loads config.json and patterns.json with pre-compiled regexes
 */

#include "../include/hypershield.h"
#include <json-c/json.h>

void init_default_config(HyperShieldConfig *config) {
    if (!config) return;
    
    // Set default values
    snprintf(config->mfa_service_url, MAX_URL_LENGTH, "%s", DEFAULT_MFA_URL);
    config->mfa_timeout_seconds = DEFAULT_MFA_TIMEOUT;
    config->log_all_commands = 1;
    config->fail_safe_block = DEFAULT_FAIL_SAFE_BLOCK;
    config->log_level = DEFAULT_LOG_LEVEL;
    
    syslog(LOG_INFO, "HyperShield: Using default configuration");
}

int load_config(HyperShieldConfig *config) {
    if (!config) return 0;
    
    // Initialize with defaults first
    init_default_config(config);
    
    // Try to open config file
    FILE *fp = fopen(CONFIG_FILE_PATH, "r");
    if (!fp) {
        syslog(LOG_WARNING, "HyperShield: Config file not found at %s, using defaults", 
               CONFIG_FILE_PATH);
        return 0;
    }
    
    // Read entire file into buffer
    fseek(fp, 0, SEEK_END);
    long file_size = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    
    char *json_str = malloc(file_size + 1);
    if (!json_str) {
        fclose(fp);
        syslog(LOG_ERR, "HyperShield: Failed to allocate memory for config");
        return 0;
    }
    
    size_t read_size = fread(json_str, 1, file_size, fp);
    json_str[read_size] = '\0';
    fclose(fp);
    
    // Parse JSON
    struct json_object *root = json_tokener_parse(json_str);
    free(json_str);
    
    if (!root) {
        syslog(LOG_ERR, "HyperShield: Failed to parse config JSON");
        return 0;
    }
    
    // Extract mfa_service configuration
    struct json_object *mfa_service_obj;
    if (json_object_object_get_ex(root, "mfa_service", &mfa_service_obj)) {
        struct json_object *url_obj;
        if (json_object_object_get_ex(mfa_service_obj, "url", &url_obj)) {
            const char *url = json_object_get_string(url_obj);
            snprintf(config->mfa_service_url, MAX_URL_LENGTH, "%s", url);
        }
        
        struct json_object *timeout_obj;
        if (json_object_object_get_ex(mfa_service_obj, "timeout", &timeout_obj)) {
            config->mfa_timeout_seconds = json_object_get_int(timeout_obj);
        }
    }
    
    // Extract interception configuration
    struct json_object *interception_obj;
    if (json_object_object_get_ex(root, "interception", &interception_obj)) {
        struct json_object *log_all_obj;
        if (json_object_object_get_ex(interception_obj, "log_all_commands", &log_all_obj)) {
            config->log_all_commands = json_object_get_boolean(log_all_obj);
        }
        
        struct json_object *fail_safe_obj;
        if (json_object_object_get_ex(interception_obj, "fail_safe_mode", &fail_safe_obj)) {
            const char *mode = json_object_get_string(fail_safe_obj);
            config->fail_safe_block = (strcmp(mode, "block") == 0) ? 1 : 0;
        }
        
        struct json_object *timeout_obj;
        if (json_object_object_get_ex(interception_obj, "mfa_timeout", &timeout_obj)) {
            config->mfa_timeout_seconds = json_object_get_int(timeout_obj);
        }
    }
    
    // Extract logging configuration
    struct json_object *logging_obj;
    if (json_object_object_get_ex(root, "logging", &logging_obj)) {
        struct json_object *level_obj;
        if (json_object_object_get_ex(logging_obj, "level", &level_obj)) {
            const char *level_str = json_object_get_string(level_obj);
            
            // Convert string to syslog constant
            if (strcmp(level_str, "DEBUG") == 0) {
                config->log_level = LOG_DEBUG;
            } else if (strcmp(level_str, "INFO") == 0) {
                config->log_level = LOG_INFO;
            } else if (strcmp(level_str, "WARNING") == 0) {
                config->log_level = LOG_WARNING;
            } else if (strcmp(level_str, "ERROR") == 0) {
                config->log_level = LOG_ERR;
            } else if (strcmp(level_str, "CRITICAL") == 0) {
                config->log_level = LOG_CRIT;
            }
        }
    }
    
    json_object_put(root);
    
    syslog(LOG_INFO, "HyperShield: Configuration loaded from %s", CONFIG_FILE_PATH);
    syslog(LOG_INFO, "HyperShield: MFA Service URL: %s", config->mfa_service_url);
    syslog(LOG_INFO, "HyperShield: Fail-safe mode: %s", 
           config->fail_safe_block ? "BLOCK" : "ALLOW");
    
    return 1;
}

int load_patterns(PatternDatabase *patterns) {
    if (!patterns) return 0;
    
    // Initialize
    patterns->critical_count = 0;
    patterns->suspicious_count = 0;
    patterns->patterns_compiled = 0;
    
    // Try to open patterns file
    FILE *fp = fopen(PATTERNS_FILE_PATH, "r");
    if (!fp) {
        syslog(LOG_WARNING, "HyperShield: Patterns file not found at %s", 
               PATTERNS_FILE_PATH);
        return 0;
    }
    
    // Read entire file
    fseek(fp, 0, SEEK_END);
    long file_size = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    
    char *json_str = malloc(file_size + 1);
    if (!json_str) {
        fclose(fp);
        syslog(LOG_ERR, "HyperShield: Failed to allocate memory for patterns");
        return 0;
    }
    
    size_t read_size = fread(json_str, 1, file_size, fp);
    json_str[read_size] = '\0';
    fclose(fp);
    
    // Parse JSON
    struct json_object *root = json_tokener_parse(json_str);
    free(json_str);
    
    if (!root) {
        syslog(LOG_ERR, "HyperShield: Failed to parse patterns JSON");
        return 0;
    }
    
    // Load and compile critical patterns
    struct json_object *critical_array;
    if (json_object_object_get_ex(root, "critical_patterns", &critical_array)) {
        int array_len = json_object_array_length(critical_array);
        
        for (int i = 0; i < array_len && i < MAX_PATTERNS; i++) {
            struct json_object *pattern_obj = json_object_array_get_idx(critical_array, i);
            const char *pattern = json_object_get_string(pattern_obj);
            
            // Store pattern string
            snprintf(patterns->critical_patterns[i], MAX_PATTERN_LENGTH, "%s", pattern);
            
            // Pre-compile regex
            int ret = regcomp(&patterns->critical_compiled[i], pattern, 
                             REG_EXTENDED | REG_NOSUB | REG_ICASE);
            
            if (ret != 0) {
                char error_buf[256];
                regerror(ret, &patterns->critical_compiled[i], error_buf, sizeof(error_buf));
                syslog(LOG_ERR, "HyperShield: Failed to compile critical pattern '%s': %s", 
                       pattern, error_buf);
                continue;  // Skip this pattern
            }
            
            patterns->critical_count++;
        }
    }
    
    // Load and compile suspicious patterns
    struct json_object *suspicious_array;
    if (json_object_object_get_ex(root, "suspicious_patterns", &suspicious_array)) {
        int array_len = json_object_array_length(suspicious_array);
        
        for (int i = 0; i < array_len && i < MAX_PATTERNS; i++) {
            struct json_object *pattern_obj = json_object_array_get_idx(suspicious_array, i);
            const char *pattern = json_object_get_string(pattern_obj);
            
            // Store pattern string
            snprintf(patterns->suspicious_patterns[i], MAX_PATTERN_LENGTH, "%s", pattern);
            
            // Pre-compile regex
            int ret = regcomp(&patterns->suspicious_compiled[i], pattern, 
                             REG_EXTENDED | REG_NOSUB | REG_ICASE);
            
            if (ret != 0) {
                char error_buf[256];
                regerror(ret, &patterns->suspicious_compiled[i], error_buf, sizeof(error_buf));
                syslog(LOG_ERR, "HyperShield: Failed to compile suspicious pattern '%s': %s", 
                       pattern, error_buf);
                continue;  // Skip this pattern
            }
            
            patterns->suspicious_count++;
        }
    }
    
    json_object_put(root);
    
    patterns->patterns_compiled = 1;
    
    syslog(LOG_INFO, "HyperShield: Loaded and compiled %d critical patterns, %d suspicious patterns",
           patterns->critical_count, patterns->suspicious_count);
    
    return 1;
}

void free_patterns(PatternDatabase *patterns) {
    if (!patterns || !patterns->patterns_compiled) {
        return;
    }
    
    // Free compiled critical patterns
    for (int i = 0; i < patterns->critical_count; i++) {
        regfree(&patterns->critical_compiled[i]);
    }
    
    // Free compiled suspicious patterns
    for (int i = 0; i < patterns->suspicious_count; i++) {
        regfree(&patterns->suspicious_compiled[i]);
    }
    
    patterns->patterns_compiled = 0;
    
    syslog(LOG_INFO, "HyperShield: Freed compiled patterns");
}
