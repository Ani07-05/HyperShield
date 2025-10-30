#define _POSIX_C_SOURCE 200809L
/*
 * HyperShield - MFA Client (Hardened)
 * TOTP verification with fail-closed authentication
 */

#include "../include/hypershield.h"
#include <curl/curl.h>
#include <json-c/json.h>
#include <sys/select.h>
#include <errno.h>

// HTTP response buffer
struct response_buffer {
    char *data;
    size_t size;
};

// Callback for curl to write response data
static size_t write_callback(void *contents, size_t size, size_t nmemb, void *userp) {
    size_t realsize = size * nmemb;
    struct response_buffer *mem = (struct response_buffer *)userp;
    
    char *ptr = realloc(mem->data, mem->size + realsize + 1);
    if (!ptr) {
        syslog(LOG_ERR, "HyperShield: Out of memory in HTTP response");
        return 0;
    }
    
    mem->data = ptr;
    memcpy(&(mem->data[mem->size]), contents, realsize);
    mem->size += realsize;
    mem->data[mem->size] = 0;
    
    return realsize;
}

char* create_mfa_challenge(const char *user, const char *command, const HyperShieldConfig *config) {
    if (!user || !command || !config) {
        return NULL;
    }
    
    CURL *curl = curl_easy_init();
    if (!curl) {
        syslog(LOG_ERR, "HyperShield: Failed to initialize curl");
        return NULL;
    }
    
    // Build JSON payload
    struct json_object *jobj = json_object_new_object();
    json_object_object_add(jobj, "user", json_object_new_string(user));
    json_object_object_add(jobj, "command", json_object_new_string(command));
    
    const char *json_str = json_object_to_json_string(jobj);
    
    // Build URL
    char url[MAX_URL_LENGTH + 32];
    snprintf(url, sizeof(url), "%s/challenge", config->mfa_service_url);
    
    // Setup HTTP headers
    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "Content-Type: application/json");
    
    // Setup response buffer
    struct response_buffer response = {0};
    response.data = malloc(1);
    response.size = 0;
    
    // Configure curl
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_str);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, config->mfa_timeout_seconds);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response);
    
    // Perform request
    CURLcode res = curl_easy_perform(curl);
    
    // Cleanup curl
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    json_object_put(jobj);
    
    if (res != CURLE_OK) {
        syslog(LOG_ERR, "HyperShield: MFA challenge request failed: %s", 
               curl_easy_strerror(res));
        free(response.data);
        return NULL;
    }
    
    // Parse response JSON
    struct json_object *resp_json = json_tokener_parse(response.data);
    free(response.data);
    
    if (!resp_json) {
        syslog(LOG_ERR, "HyperShield: Failed to parse MFA challenge response");
        return NULL;
    }
    
    // Extract challenge_id
    struct json_object *cid_obj;
    if (!json_object_object_get_ex(resp_json, "challenge_id", &cid_obj)) {
        syslog(LOG_ERR, "HyperShield: No challenge_id in MFA response");
        json_object_put(resp_json);
        return NULL;
    }
    
    const char *challenge_id = json_object_get_string(cid_obj);
    char *result = strdup(challenge_id);
    
    json_object_put(resp_json);
    
    syslog(LOG_INFO, "HyperShield: MFA challenge created: %s", result);
    
    return result;
}

int prompt_for_code(char *code, int timeout) {
    if (!code) {
        return 0;
    }
    
    /*
     * Use select() for timeout instead of SIGALRM
     * This is signal-safe and doesn't conflict with libcurl or other libraries
     */
    
    printf("Enter 6-digit MFA code: ");
    fflush(stdout);
    
    fd_set rfds;
    struct timeval tv;
    
    FD_ZERO(&rfds);
    FD_SET(STDIN_FILENO, &rfds);
    
    tv.tv_sec = timeout;
    tv.tv_usec = 0;
    
    int retval = select(STDIN_FILENO + 1, &rfds, NULL, NULL, &tv);
    
    if (retval == -1) {
        syslog(LOG_ERR, "HyperShield: select() error: %s", strerror(errno));
        return 0;
    } else if (retval == 0) {
        // Timeout
        printf("\n[TIMEOUT] MFA prompt timed out after %d seconds\n", timeout);
        return 0;
    }
    
    // Data is available, read it
    if (fgets(code, 10, stdin) == NULL) {
        return 0;
    }
    
    // Remove newline
    size_t len = strlen(code);
    if (len > 0 && code[len-1] == '\n') {
        code[len-1] = '\0';
    }
    
    // Validate format (6 digits)
    if (strlen(code) != 6) {
        return 0;
    }
    
    for (int i = 0; i < 6; i++) {
        if (code[i] < '0' || code[i] > '9') {
            return 0;
        }
    }
    
    return 1;
}

MFAResult verify_mfa_code(const char *challenge_id, const char *code, const HyperShieldConfig *config) {
    if (!challenge_id || !code || !config) {
        return MFA_SERVICE_ERROR;
    }
    
    CURL *curl = curl_easy_init();
    if (!curl) {
        syslog(LOG_ERR, "HyperShield: Failed to initialize curl");
        return MFA_SERVICE_ERROR;
    }
    
    // Build JSON payload
    struct json_object *jobj = json_object_new_object();
    json_object_object_add(jobj, "challenge_id", json_object_new_string(challenge_id));
    json_object_object_add(jobj, "code", json_object_new_string(code));
    
    const char *json_str = json_object_to_json_string(jobj);
    
    // Build URL
    char url[MAX_URL_LENGTH + 32];
    snprintf(url, sizeof(url), "%s/verify", config->mfa_service_url);
    
    // Setup HTTP headers
    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "Content-Type: application/json");
    
    // Setup response buffer
    struct response_buffer response = {0};
    response.data = malloc(1);
    response.size = 0;
    
    // Configure curl
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_str);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 5L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response);
    
    // Perform request
    CURLcode res = curl_easy_perform(curl);
    
    // Cleanup curl
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    json_object_put(jobj);
    
    if (res != CURLE_OK) {
        syslog(LOG_ERR, "HyperShield: MFA verify request failed: %s", 
               curl_easy_strerror(res));
        free(response.data);
        return MFA_SERVICE_ERROR;
    }
    
    // Parse response JSON
    struct json_object *resp_json = json_tokener_parse(response.data);
    free(response.data);
    
    if (!resp_json) {
        syslog(LOG_ERR, "HyperShield: Failed to parse MFA verify response");
        return MFA_SERVICE_ERROR;
    }
    
    // Extract result
    struct json_object *result_obj;
    if (!json_object_object_get_ex(resp_json, "result", &result_obj)) {
        syslog(LOG_ERR, "HyperShield: No result in MFA verify response");
        json_object_put(resp_json);
        return MFA_SERVICE_ERROR;
    }
    
    const char *result_str = json_object_get_string(result_obj);
    MFAResult result;
    
    if (strcmp(result_str, "allow") == 0) {
        result = MFA_SUCCESS;
    } else if (strcmp(result_str, "deny") == 0) {
        result = MFA_FAILED;
    } else {
        result = MFA_SERVICE_ERROR;
    }
    
    json_object_put(resp_json);
    
    return result;
}

int verify_mfa(const char *user, const char *command, const HyperShieldConfig *config) {
    if (!user || !command || !config) {
        return 0;
    }
    
    /*
     * CRITICAL SECURITY PRINCIPLE: Fail-Closed Authentication
     * 
     * Authentication failures MUST always deny access, regardless of fail_safe_block.
     * The fail_safe_block setting is ONLY for configuration errors (missing patterns).
     * 
     * Runtime authentication errors (network down, service crashed, timeouts)
     * ALWAYS result in DENY. This is not configurable.
     * 
     * Why? If network goes down and we "fail open", an attacker can simply
     * unplug the network cable to bypass MFA completely.
     */
    
    // Step 1: Create challenge
    char *challenge_id = create_mfa_challenge(user, command, config);
    if (!challenge_id) {
        syslog(LOG_CRIT, "HyperShield: Failed to create MFA challenge - DENYING access");
        printf("\n[ERROR] MFA service unavailable - Command denied for security\n\n");
        
        // ALWAYS deny on authentication infrastructure failure
        // This is NOT affected by fail_safe_block
        return 0;
    }
    
    // Step 2: Prompt for code
    char code[10];
    if (!prompt_for_code(code, config->mfa_timeout_seconds)) {
        syslog(LOG_WARNING, "HyperShield: MFA prompt failed or timed out");
        free(challenge_id);
        return 0;
    }
    
    // Step 3: Verify code
    MFAResult result = verify_mfa_code(challenge_id, code, config);
    free(challenge_id);
    
    if (result == MFA_SUCCESS) {
        syslog(LOG_INFO, "HyperShield: MFA verification successful for user %s", user);
        return 1;
    } else {
        syslog(LOG_WARNING, "HyperShield: MFA verification failed for user %s (result=%d)", 
               user, result);
        return 0;
    }
}
