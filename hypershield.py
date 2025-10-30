#!/usr/bin/python
"""
HyperShield - ESXi Command Protection with MFA (VIB Safe Version)
"""
import os
import sys
import json
import re
import urllib.request
import select
import syslog
import subprocess

CONFIG_PATH = '/opt/hypershield/config/config.json'
PATTERNS_PATH = '/opt/hypershield/config/patterns.json'
SYSLOG_IDENT = 'HyperShield'

# Emergency bypass for console access
IS_CONSOLE = not os.environ.get('SSH_CONNECTION')

def log_event(level, user, command, decision, message=""):
    try:
        syslog.openlog(ident=SYSLOG_IDENT, facility=syslog.LOG_AUTH)
        log_entry = f"user={user} | decision={decision} | msg={message} | command={command}"
        syslog.syslog(level, log_entry)
    except Exception:
        pass

def load_json_config(path, config_type):
    try:
        with open(path, 'r') as f:
            return json.load(f)
    except Exception as e:
        log_event(syslog.LOG_ERR, "system", "startup", "CONFIG_ERROR", 
                  f"Failed to load {config_type}: {e}")
        return None

def classify_command(command, patterns_config):
    if not patterns_config:
        return "DANGEROUS", "Fail-Safe: Patterns file missing"
    for pattern in patterns_config.get('safe_patterns', []):
        if re.search(pattern, command, re.IGNORECASE):
            return "SAFE", "Matched safe pattern"
    for pattern in patterns_config.get('dangerous_patterns', []):
        if re.search(pattern, command, re.IGNORECASE):
            return "DANGEROUS", "Matched dangerous pattern"
    return "UNKNOWN", "Command not on safe list"

def verify_mfa(user, command, config):
    mfa_url = config.get("mfa_service", {}).get("url")
    if not mfa_url:
        print("\n[ERROR] MFA URL not configured.\n", file=sys.stderr)
        return False
    try:
        challenge_data = json.dumps({"user": user, "command": command}).encode('utf-8')
        req = urllib.request.Request(f"{mfa_url}/challenge", data=challenge_data, headers={'Content-Type': 'application/json'})
        with urllib.request.urlopen(req, timeout=5) as resp:
            response = json.loads(resp.read().decode())
            challenge_id = response.get("challenge_id")
    except Exception as e:
        print(f"\n[ERROR] MFA service unavailable: {e}. Command DENIED.\n", file=sys.stderr)
        log_event(syslog.LOG_ERR, user, command, "MFA_SERVICE_ERROR", str(e))
        return False
    print(f"\n{'='*60}", file=sys.stderr)
    print("  CRITICAL COMMAND DETECTED - MFA REQUIRED", file=sys.stderr)
    print(f"{'='*60}", file=sys.stderr)
    print(f"Command: {command}", file=sys.stderr)
    print(f"User:    {user}", file=sys.stderr)
    print(f"\nOpen Google Authenticator and enter the 6-digit code", file=sys.stderr)
    print(f"Timeout: 120 seconds", file=sys.stderr)
    print(f"\nMFA Code: ", file=sys.stderr, end='')
    sys.stderr.flush()
    rlist, _, _ = select.select([sys.stdin], [], [], 120)
    if not rlist:
        print("\n[TIMEOUT] MFA prompt expired. Command DENIED.\n", file=sys.stderr)
        log_event(syslog.LOG_WARNING, user, command, "MFA_TIMEOUT", "No code entered")
        return False
    code = sys.stdin.readline().strip()
    try:
        verify_data = json.dumps({"challenge_id": challenge_id, "code": code}).encode('utf-8')
        req = urllib.request.Request(f"{mfa_url}/verify", data=verify_data, headers={'Content-Type': 'application/json'})
        with urllib.request.urlopen(req, timeout=5) as resp:
            response = json.loads(resp.read().decode())
            if response.get("result") == "allow":
                print(f"\n[SUCCESS] MFA verified. Executing command...\n", file=sys.stderr)
                log_event(syslog.LOG_INFO, user, command, "MFA_SUCCESS", "Command allowed")
                return True
            else:
                print(f"\n[DENIED] Invalid MFA code. Command BLOCKED.\n", file=sys.stderr)
                log_event(syslog.LOG_WARNING, user, command, "MFA_FAILED", "Invalid code")
                return False
    except Exception as e:
        print(f"\n[ERROR] MFA verification failed: {e}. Command DENIED.\n", file=sys.stderr)
        log_event(syslog.LOG_ERR, user, command, "MFA_VERIFY_ERROR", str(e))
        return False

def execute_command(command):
    try:
        result = subprocess.run(command, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if result.stdout:
            print(result.stdout, end='')
        if result.stderr:
            print(result.stderr, end='', file=sys.stderr)
        return result.returncode
    except Exception as e:
        print(f"Error executing command: {e}", file=sys.stderr)
        return 1

def main():
    if IS_CONSOLE:
        os.execv('/bin/sh', ['sh'])
        return
    user = os.environ.get('USER', 'unknown')
    command = os.environ.get('SSH_ORIGINAL_COMMAND', '')
    if not command:
        os.execv('/bin/sh', ['sh', '-l'])
        return
    config = load_json_config(CONFIG_PATH, "config")
    patterns_config = load_json_config(PATTERNS_PATH, "patterns")
    if not config:
        print("[ERROR] Cannot load configuration. Command DENIED.", file=sys.stderr)
        log_event(syslog.LOG_CRIT, user, command, "CONFIG_MISSING", "Security fail-safe")
        sys.exit(1)
    classification, reason = classify_command(command, patterns_config)
    log_event(syslog.LOG_INFO, user, command, classification, reason)
    if classification == "SAFE":
        sys.exit(execute_command(command))
    elif classification in ["DANGEROUS", "UNKNOWN"]:
        if verify_mfa(user, command, config):
            sys.exit(execute_command(command))
        else:
            print("\n[BLOCKED] Command execution prevented by HyperShield\n", file=sys.stderr)
            log_event(syslog.LOG_ALERT, user, command, "BLOCKED", "MFA verification failed")
            sys.exit(1)
    else:
        print("[ERROR] Internal classification error", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
