"""
HyperShield MFA Service (Hardened)
TOTP-based MFA with challenge-response binding
"""

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import pyotp
import sqlite3
import uuid
from datetime import datetime
import uvicorn

app = FastAPI(title="HyperShield MFA Service", version="1.0.0")

DB_FILE = "hypershield_mfa.db"

def init_db():
    conn = sqlite3.connect(DB_FILE)
    conn.execute('''
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            totp_secret TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    conn.execute('''
        CREATE TABLE IF NOT EXISTS challenges (
            challenge_id TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            command TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            verified INTEGER DEFAULT 0,
            FOREIGN KEY (username) REFERENCES users(username)
        )
    ''')
    conn.commit()
    conn.close()
    print("[OK] Database initialized")

init_db()

# Models
class SetupRequest(BaseModel):
    username: str

class SetupResponse(BaseModel):
    username: str
    secret: str
    qr_uri: str
    message: str

class ChallengeRequest(BaseModel):
    user: str
    command: str

class ChallengeResponse(BaseModel):
    challenge_id: str
    message: str

class VerifyRequest(BaseModel):
    challenge_id: str
    code: str

class VerifyResponse(BaseModel):
    result: str
    message: str

@app.get("/")
def root():
    return {"service": "HyperShield MFA Service", "version": "1.0.0", "status": "running"}

@app.get("/health")
def health_check():
    return {"status": "ok"}

@app.post("/setup", response_model=SetupResponse)
def setup_user(req: SetupRequest):
    """Setup MFA for new user"""
    conn = sqlite3.connect(DB_FILE)
    
    cursor = conn.execute("SELECT username FROM users WHERE username = ?", (req.username,))
    if cursor.fetchone():
        conn.close()
        raise HTTPException(status_code=400, detail=f"User {req.username} already exists")
    
    secret = pyotp.random_base32()
    
    try:
        conn.execute("INSERT INTO users (username, totp_secret) VALUES (?, ?)", (req.username, secret))
        conn.commit()
    finally:
        conn.close()
    
    totp = pyotp.TOTP(secret)
    provisioning_uri = totp.provisioning_uri(name=req.username, issuer_name="HyperShield ESXi")
    
    print(f"[SETUP] User: {req.username}")
    print(f"[SETUP] Secret: {secret}")
    print(f"[SETUP] QR URI: {provisioning_uri}")
    print()
    
    return SetupResponse(
        username=req.username,
        secret=secret,
        qr_uri=provisioning_uri,
        message="Scan QR code with Google Authenticator"
    )

@app.post("/challenge", response_model=ChallengeResponse)
def create_challenge(req: ChallengeRequest):
    """
    Create MFA challenge
    NOTE: We do NOT store expected_code anymore
    """
    conn = sqlite3.connect(DB_FILE)
    
    cursor = conn.execute("SELECT totp_secret FROM users WHERE username = ?", (req.user,))
    row = cursor.fetchone()
    
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail=f"User {req.user} not found. Run /setup first.")
    
    # Create challenge WITHOUT storing expected_code
    challenge_id = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO challenges (challenge_id, username, command) VALUES (?, ?, ?)",
        (challenge_id, req.user, req.command)
    )
    conn.commit()
    conn.close()
    
    print(f"[CHALLENGE] user={req.user}, command={req.command[:50]}..., id={challenge_id}")
    
    return ChallengeResponse(
        challenge_id=challenge_id,
        message="Open Google Authenticator and enter code"
    )

@app.post("/verify", response_model=VerifyResponse)
def verify_code(req: VerifyRequest):
    """
    Verify TOTP code
    SECURITY: Only checks if code is valid for THIS user RIGHT NOW
    """
    conn = sqlite3.connect(DB_FILE)
    
    # Get challenge details
    cursor = conn.execute(
        "SELECT username, created_at, command, verified FROM challenges WHERE challenge_id = ?",
        (req.challenge_id,)
    )
    row = cursor.fetchone()
    
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Challenge not found")
    
    username, created_at, command, already_verified = row
    
    # Prevent challenge reuse
    if already_verified:
        conn.close()
        print(f"[VERIFY] DENIED - Challenge already used: {req.challenge_id}")
        return VerifyResponse(result="deny", message="Challenge already used")
    
    # Check expiration (2 minutes)
    created_time = datetime.fromisoformat(created_at)
    age_seconds = (datetime.utcnow() - created_time).total_seconds()
    
    if age_seconds > 120:
        conn.close()
        print(f"[VERIFY] DENIED - Expired (age: {age_seconds:.1f}s)")
        return VerifyResponse(result="deny", message="Challenge expired")
    
    # Get user's TOTP secret
    cursor = conn.execute("SELECT totp_secret FROM users WHERE username = ?", (username,))
    secret_row = cursor.fetchone()
    
    if not secret_row:
        conn.close()
        return VerifyResponse(result="deny", message="User not found")
    
    secret = secret_row[0]
    totp = pyotp.TOTP(secret)
    
    """
    SECURITY FIX: Single verification check
    
    OLD (VULNERABLE):
        if req.code == expected_code or totp.verify(req.code):
    
    NEW (SECURE):
        Only check if code is valid for THIS user RIGHT NOW
        No stored expected_code to compare against
    """
    
    # Verify code with 1-step window for clock drift
    if totp.verify(req.code, valid_window=1):
        # Mark as verified (prevent reuse)
        conn.execute(
            "UPDATE challenges SET verified = 1 WHERE challenge_id = ?",
            (req.challenge_id,)
        )
        conn.commit()
        conn.close()
        
        print(f"[VERIFY] SUCCESS - user={username}, command={command[:50]}...")
        
        return VerifyResponse(result="allow", message="Code verified")
    else:
        conn.close()
        print(f"[VERIFY] FAILED - user={username}, invalid code")
        return VerifyResponse(result="deny", message="Invalid code")

if __name__ == "__main__":
    print("=" * 50)
    print("HyperShield MFA Service (Hardened)")
    print("=" * 50)
    print("Starting on http://0.0.0.0:8000")
    print("")
    print("Security features:")
    print("  - Dynamic TOTP verification (no stored codes)")
    print("  - Challenge reuse prevention")
    print("  - 2-minute timeout")
    print("  - Clock drift tolerance (±30s)")
    print("")
    print("Endpoints:")
    print("  POST /setup      - Setup new user")
    print("  POST /challenge  - Create MFA challenge")
    print("  POST /verify     - Verify TOTP code")
    print("")
    print("Press Ctrl+C to stop")
    print("=" * 50)
    
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="info")
