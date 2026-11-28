# JWT Auth SDK

A lightweight, secure Python SDK for JSON Web Token (JWT) generation, validation, and token revocation management.

## Features
- **Token Generation**: Create robust signed JWTs with customizable expiration.
- **Verification**: Strict validation of signatures, expiration times (`exp`), and issued-at times (`iat`).
- **Revocation List**: In-memory and extensible token blacklisting/revocation.
- **Exceptions**: Clear error handling (`TokenExpiredError`, `InvalidTokenError`).

## Installation
```bash
pip install .
```

## Quick Start
```python
from jwt_auth import JWTManager

manager = JWTManager(secret_key="your-secret-key", expiration_minutes=60)

# Create token
token = manager.create_token({"sub": "user_456", "role": "admin"})
print("Token:", token)

# Verify token
try:
    payload = manager.verify_token(token)
    print("Decoded:", payload)
except Exception as e:
    print("Error:", e)

# Revoke token
manager.revoke_token(token)
```
