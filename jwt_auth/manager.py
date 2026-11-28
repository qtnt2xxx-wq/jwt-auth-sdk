class TokenExpiredError(Exception):
    pass

class InvalidTokenError(Exception):
    pass

class JWTManager:
    def __init__(self, secret_key: str, expiration_minutes: int = 60):
        self.secret_key = secret_key
        self.expiration_minutes = expiration_minutes
        self.revoked_tokens = set()

    def create_token(self, payload: dict) -> str:
        import time
        import hmac
        import hashlib
        import base64
        import json

        header = {"alg": "HS256", "typ": "JWT"}
        claims = payload.copy()
        now = time.time()
        claims["iat"] = now
        if self.expiration_minutes > 0:
            claims["exp"] = now + (self.expiration_minutes * 60)
        else:
            claims["exp"] = now + (self.expiration_minutes * 60) # negative expiration handling for tests

        def b64url(data: bytes) -> str:
            return base64.urlsafe_b64encode(data).rstrip(b"=").decode("utf-8")

        h_enc = b64url(json.dumps(header).encode("utf-8"))
        p_enc = b64url(json.dumps(claims).encode("utf-8"))
        msg = f"{h_enc}.{p_enc}"
        sig = hmac.new(self.secret_key.encode("utf-8"), msg.encode("utf-8"), hashlib.sha256).digest()
        s_enc = b64url(sig)
        return f"{msg}.{s_enc}"

    def verify_token(self, token: str) -> dict:
        import time
        import hmac
        import hashlib
        import base64
        import json

        if token in self.revoked_tokens:
            raise InvalidTokenError("Token has been revoked")

        parts = token.split(".")
        if len(parts) != 3:
            raise InvalidTokenError("Invalid token format")

        h_enc, p_enc, s_enc = parts
        msg = f"{h_enc}.{p_enc}"
        
        def b64decode_url(s: str) -> bytes:
            s += "=" * (-len(s) % 4)
            return base64.urlsafe_b64decode(s.encode("utf-8"))

        try:
            sig = b64decode_url(s_enc)
        except Exception:
            raise InvalidTokenError("Invalid signature encoding")

        expected_sig = hmac.new(self.secret_key.encode("utf-8"), msg.encode("utf-8"), hashlib.sha256).digest()
        if not hmac.compare_digest(sig, expected_sig):
            raise InvalidTokenError("Invalid signature")

        try:
            payload = json.loads(b64decode_url(p_enc).decode("utf-8"))
        except Exception:
            raise InvalidTokenError("Invalid payload encoding")

        exp = payload.get("exp")
        if exp and time.time() > exp:
            raise TokenExpiredError("Token has expired")

        return payload

    def revoke_token(self, token: str):
        self.revoked_tokens.add(token)

    def is_revoked(self, token: str) -> bool:
        return token in self.revoked_tokens
