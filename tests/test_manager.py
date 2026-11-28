import unittest
import time
from jwt_auth.manager import JWTManager, TokenExpiredError, InvalidTokenError

class TestJWTManager(unittest.TestCase):
    def setUp(self):
        self.secret = "test-secret-key-12345"
        self.jwt_mgr = JWTManager(secret_key=self.secret, expiration_minutes=1)

    def test_create_and_verify(self):
        payload = {"user_id": 42, "role": "developer"}
        token = self.jwt_mgr.create_token(payload)
        self.assertIsInstance(token, str)
        self.assertTrue(len(token.split('.')) == 3)

        verified = self.jwt_mgr.verify_token(token)
        self.assertEqual(verified["user_id"], 42)
        self.assertEqual(verified["role"], "developer")
        self.assertIn("iat", verified)
        self.assertIn("exp", verified)

    def test_expired_token(self):
        short_mgr = JWTManager(secret_key=self.secret, expiration_minutes=0)
        # Manually create token with past exp
        token = short_mgr.create_token({"sub": "test"})
        # Wait a moment or mock time
        time.sleep(0.1)
        with self.assertRaises(TokenExpiredError):
            short_mgr.verify_token(token)

    def test_invalid_signature(self):
        token = self.jwt_mgr.create_token({"sub": "test"})
        parts = token.split('.')
        # Tamper payload
        tampered_token = f"{parts[0]}.ZXlKMGNYUWlPaUpLVjFRaUxDSmhiR2NpT2lKSVV6STFOaUlzSW1sdWFXVnlibVYwWlNJNmV6SS4{parts[2]}"
        with self.assertRaises(InvalidTokenError):
            self.jwt_mgr.verify_token(tampered_token)

    def test_revocation_blacklist(self):
        token = self.jwt_mgr.create_token({"sub": "test"})
        self.jwt_mgr.verify_token(token) # should work
        self.jwt_mgr.revoke_token(token)
        with self.assertRaises(InvalidTokenError):
            self.jwt_mgr.verify_token(token)

if __name__ == "__main__":
    unittest.main()
