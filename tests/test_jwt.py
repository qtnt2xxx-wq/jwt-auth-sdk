import unittest
import time
from jwt_auth.manager import JWTManager, TokenExpiredError, InvalidTokenError

class TestJWTManager(unittest.TestCase):
    def setUp(self):
        self.secret = "test-secret-key"
        self.manager = JWTManager(secret_key=self.secret, expiration_minutes=1)

    def test_create_and_verify(self):
        token = self.manager.create_token({"sub": "123", "name": "Alice"})
        self.assertIsInstance(token, str)
        
        payload = self.manager.verify_token(token)
        self.assertEqual(payload["sub"], "123")
        self.assertEqual(payload["name"], "Alice")

    def test_expired_token(self):
        manager_short = JWTManager(secret_key=self.secret, expiration_minutes=-1)
        token = manager_short.create_token({"sub": "123"})
        
        with self.assertRaises(TokenExpiredError):
            self.manager.verify_token(token)

    def test_invalid_signature(self):
        token = self.manager.create_token({"sub": "123"})
        manager_other = JWTManager(secret_key="wrong-secret", expiration_minutes=1)
        
        with self.assertRaises(InvalidTokenError):
            manager_other.verify_token(token)

    def test_revocation(self):
        token = self.manager.create_token({"sub": "123"})
        self.assertFalse(self.manager.is_revoked(token))
        
        self.manager.revoke_token(token)
        self.assertTrue(self.manager.is_revoked(token))
        
        with self.assertRaises(InvalidTokenError):
            self.manager.verify_token(token)

if __name__ == "__main__":
    unittest.main()
