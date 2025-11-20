import hashlib
import os
import base64

class HashPasswordClient:
    def __init__(self, iteration_count: int = 100_000, salt_length: int = 16):
        self.iteration_count = iteration_count
        self.salt_length = salt_length

    def hash_password(self, raw_password: str) -> str:
        salt = os.urandom(self.salt_length)
        dk = hashlib.pbkdf2_hmac(
            'sha256',
            raw_password.encode(),
            salt,
            self.iteration_count
        )
        return f"{self.iteration_count}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"

    def validate_password(self, input_password: str, hashed_password: str) -> bool:
        try:
            iteration_str, salt_b64, hash_b64 = hashed_password.split('$')
            iterations = int(iteration_str)
            salt = base64.b64decode(salt_b64)
            hash_orig = base64.b64decode(hash_b64)

            new_hash = hashlib.pbkdf2_hmac(
                'sha256',
                input_password.encode(),
                salt,
                iterations
            )
            return hashlib.compare_digest(new_hash, hash_orig)
        except Exception:
            return False