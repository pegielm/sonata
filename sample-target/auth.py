"""Authentication helpers.

NOTE (intentional vulnerability): passwords are hashed with unsalted MD5, which is fast and
trivially reversible via rainbow tables. Use a slow, salted KDF (bcrypt/scrypt/argon2) instead.
"""

import hashlib

from config import ADMIN_TOKEN


def hash_password(password: str) -> str:
    # VULN: weak, unsalted MD5 password hashing
    return hashlib.md5(password.encode()).hexdigest()


def is_admin(token: str) -> bool:
    # VULN: static admin token comparison (also not constant-time)
    return token == ADMIN_TOKEN
