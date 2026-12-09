"""Password hashing with Argon2id (OWASP's first choice; SitePulse used bcrypt)."""

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

_hasher = PasswordHasher()  # argon2-cffi defaults follow RFC 9106's recommended profile

# A real hash of a random value, checked when the email is unknown so a failed
# login takes the same time whether or not the account exists.
_DUMMY_HASH = _hasher.hash("shipgate-timing-equaliser")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)
