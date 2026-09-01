from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes


class Client:
    def __init__(self, name: str) -> None:
        self.name = name
        self._private_key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        self.public_key = self._private_key.public_key()

    def sign(self, challenge: bytes) -> bytes:
        return self._private_key.sign(challenge, padding.PKCS1v15(), hashes.SHA256())
