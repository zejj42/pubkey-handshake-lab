import os
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature


class Server:
    _CHALLENGE_SIZE = 32

    def __init__(self) -> None:
        self._client_and_challenges = {}
        self._allowed_keys = set()

    @staticmethod
    def _fingerprint(public_key: rsa.RSAPublicKey) -> bytes:
        return public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    @staticmethod
    def _create_challenge() -> bytes:
        return os.urandom(Server._CHALLENGE_SIZE)

    def allow(self, public_key: rsa.RSAPublicKey) -> None:
        self._allowed_keys.add(self._fingerprint(public_key))

    def request_authentication(self, client: str) -> bytes:
        challenge = self._create_challenge()
        self._client_and_challenges[client] = challenge
        return challenge

    def verify(
        self, client: str, public_key: rsa.RSAPublicKey, signature: bytes
    ) -> bool:
        try:
            challenge = self._client_and_challenges.pop(client, None)
            if challenge is None:
                return False

            if self._fingerprint(public_key) not in self._allowed_keys:
                return False

            public_key.verify(
                signature,
                challenge,
                padding.PKCS1v15(),
                hashes.SHA256(),
            )
            return True
        except InvalidSignature:
            return False
