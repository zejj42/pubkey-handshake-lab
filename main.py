from src.client import Client
from src.server import Server


def main():
    alice = Client("Alice")
    bob = Client("Bob")

    server = Server()
    server.allow(alice.public_key)

    # Alice flow
    challenge = server.request_authentication(alice.name)
    signature = alice.sign(challenge)
    is_verified = server.verify(alice.name, alice.public_key, signature)
    print("Alice: ", is_verified)

    # Bob flow
    challenge = server.request_authentication(bob.name)
    signature = bob.sign(challenge)
    is_verified = server.verify(bob.name, bob.public_key, signature)
    print("Bob: ", is_verified)

    # Bob wants to impersonate Alice flow
    challenge = server.request_authentication(alice.name)
    signature = bob.sign(
        challenge
    )  # bob's missing alice's private key. signature will differ
    is_verified = server.verify(alice.name, alice.public_key, signature)
    print("Bob: ", is_verified)

    return 0


if __name__ == "__main__":
    main()
