# ecc_utils.py - Handles ECC key generation, PEM saving/loading, and shared key derivation

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend

# Generate an ECC private/public key pair
def generate_ecc_key_pair():
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()
    return private_key, public_key

# Save private key to a PEM file
def save_private_key_to_pem(private_key, filename):
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    )
    with open(filename, 'wb') as f:
        f.write(pem)

# Save public key to a PEM file
def save_public_key_to_pem(public_key, filename):
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    with open(filename, 'wb') as f:
        f.write(pem)

# Load private key from a PEM file
def load_private_key_from_pem(filename):
    with open(filename, 'rb') as f:
        return serialization.load_pem_private_key(f.read(), password=None, backend=default_backend())

# Load public key from a PEM file
def load_public_key_from_pem(filename):
    with open(filename, 'rb') as f:
        return serialization.load_pem_public_key(f.read(), backend=default_backend())

# Derive a shared AES key from ECC private key and peer's public key using ECDH
def derive_shared_key(private_key, peer_public_key):
    shared_secret = private_key.exchange(ec.ECDH(), peer_public_key)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'handshake data',
        backend=default_backend()
    ).derive(shared_secret)
