# crypto_utils.py - AES encryption and decryption

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
import os

# Encrypt plaintext using AES-CBC
def encrypt_message(key, plaintext):
    iv = os.urandom(16)  # Initialization vector
    pad_len = 16 - len(plaintext) % 16  # PKCS7-style padding
    padded = plaintext + bytes([pad_len] * pad_len)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    ciphertext = cipher.encryptor().update(padded) + cipher.encryptor().finalize()
    return iv + ciphertext  # Return IV + ciphertext

# Decrypt AES-CBC encrypted data
def decrypt_message(key, iv_ciphertext):
    iv = iv_ciphertext[:16]
    ciphertext = iv_ciphertext[16:]
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    padded_plaintext = cipher.decryptor().update(ciphertext) + cipher.decryptor().finalize()
    pad_len = padded_plaintext[-1]  # Remove padding
    return padded_plaintext[:-pad_len]
