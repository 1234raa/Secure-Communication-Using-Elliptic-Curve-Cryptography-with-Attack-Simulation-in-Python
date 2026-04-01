# main.py - Demo: ECC-based secure messaging using ECDH, AES, and ECDSA

from ecc_utils import (
    generate_ecc_key_pair, save_private_key_to_pem, save_public_key_to_pem,
    load_private_key_from_pem, load_public_key_from_pem, derive_shared_key
)
from crypto_utils import encrypt_message, decrypt_message
from ecdsa_utils import sign_message, verify_signature

# Step 1: Key generation for Alice and Bob
alice_priv, alice_pub = generate_ecc_key_pair()
bob_priv, bob_pub = generate_ecc_key_pair()

# Save keys to PEM files
save_private_key_to_pem(alice_priv, "alice_private.pem")
save_public_key_to_pem(alice_pub, "alice_public.pem")
save_private_key_to_pem(bob_priv, "bob_private.pem")
save_public_key_to_pem(bob_pub, "bob_public.pem")

# Load keys back from PEM files
alice_priv = load_private_key_from_pem("alice_private.pem")
bob_pub = load_public_key_from_pem("bob_public.pem")
bob_priv = load_private_key_from_pem("bob_private.pem")
alice_pub = load_public_key_from_pem("alice_public.pem")

# Step 2: Key exchange - derive shared AES key using ECDH
alice_shared_key = derive_shared_key(alice_priv, bob_pub)
bob_shared_key = derive_shared_key(bob_priv, alice_pub)

# Step 3: Alice prepares a message, signs it, and encrypts it
message = b"Hello Bob! This is a secure message from Alice."
signature = sign_message(alice_priv, message)
ciphertext = encrypt_message(alice_shared_key, message)

print("Encrypted (hex):", ciphertext.hex())
print("Signature (hex):", signature.hex())

# Step 4: Bob decrypts the message and verifies the signature
decrypted_message = decrypt_message(bob_shared_key, ciphertext)
verified = verify_signature(alice_pub, decrypted_message, signature)

print("Decrypted:", decrypted_message.decode())
print("Signature Verified:", "✅" if verified else "❌")
