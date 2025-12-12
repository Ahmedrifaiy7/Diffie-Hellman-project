import random
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import hashlib
from Crypto.Util.number import getPrime
import matplotlib.pyplot as plt

# Public DH parameters (large safe prime & generator)
n = getPrime(256)  # 4096-bit prime for strong security
g = getPrime(5)

# Alice and Bob generate their private keys
alice_private = random.randint(1, n-1)
bob_private = random.randint(1, n-1)

# Compute public keys
alice_public = pow(g, alice_private, n)
bob_public = pow(g, bob_private, n)

# Compute shared secrets
shared_secret_alice = pow(bob_public,alice_private , n)
shared_secret_bob = pow(alice_public, bob_private, n)

assert shared_secret_alice == shared_secret_bob, "Error: Shared secrets do not match!"

shared_secret = shared_secret_alice
print("Shared Secret:", shared_secret)

# ----------------------------------------------------
# Key Derivation from Shared Secret
# ----------------------------------------------------

# Convert integer to bytes
secret_bytes = shared_secret.to_bytes((shared_secret.bit_length() + 7) // 8, 'big')

# Derive a 256-bit key using SHA-256
key_bytes = hashlib.sha256(secret_bytes).digest()

# Key for Caesar cipher
shift = key_bytes[0] % 26

# ----------------------------------------------------
# XOR Cipher Implementation
# ----------------------------------------------------

def xor_encrypt(plaintext: bytes, key: bytes) -> bytes:
    return bytes([p ^ key[i % len(key)] for i, p in enumerate(plaintext)])

# same function for decrypt since XOR is symmetric
xor_decrypt = xor_encrypt

# ----------------------------------------------------
# Caesar Cipher Implementation
# ----------------------------------------------------

def caesar_encrypt(text: str, shift: int) -> str:
    result = ""
    for ch in text:
        if ch.isalpha():
            base = ord('A') if ch.isupper() else ord('a')
            result += chr((ord(ch) - base + shift) % 26 + base)
        else:
            result += ch
    return result

def caesar_decrypt(text: str, shift: int) -> str:
    return caesar_encrypt(text, -shift)

# ----------------------------------------------------
# Example Usage
# ----------------------------------------------------

# XOR example
plaintext_xor = b"Hello Diffie Hellman XOR Test"
cipher_xor = xor_encrypt(plaintext_xor, key_bytes)
decrypted_xor = xor_decrypt(cipher_xor, key_bytes)

print("XOR Ciphertext:", cipher_xor)
print("XOR Decrypted:", decrypted_xor)

# Caesar example
plaintext_caesar = "Hello Diffie Hellman Caesar Test"
cipher_caesar = caesar_encrypt(plaintext_caesar, shift)
decrypted_caesar = caesar_decrypt(cipher_caesar, shift)

print("Caesar Ciphertext:", cipher_caesar)
print("Caesar Decrypted:", decrypted_caesar)

# Convert integer secret → bytes → hash to 32 bytes AES key
shared_secret_bytes = str(shared_secret_alice).encode()
aes_key = hashlib.sha256(shared_secret_bytes).digest()
print("AES Key (hex):", aes_key.hex())

# AES Encryption/Decryption functions
def aes_encrypt(key, plaintext):
    cipher = AES.new(key, AES.MODE_CBC)
    iv = cipher.iv
    ciphertext = cipher.encrypt(pad(plaintext.encode(), AES.block_size))
    return iv, ciphertext

plaintext = "Hello Bob, this is a secure AES message!"
iv, ciphertext = aes_encrypt(aes_key, plaintext)

print("IV:", iv.hex())
print("Ciphertext:", ciphertext.hex())


# AES decryption
def aes_decrypt(key, iv, ciphertext):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted = unpad(cipher.decrypt(ciphertext), AES.block_size)
    return decrypted.decode()

decrypted_message = aes_decrypt(aes_key, iv, ciphertext)

print("Decrypted:", decrypted_message)



# Data
n = [256, 512, 1024, 2048, 4096, 8192]
time_ms = [375, 579, 2136, 5836, 176206, 1257009]

# Plot
plt.figure(figsize=(8, 5))
plt.plot(n, time_ms, marker='o', linestyle='-', color='blue')

plt.xlabel("Input Size n (bits)")
plt.ylabel("Execution Time (ms)")
plt.title("Execution Time vs Input Size")
plt.grid(True)
plt.tight_layout()

plt.show()




