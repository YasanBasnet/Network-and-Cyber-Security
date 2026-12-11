"""
LAB 05 - RSA PUBLIC-KEY ENCRYPTION
Install: python -m pip install cryptography
Run:     python lab05_rsa.py
"""

try:
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives import hashes, serialization
except ImportError:
    print("Install dependency: python -m pip install cryptography")
    raise SystemExit(1)


def oaep():
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )


def main():
    print("=" * 60)
    print("LAB 05: RSA KEY GENERATION, ENCRYPTION AND DECRYPTION")
    print("=" * 60)
    print("Public key encrypts; the matching private key decrypts.")

    # STEP 1 - Generate keys
    print("\nSTEP 1 - GENERATE RSA KEYS")
    bits = input("RSA key size [2048] (2048/3072/4096): ").strip() or "2048"
    if bits not in ("2048", "3072", "4096"):
        print("Choose 2048, 3072 or 4096.")
        return

    print(f"Generating {bits}-bit RSA key pair...")
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=int(bits)
    )
    public_key = private_key.public_key()
    print("Private key generated. Keep it secret.")
    print("Public key generated. It can be shared.")

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    print("\nPublic key PEM preview:")
    print(public_pem.decode("utf-8")[:180] + "...")

    # STEP 2 - Enter plaintext
    print("\nSTEP 2 - ENTER A SHORT MESSAGE")
    message = input("Plaintext: ").encode("utf-8")

    # OAEP maximum message size = key bytes - 2*SHA256 bytes - 2
    max_len = int(bits) // 8 - 2 * 32 - 2
    print(f"Maximum plaintext size: {max_len} bytes")
    print(f"Your message size: {len(message)} bytes")
    if len(message) > max_len:
        print("Message too long for this RSA key and OAEP padding.")
        print("Run again with a shorter message.")
        return

    # STEP 3 - Encrypt with public key
    print("\nSTEP 3 - ENCRYPT WITH PUBLIC KEY (RSA-OAEP / SHA-256)")
    ciphertext = public_key.encrypt(message, oaep())
    print("Ciphertext (hex):")
    print(ciphertext.hex())

    # STEP 4 - Decrypt with private key
    print("\nSTEP 4 - DECRYPT WITH PRIVATE KEY")
    recovered = private_key.decrypt(ciphertext, oaep())
    print("Recovered message:", recovered.decode("utf-8"))

    # STEP 5 - Verify
    print("\nSTEP 5 - VERIFY")
    print("Successful:", recovered == message)

    # STEP 6 - Show OAEP randomization
    print("\nSTEP 6 - OAEP RANDOMIZATION")
    ciphertext2 = public_key.encrypt(message, oaep())
    print("Encrypting the same message again gives identical ciphertext?")
    print(ciphertext == ciphertext2)
    print("Expected: False, because OAEP uses randomness.")

    print("\nCONCLUSION")
    print("1. Public key is used for encryption.")
    print("2. Private key is used for decryption.")
    print("3. OAEP with SHA-256 provides secure RSA encryption padding.")
    print("4. RSA handles limited-size messages; symmetric encryption")
    print("   such as AES is normally used for larger data.")


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        print("Cryptographic operation failed:", error)
    except KeyboardInterrupt:
        print("\nLab cancelled.")
    input("\nPress ENTER to close...")