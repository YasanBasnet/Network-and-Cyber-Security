"""LAB 08 - RSA-PSS digital signature. Install: pip install cryptography"""
try:
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives import hashes
    from cryptography.exceptions import InvalidSignature
except ImportError:
    print("Install dependency: python -m pip install cryptography")
    raise SystemExit

def main():
    print("LAB 08: DIGITAL SIGNATURE")
    print("A sender signs with a private key; others verify with public key.")
    private=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    public=private.public_key()
    message=input("\nEnter the message to sign: ").encode("utf-8")
    print("\nSTEP 1 - SIGN")
    signature=private.sign(message,padding.PSS(mgf=padding.MGF1(hashes.SHA256()),salt_length=padding.PSS.MAX_LENGTH),hashes.SHA256())
    print("Signature generated (hex preview):",signature.hex()[:100],"...")
    print("\nSTEP 2 - VERIFY ORIGINAL MESSAGE")
    try:
        public.verify(signature,message,padding.PSS(mgf=padding.MGF1(hashes.SHA256()),salt_length=padding.PSS.MAX_LENGTH),hashes.SHA256())
        print("VALID: signature matches this message and public key.")
    except InvalidSignature: print("INVALID signature.")
    print("\nSTEP 3 - TEST TAMPERING")
    altered=input("Enter altered message to test (blank = append ' changed'): ")
    altered=altered.encode() if altered else message+b" changed"
    try:
        public.verify(signature,altered,padding.PSS(mgf=padding.MGF1(hashes.SHA256()),salt_length=padding.PSS.MAX_LENGTH),hashes.SHA256())
        print("VALID")
    except InvalidSignature:
        print("INVALID: the signature does not verify for the altered message.")
    print("\nDigital signatures support authenticity and integrity, not confidentiality.")

if __name__=="__main__":
    main()
    input("\nPress ENTER to close...")
