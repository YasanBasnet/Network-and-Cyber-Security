"""LAB 07 - Hash, MAC and HMAC interactive practical."""
import hashlib, hmac, secrets

def main():
    print("LAB 07: HASH FUNCTIONS, MAC AND HMAC")
    message=input("\nEnter a message: ").encode("utf-8")
    print("\nPART A - HASHING")
    print("SHA-256 converts input of any practical length into a 256-bit digest.")
    digest=hashlib.sha256(message).hexdigest()
    print("Message:",message.decode())
    print("SHA-256:",digest)
    changed=input("\nEnter a modified message to compare (blank = change original): ")
    changed=changed.encode() if changed else message+b"!"
    changed_digest=hashlib.sha256(changed).hexdigest()
    print("New digest:",changed_digest)
    print("Digests equal:",digest==changed_digest)
    print("\nPART B - HMAC")
    print("HMAC combines a secret key with a hash function.")
    key=secrets.token_bytes(32)
    print("A random shared secret key has been generated for this demo.")
    tag=hmac.new(key,message,hashlib.sha256).hexdigest()
    print("HMAC-SHA256 tag:",tag)
    received=input("\nEnter message received by the verifier (blank = original): ")
    received=received.encode() if received else message
    received_tag=hmac.new(key,received,hashlib.sha256).hexdigest()
    valid=hmac.compare_digest(tag,received_tag)
    print("Verification result:", "VALID" if valid else "INVALID")
    print("\nObservation: a plain hash does not use a secret key; HMAC does.")
    print("In a real system, both parties must securely share the HMAC key.")

if __name__=="__main__":
    main()
    input("\nPress ENTER to close...")