"""LAB 01 - Caesar and Monoalphabetic Substitution Ciphers
Interactive practical: students enter their own message and keys.
Run: python Lab01_Caesar_and_Monoalphabetic_Substitution.py
"""
import string
A = string.ascii_uppercase

def pause():
    input("\nPress ENTER to continue...")

def caesar(text, shift):
    out = ""
    for ch in text:
        if ch.upper() in A:
            x = (A.index(ch.upper()) + shift) % 26
            out += A[x] if ch.isupper() else A[x].lower()
        else:
            out += ch
    return out

def mono(text, key, decrypt=False):
    key = key.upper()
    if len(key) != 26 or set(key) != set(A):
        raise ValueError("The key must contain each letter A-Z exactly once.")
    source, target = (key, A) if decrypt else (A, key)
    table = str.maketrans(source + source.lower(), target + target.lower())
    return text.translate(table)

def main():
    print("=" * 65)
    print("LAB 01: CLASSICAL SUBSTITUTION CIPHERS")
    print("=" * 65)
    print("Learning goals: encrypt, decrypt, understand letter positions,")
    print("and observe why a small key space makes Caesar vulnerable.")
    pause()

    message = input("Enter plaintext (e.g. HELLO WORLD): ")
    try:
        shift = int(input("Enter Caesar shift (any integer): "))
    except ValueError:
        print("Shift must be an integer."); return

    print("\nSTEP 1 - HOW CAESAR ENCRYPTION WORKS")
    print("A=0, B=1, ... Z=25. Encryption: C = (P + key) mod 26.")
    print(f"\n{'Letter':<10}{'P position':<14}{'Calculation':<20}{'Cipher'}")
    for ch in message:
        if ch.upper() in A:
            p = A.index(ch.upper()); c = (p + shift) % 26
            print(f"{ch:<10}{p:<14}{f'({p}+{shift}) mod 26 = {c}':<20}{A[c]}")
        else:
            print(f"{ch:<10}{'-':<14}{'unchanged':<20}{ch}")
    encrypted = caesar(message, shift)
    print("\nCiphertext:", encrypted)
    pause()

    print("\nSTEP 2 - DECRYPTION")
    print("Decryption: P = (C - key) mod 26.")
    decrypted = caesar(encrypted, -shift)
    print("Ciphertext:", encrypted)
    print("Recovered :", decrypted)
    print("Successful:", decrypted == message)
    pause()

    print("\nSTEP 3 - BRUTE-FORCE ATTACK")
    print("The attacker tries all 26 possible shifts.")
    for k in range(26):
        print(f"Key {k:2}: {caesar(encrypted, -k)}")
    pause()

    print("\nSTEP 4 - MONOALPHABETIC SUBSTITUTION")
    print("Enter a 26-letter permutation of A-Z.")
    print("Example key: QWERTYUIOPASDFGHJKLZXCVBNM")
    key = input("Substitution key: ").strip().upper()
    try:
        sub = mono(message, key)
    except ValueError as e:
        print("Invalid key:", e); return
    print("\nPlain alphabet :", A)
    print("Cipher alphabet:", key)
    print("\nCharacter mapping:")
    for p, c in zip(A, key):
        print(f"{p} -> {c}", end="   ")
    print("\n\nSubstitution ciphertext:", sub)
    recovered = mono(sub, key, decrypt=True)
    print("Decrypted message       :", recovered)
    print("Successful              :", recovered == message)
    print("\nLAB 01 COMPLETE. Classical ciphers are for learning, not real security.")

if __name__ == "__main__":
    main()
    input("\nPress ENTER to close...")
