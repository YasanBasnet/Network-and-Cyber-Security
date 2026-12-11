"""LAB 03 - Rail Fence and Vernam/One-Time Pad. Interactive."""
import secrets

def rail_encrypt(text, rails):
    if rails < 2: raise ValueError("Use at least 2 rails.")
    rows=["" for _ in range(rails)]; r=0; d=1
    for ch in text:
        rows[r]+=ch
        if r==0: d=1
        elif r==rails-1: d=-1
        r+=d
    print("Rail pattern:")
    for i,row in enumerate(rows): print(f"Rail {i+1}: {row}")
    return "".join(rows)

def rail_decrypt(cipher, rails):
    if rails < 2: raise ValueError("Use at least 2 rails.")
    pattern=[]; r=0; d=1
    for _ in cipher:
        pattern.append(r)
        if r==0: d=1
        elif r==rails-1: d=-1
        r+=d
    counts=[pattern.count(i) for i in range(rails)]
    rows=[]; k=0
    for count in counts: rows.append(list(cipher[k:k+count])); k+=count
    indexes=[0]*rails; out=[]
    for r in pattern: out.append(rows[r][indexes[r]]); indexes[r]+=1
    return "".join(out)

def main():
    print("LAB 03: RAIL FENCE AND VERNAM / OTP")
    print("\nPART A - RAIL FENCE TRANSPOSITION")
    msg=input("Enter message (spaces are retained): ")
    try: rails=int(input("Enter number of rails (2 or more): "))
    except ValueError: print("Rails must be an integer."); return
    try:
        cipher=rail_encrypt(msg,rails)
        print("Ciphertext:",cipher)
        print("Decrypted :",rail_decrypt(cipher,rails))
    except ValueError as e: print(e)

    input("\nPress ENTER for Vernam XOR...")
    print("\nPART B - VERNAM XOR DEMONSTRATION")
    msg=input("Enter plaintext (ASCII recommended): ")
    print("1. Type a key of the same byte length.")
    print("2. Or press ENTER to generate a random demonstration key.")
    key=input("Key: ")
    raw=msg.encode("utf-8")
    if not key:
        key_bytes=secrets.token_bytes(len(raw))
        print("Generated key (hex):",key_bytes.hex())
    else:
        key_bytes=key.encode("utf-8")
    if len(raw)!=len(key_bytes):
        print(f"Length mismatch: message={len(raw)} bytes, key={len(key_bytes)} bytes.")
        print("Run again with a key of exactly the same byte length.")
        return
    cipher=bytes(a^b for a,b in zip(raw,key_bytes))
    recovered=bytes(a^b for a,b in zip(cipher,key_bytes))
    print("Plaintext bytes :",raw.hex())
    print("Key bytes       :",key_bytes.hex())
    print("Ciphertext bytes:",cipher.hex())
    print("Recovered text  :",recovered.decode("utf-8"))
    print("\nOTP security requires a truly random key, same length as message,")
    print("kept secret and never reused. This short exercise is a demonstration.")

if __name__=="__main__":
    main()
    input("\nPress ENTER to close...")