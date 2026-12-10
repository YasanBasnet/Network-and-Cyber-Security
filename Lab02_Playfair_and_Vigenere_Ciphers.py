"""LAB 02 - Playfair and Vigenere Ciphers. Interactive inputs."""
import string
ABC = "ABCDEFGHIKLMNOPQRSTUVWXYZ"

def playfair_matrix(keyword):
    seq = []
    for ch in keyword.upper().replace("J", "I"):
        if ch in ABC and ch not in seq: seq.append(ch)
    seq += [ch for ch in ABC if ch not in seq]
    return [seq[i:i+5] for i in range(0, 25, 5)]

def playfair_prepare(text):
    text = "".join(c for c in text.upper().replace("J", "I") if c in ABC)
    pairs, i = [], 0
    while i < len(text):
        a = text[i]
        if i + 1 == len(text): b, i = "X", i + 1
        elif text[i+1] == a: b, i = "X", i + 1
        else: b, i = text[i+1], i + 2
        pairs.append(a+b)
    return pairs

def playfair(text, keyword, decrypt=False):
    m = playfair_matrix(keyword)
    pos = {m[r][c]:(r,c) for r in range(5) for c in range(5)}
    step = -1 if decrypt else 1
    output = []
    for pair in playfair_prepare(text):
        a,b = pair; r1,c1 = pos[a]; r2,c2 = pos[b]
        if r1 == r2:
            x,y = m[r1][(c1+step)%5], m[r2][(c2+step)%5]
            rule = "same row"
        elif c1 == c2:
            x,y = m[(r1+step)%5][c1], m[(r2+step)%5][c2]
            rule = "same column"
        else:
            x,y = m[r1][c2], m[r2][c1]
            rule = "rectangle"
        print(f"Pair {a+b}: {rule} rule -> {x+y}")
        output.append(x+y)
    return "".join(output), m

def vigenere(text, key, decrypt=False):
    key = "".join(c for c in key.upper() if c in string.ascii_uppercase)
    if not key: raise ValueError("Key must contain letters A-Z.")
    out=[]; j=0
    for ch in text:
        if ch.upper() in string.ascii_uppercase:
            p=ord(ch.upper())-65; k=ord(key[j%len(key)])-65
            n=(p-k if decrypt else p+k)%26
            out.append(chr(n+65) if ch.isupper() else chr(n+65).lower()); j+=1
        else: out.append(ch)
    return "".join(out)

def main():
    print("LAB 02: PLAYFAIR AND VIGENERE")
    print("\nPART A - PLAYFAIR")
    keyword=input("Enter Playfair keyword: ")
    message=input("Enter plaintext: ")
    cipher,m=playfair(message,keyword)
    print("\nGenerated 5x5 matrix (I/J share a cell):")
    for row in m: print(" ".join(row))
    print("Prepared digraph ciphertext:",cipher)
    print("Now decrypting the ciphertext (filler X may remain):")
    plain,_=playfair(cipher,keyword,True)
    print("Decrypted prepared text:",plain)
    input("\nPress ENTER for Vigenere...")
    print("\nPART B - VIGENERE")
    text=input("Enter plaintext: ")
    key=input("Enter alphabetic key: ")
    try:
        enc=vigenere(text,key)
        print("Key repeats over letters; spaces/punctuation are preserved.")
        print("Ciphertext:",enc)
        print("Decrypted :",vigenere(enc,key,True))
    except ValueError as e: print(e)
    print("\nLAB 02 COMPLETE.")

if __name__=="__main__":
    main()
    input("\nPress ENTER to close...")