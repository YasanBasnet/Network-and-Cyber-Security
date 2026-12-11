"""LAB 06 - Diffie-Hellman and ElGamal classroom demonstrations.
Small numbers below are deliberately insecure and for learning only.
"""
def dh():
    print("\nPART A - DIFFIE-HELLMAN KEY EXCHANGE")
    print("Public parameters p and g are shared openly.")
    p=int(input("Enter small demonstration prime p [23]: ") or "23")
    g=int(input("Enter generator g [5]: ") or "5")
    a=int(input("Alice private value [6]: ") or "6")
    b=int(input("Bob private value [15]: ") or "15")
    A=pow(g,a,p); B=pow(g,b,p)
    sA=pow(B,a,p); sB=pow(A,b,p)
    print("\nAlice calculates public A = g^a mod p =",A)
    print("Bob calculates public B = g^b mod p   =",B)
    print("Alice receives B and calculates B^a mod p =",sA)
    print("Bob receives A and calculates A^b mod p   =",sB)
    print("Shared secrets match:",sA==sB)
    print("Do not use these small parameters for real security.")

def elgamal():
    print("\nPART B - ELGAMAL ENCRYPTION (TOY PARAMETERS)")
    p=int(input("Enter small prime p [23]: ") or "23")
    g=int(input("Enter generator g [5]: ") or "5")
    x=int(input("Receiver private key x [6]: ") or "6")
    m=int(input("Integer message m (0 < m < p) [10]: ") or "10")
    k=int(input("One-time random encryption value k [3]: ") or "3")
    if not (1 <= m < p and 1 <= x < p-1 and 1 <= k < p-1):
        print("Use 0 < m < p and 1 <= x,k < p-1."); return
    y=pow(g,x,p)
    c1=pow(g,k,p); shared=pow(y,k,p); c2=(m*shared)%p
    print("\nPublic key: (p, g, y) =", (p,g,y))
    print("Ciphertext pair (c1,c2) =", (c1,c2))
    receiver_shared=pow(c1,x,p)
    recovered=(c2*pow(receiver_shared,-1,p))%p
    print("Receiver computes shared value c1^x mod p =",receiver_shared)
    print("Recovered integer message:",recovered)
    print("Successful:",recovered==m)

def main():
    print("LAB 06: DIFFIE-HELLMAN AND ELGAMAL")
    print("These examples use tiny numbers so calculations are visible.")
    dh()
    input("\nPress ENTER to continue to ElGamal...")
    elgamal()
    print("\nLAB 06 COMPLETE. Real deployments require vetted parameters and protocols.")

if __name__=="__main__":
    main()
    input("\nPress ENTER to close...")