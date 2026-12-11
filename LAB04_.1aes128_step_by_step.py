#!/usr/bin/env python3
"""
AES-128 STEP-BY-STEP TEACHING LAB
================================

Run:
    python aes128_step_by_step.py

No external packages are required.

This program demonstrates the internal AES-128 encryption process:
  * 128-bit plaintext block and 128-bit secret key
  * 4 x 4 State matrix (bytes are arranged column by column)
  * Key expansion: 11 round keys
  * Initial AddRoundKey
  * Rounds 1-9: SubBytes, ShiftRows, MixColumns, AddRoundKey
  * Round 10: SubBytes, ShiftRows, AddRoundKey (no MixColumns)
  * Intermediate State after every operation
  * Final comparison with a standard AES-128 test vector

TEST VECTOR:
  Plaintext : 00112233445566778899aabbccddeeff
  Key       : 000102030405060708090a0b0c0d0e0f
  Ciphertext: 69c4e0d86a7b0430d8cdb78070b4c55a

EDUCATIONAL WARNING:
This handwritten implementation is for learning only. It is not designed
for production security. Use a vetted cryptographic library for real systems.
"""


# ---------------------------------------------------------------------------
# 1. BASIC DISPLAY HELPERS
# ---------------------------------------------------------------------------

def heading(text):
    print("\n" + "=" * 76)
    print(text.center(76))
    print("=" * 76)


def pause(enabled):
    if enabled:
        input("\nPress ENTER to continue...")


def show_state(title, state):
    """Print the 16-byte AES State as a 4 x 4 matrix."""
    print(f"\n{title}")
    print("  +----+----+----+----+")
    for row in range(4):
        # AES State is stored column by column: index = row + 4 * column.
        values = [f"{state[row + 4 * col]:02x}" for col in range(4)]
        print("  | " + " | ".join(values) + " |")
    print("  +----+----+----+----+")
    print("  State hex (column order):", bytes(state).hex())


# ---------------------------------------------------------------------------
# 2. FINITE FIELD OPERATIONS: GF(2^8)
# ---------------------------------------------------------------------------

def gf_mul(a, b):
    """
    Multiply bytes in AES finite field GF(2^8).

    AES does not use ordinary integer multiplication in MixColumns.
    It uses polynomial arithmetic reduced by:
        x^8 + x^4 + x^3 + x + 1  (hexadecimal 0x11B)

    When a left shift overflows 8 bits, XOR with 0x1B performs the reduction.
    """
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a

        high_bit = a & 0x80
        a = (a << 1) & 0xFF
        if high_bit:
            a ^= 0x1B

        b >>= 1

    return result


def gf_power(a, exponent):
    """Exponentiation in GF(2^8), used to calculate S-box inverses."""
    result = 1
    while exponent:
        if exponent & 1:
            result = gf_mul(result, a)
        a = gf_mul(a, a)
        exponent >>= 1
    return result


# ---------------------------------------------------------------------------
# 3. AES S-BOX
# ---------------------------------------------------------------------------

def rotate_byte_left(value, count):
    """Rotate an 8-bit value to the left."""
    return ((value << count) | (value >> (8 - count))) & 0xFF


def build_sbox():
    """
    Build the 256-entry AES substitution box.

    For each byte:
      1. Calculate its multiplicative inverse in GF(2^8).
         Zero maps to zero for this construction.
      2. Apply the AES affine transformation.
      3. XOR with 0x63.

    Example lookups:
        SBOX[0x00] = 0x63
        SBOX[0x40] = 0x09
        SBOX[0x53] = 0xED
    """
    table = []
    for value in range(256):
        inverse = 0 if value == 0 else gf_power(value, 254)
        substituted = (
            inverse
            ^ rotate_byte_left(inverse, 1)
            ^ rotate_byte_left(inverse, 2)
            ^ rotate_byte_left(inverse, 3)
            ^ rotate_byte_left(inverse, 4)
            ^ 0x63
        )
        table.append(substituted)
    return table


SBOX = build_sbox()


# ---------------------------------------------------------------------------
# 4. AES-128 KEY EXPANSION
# ---------------------------------------------------------------------------

RCON = [
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10,
    0x20, 0x40, 0x80, 0x1B, 0x36
]


def expand_key(key):
    """
    Expand a 16-byte AES-128 key into 11 round keys (176 bytes total).

    The key schedule works with 4-byte words:
      RotWord: rotate [a,b,c,d] into [b,c,d,a].
      SubWord: substitute each byte through the S-box.
      Rcon:    XOR a round-dependent constant.
      XOR:     combine with the word four places earlier.

    Each round key consists of four words = 16 bytes.
    """
    if len(key) != 16:
        raise ValueError("AES-128 requires a 16-byte key.")

    words = [list(key[i:i + 4]) for i in range(0, 16, 4)]

    for i in range(4, 44):
        temp = words[i - 1].copy()

        if i % 4 == 0:
            # RotWord
            temp = temp[1:] + temp[:1]
            # SubWord
            temp = [SBOX[x] for x in temp]
            # Round constant
            temp[0] ^= RCON[i // 4]

        # New word = word four positions earlier XOR transformed previous word.
        words.append([
            words[i - 4][j] ^ temp[j] for j in range(4)
        ])

    round_keys = []
    for r in range(11):
        round_key = []
        for w in range(4):
            round_key.extend(words[4 * r + w])
        round_keys.append(round_key)

    return round_keys


# ---------------------------------------------------------------------------
# 5. AES TRANSFORMATION: SUBBYTES
# ---------------------------------------------------------------------------

def sub_bytes(state, explain=False):
    """
    Replace every State byte using the AES S-box.

    PURPOSE: confusion. The substitution is nonlinear and makes the
    relationship between input, key and output difficult to predict.

    S-box example:
      Input byte 0x53 -> row 5, column 3 -> output 0xED.
    """
    if explain:
        print("\nS-BOX LOOKUP EXAMPLE")
        value = 0x53
        row = value >> 4
        column = value & 0x0F
        print(f"  Input byte: 0x{value:02x}")
        print(f"  First hex digit selects row: {row:X}")
        print(f"  Second hex digit selects column: {column:X}")
        print(f"  SBOX[0x53] = 0x{SBOX[value]:02x}")

    return [SBOX[x] for x in state]


# ---------------------------------------------------------------------------
# 6. AES TRANSFORMATION: SHIFTROWS
# ---------------------------------------------------------------------------

def shift_rows(state):
    """
    Cyclically shift State rows to the left:
      Row 0: 0 positions
      Row 1: 1 position
      Row 2: 2 positions
      Row 3: 3 positions

    PURPOSE: move bytes across columns and contribute to diffusion.
    """
    result = [0] * 16
    for row in range(4):
        for col in range(4):
            source_col = (col + row) % 4
            result[row + 4 * col] = state[row + 4 * source_col]
    return result


# ---------------------------------------------------------------------------
# 7. AES TRANSFORMATION: MIXCOLUMNS
# ---------------------------------------------------------------------------

def mix_columns(state):
    """
    Mix each four-byte column using this fixed matrix in GF(2^8):

       | 02  03  01  01 |
       | 01  02  03  01 |
       | 01  01  02  03 |
       | 03  01  01  02 |

    For input column [a0,a1,a2,a3]:
      b0 = 02*a0 XOR 03*a1 XOR a2 XOR a3
      b1 = a0 XOR 02*a1 XOR 03*a2 XOR a3
      b2 = a0 XOR a1 XOR 02*a2 XOR 03*a3
      b3 = 03*a0 XOR a1 XOR a2 XOR 02*a3

    Multiplication is finite-field multiplication, not decimal multiplication.

    PURPOSE: diffusion. Each input byte influences multiple output bytes.
    """
    result = state.copy()

    for col in range(4):
        i = 4 * col
        a0, a1, a2, a3 = state[i:i + 4]

        result[i] = (
            gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^ a3
        )
        result[i + 1] = (
            a0 ^ gf_mul(a1, 2) ^ gf_mul(a2, 3) ^ a3
        )
        result[i + 2] = (
            a0 ^ a1 ^ gf_mul(a2, 2) ^ gf_mul(a3, 3)
        )
        result[i + 3] = (
            gf_mul(a0, 3) ^ a1 ^ a2 ^ gf_mul(a3, 2)
        )

    return result


# ---------------------------------------------------------------------------
# 8. AES TRANSFORMATION: ADDROUNDKEY
# ---------------------------------------------------------------------------

def add_round_key(state, round_key):
    """
    XOR State with the round key, byte by byte.

    Example:
        0x5F XOR 0xD6 = 0x89

    PURPOSE: combine secret key material with the current State.
    """
    return [a ^ b for a, b in zip(state, round_key)]


# ---------------------------------------------------------------------------
# 9. COMPLETE AES-128 ENCRYPTION WITH TERMINAL TRACE
# ---------------------------------------------------------------------------

def aes128_trace(plaintext, key, stepping=False):
    test_plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
    test_key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    expected = "69c4e0d86a7b0430d8cdb78070b4c55a"
    is_test_vector = plaintext == test_plaintext and key == test_key

    heading("AES-128: COMPLETE ENCRYPTION TRACE")

    print("""
WHAT IS AES?
AES (Advanced Encryption Standard) is a symmetric block cipher.
The same secret key is used to encrypt and decrypt data.

AES FACTS:
  Block size       : always 128 bits (16 bytes)
  AES-128 key size : 128 bits (16 bytes)
  AES-128 rounds   : 10
  Round keys       : 11 (initial key plus one for each round)

The program uses the plaintext and key that you enter in the terminal.
""")

    print("PLAINTEXT (hex):", plaintext.hex())
    print("KEY (hex)      :", key.hex())
    print("Plaintext size :", len(plaintext), "bytes")
    print("Key size       :", len(key), "bytes")
    if is_test_vector:
        print("Known test vector expected ciphertext:", expected)
    else:
        print("Custom input: no fixed expected ciphertext; inspect the result below.")

    if stepping:
        input("\nPress ENTER to start key expansion...")

    # Key expansion
    heading("PART 1 - KEY EXPANSION")
    print("""
The original 16-byte key is expanded into 11 round keys.
Each round key is 16 bytes. AES-128 key expansion uses RotWord,
SubWord, round constants (Rcon), and XOR.
""")

    round_keys = expand_key(key)
    for number, rk in enumerate(round_keys):
        print(f"Round Key {number:2}: {bytes(rk).hex()}")

    if stepping:
        input("\nPress ENTER to view the initial State...")

    # Initial State
    heading("PART 2 - PLAINTEXT STATE MATRIX")
    print("""
The 16 plaintext bytes are placed into a 4 x 4 State matrix COLUMN BY COLUMN.
For example, the first column contains 00, 11, 22, 33.
""")

    state = list(plaintext)
    show_state("INITIAL PLAINTEXT STATE", state)

    # Initial AddRoundKey
    heading("PART 3 - INITIAL ADDROUNDKEY")
    print("""
Before Round 1, AES XORs the State with Round Key 0.

Example:
  00 XOR 00 = 00
  11 XOR 01 = 10
  22 XOR 02 = 20
  33 XOR 03 = 30
""")
    print("Round Key 0:", bytes(round_keys[0]).hex())
    state = add_round_key(state, round_keys[0])
    show_state("STATE AFTER INITIAL ADDROUNDKEY", state)

    if stepping:
        input("\nPress ENTER to begin Round 1...")

    # Ten rounds
    for rnd in range(1, 11):
        heading(f"ROUND {rnd} OF 10")

        print("""
STEP 1 - SUBBYTES
Each byte is replaced using the AES S-box.
Purpose: confusion (nonlinear substitution).
""")
        state = sub_bytes(state, explain=(rnd == 1))
        show_state("STATE AFTER SUBBYTES", state)

        print("""
STEP 2 - SHIFTROWS
Rows are cyclically shifted left by 0, 1, 2 and 3 byte positions.
Purpose: move bytes across columns and contribute to diffusion.
""")
        state = shift_rows(state)
        show_state("STATE AFTER SHIFTROWS", state)

        if rnd != 10:
            print("""
STEP 3 - MIXCOLUMNS
Each column is mixed using finite-field arithmetic in GF(2^8).
Purpose: diffusion (spread byte changes through each column).
""")
            state = mix_columns(state)
            show_state("STATE AFTER MIXCOLUMNS", state)
        else:
            print("""
STEP 3 - MIXCOLUMNS
SKIPPED: the final AES encryption round does not use MixColumns.
""")

        print(f"""
STEP 4 - ADDROUNDKEY
XOR the current State with Round Key {rnd}.
This introduces the round-specific key material.
""")
        print(f"Round Key {rnd}: {bytes(round_keys[rnd]).hex()}")
        state = add_round_key(state, round_keys[rnd])
        show_state(f"STATE AT END OF ROUND {rnd}", state)

        if stepping and rnd < 10:
            input(f"\nRound {rnd} complete. Press ENTER for Round {rnd + 1}...")

    # Final result
    ciphertext = bytes(state)
    heading("PART 4 - FINAL RESULT")

    print("Plaintext         :", plaintext.hex())
    print("Secret key        :", key.hex())
    print("Calculated output :", ciphertext.hex())
    if is_test_vector:
        print("Expected output   :", expected)
        print("Match             :", ciphertext.hex() == expected)
    else:
        print("Result            : Encryption completed for your entered values.")

    print("""
ROUND STRUCTURE SUMMARY

Initial stage:
    AddRoundKey

Rounds 1 through 9:
    SubBytes -> ShiftRows -> MixColumns -> AddRoundKey

Round 10:
    SubBytes -> ShiftRows -> AddRoundKey

WHY IS MIXCOLUMNS OMITTED IN ROUND 10?
The final-round structure is defined by the AES specification.
It is not an error or a missing operation.
""")

    print("""
IMPORTANT DISTINCTION: AES vs AES-GCM

This program demonstrates the AES block cipher's internal AES-128 rounds.
Your earlier practical used AES-GCM, an authenticated-encryption mode.

AES-GCM combines:
  * AES in counter mode (CTR) to encrypt the message.
  * GHASH to calculate authentication information.
  * An authentication tag to detect modification.

Thus, the AES round trace explains the block cipher, while GCM explains
how the block cipher is used to protect a complete message and authenticate it.

SECURITY WARNING:
This handwritten implementation is for classroom understanding only.
It is not constant-time or audited. Use a trusted cryptographic library,
such as PyCryptodome AES-GCM, for real applications. Never reuse a GCM
nonce with the same key.
""")
    print("=" * 76)


# ---------------------------------------------------------------------------
# 10. PROGRAM START
# ---------------------------------------------------------------------------

def main():
    heading("WELCOME TO THE AES-128 STUDENT LAB")

    print("""
Enter your own plaintext and secret key.

INPUT RULES:
  * Plaintext must be exactly 16 bytes.
  * Secret key must be exactly 16 bytes.
  * Use 16 ordinary ASCII characters for each input.
  * This demonstration encrypts ONE 16-byte block.
  * It is not designed for arbitrary-length messages.
""")

    while True:
        plaintext_text = input("Enter plaintext (16 characters): ")
        plaintext = plaintext_text.encode("utf-8")
        if len(plaintext) == 16:
            break
        print(f"Invalid: your input is {len(plaintext)} UTF-8 bytes, not 16.")
        print("Try again using exactly 16 ASCII characters.")

    while True:
        key_text = input("Enter secret key (16 characters): ")
        key = key_text.encode("utf-8")
        if len(key) == 16:
            break
        print(f"Invalid: your key is {len(key)} UTF-8 bytes, not 16.")
        print("Try again using exactly 16 ASCII characters.")

    print("\\nChoose display mode:")
    print("  1 - Continuous mode")
    print("  2 - Step-by-step mode (pause after each round)")
    choice = input("Your choice [1]: ").strip() or "1"

    aes128_trace(plaintext, key, stepping=(choice == "2"))
    input("\\nPress ENTER to close...")


if __name__ == "__main__":
    main()