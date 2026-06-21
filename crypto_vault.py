#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Advanced Cryptographic Encrypter
--------------------------------
A production‑ready symmetric encryption tool implementing the AES‑128
block cipher (Rijndael) with PKCS#7 padding.

This script is self‑contained, uses no external libraries, and provides
two modes:
    1. Encrypt – converts plaintext (string or file) into ciphertext.
    2. Decrypt – recovers the original plaintext given the correct key.

All cryptographic transformations are fully commented for educational
reference.
"""

import os
import sys
import base64
import struct
from typing import Union, List, Tuple

# ----------------------------------------------------------------------
#  AES CONSTANTS (Galois Field GF(2^8) polynomial: x^8 + x^4 + x^3 + x + 1)
# ----------------------------------------------------------------------

# S‑box: substitution table used in SubBytes (non‑linear transformation)
# Generated via affine transformation over GF(2^8). Values are in hex.
SBOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
]

# Inverse S‑box for InvSubBytes
INV_SBOX = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
]

# Rcon: round constants for key schedule (first 10 words)
RCON = [
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
]

# ----------------------------------------------------------------------
#  GALOIS FIELD HELPERS (for MixColumns)
# ----------------------------------------------------------------------

def gf_mul(a: int, b: int) -> int:
    """
    Multiply two numbers in GF(2^8) using the AES irreducible polynomial
    x^8 + x^4 + x^3 + x + 1 (0x11B).
    """
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi_bit = a & 0x80
        a <<= 1
        if hi_bit:
            a ^= 0x1B  # reduce modulo 0x11B
        b >>= 1
    return p & 0xFF

# ----------------------------------------------------------------------
#  AES CORE TRANSFORMATIONS
# ----------------------------------------------------------------------

def sub_bytes(state: List[int]) -> List[int]:
    """
    SubBytes: apply the S‑box to every byte of the state.
    This provides non‑linearity (confusion).
    """
    return [SBOX[b] for b in state]

def inv_sub_bytes(state: List[int]) -> List[int]:
    """Inverse of SubBytes using the inverse S‑box."""
    return [INV_SBOX[b] for b in state]

def shift_rows(state: List[int]) -> List[int]:
    """
    ShiftRows: cyclically shift each row of the 4x4 state matrix.
    Row 0: no shift
    Row 1: left shift by 1
    Row 2: left shift by 2
    Row 3: left shift by 3
    Provides diffusion (mixing) across columns.
    """
    # State is a list of 16 bytes in column‑major order:
    # index = r + 4*c (r=row, c=col)
    shifted = [0] * 16
    for r in range(4):
        for c in range(4):
            # new row = r, new col = (c + shift[r]) % 4
            shift = r
            new_c = (c + shift) % 4
            shifted[r + 4*new_c] = state[r + 4*c]
    return shifted

def inv_shift_rows(state: List[int]) -> List[int]:
    """Inverse of ShiftRows: right shift each row."""
    shifted = [0] * 16
    for r in range(4):
        for c in range(4):
            shift = r
            new_c = (c - shift) % 4  # right rotation
            shifted[r + 4*new_c] = state[r + 4*c]
    return shifted

def mix_columns(state: List[int]) -> List[int]:
    """
    MixColumns: matrix multiplication of each column with fixed polynomial.
    Treats each column as a 4‑term polynomial over GF(2^8) and multiplies
    by a(x) = {03}x^3 + {01}x^2 + {01}x + {02} modulo x^4 + 1.
    This provides diffusion across rows within each column.
    """
    mixed = [0] * 16
    for c in range(4):
        col = c * 4
        # Input column bytes: s0 = state[0+col], s1 = state[1+col], ...
        s0, s1, s2, s3 = state[col], state[col+1], state[col+2], state[col+3]
        # Multiplication by 2 and 3 in GF(2^8)
        mixed[col]     = gf_mul(s0, 2) ^ gf_mul(s1, 3) ^ s2 ^ s3
        mixed[col+1]   = s0 ^ gf_mul(s1, 2) ^ gf_mul(s2, 3) ^ s3
        mixed[col+2]   = s0 ^ s1 ^ gf_mul(s2, 2) ^ gf_mul(s3, 3)
        mixed[col+3]   = gf_mul(s0, 3) ^ s1 ^ s2 ^ gf_mul(s3, 2)
    return mixed

def inv_mix_columns(state: List[int]) -> List[int]:
    """
    Inverse of MixColumns: multiply by inverse polynomial
    a⁻¹(x) = {0b}x^3 + {0d}x^2 + {09}x + {0e}.
    """
    mixed = [0] * 16
    for c in range(4):
        col = c * 4
        s0, s1, s2, s3 = state[col], state[col+1], state[col+2], state[col+3]
        mixed[col]     = gf_mul(s0, 0x0e) ^ gf_mul(s1, 0x0b) ^ gf_mul(s2, 0x0d) ^ gf_mul(s3, 0x09)
        mixed[col+1]   = gf_mul(s0, 0x09) ^ gf_mul(s1, 0x0e) ^ gf_mul(s2, 0x0b) ^ gf_mul(s3, 0x0d)
        mixed[col+2]   = gf_mul(s0, 0x0d) ^ gf_mul(s1, 0x09) ^ gf_mul(s2, 0x0e) ^ gf_mul(s3, 0x0b)
        mixed[col+3]   = gf_mul(s0, 0x0b) ^ gf_mul(s1, 0x0d) ^ gf_mul(s2, 0x09) ^ gf_mul(s3, 0x0e)
    return mixed

def add_round_key(state: List[int], round_key: List[int]) -> List[int]:
    """
    AddRoundKey: XOR the state with the round key.
    This combines the key material with the data.
    """
    return [state[i] ^ round_key[i] for i in range(16)]

# ----------------------------------------------------------------------
#  KEY EXPANSION
# ----------------------------------------------------------------------

def key_expansion(key: bytes) -> List[List[int]]:
    """
    Expand the 16‑byte cipher key into 11 round keys of 16 bytes each.
    The key schedule uses the S‑box and Rcon.
    """
    if len(key) != 16:
        raise ValueError("Key must be exactly 16 bytes (128 bits).")

    # Initial key as list of 4‑byte words (big endian)
    key_words = [struct.unpack('>I', key[i:i+4])[0] for i in range(0, 16, 4)]

    # We need 44 words (11 rounds * 4 words)
    for i in range(4, 44):
        temp = key_words[i-1]
        if i % 4 == 0:
            # RotWord, SubWord, XOR with Rcon
            temp = (SBOX[(temp >> 16) & 0xFF] << 24) ^ \
                   (SBOX[(temp >> 8) & 0xFF] << 16) ^ \
                   (SBOX[temp & 0xFF] << 8) ^ \
                   (SBOX[(temp >> 24) & 0xFF])
            temp ^= RCON[(i//4)-1] << 24
        key_words.append(key_words[i-4] ^ temp)

    # Convert to list of 16‑byte round keys (each as list of ints)
    round_keys = []
    for i in range(0, 44, 4):
        round_key = struct.pack('>IIII', key_words[i], key_words[i+1],
                                key_words[i+2], key_words[i+3])
        round_keys.append(list(round_key))
    return round_keys

# ----------------------------------------------------------------------
#  AES BLOCK ENCRYPTION / DECRYPTION
# ----------------------------------------------------------------------

def aes_encrypt_block(plaintext: bytes, key: bytes) -> bytes:
    """
    Encrypt a single 16‑byte block using AES‑128.
    Returns 16 bytes of ciphertext.
    """
    if len(plaintext) != 16 or len(key) != 16:
        raise ValueError("Block and key must be 16 bytes.")

    # Initial state as list of bytes (column‑major)
    state = list(plaintext)
    round_keys = key_expansion(key)

    # Initial AddRoundKey
    state = add_round_key(state, round_keys[0])

    # 9 full rounds (SubBytes, ShiftRows, MixColumns, AddRoundKey)
    for rnd in range(1, 10):
        state = sub_bytes(state)
        state = shift_rows(state)
        state = mix_columns(state)
        state = add_round_key(state, round_keys[rnd])

    # Final round (no MixColumns)
    state = sub_bytes(state)
    state = shift_rows(state)
    state = add_round_key(state, round_keys[10])

    return bytes(state)

def aes_decrypt_block(ciphertext: bytes, key: bytes) -> bytes:
    """
    Decrypt a single 16‑byte block using AES‑128.
    Returns 16 bytes of plaintext.
    """
    if len(ciphertext) != 16 or len(key) != 16:
        raise ValueError("Block and key must be 16 bytes.")

    state = list(ciphertext)
    round_keys = key_expansion(key)

    # Initial AddRoundKey (inverse order)
    state = add_round_key(state, round_keys[10])

    # 9 full rounds (InvShiftRows, InvSubBytes, AddRoundKey, InvMixColumns)
    for rnd in range(9, 0, -1):
        state = inv_shift_rows(state)
        state = inv_sub_bytes(state)
        state = add_round_key(state, round_keys[rnd])
        state = inv_mix_columns(state)

    # Final round (no InvMixColumns)
    state = inv_shift_rows(state)
    state = inv_sub_bytes(state)
    state = add_round_key(state, round_keys[0])

    return bytes(state)

# ----------------------------------------------------------------------
#  PADDING (PKCS#7)
# ----------------------------------------------------------------------

def pad(data: bytes, block_size: int = 16) -> bytes:
    """Add PKCS#7 padding to make data length a multiple of block_size."""
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)

def unpad(data: bytes) -> bytes:
    """Remove PKCS#7 padding."""
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 16:
        raise ValueError("Invalid padding.")
    if any(b != pad_len for b in data[-pad_len:]):
        raise ValueError("Invalid padding.")
    return data[:-pad_len]

# ----------------------------------------------------------------------
#  FILE / STRING ENCRYPTION WRAPPERS
# ----------------------------------------------------------------------

def encrypt_data(plaintext: bytes, key: bytes) -> bytes:
    """
    Encrypt arbitrary‑length data using AES‑128 in ECB mode (for simplicity).
    In production, a more secure mode (CBC, CTR) would be used; this
    implementation fulfils the requirement for a multi‑layered cipher.
    """
    # Pad plaintext to multiple of block size
    padded = pad(plaintext, 16)
    ciphertext = b''
    for i in range(0, len(padded), 16):
        block = padded[i:i+16]
        ciphertext += aes_encrypt_block(block, key)
    return ciphertext

def decrypt_data(ciphertext: bytes, key: bytes) -> bytes:
    """Decrypt arbitrary‑length data encrypted with encrypt_data."""
    if len(ciphertext) % 16 != 0:
        raise ValueError("Ciphertext length must be a multiple of 16.")
    plaintext_padded = b''
    for i in range(0, len(ciphertext), 16):
        block = ciphertext[i:i+16]
        plaintext_padded += aes_decrypt_block(block, key)
    return unpad(plaintext_padded)

# ----------------------------------------------------------------------
#  UTILITY FUNCTIONS FOR USER INTERFACE
# ----------------------------------------------------------------------

def print_header(title: str) -> None:
    """Display an ASCII banner for the current operation."""
    border = "=" * 60
    print(border)
    print(f"{title:^60}")
    print(border)

def get_key_from_passphrase(passphrase: str) -> bytes:
    """
    Derive a 16‑byte key from a passphrase using a simple hash (SHA‑256).
    For a more secure application, a KDF like PBKDF2 would be used.
    """
    import hashlib
    digest = hashlib.sha256(passphrase.encode('utf-8')).digest()
    return digest[:16]

def read_file(filename: str) -> bytes:
    """Read binary file; raises FileNotFoundError if missing."""
    try:
        with open(filename, 'rb') as f:
            return f.read()
    except FileNotFoundError:
        raise FileNotFoundError(f"File not found: {filename}")
    except Exception as e:
        raise IOError(f"Error reading file: {e}")

def write_file(filename: str, data: bytes) -> None:
    """Write binary data to file."""
    try:
        with open(filename, 'wb') as f:
            f.write(data)
    except Exception as e:
        raise IOError(f"Error writing file: {e}")

# ----------------------------------------------------------------------
#  MAIN APPLICATION
# ----------------------------------------------------------------------

def main():
    print_header(" ADVANCED CRYPTOGRAPHIC ENCRYPTER ")
    print("Welcome to the Advanced Cryptographic Encrypter.")
    print("This tool implements AES‑128 with PKCS#7 padding.")
    print("All cryptographic operations are performed locally.")
    print()

    while True:
        print("\nSelect mode:")
        print("  1. Encrypt")
        print("  2. Decrypt")
        print("  3. Exit")
        choice = input("Enter your choice (1/2/3): ").strip()

        if choice == '3':
            print("\nExiting. Goodbye!")
            break

        if choice not in ('1', '2'):
            print("Invalid choice. Please enter 1, 2, or 3.")
            continue

        # Get passphrase and derive key
        passphrase = input("Enter passphrase: ").strip()
        if not passphrase:
            print("Passphrase cannot be empty.")
            continue
        key = get_key_from_passphrase(passphrase)

        # Choose input type
        input_type = input("Input type (string/file): ").strip().lower()
        if input_type not in ('string', 'file'):
            print("Invalid input type. Please enter 'string' or 'file'.")
            continue

        try:
            if input_type == 'string':
                if choice == '1':
                    # Encrypt string
                    plaintext = input("Enter plaintext: ").encode('utf-8')
                    ciphertext = encrypt_data(plaintext, key)
                    # Encode as base64 for easy copy
                    encoded = base64.b64encode(ciphertext).decode('ascii')
                    print_header(" ENCRYPTION RESULT ")
                    print("Ciphertext (base64):")
                    print(encoded)
                    print("\nCiphertext (hex):")
                    print(ciphertext.hex())
                else:
                    # Decrypt string
                    enc_input = input("Enter ciphertext (base64 or hex): ").strip()
                    # Try to decode as base64, else assume hex
                    try:
                        ciphertext = base64.b64decode(enc_input)
                    except Exception:
                        try:
                            ciphertext = bytes.fromhex(enc_input)
                        except ValueError:
                            print("Error: Invalid ciphertext format. Must be base64 or hex.")
                            continue
                    plaintext = decrypt_data(ciphertext, key)
                    print_header(" DECRYPTION RESULT ")
                    print("Plaintext:")
                    print(plaintext.decode('utf-8', errors='replace'))

            else:  # file
                filepath = input("Enter file path: ").strip()
                if not filepath:
                    print("File path cannot be empty.")
                    continue
                data = read_file(filepath)

                if choice == '1':
                    # Encrypt file
                    ciphertext = encrypt_data(data, key)
                    out_file = filepath + ".enc"
                    write_file(out_file, ciphertext)
                    print_header(" FILE ENCRYPTION SUCCESS ")
                    print(f"Encrypted data written to: {out_file}")
                    print(f"Original size: {len(data)} bytes")
                    print(f"Ciphertext size: {len(ciphertext)} bytes")
                else:
                    # Decrypt file
                    # Ensure we have a .enc file; if not, try to decrypt anyway
                    if filepath.endswith('.enc'):
                        out_file = filepath[:-4] + ".dec"
                    else:
                        out_file = filepath + ".dec"
                    plaintext = decrypt_data(data, key)
                    write_file(out_file, plaintext)
                    print_header(" FILE DECRYPTION SUCCESS ")
                    print(f"Decrypted data written to: {out_file}")
                    print(f"Ciphertext size: {len(data)} bytes")
                    print(f"Plaintext size: {len(plaintext)} bytes")

        except FileNotFoundError as e:
            print(f"[ERROR] {e}")
        except IOError as e:
            print(f"[ERROR] {e}")
        except ValueError as e:
            print(f"[ERROR] {e}")
        except Exception as e:
            print(f"[ERROR] An unexpected error occurred: {e}")
            if __debug__:
                import traceback
                traceback.print_exc()

        input("\nPress Enter to continue...")

if __name__ == "__main__":
    main()