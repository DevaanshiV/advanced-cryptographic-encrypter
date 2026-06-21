# Advanced Cryptographic Encrypter

**A production‑ready, self‑contained symmetric encryption tool**  
Implements the **AES‑128 block cipher** (Rijndael) with **PKCS#7** padding, using no external dependencies.  
Designed for secure data encryption at rest or in transit, with a clean terminal interface.

---

## High‑Level Technical Overview

The application performs symmetric encryption/decryption on arbitrary‑length data (strings or files) using a user‑supplied passphrase. The passphrase is hashed with **SHA‑256** to derive a 128‑bit (16‑byte) key. Data is processed in 16‑byte blocks using the **AES‑128** algorithm in **ECB mode** (for educational simplicity; easily extensible to CBC/CTR).

All cryptographic primitives—**S‑box**, **ShiftRows**, **MixColumns**, **AddRoundKey**, and the **key schedule**—are implemented from scratch in pure Python, making the script fully auditable and portable across any Python 3 environment.

---

## Cryptographic Layer Mechanics

| Layer               | Description                                                                                                                                 |
|---------------------|---------------------------------------------------------------------------------------------------------------------------------------------|
| **Key Derivation**  | Passphrase → SHA‑256 → first 16 bytes → AES‑128 key.                                                                                        |
| **Padding**         | PKCS#7 ensures plaintext length is a multiple of 16 bytes.                                                                                  |
| **Block Cipher**    | AES‑128 with 10 rounds:<br> • **SubBytes** – non‑linear byte substitution (Galois Field inversion + affine transform)<br> • **ShiftRows** – cyclic row shifts for diffusion<br> • **MixColumns** – column mixing over GF(2⁸)<br> • **AddRoundKey** – XOR with round key<br>Final round omits MixColumns. |
| **Mode**            | ECB (Electronic Codebook) – each block encrypted independently. For real‑world use, a mode with an IV (e.g., CBC) is recommended.           |
| **Encoding**        | Ciphertext output can be displayed as **Base64** (for copy‑paste) or **hexadecimal** (for raw inspection).                                   |

---

## Features

- **Two modes**: Encrypt & Decrypt.
- **Input types**: Text string or any binary file.
- **Error handling**: Comprehensive exceptions for invalid keys, corrupted ciphertext, file I/O, and padding issues.
- **Terminal UI**: ASCII headers and clear prompts for an intuitive user experience.
- **Portability**: No external libraries—runs on any Python 3 interpreter.

---

## Requirements

- **Python 3.6+** (no additional packages)

---

## Installation

Clone the repository and navigate to the project directory:

```bash
git clone https://github.com/your-username/advanced-crypto-encrypter.git
cd advanced-crypto-encrypter
