# Stego Research: Secure Image Steganography System

A professional-grade secure image steganography system designed for research and educational purposes. Features a modern Tkinter GUI with real-time statistics and AES-256-GCM encryption.

## Features

- **Military-Grade Encryption**: AES-256-GCM authenticated encryption
- **Defense-in-Depth**: HMAC-SHA256 integrity verification
- **Secure Key Derivation**: PBKDF2 with 100,000 iterations and random salt
- **LSB Steganography**: Least Significant Bit embedding on the Red channel
- **Image Preview**: Thumbnail preview of encoded/decoded images

## Project Structure

```
crypto_project/
├── pyproject.toml              # Package configuration
├── README.md                   # This file
├── src/                        # Source directory
│   └── stego_research/         # Main package
│       ├── __init__.py         # Package initialization
│       ├── gui.py              # Tkinter GUI application
│       └── core/
│           ├── __init__.py     # Core module exports
│           ├── crypto.py       # Encryption/decryption logic
│           └── stego.py        # LSB embedding/extraction
├── inputs/                     # Input files
│   ├── images/                 # Cover images
│   └── secrets/                # Secret data files
└── outputs/                    # Generated outputs
    ├── encoded/                # Steganographic images
    └── decoded/                # Extracted data
```

## Installation

```bash
# Install dependencies and package
uv pip install -e .
```

## Usage

Launch the graphical interface:
```bash
uv run stego
```

### Encode Tab
1. Click "Browse..." to select a cover PNG image
2. Click "Browse..." to select the secret file to hide
3. Enter an encryption password
4. Click "Encode & Embed Secret"
5. Choose where to save the encoded image
6. View statistics: plaintext size, payload size, image capacity, processing time

### Decode Tab
1. Click "Browse..." to select the steganographic PNG image
2. Enter the decryption password
3. Click "Decode & Extract Secret"
4. Choose where to save the recovered data
5. View statistics: recovered size, HMAC verification status, payload metadata

### About Tab
Contains detailed technical specifications including:
- Cryptographic parameters (AES-256-GCM, PBKDF2, HMAC-SHA256)
- Steganography specifications (LSB, Red channel, payload structure)
- Security features and implementation details

## Cryptographic Approach

### Key Derivation (PBKDF2)
- **Algorithm**: PBKDF2-HMAC-SHA256
- **Iterations**: 100,000
- **Salt**: 16-byte random salt (stored in payload)
- **Output**: 256-bit key

### Encryption (AES-256-GCM)
- **Mode**: Galois/Counter Mode (authenticated encryption)
- **Key**: 256-bit derived from password
- **Nonce**: 12-byte random per encryption
- **Output**: Ciphertext with 16-byte authentication tag

### Integrity (HMAC-SHA256)
- **Key**: Separate 256-bit derived key
- **Output**: 32-byte signature appended to ciphertext

## Steganography Approach

### LSB Embedding (Red Channel)
Data is embedded in the Least Significant Bit of each pixel's Red channel value.

**Bitwise Operations:**
```python
# Extract current LSB
current_value = flat_red[i]          # e.g., 0b10110101

# Clear the LSB (mask with 0xFE = 0b11111110)
mask = current_value & 0xFE          # e.g., 0b10110100

# Set the new LSB using OR
embedded_value = mask | bit          # e.g., if bit=1: 0b10110101
```

This ensures pixel values change by at most 1, making visual detection extremely difficult.

### Payload Structure

```
[16 bytes Salt] + [4 bytes Length] + [12 bytes Nonce] + [Encrypted Data] + [32 bytes HMAC]
```

- **Salt**: Used for PBKDF2 key derivation
- **Length**: Total length of (nonce + encrypted data + HMAC) as big-endian uint32
- **Nonce**: AES-GCM nonce
- **Encrypted Data**: AES-256-GCM ciphertext (includes 16-byte auth tag)
- **HMAC**: SHA-256-HMAC of encrypted data

## Requirements

- Python 3.12+
- cryptography >= 41.0.0
- pillow >= 10.0.0
- numpy >= 1.24.0
- tkinter (included with Python)

## Error Handling

The system handles:
- **ImageTooSmallError**: Image doesn't have enough pixels for payload
- **InvalidFormatError**: Non-RGB or non-PNG images
- **Authentication Failed**: Wrong password or tampered data (HMAC verification failure)
- **File not found**: Missing input files

## Security Notes

1. **Password Strength**: Use strong passwords for PBKDF2 effectiveness
2. **Unique Nonces**: Each encryption generates a fresh 12-byte nonce
3. **Separate Keys**: Encryption and HMAC use independently derived keys
4. **Salt Randomization**: 16-byte random salt per encryption

## License

MIT
