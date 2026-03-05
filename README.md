# Stego Research: Secure Image Steganography System

A professional-grade secure image steganography system designed for research and educational purposes. Features a modern Tkinter GUI with real-time statistics and AES-256-GCM encryption, implementing **Edge-Adaptive LSB Matching** steganography.

## Features

- **Military-Grade Encryption**: AES-256-GCM authenticated encryption
- **Defense-in-Depth**: HMAC-SHA256 integrity verification
- **Secure Key Derivation**: PBKDF2 with 100,000 iterations
- **Edge-Adaptive LSB Matching**: MSB-based edge detection with cryptographic PRNG dispersion
- **Multi-Channel Embedding**: Uses all 3 RGB channels for better capacity
- **Image Format Support**: Automatically converts RGBA/grayscale to RGB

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
│           └── stego.py        # Edge-Adaptive LSB Matching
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
1. Click "Browse..." to select a cover PNG image (RGB, RGBA, or grayscale)
2. Click "Browse..." to select the secret file to hide
3. Enter an encryption password
4. Click "Encode & Embed Secret"
5. Choose where to save the encoded image
6. View statistics: plaintext size, payload size, edge capacity, processing time

### Decode Tab
1. Click "Browse..." to select the steganographic PNG image
2. Click "Browse..." to select the **original cover image** (required for edge detection)
3. Enter the decryption password
4. Click "Decode & Extract Secret"
5. Choose where to save the recovered data
6. View statistics: recovered size, HMAC verification status, payload metadata

### Important: Original Image Required for Decoding

**You must keep the original cover image to decode the secret.** This is a fundamental requirement of Edge-Adaptive steganography - the decoder needs the original image to recreate the exact same edge map used during encoding.

## Theoretical Foundation

### Edge-Adaptive LSB Matching

This implementation uses a research-grade steganographic technique that adapts to image content:

#### 1. MSB-Based Edge Detection

Edges in images represent areas of high visual complexity, making them ideal for embedding hidden data since modifications are less perceptible.

- Convert image to grayscale
- Mask out the 3 Least Significant Bits (preserve only 5 MSBs)
- Run Canny edge detection on MSB-masked grayscale
- Extract (x, y) coordinates of all edge pixels

**Why mask LSBs?** The encoder and decoder must generate identical edge maps. By using only 5 MSBs, both can detect edges consistently even if LSBs are modified during embedding.

#### 2. Keyed PRNG Dispersion

To prevent detection through statistical analysis, the order of pixel selection is randomized:

- Derive a 32-byte PRNG seed using PBKDF2 with password and fixed context
- Seed Python's `random` module with the first 4 bytes of the derived seed
- Shuffle the list of edge coordinates using `random.shuffle()`

This ensures only someone with the correct password can recover the correct pixel order.

#### 3. LSB Matching (±1 Embedding)

Instead of simply replacing LSBs (which creates detectable patterns), LSB Matching randomly adjusts pixels by ±1 when needed:

```
if current_LSB == secret_bit:
    pixel unchanged
else:
    if pixel == 0: pixel + 1
    elif pixel == 255: pixel - 1
    else: randomly choose pixel + 1 or pixel - 1
```

This reduces statistical distortion and makes the steganogram harder to detect.

#### 4. Multi-Channel Embedding

Data is embedded across all 3 RGB channels cyclically (R → G → B → R → ...), maximizing capacity while keeping modifications minimal.

### Payload Structure

```
[4 bytes Length] + [16 bytes Salt] + [4 bytes Length2] + [12 bytes Nonce] + [Encrypted Data] + [32 bytes HMAC]
```

- **Length** (4 bytes): Total length of (salt + length2 + nonce + encrypted data + HMAC)
- **Salt**: 16-byte random salt for PBKDF2
- **Length2** (4 bytes): Length of encrypted data (nonce + ciphertext + HMAC)
- **Nonce**: 12-byte AES-GCM nonce
- **Encrypted Data**: AES-256-GCM ciphertext with 16-byte auth tag
- **HMAC**: SHA-256-HMAC for integrity verification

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

### PRNG Seed Derivation
- Uses PBKDF2 with same salt but different context ("_prng_context")
- Ensures separation between encryption key and pixel shuffling seed
- 32-byte output, first 4 bytes used to seed Python's random module

### Integrity (HMAC-SHA256)
- **Key**: Separate 256-bit derived key
- **Output**: 32-byte signature appended to ciphertext

## Requirements

- Python 3.12+
- cryptography >= 41.0.0
- pillow >= 10.0.0
- numpy >= 1.24.0
- opencv-python >= 4.8.0
- tkinter (included with Python)

## Error Handling

The system handles:
- **ImageTooSmallError**: Image doesn't have enough edge pixels for payload
- **InvalidFormatError**: Non-PNG images (automatically converts RGBA/grayscale to RGB)
- **Authentication Failed**: Wrong password or tampered data (HMAC verification failure)
- **File not found**: Missing input files

## Security Notes

1. **Keep Original Image**: Decoding requires the original cover image - without it, data cannot be recovered
2. **Password Strength**: Use strong passwords for PBKDF2 effectiveness
3. **Unique Nonces**: Each encryption generates a fresh 12-byte nonce
4. **Separate Keys**: Encryption, HMAC, and PRNG use independently derived keys
5. **Salt Randomization**: 16-byte random salt per encryption
6. **Statistical Security**: LSB Matching reduces detectability compared to simple LSB replacement

## Comparison: Traditional LSB vs Edge-Adaptive LSB Matching

| Feature | Traditional LSB | Edge-Adaptive LSB Matching |
|---------|-----------------|---------------------------|
| Pixel Selection | Sequential | Edge-based + PRNG-shuffled |
| Modification | Direct LSB replacement | ±1 random adjustment |
| Channel | Single channel (Red) | All 3 RGB channels |
| Security | Lower | Higher (randomized dispersion) |
| Decoder Requirement | Only stego image | Original cover image needed |

## License

MIT
