# Project Review: Secure Image Steganography System

## Overview
Python 3.12+ research-grade steganography tool combining AES-256-GCM encryption with LSB image embedding. Professional Tkinter GUI interface.

## Project Structure
```
crypto_project/
├── pyproject.toml              # Package: stego_research v1.0
├── README.md                   # User documentation
├── review.md                   # This file (LLM-optimized)
├── src/stego_research/
│   ├── __init__.py             # Package init
│   ├── gui.py                  # Tkinter GUI (main entry: main())
│   └── core/
│       ├── __init__.py         # Exports: derive_key, encrypt_data, decrypt_data, embed_data, extract_data
│       ├── crypto.py           # Cryptographic operations
│       └── stego.py            # LSB steganography operations
├── inputs/                     # Test inputs (images/, secrets/)
└── outputs/                    # Generated outputs (encoded/, decoded/)
```

## Dependencies
- cryptography>=41.0.0
- pillow>=10.0.0
- numpy>=1.24.0
- uv for package management

## Cryptographic Approach (core/crypto.py)

### Key Derivation: PBKDF2-HMAC-SHA256
- Iterations: 100,000
- Salt length: 16 bytes
- Key length: 256 bits
- Function: `derive_key(password: str, salt: bytes) -> bytes`

### Encryption: AES-256-GCM
- Nonce length: 12 bytes
- Function: `encrypt_data(data: bytes, password: str) -> Tuple[salt, nonce, ciphertext_with_hmac]`

### Integrity: HMAC-SHA256
- Separate key derived from same password+salt
- HMAC length: 32 bytes
- Appended to ciphertext

### decrypt_data
- Verifies HMAC before decryption
- Raises ValueError if HMAC fails (wrong password/tampered data)

## Steganography Approach (core/stego.py)

### Method: LSB on Red Channel (RGB images only)
- 1 bit per pixel
- PNG format required (lossless compression preserves LSB)

### Payload Structure (embedded in image)
```
[16 bytes Salt] + [4 bytes Length] + [12 bytes Nonce] + [Encrypted Data] + [32 bytes HMAC]
```
- Total overhead: 64 bytes
- Length field: big-endian uint32

### Embed: embed_data(image_path: str, payload: bytes, output_path: str)
- Converts payload to bitstream (MSB first)
- Flattens image array, extracts Red channel
- Bitwise: `embedded_value = (pixel & 0xFE) | bit`
- Reshapes and saves as PNG
- Raises: ImageTooSmallError, InvalidFormatError

### Extract: extract_data(image_path: str) -> bytes
- Extracts LSB from all Red channel pixels
- Converts bitstream back to bytes
- Returns raw payload (must parse structure manually)

## GUI Application (gui.py)

### Entry Point
```python
def main() -> None:
    root = tk.Tk()
    app = StegoResearchGUI(root)
    root.mainloop()
```

### Tabs
1. **Encode Tab**: Cover image + secret file + password -> embed + save
2. **Decode Tab**: Stego image + password -> extract + decrypt + save
3. **About Tab**: Technical specifications

### Key Methods
- `_perform_encode()`: Reads secret, encrypts, embeds, shows stats + preview
- `_perform_decode()`: Extracts, parses payload, decrypts, shows stats + preview
- `_check_decode_ready()`: Binds password entry to enable decode button

### Recent Fixes
- Decode button now enables on password key release (was disabled before)
- Entry point: `stego = "stego_research.gui:main"` in pyproject.toml

## Running the Application
```bash
uv run stego  # Launches GUI
```

## Command-Line (Legacy)
Package supports CLI via `stego` command, but GUI is primary interface.

## Known LSP Issues
False positives in gui.py for:
- `open()` with Optional[str]
- `os.path.basename()` with Optional[str]
- `Label.image` attribute assignment
These don't affect runtime.

## Testing Files
- Input image: `inputs/images/img1.png`
- Secret file: `inputs/secrets/secret_message.txt`
- Outputs: `outputs/encoded/`, `outputs/decoded/`

## Recent Changes
- Renamed from "Cryptographically-Secured" to "Secure Image Steganography System"
- Source moved to `src/stego_research/` (proper package structure)
- CLI replaced with Tkinter GUI
