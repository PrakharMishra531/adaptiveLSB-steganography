"""Steganography operations for stegolib.

This module handles LSB (Least Significant Bit) embedding and extraction
in PNG images using Pillow and NumPy. Data is embedded in the Red channel.
"""

import struct
import numpy as np
from typing import Tuple
from PIL import Image


PAYLOAD_LENGTH_LENGTH: int = 4
SALT_LENGTH: int = 16
HMAC_LENGTH: int = 32


class StegoError(Exception):
    """Base exception for steganography errors."""

    pass


class ImageTooSmallError(StegoError):
    """Raised when the image is too small to contain the payload."""

    pass


class InvalidFormatError(StegoError):
    """Raised when the image format is incompatible."""

    pass


def embed_data(image_path: str, payload: bytes, output_path: str) -> None:
    """Embed encrypted payload into an image using LSB on the Red channel.

    The payload structure is: [16 bytes salt] + [4 bytes length] + [12 bytes nonce] + [encrypted data] + [32 bytes HMAC]

    Args:
        image_path: Path to the input PNG image.
        payload: The complete payload bytes to embed.
        output_path: Path to save the steganographic image.

    Raises:
        FileNotFoundError: If the input image doesn't exist.
        ImageTooSmallError: If the image is too small for the payload.
        InvalidFormatError: If the image is not in a supported format.
    """
    img = Image.open(image_path)

    if img.format != "PNG":
        raise InvalidFormatError("Only PNG images are supported for steganography")

    if img.mode != "RGB":
        raise InvalidFormatError("Only RGB images are supported")

    img_array = np.array(img)
    height, width, channels = img_array.shape

    available_bits = height * width

    required_bits = len(payload) * 8
    if available_bits < required_bits:
        raise ImageTooSmallError(
            f"Image too small: need {required_bits} bits, have {available_bits} bits"
        )

    payload_bits = []
    for byte in payload:
        for i in range(7, -1, -1):
            bit = (byte >> i) & 1
            payload_bits.append(bit)

    flat_red = img_array[:, :, 0].flatten()

    for i, bit in enumerate(payload_bits):
        current_value = flat_red[i]
        mask = current_value & 0xFE
        embedded_value = mask | bit
        flat_red[i] = embedded_value

    img_array[:, :, 0] = flat_red.reshape(height, width)

    output_img = Image.fromarray(img_array)
    output_img.save(output_path, "PNG")


def extract_data(image_path: str) -> bytes:
    """Extract embedded payload from an image using LSB from the Red channel.

    Args:
        image_path: Path to the steganographic image.

    Returns:
        The complete payload bytes (salt + length + encrypted data + HMAC).

    Raises:
        FileNotFoundError: If the image doesn't exist.
        InvalidFormatError: If the image format is incompatible.
    """
    img = Image.open(image_path)

    if img.mode != "RGB":
        raise InvalidFormatError("Only RGB images are supported")

    img_array = np.array(img)
    height, width, channels = img_array.shape

    flat_red = img_array[:, :, 0].flatten()

    total_bits = height * width

    payload_bits = []
    for i in range(total_bits):
        bit = flat_red[i] & 1
        payload_bits.append(bit)

    payload_bytes = bytearray()
    for i in range(0, len(payload_bits), 8):
        if i + 8 <= len(payload_bits):
            byte = 0
            for j in range(8):
                byte = (byte << 1) | payload_bits[i + j]
            payload_bytes.append(byte)

    return bytes(payload_bytes)


def extract_with_length(image_path: str, payload_length: int) -> bytes:
    """Extract a specific number of bytes from the image.

    Args:
        image_path: Path to the steganographic image.
        payload_length: Number of bytes to extract.

    Returns:
        The extracted payload bytes.

    Raises:
        FileNotFoundError: If the image doesn't exist.
        InvalidFormatError: If the image format is incompatible.
    """
    img = Image.open(image_path)

    if img.mode != "RGB":
        raise InvalidFormatError("Only RGB images are supported")

    img_array = np.array(img)
    height, width, channels = img_array.shape

    flat_red = img_array[:, :, 0].flatten()

    required_bits = payload_length * 8
    available_bits = height * width
    if available_bits < required_bits:
        raise ImageTooSmallError(
            f"Image too small: need {required_bits} bits, have {available_bits} bits"
        )

    payload_bits = []
    for i in range(required_bits):
        bit = flat_red[i] & 1
        payload_bits.append(bit)

    payload_bytes = bytearray()
    for i in range(0, len(payload_bits), 8):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | payload_bits[i + j]
        payload_bytes.append(byte)

    return bytes(payload_bytes)
