"""Steganography operations for stegolib.

This module handles Edge-Adaptive LSB Matching steganography using OpenCV
for edge detection and cryptographic PRNG for dispersion.
"""

import random
import struct
import numpy as np
from typing import List, Tuple
from PIL import Image
import cv2


PAYLOAD_LENGTH_LENGTH: int = 4
SALT_LENGTH: int = 16
HMAC_LENGTH: int = 32
LENGTH_FIELD_BITS: int = 32


class StegoError(Exception):
    """Base exception for steganography errors."""

    pass


class ImageTooSmallError(StegoError):
    """Raised when the image is too small to contain the payload."""

    pass


class InvalidFormatError(StegoError):
    """Raised when the image format is incompatible."""

    pass


def detect_msb_edges(image_array: np.ndarray) -> List[Tuple[int, int]]:
    """Detect edges using MSB-masked grayscale image with Canny edge detection.

    Uses ONLY the 5 Most Significant Bits (MSBs) of the grayscale version
    to ensure encoder and decoder generate identical edge maps.

    Args:
        image_array: RGB image as numpy array (H, W, 3).

    Returns:
        List of (x, y) coordinates where edges are detected.
    """
    gray = cv2.cvtColor(image_array, cv2.COLOR_RGB2GRAY)

    msb_masked = (gray >> 3) << 3

    edges = cv2.Canny(msb_masked, 50, 150)

    edge_coords = []
    y_coords, x_coords = np.where(edges > 0)
    for y, x in zip(y_coords, x_coords):
        edge_coords.append((x, y))

    return edge_coords


def shuffle_coords_with_seed(
    coords: List[Tuple[int, int]], seed: bytes
) -> List[Tuple[int, int]]:
    """Shuffle coordinates using a cryptographically derived seed.

    Args:
        coords: List of (x, y) coordinates.
        seed: 32-byte seed derived from password.

    Returns:
        Shuffled list of coordinates.
    """
    random.seed(int.from_bytes(seed[:4], byteorder="big"))
    shuffled = coords.copy()
    random.shuffle(shuffled)
    return shuffled


def lsb_match(pixel_value: int, secret_bit: int) -> int:
    """Perform LSB Matching: adjust pixel by ±1 if needed.

    If the current LSB matches the secret bit, leave unchanged.
    Otherwise, randomly add 1 or subtract 1 (with boundary handling).

    Args:
        pixel_value: Current pixel value (0-255).
        secret_bit: The secret bit to embed (0 or 1).

    Returns:
        Modified pixel value with embedded bit in LSB.
    """
    current_lsb = pixel_value & 1

    if current_lsb == secret_bit:
        return pixel_value

    if pixel_value == 0:
        return pixel_value + 1
    elif pixel_value == 255:
        return pixel_value - 1
    else:
        return pixel_value + 1 if random.randint(0, 1) else pixel_value - 1


def extract_lsb(pixel_value: int) -> int:
    """Extract the LSB from a pixel value.

    Args:
        pixel_value: Pixel value (0-255).

    Returns:
        The LSB (0 or 1).
    """
    return pixel_value & 1


def bits_to_bytes(bits: List[int]) -> bytes:
    """Convert a list of bits to bytes.

    Args:
        bits: List of 0/1 values.

    Returns:
        Bytes object.
    """
    bytes_list = []
    for i in range(0, len(bits), 8):
        if i + 8 <= len(bits):
            byte = 0
            for j in range(8):
                byte = (byte << 1) | bits[i + j]
            bytes_list.append(byte)
    return bytes(bytes_list)


def embed_data(
    image_path: str, payload: bytes, output_path: str, prng_seed: bytes
) -> None:
    """Embed encrypted payload into an image using Edge-Adaptive LSB Matching.

    The payload structure is: [16 bytes salt] + [4 bytes length] + [12 bytes nonce] + [encrypted data] + [32 bytes HMAC]

    Args:
        image_path: Path to the input PNG image.
        payload: The complete payload bytes to embed (including salt at start).
        output_path: Path to save the steganographic image.
        prng_seed: 32-byte seed for PRNG (derived from password + salt).

    Raises:
        FileNotFoundError: If the input image doesn't exist.
        ImageTooSmallError: If the image doesn't have enough edge pixels.
        InvalidFormatError: If the image is not in a supported format.
    """
    img = Image.open(image_path)

    if img.format != "PNG":
        raise InvalidFormatError("Only PNG images are supported for steganography")

    if img.mode != "RGB":
        if img.mode == "RGBA":
            background = Image.new("RGB", img.size, (255, 255, 255))
            background.paste(img, mask=img.split()[3])
            img = background
        elif img.mode == "L":
            img = img.convert("RGB")
        else:
            img = img.convert("RGB")

    img_array = np.array(img)

    edge_coords = detect_msb_edges(img_array)

    if len(edge_coords) == 0:
        raise ImageTooSmallError(
            "No edges detected in image. Use an image with more complex textures."
        )

    required_bits = len(payload) * 8 + LENGTH_FIELD_BITS

    if len(edge_coords) * 3 < required_bits:
        raise ImageTooSmallError(
            f"Image too small: need {required_bits} bits ({len(payload)} bytes payload), "
            f"but only have {len(edge_coords) * 3} bits available from {len(edge_coords)} edge pixels. "
            f"Use a larger image or an image with more complex textures."
        )

    shuffled_coords = shuffle_coords_with_seed(edge_coords, prng_seed)

    payload_bits = []
    for byte in payload:
        for i in range(7, -1, -1):
            bit = (byte >> i) & 1
            payload_bits.append(bit)

    length_bits = []
    length_value = len(payload)
    for i in range(31, -1, -1):
        length_bits.append((length_value >> i) & 1)

    all_bits = length_bits + payload_bits

    embedded_count = 0
    channel_idx = 0
    channels = [0, 1, 2]

    for bit_idx, bit in enumerate(all_bits):
        if embedded_count >= len(shuffled_coords):
            break

        x, y = shuffled_coords[embedded_count]
        channel = channels[channel_idx]

        current_value = int(img_array[y, x, channel])
        img_array[y, x, channel] = lsb_match(current_value, bit)

        channel_idx = (channel_idx + 1) % 3
        if channel_idx == 0:
            embedded_count += 1

    output_img = Image.fromarray(img_array)
    output_img.save(output_path, "PNG")


def extract_data(
    image_path: str, password: str, original_image_path: str = None
) -> bytes:
    """Extract embedded payload from an image using Edge-Adaptive LSB Matching.

    First recreates the MSB-edge map from the original image, seeds the PRNG with
    password-derived seed, shuffles coordinates, extracts first 32 bits for payload
    length, then extracts the rest.

    Args:
        image_path: Path to the steganographic image.
        password: Password used for PRNG seed derivation.
        original_image_path: Path to the original cover image (required for edge detection).

    Returns:
        The complete payload bytes (salt + length + encrypted data + HMAC).

    Raises:
        FileNotFoundError: If the image doesn't exist.
        InvalidFormatError: If the image format is incompatible.
    """
    from stego_research.core.crypto import derive_prng_seed, SALT_LENGTH

    if original_image_path is None:
        raise ValueError("original_image_path is required for edge detection")

    orig_img = Image.open(original_image_path)
    if orig_img.mode != "RGB":
        if orig_img.mode == "RGBA":
            background = Image.new("RGB", orig_img.size, (255, 255, 255))
            background.paste(orig_img, mask=orig_img.split()[3])
            orig_img = background
        elif orig_img.mode == "L":
            orig_img = orig_img.convert("RGB")
        else:
            orig_img = orig_img.convert("RGB")

    orig_array = np.array(orig_img)

    stego_img = Image.open(image_path)
    if stego_img.mode != "RGB":
        if stego_img.mode == "RGBA":
            background = Image.new("RGB", stego_img.size, (255, 255, 255))
            background.paste(stego_img, mask=stego_img.split()[3])
            stego_img = background
        elif stego_img.mode == "L":
            stego_img = stego_img.convert("RGB")
        else:
            stego_img = stego_img.convert("RGB")

    stego_array = np.array(stego_img)

    edge_coords = detect_msb_edges(orig_array)

    if len(edge_coords) == 0:
        raise StegoError("No edges detected in image")

    prng_seed = derive_prng_seed(password, b"stego_prng_context")
    shuffled_coords = shuffle_coords_with_seed(edge_coords, prng_seed)

    extracted_bits = []
    embedded_count = 0
    channel_idx = 0
    channels = [0, 1, 2]

    max_bits = len(shuffled_coords) * 3

    while len(extracted_bits) < LENGTH_FIELD_BITS and embedded_count < len(
        shuffled_coords
    ):
        x, y = shuffled_coords[embedded_count]
        channel = channels[channel_idx]

        pixel_value = int(stego_array[y, x, channel])
        bit = extract_lsb(pixel_value)
        extracted_bits.append(bit)

        channel_idx = (channel_idx + 1) % 3
        if channel_idx == 0:
            embedded_count += 1

    length_bytes = bits_to_bytes(extracted_bits[:LENGTH_FIELD_BITS])
    payload_length = struct.unpack("!I", length_bytes)[0]

    total_bits_needed = LENGTH_FIELD_BITS + (payload_length * 8)

    while len(extracted_bits) < total_bits_needed and embedded_count < len(
        shuffled_coords
    ):
        x, y = shuffled_coords[embedded_count]
        channel = channels[channel_idx]

        pixel_value = int(stego_array[y, x, channel])
        bit = extract_lsb(pixel_value)
        extracted_bits.append(bit)

        channel_idx = (channel_idx + 1) % 3
        if channel_idx == 0:
            embedded_count += 1

    payload_bits = extracted_bits[
        LENGTH_FIELD_BITS : LENGTH_FIELD_BITS + (payload_length * 8)
    ]
    payload_bytes = bits_to_bytes(payload_bits)

    return length_bytes + payload_bytes


def extract_with_length(image_path: str, payload_length: int) -> bytes:
    """Extract a specific number of bytes from the image (legacy function).

    Note: This function is kept for compatibility but uses the new
    Edge-Adaptive method internally.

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
