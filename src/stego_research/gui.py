"""Research-Grade GUI for Secure Image Steganography System.

Provides a professional interface for encoding and decoding secret data
within PNG images using AES-256-GCM encryption with LSB steganography.
"""

import os
import struct
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
from datetime import datetime
from pathlib import Path
from typing import Optional, Tuple

from PIL import Image, ImageTk

from stego_research.core.crypto import (
    encrypt_data,
    decrypt_data,
    derive_prng_seed,
    HMAC_LENGTH,
    NONCE_LENGTH,
    SALT_LENGTH,
)
from stego_research.core.stego import (
    embed_data,
    extract_data,
    ImageTooSmallError,
    InvalidFormatError,
    PAYLOAD_LENGTH_LENGTH,
)


class StegoResearchGUI:
    """Professional GUI for Image Steganography Operations."""

    def __init__(self, root: tk.Tk):
        """Initialize the GUI application.

        Args:
            root: The tkinter root window.
        """
        self.root = root
        self.root.title("Stego Research v1.0 - Secure Image Steganography")
        self.root.geometry("900x700")
        self.root.minsize(800, 600)

        self._setup_styles()
        self._create_widgets()

        self.encode_image_path: Optional[str] = None
        self.encode_secret_path: Optional[str] = None
        self.decode_image_path: Optional[str] = None
        self.decode_original_image_path: Optional[str] = None

    def _setup_styles(self) -> None:
        """Configure professional ttk styles."""
        style = ttk.Style()
        style.theme_use("clam")

        style.configure("Header.TLabel", font=("Segoe UI", 12, "bold"))
        style.configure("Subheader.TLabel", font=("Segoe UI", 10))
        style.configure("Title.TLabel", font=("Segoe UI", 14, "bold"))

        style.configure("Primary.TButton", font=("Segoe UI", 10, "bold"))
        style.configure("Secondary.TButton", font=("Segoe UI", 10))

        style.configure("Info.TLabel", font=("Consolas", 9))
        style.configure("Success.TLabel", foreground="#2e7d32", font=("Consolas", 9))
        style.configure("Error.TLabel", foreground="#c62828", font=("Consolas", 9))

        style.configure("Card.TFrame", relief="raised", borderwidth=1)

    def _create_widgets(self) -> None:
        """Create all GUI components."""
        main_container = ttk.Frame(self.root, padding="10")
        main_container.pack(fill=tk.BOTH, expand=True)

        header_frame = ttk.Frame(main_container)
        header_frame.pack(fill=tk.X, pady=(0, 10))

        title_label = ttk.Label(
            header_frame,
            text="Secure Image Steganography System",
            style="Title.TLabel",
        )
        title_label.pack(side=tk.LEFT)

        subtitle_label = ttk.Label(
            header_frame,
            text="Research Edition v1.0 | AES-256-GCM + LSB Steganography",
            style="Subheader.TLabel",
        )
        subtitle_label.pack(side=tk.RIGHT)

        notebook = ttk.Notebook(main_container)
        notebook.pack(fill=tk.BOTH, expand=True, pady=(0, 10))

        self._create_encode_tab(notebook)
        self._create_decode_tab(notebook)
        self._create_about_tab(notebook)

    def _create_encode_tab(self, notebook: ttk.Notebook) -> None:
        """Create the encoding tab.

        Args:
            notebook: The parent notebook widget.
        """
        tab = ttk.Frame(notebook, padding="15")
        notebook.add(tab, text="  Encode Secret  ")

        left_panel = ttk.Frame(tab)
        left_panel.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 10))

        right_panel = ttk.Frame(tab)
        right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)

        self._create_encode_inputs(left_panel)
        self._create_encode_preview(right_panel)

    def _create_encode_inputs(self, parent: ttk.Frame) -> None:
        """Create input controls for encoding.

        Args:
            parent: The parent frame.
        """
        input_card = ttk.LabelFrame(
            parent, text=" Input Configuration ", style="Card.TFrame"
        )
        input_card.pack(fill=tk.X, pady=(0, 10))

        image_frame = ttk.Frame(input_card, padding="5")
        image_frame.pack(fill=tk.X, pady=2)

        ttk.Label(
            image_frame, text="Cover Image (PNG):", style="Subheader.TLabel"
        ).pack(anchor=tk.W)
        self.encode_image_btn = ttk.Button(
            image_frame,
            text="Browse...",
            command=self._browse_encode_image,
            style="Secondary.TButton",
        )
        self.encode_image_btn.pack(side=tk.RIGHT, padx=(10, 0))
        self.encode_image_label = ttk.Label(
            image_frame, text="No file selected", style="Info.TLabel"
        )
        self.encode_image_label.pack(side=tk.RIGHT, fill=tk.X, expand=True)

        secret_frame = ttk.Frame(input_card, padding="5")
        secret_frame.pack(fill=tk.X, pady=2)

        ttk.Label(
            secret_frame, text="Secret Data File:", style="Subheader.TLabel"
        ).pack(anchor=tk.W)
        self.encode_secret_btn = ttk.Button(
            secret_frame,
            text="Browse...",
            command=self._browse_encode_secret,
            style="Secondary.TButton",
        )
        self.encode_secret_btn.pack(side=tk.RIGHT, padx=(10, 0))
        self.encode_secret_label = ttk.Label(
            secret_frame, text="No file selected", style="Info.TLabel"
        )
        self.encode_secret_label.pack(side=tk.RIGHT, fill=tk.X, expand=True)

        password_frame = ttk.Frame(input_card, padding="5")
        password_frame.pack(fill=tk.X, pady=2)

        ttk.Label(
            password_frame, text="Encryption Password:", style="Subheader.TLabel"
        ).pack(anchor=tk.W)
        self.encode_password_entry = ttk.Entry(
            password_frame, show="*", font=("Consolas", 10)
        )
        self.encode_password_entry.pack(fill=tk.X, pady=(5, 0))

        action_card = ttk.LabelFrame(
            parent, text=" Encoding Operation ", style="Card.TFrame"
        )
        action_card.pack(fill=tk.X, pady=(0, 10))

        self.encode_btn = ttk.Button(
            action_card,
            text=" Encode & Embed Secret ",
            command=self._perform_encode,
            style="Primary.TButton",
            state=tk.DISABLED,
        )
        self.encode_btn.pack(pady=10)

        self.encode_progress = ttk.Progressbar(action_card, mode="indeterminate")
        self.encode_progress.pack(fill=tk.X, padx=10, pady=(0, 10))

    def _create_encode_preview(self, parent: ttk.Frame) -> None:
        """Create preview panel for encoding results.

        Args:
            parent: The parent frame.
        """
        preview_card = ttk.LabelFrame(
            parent, text=" Encoding Results ", style="Card.TFrame"
        )
        preview_card.pack(fill=tk.BOTH, expand=True)

        self.encode_preview_label = ttk.Label(
            preview_card,
            text="Encoded image preview will appear here",
            style="Info.TLabel",
        )
        self.encode_preview_label.pack(pady=20)

        stats_frame = ttk.Frame(preview_card, padding="5")
        stats_frame.pack(fill=tk.X)

        self.encode_stats_text = scrolledtext.ScrolledText(
            stats_frame, height=12, font=("Consolas", 9), wrap=tk.WORD
        )
        self.encode_stats_text.pack(fill=tk.BOTH, expand=True)
        self.encode_stats_text.insert(
            tk.END, "Encoding statistics will be displayed here after processing."
        )
        self.encode_stats_text.config(state=tk.DISABLED)

    def _create_decode_tab(self, notebook: ttk.Notebook) -> None:
        """Create the decoding tab.

        Args:
            notebook: The parent notebook widget.
        """
        tab = ttk.Frame(notebook, padding="15")
        notebook.add(tab, text="  Decode Secret  ")

        left_panel = ttk.Frame(tab)
        left_panel.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 10))

        right_panel = ttk.Frame(tab)
        right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)

        self._create_decode_inputs(left_panel)
        self._create_decode_preview(right_panel)

    def _create_decode_inputs(self, parent: ttk.Frame) -> None:
        """Create input controls for decoding.

        Args:
            parent: The parent frame.
        """
        input_card = ttk.LabelFrame(
            parent, text=" Input Configuration ", style="Card.TFrame"
        )
        input_card.pack(fill=tk.X, pady=(0, 10))

        image_frame = ttk.Frame(input_card, padding="5")
        image_frame.pack(fill=tk.X, pady=2)

        ttk.Label(
            image_frame, text="Stego Image (PNG):", style="Subheader.TLabel"
        ).pack(anchor=tk.W)
        self.decode_image_btn = ttk.Button(
            image_frame,
            text="Browse...",
            command=self._browse_decode_image,
            style="Secondary.TButton",
        )
        self.decode_image_btn.pack(side=tk.RIGHT, padx=(10, 0))
        self.decode_image_label = ttk.Label(
            image_frame, text="No file selected", style="Info.TLabel"
        )
        self.decode_image_label.pack(side=tk.RIGHT, fill=tk.X, expand=True)

        orig_image_frame = ttk.Frame(input_card, padding="5")
        orig_image_frame.pack(fill=tk.X, pady=2)

        ttk.Label(
            orig_image_frame, text="Original Image (PNG):", style="Subheader.TLabel"
        ).pack(anchor=tk.W)
        self.decode_orig_image_btn = ttk.Button(
            orig_image_frame,
            text="Browse...",
            command=self._browse_decode_original_image,
            style="Secondary.TButton",
        )
        self.decode_orig_image_btn.pack(side=tk.RIGHT, padx=(10, 0))
        self.decode_orig_image_label = ttk.Label(
            orig_image_frame, text="No file selected", style="Info.TLabel"
        )
        self.decode_orig_image_label.pack(side=tk.RIGHT, fill=tk.X, expand=True)

        password_frame = ttk.Frame(input_card, padding="5")
        password_frame.pack(fill=tk.X, pady=2)

        ttk.Label(
            password_frame, text="Decryption Password:", style="Subheader.TLabel"
        ).pack(anchor=tk.W)
        self.decode_password_entry = ttk.Entry(
            password_frame, show="*", font=("Consolas", 10)
        )
        self.decode_password_entry.pack(fill=tk.X, pady=(5, 0))
        self.decode_password_entry.bind(
            "<KeyRelease>", lambda e: self._check_decode_ready()
        )

        action_card = ttk.LabelFrame(
            parent, text=" Decoding Operation ", style="Card.TFrame"
        )
        action_card.pack(fill=tk.X, pady=(0, 10))

        self.decode_btn = ttk.Button(
            action_card,
            text=" Decode & Extract Secret ",
            command=self._perform_decode,
            style="Primary.TButton",
            state=tk.DISABLED,
        )
        self.decode_btn.pack(pady=10)

        self.decode_progress = ttk.Progressbar(action_card, mode="indeterminate")
        self.decode_progress.pack(fill=tk.X, padx=10, pady=(0, 10))

    def _create_decode_preview(self, parent: ttk.Frame) -> None:
        """Create preview panel for decoding results.

        Args:
            parent: The parent frame.
        """
        preview_card = ttk.LabelFrame(
            parent, text=" Decoding Results ", style="Card.TFrame"
        )
        preview_card.pack(fill=tk.BOTH, expand=True)

        self.decode_preview_label = ttk.Label(
            preview_card, text="Decoded content will appear here", style="Info.TLabel"
        )
        self.decode_preview_label.pack(pady=20)

        stats_frame = ttk.Frame(preview_card, padding="5")
        stats_frame.pack(fill=tk.X)

        self.decode_stats_text = scrolledtext.ScrolledText(
            stats_frame, height=12, font=("Consolas", 9), wrap=tk.WORD
        )
        self.decode_stats_text.pack(fill=tk.BOTH, expand=True)
        self.decode_stats_text.insert(
            tk.END, "Decoding statistics will be displayed here after processing."
        )
        self.decode_stats_text.config(state=tk.DISABLED)

    def _create_about_tab(self, notebook: ttk.Notebook) -> None:
        """Create the about tab.

        Args:
            notebook: The parent notebook widget.
        """
        tab = ttk.Frame(notebook, padding="20")
        notebook.add(tab, text="  About  ")

        about_text = """
STEGO RESEARCH v1.0
====================

A professional-grade secure image steganography system
designed for research and educational purposes.

CRYPTOGRAPHIC SPECIFICATIONS
----------------------------
• Encryption Algorithm: AES-256-GCM (Galois/Counter Mode)
• Key Derivation: PBKDF2-HMAC-SHA256
• Iterations: 100,000
• Salt Length: 16 bytes
• Nonce Length: 12 bytes
• HMAC: SHA-256 (32 bytes)
• Integrity: Defense-in-depth with separate HMAC key

STEGANOGRAPHY SPECIFICATIONS
----------------------------
• Method: Least Significant Bit (LSB) Embedding
• Channel: Red channel only (RGB images)
• Format: PNG lossless compression required
• Capacity: 1 bit per pixel

PAYLOAD STRUCTURE
-----------------
[16 bytes Salt] + [4 bytes Length] + [12 bytes Nonce] + [Encrypted Data] + [32 bytes HMAC]

SECURITY FEATURES
-----------------
• Random salt per encryption (prevents rainbow table attacks)
• Unique nonce per encryption (prevents replay attacks)
• Separate keys for encryption and HMAC
• Authenticated encryption (detects tampering)
• Constant-time HMAC verification

LICENSE
-------
MIT License

AUTHORS
-------
Developed for cryptographic research and educational purposes.
        """.strip()

        text_widget = scrolledtext.ScrolledText(
            tab, font=("Consolas", 10), wrap=tk.WORD
        )
        text_widget.pack(fill=tk.BOTH, expand=True)
        text_widget.insert(tk.END, about_text)
        text_widget.config(state=tk.DISABLED)

    def _browse_encode_image(self) -> None:
        """Open file dialog for selecting cover image."""
        filepath = filedialog.askopenfilename(
            title="Select Cover Image",
            filetypes=[("PNG Images", "*.png"), ("All Files", "*.*")],
        )
        if filepath:
            self.encode_image_path = filepath
            filename = os.path.basename(filepath)
            self.encode_image_label.config(
                text=filename[:30] + "..." if len(filename) > 30 else filename
            )
            self._check_encode_ready()

    def _browse_encode_secret(self) -> None:
        """Open file dialog for selecting secret file."""
        filepath = filedialog.askopenfilename(
            title="Select Secret File",
            filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")],
        )
        if filepath:
            self.encode_secret_path = filepath
            filename = os.path.basename(filepath)
            self.encode_secret_label.config(
                text=filename[:30] + "..." if len(filename) > 30 else filename
            )
            self._check_encode_ready()

    def _browse_decode_image(self) -> None:
        """Open file dialog for selecting stego image."""
        filepath = filedialog.askopenfilename(
            title="Select Stego Image",
            filetypes=[("PNG Images", "*.png"), ("All Files", "*.*")],
        )
        if filepath:
            self.decode_image_path = filepath
            filename = os.path.basename(filepath)
            self.decode_image_label.config(
                text=filename[:30] + "..." if len(filename) > 30 else filename
            )
            self._check_decode_ready()

    def _browse_decode_original_image(self) -> None:
        """Open file dialog for selecting original cover image."""
        filepath = filedialog.askopenfilename(
            title="Select Original Cover Image",
            filetypes=[("PNG Images", "*.png"), ("All Files", "*.*")],
        )
        if filepath:
            self.decode_original_image_path = filepath
            filename = os.path.basename(filepath)
            self.decode_orig_image_label.config(
                text=filename[:30] + "..." if len(filename) > 30 else filename
            )
            self._check_decode_ready()

    def _check_encode_ready(self) -> None:
        """Check if all encode inputs are ready."""
        ready = all([self.encode_image_path, self.encode_secret_path])
        self.encode_btn.config(state=tk.NORMAL if ready else tk.DISABLED)

    def _check_decode_ready(self) -> None:
        """Check if all decode inputs are ready."""
        ready = (
            self.decode_image_path
            and self.decode_original_image_path
            and self.decode_password_entry.get()
        )
        self.decode_btn.config(state=tk.NORMAL if ready else tk.DISABLED)

    def _perform_encode(self) -> None:
        """Perform the encoding operation."""
        if not all([self.encode_image_path, self.encode_secret_path]):
            return

        password = self.encode_password_entry.get()
        if not password:
            messagebox.showwarning(
                "Input Required", "Please enter an encryption password."
            )
            return

        self.encode_btn.config(state=tk.DISABLED)
        self.encode_progress.start()
        self.root.update()

        try:
            start_time = datetime.now()

            with open(self.encode_secret_path, "rb") as f:
                plaintext = f.read()

            salt, nonce, payload = encrypt_data(plaintext, password)
            payload_length_bytes = struct.pack("!I", len(payload))
            full_payload = salt + payload_length_bytes + nonce + payload

            prng_seed = derive_prng_seed(password, b"stego_prng_context")

            output_path = filedialog.asksaveasfilename(
                title="Save Encoded Image",
                defaultextension=".png",
                filetypes=[("PNG Images", "*.png")],
                initialfile="encoded_" + os.path.basename(self.encode_image_path),
            )

            if not output_path:
                self.encode_progress.stop()
                self.encode_btn.config(state=tk.NORMAL)
                return

            embed_data(self.encode_image_path, full_payload, output_path, prng_seed)

            end_time = datetime.now()
            duration = (end_time - start_time).total_seconds() * 1000

            img = Image.open(output_path)
            img.thumbnail((200, 200))
            photo = ImageTk.PhotoImage(img)
            self.encode_preview_label.config(image=photo, text="")
            self.encode_preview_label.image = photo

            stats = self._generate_encode_stats(
                plaintext_len=len(plaintext),
                payload_len=len(full_payload),
                image_width=img.width,
                image_height=img.height,
                duration_ms=duration,
                salt_hex=salt.hex()[:32],
                nonce_hex=nonce.hex()[:24],
                ciphertext_len=len(payload) - HMAC_LENGTH,
            )

            self._update_stats_text(self.encode_stats_text, stats)

            messagebox.showinfo(
                "Success",
                f"Successfully encoded {len(plaintext)} bytes into {output_path}",
            )

        except ImageTooSmallError as e:
            messagebox.showerror("Image Too Small", str(e))
        except InvalidFormatError as e:
            messagebox.showerror("Invalid Format", str(e))
        except Exception as e:
            messagebox.showerror("Error", f"Encoding failed: {str(e)}")
        finally:
            self.encode_progress.stop()
            self.encode_btn.config(state=tk.NORMAL)

    def _perform_decode(self) -> None:
        """Perform the decoding operation."""
        if not self.decode_image_path:
            return

        password = self.decode_password_entry.get()
        if not password:
            messagebox.showwarning(
                "Input Required", "Please enter a decryption password."
            )
            return

        self.decode_btn.config(state=tk.DISABLED)
        self.decode_progress.start()
        self.root.update()

        try:
            start_time = datetime.now()

            raw_payload = extract_data(
                self.decode_image_path, password, self.decode_original_image_path
            )

            embedded_length = raw_payload[:PAYLOAD_LENGTH_LENGTH]
            payload_length = struct.unpack("!I", embedded_length)[0]

            payload_with_hmac = raw_payload[
                PAYLOAD_LENGTH_LENGTH : PAYLOAD_LENGTH_LENGTH + payload_length
            ]

            if len(payload_with_hmac) < payload_length:
                raise ValueError(
                    f"Payload length mismatch. Expected {payload_length} bytes, got {len(payload_with_hmac)}"
                )

            salt = payload_with_hmac[:SALT_LENGTH]
            pl_bytes = payload_with_hmac[
                SALT_LENGTH : SALT_LENGTH + PAYLOAD_LENGTH_LENGTH
            ]
            nonce = payload_with_hmac[
                SALT_LENGTH + PAYLOAD_LENGTH_LENGTH : SALT_LENGTH
                + PAYLOAD_LENGTH_LENGTH
                + NONCE_LENGTH
            ]
            ciphertext_with_hmac = payload_with_hmac[
                SALT_LENGTH + PAYLOAD_LENGTH_LENGTH + NONCE_LENGTH :
            ]

            plaintext = decrypt_data(salt, nonce, ciphertext_with_hmac, password)

            end_time = datetime.now()
            duration = (end_time - start_time).total_seconds() * 1000

            output_path = filedialog.asksaveasfilename(
                title="Save Decoded File",
                defaultextension=".txt",
                filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")],
                initialfile="decoded_secret.txt",
            )

            if output_path:
                with open(output_path, "wb") as f:
                    f.write(plaintext)

            img = Image.open(self.decode_image_path)
            img.thumbnail((200, 200))
            photo = ImageTk.PhotoImage(img)
            self.decode_preview_label.config(image=photo, text="")
            self.decode_preview_label.image = photo

            try:
                decoded_text = plaintext.decode("utf-8")
                preview_text = decoded_text[:200] + (
                    "..." if len(decoded_text) > 200 else ""
                )
            except UnicodeDecodeError:
                preview_text = f"<Binary data, {len(plaintext)} bytes>"

            stats = self._generate_decode_stats(
                plaintext_len=len(plaintext),
                payload_len=len(payload_with_hmac),
                duration_ms=duration,
                salt_hex=salt.hex()[:32],
                nonce_hex=nonce.hex()[:24],
                preview_text=preview_text,
                ciphertext_len=len(ciphertext_with_hmac) - HMAC_LENGTH,
            )

            self._update_stats_text(self.decode_stats_text, stats)

            messagebox.showinfo(
                "Success",
                f"Successfully decoded {len(plaintext)} bytes"
                + (f" to {output_path}" if output_path else ""),
            )

        except ValueError as e:
            if "HMAC" in str(e):
                messagebox.showerror(
                    "Authentication Failed",
                    "Invalid password or tampered data. HMAC verification failed.",
                )
            else:
                messagebox.showerror("Error", str(e))
        except InvalidFormatError as e:
            messagebox.showerror("Invalid Format", str(e))
        except Exception as e:
            messagebox.showerror("Error", f"Decoding failed: {str(e)}")
        finally:
            self.decode_progress.stop()
            self.decode_btn.config(state=tk.NORMAL)

    def _generate_encode_stats(
        self,
        plaintext_len: int,
        payload_len: int,
        image_width: int,
        image_height: int,
        duration_ms: float,
        salt_hex: str,
        nonce_hex: str,
        ciphertext_len: int,
    ) -> str:
        """Generate encoding statistics report.

        Args:
            plaintext_len: Length of original plaintext in bytes.
            payload_len: Length of full payload in bytes.
            image_width: Width of cover image.
            image_height: Height of cover image.
            duration_ms: Processing duration in milliseconds.
            salt_hex: First 32 chars of salt hex.
            nonce_hex: First 24 chars of nonce hex.

        Returns:
            Formatted statistics string.
        """
        total_pixels = image_width * image_height
        bits_used = payload_len * 8
        capacity_used = (bits_used / total_pixels) * 100

        return f"""ENCRYPTION STATISTICS
{"=" * 50}

PLAINTEXT:
  • Original Size:     {plaintext_len:,} bytes ({plaintext_len * 8:,} bits)

PAYLOAD:
  • Salt:              {SALT_LENGTH} bytes (hex: {salt_hex}...)
  • Length Field:      {PAYLOAD_LENGTH_LENGTH} bytes
  • Nonce:             {NONCE_LENGTH} bytes (hex: {nonce_hex}...)
  • Ciphertext:        {ciphertext_len} bytes (incl. {HMAC_LENGTH}-byte auth tag)
  • HMAC-SHA256:       {HMAC_LENGTH} bytes
  • Total Payload:     {payload_len:,} bytes ({payload_len * 8:,} bits)

IMAGE METADATA:
  • Dimensions:        {image_width} x {image_height} pixels
  • Total Pixels:      {total_pixels:,}
  • Capacity Used:     {capacity_used:.4f}%
  • Bits Per Pixel:    {bits_used / total_pixels:.6f} bits/px

ALGORITHM PARAMETERS:
  • Encryption:        AES-256-GCM
  • Key Derivation:    PBKDF2-HMAC-SHA256
  • PBKDF2 Iterations: 100,000
  • HMAC:              SHA-256

PERFORMANCE:
  • Processing Time:   {duration_ms:.2f} ms
  • Throughput:        {plaintext_len / (duration_ms / 1000) / 1024:.2f} KB/s
"""

    def _generate_decode_stats(
        self,
        plaintext_len: int,
        payload_len: int,
        duration_ms: float,
        salt_hex: str,
        nonce_hex: str,
        preview_text: str,
        ciphertext_len: int,
    ) -> str:
        """Generate decoding statistics report.

        Args:
            plaintext_len: Length of recovered plaintext in bytes.
            payload_len: Length of payload in bytes.
            duration_ms: Processing duration in milliseconds.
            salt_hex: First 32 chars of salt hex.
            nonce_hex: First 24 chars of nonce hex.
            preview_text: Preview of decoded content.

        Returns:
            Formatted statistics string.
        """
        return f"""DECRYPTION STATISTICS
{"=" * 50}

RECOVERED DATA:
  • Decrypted Size:    {plaintext_len:,} bytes ({plaintext_len * 8:,} bits)
  • Payload Analyzed:  {payload_len:,} bytes

PAYLOAD METADATA:
  • Salt:              {SALT_LENGTH} bytes (hex: {salt_hex}...)
  • Nonce:             {NONCE_LENGTH} bytes (hex: {nonce_hex}...)
  • Ciphertext:        {ciphertext_len} bytes (incl. {HMAC_LENGTH}-byte auth tag)
  • HMAC-SHA256:       {HMAC_LENGTH} bytes

AUTHENTICATION:
  • HMAC Verification: PASSED
  • Data Integrity:    VERIFIED

PREVIEW (first 200 chars):
{"-" * 50}
{preview_text}
{"-" * 50}

PERFORMANCE:
  • Processing Time:   {duration_ms:.2f} ms
  • Throughput:        {plaintext_len / (duration_ms / 1000) / 1024:.2f} KB/s
"""

    def _update_stats_text(
        self, text_widget: scrolledtext.ScrolledText, stats: str
    ) -> None:
        """Update statistics text widget.

        Args:
            text_widget: The text widget to update.
            stats: The statistics string to display.
        """
        text_widget.config(state=tk.NORMAL)
        text_widget.delete(1.0, tk.END)
        text_widget.insert(tk.END, stats)
        text_widget.config(state=tk.DISABLED)


def main() -> None:
    """Main entry point for the application."""
    root = tk.Tk()
    app = StegoResearchGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
