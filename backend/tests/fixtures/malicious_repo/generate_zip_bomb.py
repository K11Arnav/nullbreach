"""
tests/fixtures/malicious_repo/generate_zip_bomb.py

Helper to create a tiny ZIP that expands to >500MB.
Run this to generate test_bomb.zip for pre-flight validation testing.

Usage: python generate_zip_bomb.py
"""

import zipfile
import os
import io
import tempfile


def create_zip_bomb(output_path: str = "test_bomb.zip", target_mb: int = 600):
    """Create a small ZIP that expands to target_mb megabytes."""
    # Create a file full of zeros (compresses extremely well)
    chunk = b"\x00" * (1024 * 1024)  # 1MB of zeros

    with zipfile.ZipFile(output_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for i in range(target_mb):
            zf.writestr(f"data/file_{i:04d}.bin", chunk)

    actual_size = os.path.getsize(output_path)
    print(f"Created {output_path}: {actual_size / 1024:.1f} KB compressed")
    print(f"Expands to: {target_mb} MB")


if __name__ == "__main__":
    create_zip_bomb()
