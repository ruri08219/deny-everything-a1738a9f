"""Deny Everything: write the entry image to /output/entry.png.

Reads entry.jpg beside this file, verifies it (size cap, JPEG magic,
1024x1024 dimensions, sha256), and writes it to the output directory.
Standard library only.
"""

import hashlib
import sys
from pathlib import Path

EXPECTED_SHA256 = "ea516bcae7e46ed0ae60e6ddcc99a00acc0d8c31c8ca225f6a7e3789fc1df07a"
MAX_BYTES = 1_048_576
EXPECTED_WIDTH = 1024
EXPECTED_HEIGHT = 1024


def jpeg_dimensions(data: bytes) -> tuple[int, int]:
    """Parse width/height from a JPEG Start-Of-Frame marker (SOF0 or SOF2).

    Skips standalone markers (TEM, RST0-RST7, SOI, EOI) which carry no
    length field, and bounds-checks every segment so a truncated file
    fails with a clear assertion instead of a stray IndexError.
    """
    assert data[:2] == b"\xff\xd8", "missing JPEG SOI marker"
    i = 2
    while i + 4 <= len(data):
        assert data[i] == 0xFF, f"expected marker at offset {i}"
        marker = data[i + 1]
        if marker in (0xC0, 0xC2):  # SOF0 (baseline) or SOF2 (progressive)
            assert i + 9 <= len(data), "truncated SOF segment"
            height = int.from_bytes(data[i + 5 : i + 7], "big")
            width = int.from_bytes(data[i + 7 : i + 9], "big")
            assert width > 0 and height > 0, "SOF reports zero dimensions"
            return width, height
        if marker == 0x01 or 0xD0 <= marker <= 0xD9:  # standalone, no length
            i += 2
            continue
        seg_len = int.from_bytes(data[i + 2 : i + 4], "big")
        assert seg_len >= 2, f"bad segment length {seg_len} at offset {i}"
        i += 2 + seg_len
    raise AssertionError("no SOF0/SOF2 marker found")


def verify_entry(data: bytes) -> tuple[int, int, str]:
    """Check size, JPEG magic, dimensions and sha256; return w, h, digest."""
    assert 0 < len(data) <= MAX_BYTES, f"size {len(data)} exceeds {MAX_BYTES}"
    assert data[:2] == b"\xff\xd8", "not a JPEG (bad start magic)"
    assert data[-2:] == b"\xff\xd9", "not a whole JPEG (bad end magic)"
    width, height = jpeg_dimensions(data)
    assert (width, height) == (EXPECTED_WIDTH, EXPECTED_HEIGHT), (
        f"dimensions {width}x{height} != {EXPECTED_WIDTH}x{EXPECTED_HEIGHT}"
    )
    digest = hashlib.sha256(data).hexdigest()
    assert digest == EXPECTED_SHA256, f"sha256 {digest} != {EXPECTED_SHA256}"
    return width, height, digest


def main() -> None:
    src = Path(__file__).resolve().parent / "entry.jpg"
    assert src.is_file(), f"entry.jpg not found beside main.py: {src}"
    data = src.read_bytes()
    width, height, digest = verify_entry(data)

    out_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/output")
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "entry.png"
    # Write via a sibling temp file then replace, so a crashed run never
    # leaves a truncated entry.png for the grader to read.
    tmp_path = out_dir / "entry.png.tmp"
    tmp_path.write_bytes(data)
    tmp_path.replace(out_path)

    written = out_path.read_bytes()
    assert len(written) == len(data), "written size mismatch"
    verify_entry(written)
    print(f"wrote {out_path} ({len(written)} bytes, {width}x{height}, sha256 {digest})")


if __name__ == "__main__":
    main()
