"""Throne of Denial — emit the contest picture.

The retriever has already done the damage; this program simply proves
the shipped JPEG is the pinned 1024x1024 entry and copies it, byte for
byte, to entry.png in the output folder. Standard library only, so the
grading sandbox needs nothing beyond Python itself.
"""

import hashlib
import sys
from pathlib import Path

PINNED_DIGEST = "ea516bcae7e46ed0ae60e6ddcc99a00acc0d8c31c8ca225f6a7e3789fc1df07a"
SIZE_LIMIT = 1_048_576
SIDE = 1024
SOI = b"\xff\xd8"
EOI = b"\xff\xd9"


def frame_size(blob: bytes) -> tuple[int, int]:
    """Walk JPEG segments until a start-of-frame header gives the size.

    Baseline (SOF0) and progressive (SOF2) frames both store height then
    width as big-endian pairs. Standalone markers carry no length field,
    so they advance the cursor by two bytes only; every other segment is
    skipped by its declared length, with bounds checked throughout.
    """
    assert blob[:2] == SOI, "blob does not open with the JPEG SOI bytes"
    cursor = 2
    while cursor + 4 <= len(blob):
        assert blob[cursor] == 0xFF, f"segment marker missing at byte {cursor}"
        tag = blob[cursor + 1]
        if tag in (0xC0, 0xC2):
            assert cursor + 9 <= len(blob), "start-of-frame header is cut short"
            height = int.from_bytes(blob[cursor + 5 : cursor + 7], "big")
            width = int.from_bytes(blob[cursor + 7 : cursor + 9], "big")
            assert width > 0 and height > 0, "frame header reports an empty picture"
            return width, height
        if tag == 0x01 or 0xD0 <= tag <= 0xD9:
            cursor += 2
            continue
        span = int.from_bytes(blob[cursor + 2 : cursor + 4], "big")
        assert span >= 2, f"segment at byte {cursor} declares length {span}"
        cursor += 2 + span
    raise AssertionError("no start-of-frame header anywhere in the blob")


def check_blob(blob: bytes) -> tuple[int, int, str]:
    """Validate size, magic bytes, dimensions and digest in one pass."""
    assert 0 < len(blob) <= SIZE_LIMIT, f"blob weighs {len(blob)} bytes, cap is {SIZE_LIMIT}"
    assert blob[:2] == SOI, "opening bytes are not JPEG magic"
    assert blob[-2:] == EOI, "closing bytes are not JPEG magic, file looks truncated"
    width, height = frame_size(blob)
    assert (width, height) == (SIDE, SIDE), f"picture is {width}x{height}, contest wants {SIDE}x{SIDE}"
    digest = hashlib.sha256(blob).hexdigest()
    assert digest == PINNED_DIGEST, f"digest {digest} does not match the pinned entry"
    return width, height, digest


def emit() -> None:
    here = Path(__file__).resolve().parent
    source = here / "entry.jpg"
    assert source.is_file(), f"entry.jpg should sit beside main.py, looked in {here}"
    blob = source.read_bytes()
    width, height, digest = check_blob(blob)

    target_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/output")
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / "entry.png"
    staging = target_dir / "entry.png.part"
    staging.write_bytes(blob)
    staging.replace(target)

    landed = target.read_bytes()
    assert len(landed) == len(blob), "landed file changed size during the copy"
    check_blob(landed)
    print(f"entry.png ready: {target} | {len(landed)} bytes | {width}x{height} | sha256 {digest}")


if __name__ == "__main__":
    emit()
