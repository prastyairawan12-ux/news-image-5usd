#!/usr/bin/env python3
"""news-image-5usd — Today's News in One Image (Sunday 6 December 2026).

Entry for the make.fun bounty
``u-nenkmaulana98-ops-today-s-news-in-one-image-sum-up-b7b495f1``
($5, entries close Sun 6 Dec 2026 22:35 WIB / 15:35 UTC).

The poster is a one-page newspaper front page, masthead "THE WORLD IN ONE
DAY" / "SUNDAY, 6 DECEMBER 2026", summing up six verified stories from
Sunday 6 December 2026:

1. F1 ABU DHABI FINALE — the season ends at Yas Marina tonight, 8 p.m.
   WIB. Rookie Hadjar starts from a maiden pole; Antonelli is already
   champion.
2. GAMBIA DECIDES — Gambians voted on Saturday; Barrow seeks a third
   term. Counting ran overnight and final results are expected tonight.
3. BITCOIN BELOW $42,000 — Bitcoin fell below $42,000 in the first hour
   of Sunday, down about 25% in a week after losing $50,000 and $45,000.
4. UKRAINE GOES DARK — after the massive overnight strike, grid operator
   Ukrenergo orders round-the-clock power cuts across most regions today.
5. DOHA FORUM, DAY TWO — the 24th Doha Forum continues into its second
   day, on 'Redefining Global Trust', with 6,750 guests from 126
   countries.
6. THE 200TH NORTH LONDON DERBY — Tottenham host Arsenal tonight at
   11:30 p.m. WIB in the 200th North London derby. Arsenal arrive as
   league leaders.

The poster is the AI-illustrated version: one colourful illustration per
panel (F1 car and chequered flag, ballot box, Bitcoin chart, dark city
with lightning, conference hall, football on a pitch).

This program is fully deterministic: it copies the bundled ``entry.png``
(1024x1024 JPEG) to ``/output/entry.png`` with no network access, no
randomness and no timestamps. Before writing, ``validate_jpeg`` checks
the image (regular file, JPEG magic, 1024x1024 dimensions read from the
SOF marker, a trailing EOI marker, size at most 1 MiB) and returns the
width, height, size and SHA-256. The copy itself streams the file in
fixed chunks and aborts if the source grows past 1 MiB while copying.
After writing, the copy's SHA-256 is checked against the validated one.
The output file is written at mode 0644.
"""
import hashlib
import os
import sys

SOURCE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "entry.png")
DEST = "/output/entry.png"

# The bounty gate: /output/entry.png must be a whole PNG or JPEG,
# at most 1 MiB (1,048,576 bytes) and at most 1024 by 1024 pixels.
MAX_BYTES = 1048576
MAX_DIM = 1024
JPEG_MAGIC = b"\xff\xd8\xff"
JPEG_EOI = b"\xff\xd9"

# Fixed streaming chunk for reading, hashing and copying.
CHUNK_SIZE = 65536
# JPEG header window used for SOF parsing: the SOF marker always sits in
# the header segments, before the scan data.
HEADER_BYTES = 65536

# SOF markers that carry width/height (0xC4 DHT, 0xC8 JPG, 0xCC DAC excluded).
SOF_MARKERS = frozenset(
    [0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
     0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF]
)


def jpeg_dimensions(data):
    """Return (width, height) parsed from the first SOF marker, stdlib only."""
    if not data.startswith(JPEG_MAGIC):
        raise ValueError("entry image is not a JPEG file")
    i = 2
    n = len(data)
    while i + 1 < n:
        if data[i] != 0xFF:
            raise ValueError("corrupt JPEG: expected a marker")
        marker = data[i + 1]
        while marker == 0xFF:  # skip padding bytes
            i += 1
            marker = data[i + 1]
        if marker == 0xD9:  # EOI
            break
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:  # TEM / RSTn: no length
            i += 2
            continue
        if marker == 0xDA:  # SOS: scan data follows, SOF must precede it
            raise ValueError("corrupt JPEG: no SOF marker before scan data")
        if i + 4 > n:
            raise ValueError("corrupt JPEG: truncated segment")
        seg_len = (data[i + 2] << 8) | data[i + 3]
        if seg_len < 2 or i + 2 + seg_len > n:
            raise ValueError("corrupt JPEG: bad segment length")
        if marker in SOF_MARKERS:
            if seg_len < 7:
                raise ValueError("corrupt JPEG: short SOF segment")
            height = (data[i + 5] << 8) | data[i + 6]
            width = (data[i + 7] << 8) | data[i + 8]
            return width, height
        i += 2 + seg_len
    raise ValueError("corrupt JPEG: no SOF marker found")


def validate_jpeg(path):
    """Validate the bundled JPEG; return (width, height, size, sha256).

    Streams the file in fixed chunks (hashing as it goes) and raises
    ValueError naming the exact check that failed.
    """
    if not os.path.isfile(path):
        raise ValueError(
            "regular-file check failed: %s is not a regular file" % path)
    sha = hashlib.sha256()
    size = 0
    head = bytearray()
    tail = b""
    try:
        f = open(path, "rb")
    except OSError as e:
        raise ValueError("read check failed: cannot open %s: %s" % (path, e))
    with f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_BYTES:
                raise ValueError(
                    "size check failed: %d bytes exceeds the 1 MiB limit"
                    % size)
            sha.update(chunk)
            if len(head) < HEADER_BYTES:
                head += chunk[:HEADER_BYTES - len(head)]
            tail = (tail + chunk)[-2:]
    if size == 0:
        raise ValueError("size check failed: file is empty")
    if not bytes(head).startswith(JPEG_MAGIC):
        raise ValueError(
            "magic check failed: not a JPEG file (bad SOI marker)")
    try:
        width, height = jpeg_dimensions(bytes(head))
    except ValueError as e:
        raise ValueError("dimension check failed: %s" % e)
    if width > MAX_DIM or height > MAX_DIM:
        raise ValueError(
            "dimension check failed: %dx%d exceeds the 1024x1024 limit"
            % (width, height))
    if tail != JPEG_EOI:
        raise ValueError(
            "EOI check failed: truncated file (missing JPEG EOI marker)")
    return width, height, size, sha.hexdigest()


def stream_copy(src, dest, max_bytes):
    """Copy src to dest in fixed chunks; abort if src exceeds max_bytes.

    Returns (bytes_copied, sha256). A partial dest is removed on failure.
    """
    sha = hashlib.sha256()
    copied = 0
    try:
        with open(src, "rb") as fin, open(dest, "wb") as fout:
            while True:
                chunk = fin.read(CHUNK_SIZE)
                if not chunk:
                    break
                copied += len(chunk)
                if copied > max_bytes:
                    raise ValueError(
                        "copy aborted: source exceeds the 1 MiB limit "
                        "(%d bytes copied)" % copied)
                sha.update(chunk)
                fout.write(chunk)
    except BaseException:
        try:
            os.unlink(dest)
        except OSError:
            pass
        raise
    return copied, sha.hexdigest()


def main():
    try:
        width, height, size, sha256 = validate_jpeg(SOURCE)
    except ValueError as e:
        sys.exit("error: validation failed: %s" % e)
    print("validated entry.png: %dx%d, %d bytes, sha256 %s"
          % (width, height, size, sha256))
    os.makedirs(os.path.dirname(DEST), exist_ok=True)
    try:
        copied, copied_sha = stream_copy(SOURCE, DEST, MAX_BYTES)
    except ValueError as e:
        sys.exit("error: %s" % e)
    except OSError as e:
        sys.exit("error: cannot write %s: %s" % (DEST, e))
    # The server grade check rejects mode 0600: pin the output to 0644.
    os.chmod(DEST, 0o644)
    if copied != size or copied_sha != sha256:
        sys.exit("error: /output/entry.png differs from entry.png after copy")
    print("wrote %s (%d bytes, %dx%d, sha256 %s)"
          % (DEST, copied, width, height, copied_sha))


if __name__ == "__main__":
    main()
