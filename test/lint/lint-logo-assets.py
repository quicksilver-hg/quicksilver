#!/usr/bin/env python3
#
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
#
# Check that Quicksilver logo assets are regenerated from the mask-based siurce.

import hashlib
import re
import struct
import subprocess
import sys
import zlib
from pathlib import Path


OLD_DOXYGEN_SHA256 = "36a7efe977f7311fb4211c70fe400effa226b2266ade90ea92b2107f377ea45e"
OLD_NSIS_HEADER_SHA256 = "1851d48c1fb1f4e2c7aba186e131960299cf89d0e7d3a1f098bfd4154a8635dc"
OLD_NSIS_WIZARD_SHA256 = "ebdc22db85bd4601ac32750e7a96f3b86a162e042125e701b36a445ee08a4540"
CRESCENT_ARC_RE = re.compile(
    r'<path d="M (?P<x1>[0-9.]+) (?P<y1>[0-9.]+) A (?P<rx>[0-9.]+) (?P<ry>[0-9.]+) 0 0 0 (?P<x2>[0-9.]+) (?P<y2>[0-9.]+)"'
)
RING_RE = re.compile(r'<circle cx="(?P<cx>[0-9.]+)" cy="(?P<cy>[0-9.]+)" r="(?P<r>[0-9.]+)"/>')
STROKE_WIDTH_RE = re.compile(r'<g fill="none" stroke="black" stroke-width="(?P<width>[0-9.]+)"')
HUD_ICON_SOURCES = [
    Path("src/qt/res/src/hud_transfer.svg"),
    Path("src/qt/res/src/hud_request.svg"),
    Path("src/qt/res/src/hud_ledger.svg"),
    Path("src/qt/res/src/hud_agent.svg"),
    Path("src/qt/res/src/hud_overview.svg"),
    Path("src/qt/res/src/hud_address_book.svg"),
    Path("src/qt/res/src/hud_editcopy.svg"),
    Path("src/qt/res/src/hud_editpaste.svg"),
    Path("src/qt/res/src/hud_remove.svg"),
    Path("src/qt/res/src/hud_prompt.svg"),
    Path("src/qt/res/src/hud_lock_closed.svg"),
    Path("src/qt/res/src/hud_lock_open.svg"),
    Path("src/qt/res/src/hud_tx_input.svg"),
    Path("src/qt/res/src/hud_tx_output.svg"),
    Path("src/qt/res/src/hud_connect_0.svg"),
    Path("src/qt/res/src/hud_connect_1.svg"),
    Path("src/qt/res/src/hud_connect_2.svg"),
    Path("src/qt/res/src/hud_connect_3.svg"),
    Path("src/qt/res/src/hud_connect_4.svg"),
    Path("src/qt/res/src/hud_network_disabled.svg"),
    Path("src/qt/res/src/hud_fontbigger.svg"),
    Path("src/qt/res/src/hud_fontsmaller.svg"),
    Path("src/qt/res/src/hud_mine.svg"),
]
# Each output keeps the pixel size its callers were written for; the glyphs
# redrawn for F-713 kept their upstream sizes, so no consumer changes.
HUD_ICON_OUTPUTS = {
    Path("src/qt/res/icons/send.png"): (128, 128),
    Path("src/qt/res/icons/receive.png"): (128, 128),
    Path("src/qt/res/icons/history.png"): (128, 128),
    Path("src/qt/res/icons/agent.png"): (128, 128),
    Path("src/qt/res/icons/overview.png"): (128, 128),
    Path("src/qt/res/icons/address-book.png"): (128, 128),
    Path("src/qt/res/icons/editcopy.png"): (128, 128),
    Path("src/qt/res/icons/editpaste.png"): (128, 128),
    Path("src/qt/res/icons/remove.png"): (128, 128),
    Path("src/qt/res/icons/chevron.png"): (128, 128),
    Path("src/qt/res/icons/lock_closed.png"): (128, 128),
    Path("src/qt/res/icons/lock_open.png"): (128, 128),
    Path("src/qt/res/icons/tx_input.png"): (128, 128),
    Path("src/qt/res/icons/tx_output.png"): (128, 128),
    Path("src/qt/res/icons/connect0.png"): (92, 92),
    Path("src/qt/res/icons/connect1.png"): (92, 92),
    Path("src/qt/res/icons/connect2.png"): (92, 92),
    Path("src/qt/res/icons/connect3.png"): (92, 92),
    Path("src/qt/res/icons/connect4.png"): (92, 92),
    Path("src/qt/res/icons/network_disabled.png"): (92, 92),
    Path("src/qt/res/icons/fontbigger.png"): (120, 78),
    Path("src/qt/res/icons/fontsmaller.png"): (120, 78),
    Path("src/qt/res/icons/tx_mined.png"): (128, 128),
    # The spin-box arrows: the stylesheet rule draws them at 9x5. Their @2x
    # variants must be exactly twice this, which lint-qt-resources.py checks.
    Path("src/qt/res/icons/spin_up.png"): (9, 5),
    Path("src/qt/res/icons/spin_down.png"): (9, 5),
    Path("src/qt/res/icons/spin_up_off.png"): (9, 5),
    Path("src/qt/res/icons/spin_down_off.png"): (9, 5),
}


def repo_root() -> Path:
    return Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True, encoding="utf8").strip())


def png_size(path: Path) -> tuple[int, int]:
    with path.open("rb") as file:
        header = file.read(24)
    if len(header) != 24 or header[:8] != b"\x89PNG\r\n\x1a\n" or header[12:16] != b"IHDR":
        raise ValueError(f"{path} is not a PNG with an IHDR header")
    return struct.unpack(">II", header[16:24])


def png_alpha_column_max(path: Path) -> list[int]:
    """Per column, the highest alpha of an 8-bit RGBA, non-interlaced PNG."""
    data = path.read_bytes()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError(f"{path} is not a PNG")
    pos, idat, header = 8, b"", None
    while pos < len(data):
        length, kind = struct.unpack(">I4s", data[pos:pos + 8])
        body = data[pos + 8:pos + 8 + length]
        if kind == b"IHDR":
            header = struct.unpack(">IIBBBBB", body)
        elif kind == b"IDAT":
            idat += body
        pos += 12 + length
    if header is None or header[2:] != (8, 6, 0, 0, 0):
        raise ValueError(f"{path} must be an 8-bit RGBA, non-interlaced PNG")
    width, height = header[0], header[1]
    raw, stride, bpp = zlib.decompress(idat), width * 4, 4
    previous, column_max = bytearray(stride), [0] * width
    for row in range(height):
        start = row * (stride + 1)
        kind, line = raw[start], bytearray(raw[start + 1:start + 1 + stride])
        for i in range(stride):
            left = line[i - bpp] if i >= bpp else 0
            up = previous[i]
            upper_left = previous[i - bpp] if i >= bpp else 0
            if kind == 1:
                line[i] = (line[i] + left) & 0xFF
            elif kind == 2:
                line[i] = (line[i] + up) & 0xFF
            elif kind == 3:
                line[i] = (line[i] + (left + up) // 2) & 0xFF
            elif kind == 4:
                estimate = left + up - upper_left
                pa, pb, pc = abs(estimate - left), abs(estimate - up), abs(estimate - upper_left)
                predictor = left if pa <= pb and pa <= pc else up if pb <= pc else upper_left
                line[i] = (line[i] + predictor) & 0xFF
            elif kind != 0:
                raise ValueError(f"{path} has an unknown PNG filter {kind}")
        for x in range(width):
            column_max[x] = max(column_max[x], line[x * 4 + 3])
        previous = line
    return column_max


def shaded_bar_runs(column_max: list[int]) -> list[int]:
    """The peak alpha of each run of inked columns, left to right."""
    runs: list[int] = []
    inside = False
    for alpha in column_max:
        if alpha and not inside:
            runs.append(alpha)
        elif alpha:
            runs[-1] = max(runs[-1], alpha)
        inside = alpha > 0
    return runs


def bmp_size(path: Path) -> tuple[int, int, int, int]:
    with path.open("rb") as file:
        header = file.read(34)
    if len(header) != 34 or header[:2] != b"BM":
        raise ValueError(f"{path} is not a BMP with a BITMAPINFOHEADER")
    dib_size, width, height, _planes, bit_count, compression = struct.unpack_from("<IiiHHI", header, 14)
    if dib_size != 40:
        raise ValueError(f"{path} is not a BMP with a BITMAPINFOHEADER")
    return width, abs(height), bit_count, compression


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def mercury_stroke_width(svg_text: str) -> float:
    match = STROKE_WIDTH_RE.search(svg_text)
    if not match:
        raise ValueError("src/qt/res/src/quicksilver.svg is missing the Mercury stroke width")
    return float(match.group("width"))


def mercury_crescent_lower_edge(svg_text: str, stroke_width: float) -> float:
    match = CRESCENT_ARC_RE.search(svg_text)
    if not match:
        raise ValueError("src/qt/res/src/quicksilver.svg is missing the Mercury crescent arc")
    y1 = float(match.group("y1"))
    rx = float(match.group("rx"))
    ry = float(match.group("ry"))
    y2 = float(match.group("y2"))
    if y1 != y2 or rx != ry:
        raise ValueError("Mercury crescent arc must be a horizontal circular arc")
    return y1 + (stroke_width / 2)


def mercury_ring_upper_edge(svg_text: str, stroke_width: float) -> float:
    match = RING_RE.search(svg_text)
    if not match:
        raise ValueError("src/qt/res/src/quicksilver.svg is missing the Mercury ring circle")
    cy = float(match.group("cy"))
    radius = float(match.group("r"))
    return cy - radius - (stroke_width / 2)


def main() -> int:
    root = repo_root()
    failures: list[str] = []

    doxygen_logo = root / "doc/quicksilver_logo_doxygen.png"
    if not doxygen_logo.exists():
        failures.append("doc/quicksilver_logo_doxygen.png is missing")
    else:
        try:
            if png_size(doxygen_logo) != (55, 55):
                failures.append("doc/quicksilver_logo_doxygen.png must be exactly 55x55")
        except ValueError as err:
            failures.append(str(err))
        if sha256(doxygen_logo) == OLD_DOXYGEN_SHA256:
            failures.append("doc/quicksilver_logo_doxygen.png is Doxygen logo")

    svg = root / "src/qt/res/src/quicksilver.svg"
    svg_text = svg.read_text(encoding="utf8")
    if "<mask" not in svg_text or 'mask="url(#mercury-knockout)"' not in svg_text:
        failures.append("src/qt/res/src/quicksilver.svg must apply the mercury-knockout mask")
    if 'stroke="#eef2f6"' in svg_text:
        failures.append("src/qt/res/src/quicksilver.svg still paints the Mercury glyph instead of knocking it out")
    try:
        stroke_width = mercury_stroke_width(svg_text)
        crescent_lower_edge = mercury_crescent_lower_edge(svg_text, stroke_width)
        ring_upper_edge = mercury_ring_upper_edge(svg_text, stroke_width)
        if abs(crescent_lower_edge - ring_upper_edge) > 1.0:
            failures.append(
                "src/qt/res/src/quicksilver.svg Mercury crescent must be tangent to the ring "
                f"(crescent lower edge {crescent_lower_edge:.1f}, ring upper edge {ring_upper_edge:.1f})"
            )
    except ValueError as err:
        failures.append(str(err))

    for source in HUD_ICON_SOURCES:
        path = root / source
        if not path.exists():
            failures.append(f"{source} is missing")
            continue
        text = path.read_text(encoding="utf8")
        if "Generated from src/qt/res/src/quicksilver.svg" not in text and "Generated by contrib/devtools/gen-qt-hud-icons.py" not in text:
            failures.append(f"{source} must declare its HUD icon generator")
        if "Adobe Illustrator" in text or "<!DOCTYPE" in text:
            failures.append(f"{source} must be repo-generated SVG, not inherited designer export residue")
        if "stroke=\"#000000\"" not in text:
            failures.append(f"{source} must render as a single-color Qt icon source")

    for output, expected in HUD_ICON_OUTPUTS.items():
        path = root / output
        if not path.exists():
            failures.append(f"{output} is missing")
            continue
        try:
            if png_size(path) != expected:
                failures.append(f"{output} must be exactly {expected[0]}x{expected[1]}")
        except ValueError as err:
            failures.append(str(err))

    # 0 peers is connect0's four bars, all shaded: present, but at a partial
    # alpha that Qt's single-colour tint keeps, so none of them reads as lit.
    connect0 = root / "src/qt/res/icons/connect0.png"
    if connect0.exists():
        try:
            runs = shaded_bar_runs(png_alpha_column_max(connect0))
            if len(runs) != 4 or not all(0 < alpha < 255 for alpha in runs):
                failures.append(
                    "src/qt/res/icons/connect0.png must show four bars, each at partial alpha "
                    f"(found peak alphas {runs})"
                )
        except ValueError as err:
            failures.append(str(err))

    nsis_assets = (
        (
            Path("share/pixmaps/nsis-header.bmp"),
            (150, 57),
            OLD_NSIS_HEADER_SHA256,
            "inherited Bitcoin Core header wordmark",
        ),
        (
            Path("share/pixmaps/nsis-wizard.bmp"),
            (164, 314),
            OLD_NSIS_WIZARD_SHA256,
            "inherited Bitcoin Core wizard mark",
        ),
    )
    for rel, expected_wh, forbidden, inherited_name in nsis_assets:
        path = root / rel
        if not path.exists():
            failures.append(f"{rel} is missing")
            continue
        try:
            width, height, bit_count, compression = bmp_size(path)
            if (width, height) != expected_wh:
                failures.append(f"{rel} must be exactly {expected_wh[0]}x{expected_wh[1]}")
            if bit_count != 24:
                failures.append(f"{rel} must be 24 bpp")
            if compression != 0:
                failures.append(f"{rel} must be uncompressed (BI_RGB)")
        except ValueError as err:
            failures.append(str(err))
        if sha256(path) == forbidden:
            failures.append(f"{rel} is the {inherited_name}")

    if failures:
        print("Logo asset lint failures:")
        print("\n".join(failures))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
