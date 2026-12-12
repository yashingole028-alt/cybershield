"""Minimal ISO/IEC 18004 QR Code (Byte mode, ECC Level M, Versions 1-6) SVG generator."""

from html import escape

# Version 1-6 Byte-mode capacities and EC counts for ECC Level M
# (total_codewords, ec_codewords_per_block, num_blocks_g1, data_cw_g1, num_blocks_g2, data_cw_g2)
_VERSION_SPEC_M = {
    1: (26, 10, 1, 16, 0, 0),
    2: (44, 16, 1, 28, 0, 0),
    3: (70, 26, 1, 44, 0, 0),
    4: (100, 18, 2, 32, 0, 0),
    5: (134, 24, 2, 43, 0, 0),
    6: (172, 16, 4, 27, 0, 0),
}

_ALIGNMENT_POSITIONS = {
    1: [],
    2: [6, 18],
    3: [6, 22],
    4: [6, 26],
    5: [6, 30],
    6: [6, 34],
}

# Precomputed GF(256) exp/log tables with primitive polynomial 0x11D
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        root = _GF_EXP[i]
        next_poly = [0] * (len(poly) + 1)
        for j, coeff in enumerate(poly):
            next_poly[j] ^= coeff
            next_poly[j + 1] ^= _gf_mul(coeff, root)
        poly = next_poly
    return poly


def _rs_encode(data: list[int], ec_count: int) -> list[int]:
    gen = _rs_generator(ec_count)
    buf = list(data) + [0] * ec_count
    for i in range(len(data)):
        coef = buf[i]
        if coef != 0:
            for j in range(1, len(gen)):
                buf[i + j] ^= _gf_mul(gen[j], coef)
    return buf[len(data):]


def _encode_data_bits(payload: bytes) -> tuple[int, list[int]]:
    length = len(payload)
    version = None
    for v, (_, _, b1, d1, b2, d2) in _VERSION_SPEC_M.items():
        cap_bytes = (b1 * d1 + b2 * d2) - 2  # 4-bit mode + 8-bit length + 4-bit terminator = 16 bits
        if length <= cap_bytes:
            version = v
            break
    if version is None:
        raise ValueError("Text is too long for QR poster URL (max 106 bytes).")

    total_cw, ec_per_block, b1, d1, b2, d2 = _VERSION_SPEC_M[version]
    total_data_cw = b1 * d1 + b2 * d2

    bits = []
    # Mode 0100 (Byte)
    bits.extend([0, 1, 0, 0])
    # 8-bit character count (Versions 1-9)
    for shift in range(7, -1, -1):
        bits.append((length >> shift) & 1)
    # Payload bytes
    for byte in payload:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    # Terminator (up to 4 zeros)
    max_bits = total_data_cw * 8
    for _ in range(min(4, max_bits - len(bits))):
        bits.append(0)
    while len(bits) % 8 != 0:
        bits.append(0)

    data_cw = []
    for i in range(0, len(bits), 8):
        val = 0
        for b in bits[i:i + 8]:
            val = (val << 1) | b
        data_cw.append(val)

    pad_bytes = [0xEC, 0x11]
    idx = 0
    while len(data_cw) < total_data_cw:
        data_cw.append(pad_bytes[idx % 2])
        idx += 1

    # Split into blocks and compute RS EC codewords
    blocks_data = []
    blocks_ec = []
    pos = 0
    for count, size in ((b1, d1), (b2, d2)):
        for _ in range(count):
            blk = data_cw[pos:pos + size]
            pos += size
            blocks_data.append(blk)
            blocks_ec.append(_rs_encode(blk, ec_per_block))

    # Interleave data then EC codewords
    interleaved = []
    max_d = max(len(b) for b in blocks_data)
    for i in range(max_d):
        for b in blocks_data:
            if i < len(b):
                interleaved.append(b[i])
    for i in range(ec_per_block):
        for ec in blocks_ec:
            interleaved.append(ec[i])

    out_bits = []
    for cw in interleaved:
        for shift in range(7, -1, -1):
            out_bits.append((cw >> shift) & 1)
    # Remainder bits for versions 2-6 is 7 bits
    if version >= 2:
        out_bits.extend([0] * 7)
    return version, out_bits


def _build_matrix(version: int, data_bits: list[int]) -> list[list[int]]:
    size = 17 + 4 * version
    grid = [[-1] * size for _ in range(size)]
    reserved = [[False] * size for _ in range(size)]

    def set_mod(r: int, c: int, val: int, res: bool = True):
        if 0 <= r < size and 0 <= c < size:
            grid[r][c] = val
            if res:
                reserved[r][c] = True

    def place_finder(top: int, left: int):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if not (0 <= r < size and 0 <= c < size):
                    continue
                if dr in (-1, 7) or dc in (-1, 7):
                    set_mod(r, c, 0)
                elif dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4):
                    set_mod(r, c, 1)
                else:
                    set_mod(r, c, 0)

    place_finder(0, 0)
    place_finder(0, size - 7)
    place_finder(size - 7, 0)

    # Alignment patterns
    centers = _ALIGNMENT_POSITIONS[version]
    for r0 in centers:
        for c0 in centers:
            if reserved[r0][c0]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    val = 1 if (abs(dr) == 2 or abs(dc) == 2 or (dr == 0 and dc == 0)) else 0
                    set_mod(r0 + dr, c0 + dc, val)

    # Timing patterns
    for i in range(8, size - 8):
        val = 1 if i % 2 == 0 else 0
        if not reserved[6][i]:
            set_mod(6, i, val)
        if not reserved[i][6]:
            set_mod(i, 6, val)

    # Dark module + format reservation
    set_mod(4 * version + 9, 8, 1)
    for i in range(9):
        if not reserved[8][i]:
            set_mod(8, i, 0)
        if not reserved[i][8]:
            set_mod(i, 8, 0)
    for i in range(8):
        if not reserved[8][size - 1 - i]:
            set_mod(8, size - 1 - i, 0)
        if not reserved[size - 1 - i][8]:
            set_mod(size - 1 - i, 8, 0)

    # Place data bits in zigzag
    bit_idx = 0
    col = size - 1
    up = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if up else range(size)
        for r in rows:
            for c in (col, col - 1):
                if not reserved[r][c]:
                    grid[r][c] = data_bits[bit_idx] if bit_idx < len(data_bits) else 0
                    bit_idx += 1
        up = not up
        col -= 2

    def apply_mask_and_format(mask_id: int) -> list[list[int]]:
        m = [row[:] for row in grid]
        for r in range(size):
            for c in range(size):
                if reserved[r][c]:
                    continue
                invert = False
                if mask_id == 0:
                    invert = (r + c) % 2 == 0
                elif mask_id == 1:
                    invert = r % 2 == 0
                elif mask_id == 2:
                    invert = c % 3 == 0
                elif mask_id == 3:
                    invert = (r + c) % 3 == 0
                elif mask_id == 4:
                    invert = (r // 2 + c // 3) % 2 == 0
                elif mask_id == 5:
                    invert = ((r * c) % 2 + (r * c) % 3) == 0
                elif mask_id == 6:
                    invert = ((r * c) % 2 + (r * c) % 3) % 2 == 0
                elif mask_id == 7:
                    invert = ((r + c) % 2 + (r * c) % 3) % 2 == 0
                if invert:
                    m[r][c] ^= 1

        # 15-bit format info: ECC M (00) + 3-bit mask -> BCH(15,5) + XOR 0x5412
        fmt_data = (0b00 << 3) | mask_id
        d = fmt_data << 10
        gen = 0b10100110111
        for shift in range(4, -1, -1):
            if d & (1 << (shift + 10)):
                d ^= gen << shift
        fmt = ((fmt_data << 10) | d) ^ 0x5412
        fmt_bits = [(fmt >> i) & 1 for i in range(14, -1, -1)]

        coords1 = [(8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
                   (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8)]
        coords2 = [(size - 1, 8), (size - 2, 8), (size - 3, 8), (size - 4, 8),
                   (size - 5, 8), (size - 6, 8), (size - 7, 8),
                   (8, size - 8), (8, size - 7), (8, size - 6), (8, size - 5),
                   (8, size - 4), (8, size - 3), (8, size - 2), (8, size - 1)]
        for idx, (rr, cc) in enumerate(coords1):
            m[rr][cc] = fmt_bits[idx]
        for idx, (rr, cc) in enumerate(coords2):
            m[rr][cc] = fmt_bits[idx]
        return m

    def penalty(m: list[list[int]]) -> int:
        score = 0
        # Rule 1: 5+ consecutive modules in row/col
        for line in m + [[m[r][c] for r in range(size)] for c in range(size)]:
            run = 1
            for i in range(1, size):
                if line[i] == line[i - 1]:
                    run += 1
                else:
                    if run >= 5:
                        score += 3 + (run - 5)
                    run = 1
            if run >= 5:
                score += 3 + (run - 5)
        # Rule 2: 2x2 blocks
        for r in range(size - 1):
            for c in range(size - 1):
                v = m[r][c]
                if v == m[r][c + 1] == m[r + 1][c] == m[r + 1][c + 1]:
                    score += 3
        return score

    best_matrix = None
    best_penalty = 10**9
    for mask_id in range(8):
        cand = apply_mask_and_format(mask_id)
        p = penalty(cand)
        if p < best_penalty:
            best_penalty = p
            best_matrix = cand
    return best_matrix


def generate_qr_svg(text: str, module_px: int = 6, border: int = 4) -> str:
    """Return a crisp, scannable SVG QR code for the given URL/text."""
    payload = text.encode("utf-8")
    version, bits = _encode_data_bits(payload)
    matrix = _build_matrix(version, bits)
    n = len(matrix)
    total = (n + 2 * border) * module_px

    cells = []
    for r in range(n):
        for c in range(n):
            if matrix[r][c] == 1:
                x = (c + border) * module_px
                y = (r + border) * module_px
                cells.append(f"M{x} {y}h{module_px}v{module_px}h-{module_px}z")

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total} {total}" '
        f'width="{total}" height="{total}" role="img" aria-label="{escape("QR code for " + text)}">'
        f'<rect width="100%" height="100%" fill="#ffffff"/>'
        f'<path fill="#14212f" shape-rendering="crispEdges" d="{"".join(cells)}"/>'
        f'</svg>'
    )
