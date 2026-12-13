"""Bài 5: Mô phỏng Tiêu chuẩn Mã hóa Dữ liệu (DES) 16 vòng & Tấn công Vét cạn DES rút gọn."""

from __future__ import annotations

import time

from src.exceptions import InvalidKeyFormatError
from src.modern.bit_utils import (
    bits_to_hex,
    hex_to_bits,
    left_rotate_bits,
    permute_bits,
    validate_hex_string,
    xor_bits,
)

# ==============================================================================
# Các bảng hoán vị và S-box chuẩn FIPS PUB 46-3 / Giáo trình Forouzan (1-indexed)
# ==============================================================================

IP: tuple[int, ...] = (
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7,
)

FP: tuple[int, ...] = (
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25,
)

E_BOX: tuple[int, ...] = (
    32, 1, 2, 3, 4, 5,
    4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1,
)

P_BOX: tuple[int, ...] = (
    16, 7, 20, 21,
    29, 12, 28, 17,
    1, 15, 23, 26,
    5, 18, 31, 10,
    2, 8, 24, 14,
    32, 27, 3, 9,
    19, 13, 30, 6,
    22, 11, 4, 25,
)

PC1: tuple[int, ...] = (
    57, 49, 41, 33, 25, 17, 9,
    1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27,
    19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
    7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
)

PC2: tuple[int, ...] = (
    14, 17, 11, 24, 1, 5,
    3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8,
    16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32,
)

# Lịch dịch vòng trái cho 16 vòng (Hình 6.10: vòng 1, 2, 9, 16 dịch 1 bit; còn lại dịch 2 bit)
SHIFT_SCHEDULE: tuple[int, ...] = (1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1)

S_BOXES: tuple[tuple[tuple[int, ...], ...], ...] = (
    # S1
    (
        (14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7),
        (0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8),
        (4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0),
        (15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13),
    ),
    # S2
    (
        (15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10),
        (3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5),
        (0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15),
        (13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9),
    ),
    # S3
    (
        (10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8),
        (13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1),
        (13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7),
        (1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12),
    ),
    # S4
    (
        (7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15),
        (13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9),
        (10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4),
        (3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14),
    ),
    # S5
    (
        (2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9),
        (14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6),
        (4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14),
        (11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3),
    ),
    # S6
    (
        (12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11),
        (10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8),
        (9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6),
        (4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13),
    ),
    # S7
    (
        (4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1),
        (13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6),
        (1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2),
        (6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12),
    ),
    # S8
    (
        (13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7),
        (1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2),
        (7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8),
        (2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11),
    ),
)


# ==============================================================================
# Các hàm lõi mô phỏng chi tiết 16 vòng DES (chỉ số bit tường minh)
# ==============================================================================

def initial_permutation(bits_64: list[int]) -> list[int]:
    """Hoán vị đầu (IP) cho khối 64-bit."""
    return permute_bits(bits_64, IP)


def final_permutation(bits_64: list[int]) -> list[int]:
    """Hoán vị cuối (FP = IP^-1) cho khối 64-bit."""
    return permute_bits(bits_64, FP)


def sbox_substitute(bits_48: list[int]) -> list[int]:
    """Biến đổi phi tuyến 8 khối 6-bit thành 8 khối 4-bit (32-bit đầu ra)."""
    out_32: list[int] = []
    for box_idx in range(8):
        chunk = bits_48[box_idx * 6 : (box_idx + 1) * 6]
        row = (chunk[0] << 1) | chunk[5]
        col = (chunk[1] << 3) | (chunk[2] << 2) | (chunk[3] << 1) | chunk[4]
        val = S_BOXES[box_idx][row][col]
        out_32.extend([(val >> 3) & 1, (val >> 2) & 1, (val >> 1) & 1, val & 1])
    return out_32


def feistel_f(right_32: list[int], round_key_48: list[int]) -> list[int]:
    """Hàm vòng Feistel F(R, K): Expansion E-box -> XOR K -> S-boxes -> Straight P-box."""
    expanded_48 = permute_bits(right_32, E_BOX)
    xored_48 = xor_bits(expanded_48, round_key_48)
    sboxed_32 = sbox_substitute(xored_48)
    return permute_bits(sboxed_32, P_BOX)


def generate_round_keys(key_64_bits: list[int], num_rounds: int = 16) -> list[list[int]]:
    """Tạo danh sách khóa vòng K_1..K_r (48-bit) từ khóa gốc 64-bit (theo Hình 6.10)."""
    if not (1 <= num_rounds <= 16):
        raise InvalidKeyFormatError("Số vòng DES phải nằm trong [1, 16].")

    # Bước 1: Parity drop PC-1 (64 bit -> 56 bit) và tách đôi C_0, D_0 (mỗi nửa 28 bit)
    key_56 = permute_bits(key_64_bits, PC1)
    left_c = key_56[:28]
    right_d = key_56[28:]

    round_keys: list[list[int]] = []
    for r in range(num_rounds):
        shift = SHIFT_SCHEDULE[r]
        left_c = left_rotate_bits(left_c, shift)
        right_d = left_rotate_bits(right_d, shift)
        # Bước 2: Nén PC-2 (56 bit -> 48 bit)
        round_keys.append(permute_bits(left_c + right_d, PC2))
    return round_keys


def des_process_block(
    block_hex: str,
    key_hex: str,
    decrypt: bool = False,
    num_rounds: int = 16,
    return_trace: bool = False,
) -> str | tuple[str, dict[str, object]]:
    """Thực thi mã hóa hoặc giải mã một khối 64-bit (16 ký tự Hex) dùng chung cấu trúc Feistel.

    Khi decrypt=True, chương trình dùng chính xác luồng xử lý của mã hóa nhưng đảo ngược
    thứ tự các khóa vòng (K_16, K_15, ..., K_1).
    """
    block_bits = hex_to_bits(block_hex, 64, label="Khối dữ liệu DES")
    key_bits = hex_to_bits(key_hex, 64, label="Khóa DES")

    round_keys = generate_round_keys(key_bits, num_rounds=num_rounds)
    if decrypt:
        round_keys = round_keys[::-1]

    after_ip = initial_permutation(block_bits)
    left = after_ip[:32]
    right = after_ip[32:]

    round_traces: list[dict[str, str]] = []
    if return_trace:
        round_traces.append(
            {
                "round": "IP (0)",
                "L": bits_to_hex(left),
                "R": bits_to_hex(right),
                "K": "-",
            }
        )

    for idx, rk in enumerate(round_keys, start=1):
        f_out = feistel_f(right, rk)
        next_left = right
        next_right = xor_bits(left, f_out)
        left, right = next_left, next_right

        if return_trace:
            round_traces.append(
                {
                    "round": str(idx),
                    "L": bits_to_hex(left),
                    "R": bits_to_hex(right),
                    "K": bits_to_hex(rk),
                }
            )

    # Hoán đổi 32-bit cuối (R_last || L_last) trước khi qua hoán vị cuối FP
    pre_output = right + left
    output_bits = final_permutation(pre_output)
    output_hex = bits_to_hex(output_bits)

    if return_trace:
        trace_info = {
            "mode": "DECRYPT" if decrypt else "ENCRYPT",
            "input_hex": validate_hex_string(block_hex, 16),
            "key_hex": validate_hex_string(key_hex, 16),
            "after_ip_hex": bits_to_hex(after_ip),
            "pre_fp_hex": bits_to_hex(pre_output),
            "output_hex": output_hex,
            "rounds": round_traces,
        }
        return output_hex, trace_info
    return output_hex


def des_encrypt_block(block_hex: str, key_hex: str, return_trace: bool = False):
    """Mã hóa 1 khối 64-bit Hex bằng DES chuẩn 16 vòng."""
    return des_process_block(block_hex, key_hex, decrypt=False, return_trace=return_trace)


def des_decrypt_block(block_hex: str, key_hex: str, return_trace: bool = False):
    """Giải mã 1 khối 64-bit Hex bằng DES chuẩn 16 vòng (đảo thứ tự khóa vòng)."""
    return des_process_block(block_hex, key_hex, decrypt=True, return_trace=return_trace)


# ==============================================================================
# Bộ máy DES thao tác bit nguyên 64-bit tốc độ cao (phục vụ Vét cạn DES rút gọn)
# Hoàn toàn tự xây dựng từ các bảng IP, FP, E_BOX, S_BOXES, P_BOX, PC1, PC2 ở trên
# ==============================================================================

def _permute_int(val: int, in_bits: int, table: tuple[int, ...]) -> int:
    """Hoán vị số nguyên in_bits-bit theo bảng 1-indexed."""
    out = 0
    for pos in table:
        out = (out << 1) | ((val >> (in_bits - pos)) & 1)
    return out


def _build_sp_lookup() -> tuple[tuple[int, ...], ...]:
    """Tạo bảng gộp (S-box + P-box) từ S_BOXES và P_BOX để tăng tốc hàm Feistel F."""
    # P_BOX[out_bit] = vị trí 1-indexed trong 32-bit đầu ra của 8 S-box
    tables: list[tuple[int, ...]] = []
    for box_idx in range(8):
        box_table: list[int] = []
        s_start = box_idx * 4 + 1
        s_end = s_start + 3
        for inp6 in range(64):
            row = ((inp6 >> 4) & 2) | (inp6 & 1)
            col = (inp6 >> 1) & 0x0F
            s_val = S_BOXES[box_idx][row][col]
            p_out = 0
            for p_pos in P_BOX:
                p_out <<= 1
                if s_start <= p_pos <= s_end:
                    bit_in_s = 3 - (p_pos - s_start)
                    p_out |= (s_val >> bit_in_s) & 1
            box_table.append(p_out)
        tables.append(tuple(box_table))
    return tuple(tables)


_SP_LOOKUP: tuple[tuple[int, ...], ...] = _build_sp_lookup()

# Tiền tính danh sách chỉ số dịch bit (shift) dùng cho thao tác nguyên trên PC1 & PC2
_PC1_SHIFTS: tuple[int, ...] = tuple(64 - p for p in PC1)
_PC2_SHIFTS: tuple[int, ...] = tuple(56 - p for p in PC2)


def pack_56bit_to_64bit_key(key_56: int) -> int:
    """Chèn 8 bit kiểm tra chẵn lẻ (odd parity) vào khóa 56-bit để tạo khóa DES 64-bit."""
    key_64 = 0
    for byte_idx in range(8):
        seven_bits = (key_56 >> (49 - byte_idx * 7)) & 0x7F
        # Tính bit parity lẻ
        parity = 1 ^ (bin(seven_bits).count("1") & 1)
        key_64 = (key_64 << 8) | (seven_bits << 1) | parity
    return key_64


def _fast_generate_round_keys_int(key_64: int, num_rounds: int = 16) -> list[int]:
    key_56 = 0
    for s in _PC1_SHIFTS:
        key_56 = (key_56 << 1) | ((key_64 >> s) & 1)
    c = (key_56 >> 28) & 0x0FFFFFFF
    d = key_56 & 0x0FFFFFFF
    mask28 = 0x0FFFFFFF

    rks: list[int] = []
    for r in range(num_rounds):
        sh = SHIFT_SCHEDULE[r]
        c = ((c << sh) | (c >> (28 - sh))) & mask28
        d = ((d << sh) | (d >> (28 - sh))) & mask28
        cd = (c << 28) | d
        rk = 0
        for s in _PC2_SHIFTS:
            rk = (rk << 1) | ((cd >> s) & 1)
        rks.append(rk)
    return rks


def _fast_feistel_f_int(right_32: int, rk_48: int) -> int:
    # Mở rộng E-box 32-bit thành 48-bit bằng ghép trực tiếp các cửa sổ 6-bit vòng tròn
    # Tương đương chính xác E_BOX
    r_ext = ((right_32 & 1) << 33) | (right_32 << 1) | ((right_32 >> 31) & 1)
    out = 0
    sp = _SP_LOOKUP
    # 8 nhóm 6-bit tương ứng từ MSB đến LSB
    out |= sp[0][((r_ext >> 28) ^ (rk_48 >> 42)) & 0x3F]
    out |= sp[1][((r_ext >> 24) ^ (rk_48 >> 36)) & 0x3F]
    out |= sp[2][((r_ext >> 20) ^ (rk_48 >> 30)) & 0x3F]
    out |= sp[3][((r_ext >> 16) ^ (rk_48 >> 24)) & 0x3F]
    out |= sp[4][((r_ext >> 12) ^ (rk_48 >> 18)) & 0x3F]
    out |= sp[5][((r_ext >> 8) ^ (rk_48 >> 12)) & 0x3F]
    out |= sp[6][((r_ext >> 4) ^ (rk_48 >> 6)) & 0x3F]
    out |= sp[7][(r_ext ^ rk_48) & 0x3F]
    return out


def des_fast_encrypt_int(block_64: int, key_64: int, num_rounds: int = 16) -> int:
    """Phiên bản DES thao tác bit số nguyên 64-bit (tương đương 100% des_process_block)."""
    rks = _fast_generate_round_keys_int(key_64, num_rounds=num_rounds)
    ip_val = _permute_int(block_64, 64, IP)
    left = (ip_val >> 32) & 0xFFFFFFFF
    right = ip_val & 0xFFFFFFFF

    for rk in rks:
        left, right = right, left ^ _fast_feistel_f_int(right, rk)

    pre_out = (right << 32) | left
    return _permute_int(pre_out, 64, FP)


def brute_force_reduced_des(
    plaintext_hex: str,
    ciphertext_hex: str,
    active_key_bits: int = 14,
    fixed_prefix_56: int = 0,
    num_rounds: int = 16,
) -> dict[str, object]:
    """Tấn công vét cạn phiên bản DES rút gọn (cố định 56 - k bit khóa, vét k bit còn lại).

    Dùng để đo thực nghiệm tốc độ thử khóa DES và ngoại suy độ an toàn của DES 56-bit.
    """
    if not (1 <= active_key_bits <= 24):
        raise InvalidKeyFormatError("Số bit khóa vét cạn thử nghiệm nên nằm trong [1, 24].")
    p_clean = validate_hex_string(plaintext_hex, 16, "Plaintext DES")
    c_clean = validate_hex_string(ciphertext_hex, 16, "Ciphertext DES")
    p_int = int(p_clean, 16)
    c_int = int(c_clean, 16)

    low_mask = (1 << active_key_bits) - 1
    base_56 = fixed_prefix_56 & (~low_mask)
    total_space = 1 << active_key_bits

    # Tiền tính IP(P) và FP^(-1)(C) một lần duy nhất ngoài vòng lặp để đo tốc độ tối ưu
    ip_p = _permute_int(p_int, 64, IP)
    ip_left0 = (ip_p >> 32) & 0xFFFFFFFF
    ip_right0 = ip_p & 0xFFFFFFFF
    target_pre_out = _permute_int(c_int, 64, IP)  # Vì IP = FP^(-1)

    start = time.perf_counter()
    found_key_64: int | None = None
    keys_tested = 0

    for cand in range(total_space):
        keys_tested += 1
        key_56 = base_56 | cand
        key_64 = pack_56bit_to_64bit_key(key_56)
        rks = _fast_generate_round_keys_int(key_64, num_rounds=num_rounds)

        left = ip_left0
        right = ip_right0
        for rk in rks:
            left, right = right, left ^ _fast_feistel_f_int(right, rk)

        if ((right << 32) | left) == target_pre_out:
            found_key_64 = key_64
            break

    elapsed = max(time.perf_counter() - start, 1e-6)
    rate = keys_tested / elapsed
    full_56_space = 1 << 56
    extrapolated_py_years = (full_56_space / rate) / (365.25 * 86400.0)
    # Máy phá mã chuyên dụng hiện đại (ví dụ cụm GPU/ASIC đạt ~10^11 khóa/giây)
    asic_years = (full_56_space / 1e11) / (365.25 * 86400.0)
    asic_days = (full_56_space / 1e11) / 86400.0

    return {
        "active_key_bits": active_key_bits,
        "num_rounds": num_rounds,
        "search_space": total_space,
        "keys_tested": keys_tested,
        "found_key_hex": f"{found_key_64:016X}" if found_key_64 is not None else None,
        "elapsed_sec": round(elapsed, 4),
        "keys_per_sec": round(rate, 1),
        "extrapolated_python_56bit_years": round(extrapolated_py_years, 1),
        "extrapolated_1e11_asic_days": round(asic_days, 2),
        "extrapolated_1e11_asic_years": round(asic_years, 4),
    }


def benchmark_reduced_des_scaling(
    bit_lengths: list[int] | None = None,
    num_rounds: int = 16,
) -> list[dict[str, object]]:
    """Chạy thực nghiệm vét cạn DES rút gọn với các kích thước khóa k tăng dần."""
    if bit_lengths is None:
        bit_lengths = [8, 10, 12, 14]
    plain_hex = "0123456789ABCDEF"
    fixed_prefix = 0x123456789ABCDE & ((1 << 56) - 1)
    results: list[dict[str, object]] = []

    for bits in bit_lengths:
        # Chọn khóa bí mật nằm ở ~75% không gian tìm kiếm để đo thời gian đại diện
        secret_low = (1 << bits) * 3 // 4
        low_mask = (1 << bits) - 1
        secret_56 = (fixed_prefix & (~low_mask)) | secret_low
        secret_64 = pack_56bit_to_64bit_key(secret_56)
        secret_hex = f"{secret_64:016X}"

        cipher_hex = des_process_block(plain_hex, secret_hex, decrypt=False, num_rounds=num_rounds)
        assert isinstance(cipher_hex, str)

        res = brute_force_reduced_des(
            plain_hex,
            cipher_hex,
            active_key_bits=bits,
            fixed_prefix_56=fixed_prefix,
            num_rounds=num_rounds,
        )
        res["expected_key_hex"] = secret_hex
        res["matched"] = res["found_key_hex"] == secret_hex
        results.append(res)

    return results
