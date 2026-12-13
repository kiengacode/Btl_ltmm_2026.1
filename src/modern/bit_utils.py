"""Các hàm tiện ích thao tác bit và hệ thập lục phân (Hex) cho DES."""

from __future__ import annotations

from src.exceptions import InvalidBlockSizeError, InvalidKeyFormatError


def validate_hex_string(hex_str: str, expected_hex_chars: int, label: str = "Dữ liệu") -> str:
    """Kiểm tra chuỗi Hex hợp lệ và đúng độ dài yêu cầu."""
    if not isinstance(hex_str, str):
        raise InvalidKeyFormatError(f"{label} phải là chuỗi Hex.")
    cleaned = hex_str.strip().replace(" ", "").upper()
    if len(cleaned) != expected_hex_chars:
        raise InvalidKeyFormatError(
            f"{label} phải dài đúng {expected_hex_chars} ký tự Hex "
            f"({expected_hex_chars * 4} bit), nhận được {len(cleaned)} ký tự."
        )
    try:
        int(cleaned, 16)
    except ValueError as exc:
        raise InvalidKeyFormatError(f"{label} chứa ký tự không phải Hex hợp lệ: {hex_str!r}") from exc
    return cleaned


def hex_to_bits(hex_str: str, expected_bits: int = 64, label: str = "Khối") -> list[int]:
    """Chuyển chuỗi Hex sang danh sách bit [0/1] theo thứ tự MSB trước."""
    expected_hex_chars = expected_bits // 4
    cleaned = validate_hex_string(hex_str, expected_hex_chars, label=label)
    value = int(cleaned, 16)
    return [(value >> (expected_bits - 1 - i)) & 1 for i in range(expected_bits)]


def bits_to_hex(bits: list[int]) -> str:
    """Chuyển danh sách bit (bội số của 4) thành chuỗi Hex viết hoa."""
    if len(bits) % 4 != 0:
        raise InvalidBlockSizeError("Số lượng bit phải chia hết cho 4 để đổi sang Hex.")
    val = 0
    for b in bits:
        val = (val << 1) | (b & 1)
    width = len(bits) // 4
    return f"{val:0{width}X}"


def permute_bits(bits: list[int], table: tuple[int, ...]) -> list[int]:
    """Hoán vị mảng bit theo bảng chỉ số chuẩn FIPS (đánh số 1-indexed)."""
    return [bits[pos - 1] for pos in table]


def xor_bits(a: list[int], b: list[int]) -> list[int]:
    """Phép XOR từng bit giữa hai danh sách bit cùng độ dài."""
    if len(a) != len(b):
        raise InvalidBlockSizeError(f"Hai chuỗi bit không cùng độ dài khi XOR: {len(a)} vs {len(b)}.")
    return [x ^ y for x, y in zip(a, b)]


def left_rotate_bits(bits: list[int], shift: int) -> list[int]:
    """Dịch vòng trái mảng bit đi shift vị trí."""
    n = len(bits)
    s = shift % n
    return bits[s:] + bits[:s]
