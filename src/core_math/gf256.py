"""Số học trường hữu hạn GF(2^8) với đa thức tối giản chuẩn AES: x^8 + x^4 + x^3 + x + 1."""

from __future__ import annotations

AES_IRREDUCIBLE_POLY: int = 0x11B


def gf_add(a: int, b: int) -> int:
    """Phép cộng (và trừ) trong GF(2^8) chính là phép XOR từng bit."""
    return (a ^ b) & 0xFF


def xtime(a: int) -> int:
    """Phép nhân một phần tử với đa thức x (0x02) trong GF(2^8)."""
    a &= 0xFF
    shifted = (a << 1) & 0xFF
    return (shifted ^ 0x1B) if (a & 0x80) else shifted


def gf_mul(a: int, b: int) -> int:
    """Phép nhân hai phần tử bất kỳ trong GF(2^8) theo thuật toán nhân-dịch bit."""
    a &= 0xFF
    b &= 0xFF
    product = 0
    for _ in range(8):
        if b & 1:
            product ^= a
        a = xtime(a)
        b >>= 1
    return product


def gf_pow(a: int, exp: int) -> int:
    """Lũy thừa bình phương và nhân trong GF(2^8)."""
    result = 1
    base = a & 0xFF
    e = exp
    while e > 0:
        if e & 1:
            result = gf_mul(result, base)
        base = gf_mul(base, base)
        e >>= 1
    return result


def gf_inv(a: int) -> int:
    """Tìm nghịch đảo nhân trong GF(2^8) (quy ước 0^(-1) = 0 theo chuẩn AES).

    Vì cấp của nhóm nhân GF(2^8)* là 2^8 - 1 = 255, nên với mọi a != 0:
        a^255 = 1 => a^(-1) = a^254.
    """
    a &= 0xFF
    if a == 0:
        return 0
    return gf_pow(a, 254)


def _rotl8(x: int, shift: int) -> int:
    return ((x << shift) | (x >> (8 - shift))) & 0xFF


def generate_aes_sboxes() -> tuple[tuple[int, ...], tuple[int, ...]]:
    """Tự động sinh bảng S-box và InvS-box chuẩn FIPS 197 từ nghịch đảo GF(2^8) và biến đổi Affine."""
    sbox = [0] * 256
    inv_sbox = [0] * 256
    for x in range(256):
        inv = gf_inv(x)
        # Biến đổi Affine trên GF(2): s = inv ^ (inv<<<1) ^ (inv<<<2) ^ (inv<<<3) ^ (inv<<<4) ^ 0x63
        affine = inv ^ _rotl8(inv, 1) ^ _rotl8(inv, 2) ^ _rotl8(inv, 3) ^ _rotl8(inv, 4) ^ 0x63
        sbox[x] = affine
        inv_sbox[affine] = x
    return tuple(sbox), tuple(inv_sbox)
