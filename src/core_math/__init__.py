"""Thư viện Toán học Mật mã Nền tảng (Bài 1 & GF(2^8) cho AES)."""

from src.core_math.matrix_mod import ModularMatrix
from src.core_math.modular import (
    MultiplicativeGroupZnStar,
    ResidueSetZn,
    compare_zn_and_zn_star,
    euler_phi,
    extended_euclid,
    gcd,
    mod,
    mod_inverse,
)

__all__ = [
    "mod",
    "gcd",
    "extended_euclid",
    "mod_inverse",
    "euler_phi",
    "ResidueSetZn",
    "MultiplicativeGroupZnStar",
    "compare_zn_and_zn_star",
    "ModularMatrix",
]
