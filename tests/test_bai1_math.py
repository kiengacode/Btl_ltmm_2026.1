"""Kiểm thử đơn vị cho Bài 1: Toán học Mật mã Nền tảng."""

import unittest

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
from src.exceptions import NonInvertibleKeyError


class TestBai1Math(unittest.TestCase):
    def test_mod_and_gcd(self) -> None:
        self.assertEqual(mod(-3, 26), 23)
        self.assertEqual(mod(29, 26), 3)
        self.assertEqual(gcd(26, 11), 1)
        self.assertEqual(gcd(36, 9), 9)
        self.assertEqual(gcd(-18, 24), 6)

    def test_extended_euclid_bezout_identity(self) -> None:
        for n, a in [(26, 11), (36, 7), (26, -5), (100, 35), (36, 9)]:
            d, s, t, trace = extended_euclid(n, a)
            self.assertEqual(d, gcd(n, a))
            self.assertEqual(s * n + t * a, d)
            self.assertGreater(len(trace), 0)

    def test_mod_inverse_valid_and_invalid(self) -> None:
        self.assertEqual(mod_inverse(11, 26), 19)
        self.assertEqual(mod_inverse(7, 36), 31)
        self.assertEqual(mod_inverse(9, 26), 3)

        inv, trace = mod_inverse(7, 26, return_trace=True)
        self.assertEqual(inv, 15)
        self.assertTrue(len(trace) >= 2)

        with self.assertRaises(NonInvertibleKeyError):
            mod_inverse(9, 36)
        with self.assertRaises(NonInvertibleKeyError):
            mod_inverse(13, 26)
        with self.assertRaises(NonInvertibleKeyError):
            mod_inverse(0, 26)

    def test_euler_phi_and_sets(self) -> None:
        self.assertEqual(euler_phi(1), 1)
        self.assertEqual(euler_phi(26), 12)
        self.assertEqual(euler_phi(36), 12)
        self.assertEqual(euler_phi(13), 12)

        zn = ResidueSetZn(26)
        self.assertEqual(zn.size, 26)
        self.assertEqual(zn.add(20, 10), 4)
        self.assertEqual(zn.sub(5, 10), 21)
        self.assertEqual(zn.additive_inverse(7), 19)

        zn_star = MultiplicativeGroupZnStar(26)
        self.assertEqual(zn_star.size, 12)
        self.assertEqual(zn_star.elements, (1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25))
        self.assertEqual(zn_star.div(5, 11), (5 * 19) % 26)
        with self.assertRaises(NonInvertibleKeyError):
            zn_star.inverse(2)

        comp = compare_zn_and_zn_star(36)
        self.assertEqual(comp["zn_size"], 36)
        self.assertEqual(comp["zn_star_size"], 12)

    def test_modular_matrix_z26(self) -> None:
        # Ví dụ ma trận 2x2 chuẩn (det = 3*5 - 3*2 = 9, gcd(9,26)=1)
        a2 = ModularMatrix([[3, 3], [2, 5]], 26)
        self.assertEqual(a2.determinant(), 9)
        self.assertTrue(a2.is_invertible())
        inv2 = a2.inverse()
        self.assertEqual(a2.matmul(inv2), ModularMatrix.identity(2, 26))

        # Ma trận 3x3 chuẩn Forouzan (Hill cipher)
        a3 = ModularMatrix([[17, 17, 5], [21, 18, 21], [2, 2, 19]], 26)
        inv3 = a3.inverse()
        self.assertEqual(a3.matmul(inv3), ModularMatrix.identity(3, 26))

        # Ma trận 5x5 thử nghiệm thuật toán Bareiss
        a5 = ModularMatrix(
            [
                [1, 2, 0, 1, 3],
                [0, 1, 2, 0, 1],
                [2, 0, 1, 1, 0],
                [1, 1, 0, 2, 1],
                [0, 0, 1, 2, 1],
            ],
            26,
        )
        if a5.is_invertible():
            self.assertEqual(a5.matmul(a5.inverse()), ModularMatrix.identity(5, 26))

        # Ma trận không khả nghịch (det chẵn hoặc chia hết cho 13)
        singular_even = ModularMatrix([[2, 4], [3, 5]], 26)  # det = -2 ≡ 24 (gcd=2)
        self.assertFalse(singular_even.is_invertible())
        with self.assertRaises(NonInvertibleKeyError):
            singular_even.inverse()

        singular_13 = ModularMatrix([[13, 0], [0, 1]], 26)  # det = 13 (gcd=13)
        with self.assertRaises(NonInvertibleKeyError):
            singular_13.inverse()


if __name__ == "__main__":
    unittest.main()
