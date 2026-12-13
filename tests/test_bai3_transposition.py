"""Kiểm thử đơn vị cho Bài 3: Các hệ mật mã Chuyển vị."""

import unittest

from src.classical.transposition import (
    DoubleTranspositionCipher,
    KeyedColumnarCipher,
    RailFenceCipher,
    compute_inverse_permutation,
)
from src.exceptions import InvalidBlockSizeError, InvalidKeyFormatError


class TestBai3Transposition(unittest.TestCase):
    def test_rail_fence(self) -> None:
        for rails in (2, 3, 4):
            rf = RailFenceCipher(rails=rails)
            msg = "meetmeafterthetogaparty"
            c = rf.encrypt(msg)
            self.assertEqual(rf.decrypt(c), msg)
            self.assertIn("Hàng 1:", rf.render_zigzag(msg))

        with self.assertRaises(InvalidKeyFormatError):
            RailFenceCipher(rails=1)

    def test_inverse_permutation_key(self) -> None:
        k = (3, 2, 6, 1, 5, 4)
        k_inv = compute_inverse_permutation(k)
        self.assertEqual(k_inv, (4, 2, 1, 6, 5, 3))

        # Kiểm chứng hợp của K và K^(-1) là hoán vị đơn vị (1, 2, 3, 4, 5, 6)
        composed = tuple(k[idx - 1] for idx in k_inv)
        self.assertEqual(composed, (1, 2, 3, 4, 5, 6))

        with self.assertRaises(InvalidKeyFormatError):
            compute_inverse_permutation((3, 2, 6, 1, 5, 5))

    def test_keyed_columnar_and_double(self) -> None:
        col = KeyedColumnarCipher((3, 2, 6, 1, 5, 4), pad_char="z")
        msg = "enemyattacksatdawn"
        c = col.encrypt(msg, remove_spaces=True)
        self.assertEqual(col.decrypt(c), msg)

        # Trường hợp cần đệm 'z'
        msg2 = "cryptographyisawesome"
        c2 = col.encrypt(msg2, remove_spaces=True)
        dec2 = col.decrypt(c2)
        self.assertTrue(dec2.startswith(msg2))
        self.assertEqual(len(dec2) % 6, 0)

        with self.assertRaises(InvalidBlockSizeError):
            col.decrypt("abc")

        dbl = DoubleTranspositionCipher((3, 2, 6, 1, 5, 4), (4, 1, 3, 2))
        c_dbl = dbl.encrypt("wearediscoveredfleeatonce", remove_spaces=True)
        self.assertTrue(dbl.decrypt(c_dbl).startswith("wearediscoveredfleeatonce"))


if __name__ == "__main__":
    unittest.main()
