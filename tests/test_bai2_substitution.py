"""Kiểm thử đơn vị cho Bài 2: Các hệ mật mã Thay thế trên Z_36 và Z_26."""

import unittest

from src.classical.alphabet import ALPHABET_Z26, ALPHABET_Z36
from src.classical.substitution import (
    AffineCipher,
    AutokeyCipher,
    HillCipher,
    MultiplicativeCipher,
    ShiftCipher,
    VigenereCipher,
    evaluate_autokey_vs_vigenere,
)
from src.exceptions import NonInvertibleKeyError


class TestBai2Substitution(unittest.TestCase):
    def test_z36_mapping(self) -> None:
        self.assertEqual(ALPHABET_Z36.modulus, 36)
        self.assertEqual(ALPHABET_Z36.char_to_val("a"), 0)
        self.assertEqual(ALPHABET_Z36.char_to_val("z"), 25)
        self.assertEqual(ALPHABET_Z36.char_to_val("0"), 26)
        self.assertEqual(ALPHABET_Z36.char_to_val("9"), 35)
        self.assertEqual(ALPHABET_Z36.val_to_char(35), "9")

    def test_shift_and_affine_z36(self) -> None:
        msg = "sinh vien attt 20261"
        shift = ShiftCipher(key=9, alphabet=ALPHABET_Z36)
        c_shift = shift.encrypt(msg)
        self.assertEqual(shift.decrypt(c_shift), msg)

        affine = AffineCipher(k1=7, k2=8, alphabet=ALPHABET_Z36)
        c_aff = affine.encrypt(msg)
        self.assertEqual(affine.decrypt(c_aff), msg)

    def test_multiplicative_key_9_z36_vs_z26(self) -> None:
        # Trên Z_36: gcd(9, 36) = 9 != 1 -> bắt buộc từ chối
        with self.assertRaises(NonInvertibleKeyError):
            MultiplicativeCipher(key=9, alphabet=ALPHABET_Z36)

        # Khóa hợp lệ trên Z_36 (gcd(5, 36) = 1)
        mul36 = MultiplicativeCipher(key=5, alphabet=ALPHABET_Z36)
        msg36 = "user20261"
        self.assertEqual(mul36.decrypt(mul36.encrypt(msg36)), msg36)

        # Trên Z_26: gcd(9, 26) = 1 -> hợp lệ (9^-1 ≡ 3 mod 26)
        mul26 = MultiplicativeCipher(key=9, alphabet=ALPHABET_Z26)
        self.assertEqual(mul26.key_inv, 3)
        self.assertEqual(mul26.decrypt(mul26.encrypt("cryptography")), "cryptography")

    def test_vigenere_and_autokey(self) -> None:
        text = "attack at dawn 2026"
        vig = VigenereCipher("key26", alphabet=ALPHABET_Z36)
        c_vig = vig.encrypt(text)
        self.assertEqual(vig.decrypt(c_vig), text)

        auto_int = AutokeyCipher(12, alphabet=ALPHABET_Z26)
        c_auto = auto_int.encrypt("attack is today")
        self.assertEqual(auto_int.decrypt(c_auto), "attack is today")

        auto_str = AutokeyCipher("cipher", alphabet=ALPHABET_Z36)
        c_auto_str = auto_str.encrypt(text)
        self.assertEqual(auto_str.decrypt(c_auto_str), text)

        stats = evaluate_autokey_vs_vigenere(
            "the security of the system depends on the secret key and the length of the message",
            "key",
        )
        self.assertNotEqual(stats["vigenere_keystream"], stats["autokey_keystream"])
        self.assertGreaterEqual(
            int(stats["vigenere_repeated_trigrams"]),  # type: ignore[arg-type]
            int(stats["autokey_repeated_trigrams"]),  # type: ignore[arg-type]
        )

    def test_hill_cipher_valid_and_invalid(self) -> None:
        # Ví dụ chuẩn Hill 2x2: [[3, 3], [2, 5]], "help" -> "hiat" (chuẩn vector hàng/cột)
        hill2 = HillCipher([[3, 3], [2, 5]])
        enc2 = hill2.encrypt("code is ready")
        self.assertEqual(hill2.decrypt(enc2), "codeisreadyx")

        # Hill 3x3
        hill3 = HillCipher([[17, 17, 5], [21, 18, 21], [2, 2, 19]])
        enc3 = hill3.encrypt("paymoremoney")
        self.assertEqual(hill3.decrypt(enc3), "paymoremoney")

        # Ma trận không khả nghịch trên Z_26 phải bị từ chối
        with self.assertRaises(NonInvertibleKeyError):
            HillCipher([[2, 4], [3, 5]])
        with self.assertRaises(NonInvertibleKeyError):
            HillCipher([[1, 2], [2, 4]])


if __name__ == "__main__":
    unittest.main()
