"""Kiểm thử đơn vị cho Bài 6: Trường GF(2^8) và Tiêu chuẩn Mã hóa Nâng cao AES-128."""

import unittest

from src.core_math.gf256 import gf_inv, gf_mul
from src.exceptions import InvalidKeyFormatError
from src.modern.aes import (
    S_BOX,
    aes128_decrypt_block,
    aes128_decrypt_text,
    aes128_encrypt_block,
    aes128_encrypt_text,
)


class TestBai6AES(unittest.TestCase):
    def test_gf256_arithmetic_and_sbox(self) -> None:
        # Ví dụ chuẩn FIPS 197 Mục 4.2: 0x57 * 0x83 = 0xC1
        self.assertEqual(gf_mul(0x57, 0x83), 0xC1)
        # Kiểm chứng nghịch đảo nhân trên toàn bộ 255 phần tử khác 0
        self.assertEqual(gf_inv(0), 0)
        for x in range(1, 256):
            self.assertEqual(gf_mul(x, gf_inv(x)), 1)

        # Kiểm chứng các điểm neo S-box chuẩn FIPS 197
        self.assertEqual(S_BOX[0x00], 0x63)
        self.assertEqual(S_BOX[0x53], 0xED)
        self.assertEqual(S_BOX[0xFF], 0x16)

    def test_nist_fips197_vectors(self) -> None:
        # Vector 1: FIPS 197 Appendix B
        p1 = "3243f6a8885a308d313198a2e0370734"
        k1 = "2b7e151628aed2a6abf7158809cf4f3c"
        expected_c1 = "3925841D02DC09FBDC118597196A0B32"

        c1, trace = aes128_encrypt_block(p1, k1, return_trace=True)
        self.assertEqual(c1, expected_c1)
        self.assertEqual(len(trace["round_keys_hex"]), 11)  # type: ignore[arg-type]
        self.assertEqual(aes128_decrypt_block(c1, k1), p1.upper())

        # Vector 2: FIPS 197 Appendix C.1
        p2 = "00112233445566778899aabbccddeeff"
        k2 = "000102030405060708090a0b0c0d0e0f"
        expected_c2 = "69C4E0D86A7B0430D8CDB78070B4C55A"

        c2 = aes128_encrypt_block(p2, k2)
        self.assertEqual(c2, expected_c2)
        self.assertEqual(aes128_decrypt_block(c2, k2), p2.upper())

    def test_text_wrapper_and_invalid_key(self) -> None:
        key = "2b7e151628aed2a6abf7158809cf4f3c"
        msg = "Ly thuyet Mat ma - AES-128 PKCS#7!"
        enc = aes128_encrypt_text(msg, key)
        self.assertEqual(aes128_decrypt_text(enc, key), msg)

        with self.assertRaises(InvalidKeyFormatError):
            aes128_encrypt_block("3243f6a8885a308d313198a2e0370734", "123456")


if __name__ == "__main__":
    unittest.main()
