"""Kiểm thử đơn vị cho Bài 5: Tiêu chuẩn Mã hóa Dữ liệu (DES) và Vét cạn DES rút gọn."""

import unittest

from src.exceptions import InvalidKeyFormatError
from src.modern.bit_utils import bits_to_hex, hex_to_bits, permute_bits
from src.modern.des import (
    FP,
    IP,
    S_BOXES,
    brute_force_reduced_des,
    des_decrypt_block,
    des_encrypt_block,
    des_fast_encrypt_int,
    des_process_block,
    pack_56bit_to_64bit_key,
)


class TestBai5DES(unittest.TestCase):
    def test_des_tables_integrity(self) -> None:
        # Kiểm chứng FP là nghịch đảo chính xác của IP
        bits = list(range(1, 65))
        self.assertEqual(permute_bits(permute_bits(bits, IP), FP), bits)

        # Mỗi hàng trong 8 S-box phải là hoán vị của 0..15
        for box in S_BOXES:
            self.assertEqual(len(box), 4)
            for row in box:
                self.assertEqual(sorted(row), list(range(16)))

    def test_nist_official_vectors(self) -> None:
        vectors = [
            ("133457799BBCDFF1", "0123456789ABCDEF", "85E813540F0AB405"),
            ("0E329232EA6D0D73", "8787878787878787", "0000000000000000"),
            ("0101010101010101", "95F8A5E5DD31D900", "8000000000000000"),
        ]
        for key, plain, expected_cipher in vectors:
            cipher = des_encrypt_block(plain, key)
            self.assertEqual(cipher, expected_cipher)
            restored = des_decrypt_block(cipher, key)
            self.assertEqual(restored, plain)

            # Kiểm chứng bản thao tác bit số nguyên nhanh khớp 100%
            fast_out = des_fast_encrypt_int(int(plain, 16), int(key, 16), num_rounds=16)
            self.assertEqual(f"{fast_out:016X}", expected_cipher)

    def test_des_trace_and_invalid_inputs(self) -> None:
        cipher, trace = des_encrypt_block("0123456789ABCDEF", "133457799BBCDFF1", return_trace=True)
        self.assertEqual(cipher, "85E813540F0AB405")
        self.assertEqual(len(trace["rounds"]), 17)  # IP(0) + 16 vòng

        with self.assertRaises(InvalidKeyFormatError):
            des_encrypt_block("0123456789ABCDEF", "1334")
        with self.assertRaises(InvalidKeyFormatError):
            des_encrypt_block("ZZZZ", "133457799BBCDFF1")

    def test_reduced_des_bruteforce(self) -> None:
        plain = "0123456789ABCDEF"
        prefix = 0xABCDEF01234000
        secret_56 = prefix | 0x0A5D  # 12-bit thấp = 0xA5D
        key_64 = pack_56bit_to_64bit_key(secret_56)
        key_hex = f"{key_64:016X}"

        cipher = des_process_block(plain, key_hex, decrypt=False, num_rounds=16)
        assert isinstance(cipher, str)

        res = brute_force_reduced_des(
            plain,
            cipher,
            active_key_bits=12,
            fixed_prefix_56=prefix,
            num_rounds=16,
        )
        self.assertEqual(res["found_key_hex"], key_hex)
        self.assertEqual(bits_to_hex(hex_to_bits(key_hex)), key_hex)


if __name__ == "__main__":
    unittest.main()
