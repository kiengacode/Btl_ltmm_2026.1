"""Kiểm thử đơn vị cho Bài 4: Kỹ thuật Phân tích Mật mã."""

import unittest

from src.classical.alphabet import ALPHABET_Z26
from src.classical.cryptanalysis import (
    analyze_hill_bruteforce,
    brute_force_affine,
    brute_force_shift,
    count_invertible_hill_matrices,
    frequency_attack_affine,
    frequency_attack_shift,
    kasiski_test,
    known_plaintext_attack_hill,
    solve_linear_congruence,
)
from src.classical.substitution import AffineCipher, HillCipher, ShiftCipher, VigenereCipher

SAMPLE_ENGLISH = (
    "Information security is the practice of protecting information by mitigating "
    "information risks. It is part of information risk management and typically "
    "involves preventing or reducing the probability of unauthorized access to data, "
    "or the unlawful use and disclosure of confidential records in modern systems."
)


class TestBai4Cryptanalysis(unittest.TestCase):
    def test_solve_linear_congruence(self) -> None:
        self.assertEqual(solve_linear_congruence(15, 7, 26), [23])  # 15*23 = 345 ≡ 7 (mod 26)
        self.assertEqual(solve_linear_congruence(4, 8, 26), [2, 15])
        self.assertEqual(solve_linear_congruence(4, 3, 26), [])

    def test_frequency_attack_shift_and_affine(self) -> None:
        shift_cipher = ShiftCipher(key=17, alphabet=ALPHABET_Z26)
        c_shift = shift_cipher.encrypt(SAMPLE_ENGLISH)
        res_shift = frequency_attack_shift(c_shift)
        self.assertEqual(res_shift["best_key"], 17)
        self.assertEqual(res_shift["best_plaintext"], SAMPLE_ENGLISH.lower())

        affine_cipher = AffineCipher(k1=7, k2=8, alphabet=ALPHABET_Z26)
        c_aff = affine_cipher.encrypt(SAMPLE_ENGLISH)
        res_aff = frequency_attack_affine(c_aff)
        self.assertEqual(res_aff["best_key"], (7, 8))
        self.assertEqual(res_aff["best_plaintext"], SAMPLE_ENGLISH.lower())

    def test_bruteforce_shift_affine_and_hill_analysis(self) -> None:
        c_shift = ShiftCipher(key=11, alphabet=ALPHABET_Z26).encrypt(SAMPLE_ENGLISH)
        bf_shift = brute_force_shift(c_shift)
        self.assertEqual(bf_shift["total_keys"], 25)
        self.assertEqual(bf_shift["best_key"], 11)

        c_aff = AffineCipher(k1=19, k2=4, alphabet=ALPHABET_Z26).encrypt(SAMPLE_ENGLISH)
        bf_aff = brute_force_affine(c_aff)
        self.assertEqual(bf_aff["total_keys"], 312)
        self.assertEqual(bf_aff["best_key"], (19, 4))

        self.assertEqual(count_invertible_hill_matrices(2), 157248)
        hill_stats = analyze_hill_bruteforce(max_m=4, sample_trials=500)
        self.assertEqual(len(hill_stats["rows"]), 3)  # type: ignore[arg-type]

        # Kiểm chứng KPA phá Hill 2x2
        hill = HillCipher([[3, 3], [2, 5]])
        plain_kpa = "helpmeplease"
        c_kpa = hill.encrypt(plain_kpa)
        recovered_mat = known_plaintext_attack_hill(plain_kpa, c_kpa, 2)
        self.assertEqual(recovered_mat, hill.matrix)

    def test_kasiski_test_vigenere(self) -> None:
        # Khóa độ dài m = 6 ("crypto") trên văn bản dài có các cụm từ tự nhiên lặp lại
        long_text = (
            "The security of modern communication depends on the strength of the cryptographic "
            "algorithm and the secrecy of the cryptographic key. In classical cryptography, "
            "the Vigenere cipher uses the repeating key to encrypt the plaintext, and the "
            "Kasiski examination discovers the length of the secret key by analyzing repeated "
            "sequences in the ciphertext and the distances between them."
        )
        vig = VigenereCipher("crypto", alphabet=ALPHABET_Z26)
        c_vig = vig.encrypt(long_text)
        res = kasiski_test(c_vig)
        top_ms = [item["m"] for item in res["predicted_lengths"][:3]]  # type: ignore[index]
        self.assertIn(6, top_ms)


if __name__ == "__main__":
    unittest.main()
