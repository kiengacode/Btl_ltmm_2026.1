"""Trình chạy Demo chuẩn hóa cho từng Bài (1..6) phục vụ kiểm chứng & chụp ảnh báo cáo."""

from __future__ import annotations

import argparse
import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

from src.classical.alphabet import ALPHABET_Z26, ALPHABET_Z36
from src.classical.cryptanalysis import (
    analyze_hill_bruteforce,
    brute_force_affine,
    brute_force_shift,
    frequency_attack_affine,
    frequency_attack_shift,
    kasiski_test,
    known_plaintext_attack_hill,
)
from src.classical.substitution import (
    AffineCipher,
    AutokeyCipher,
    HillCipher,
    MultiplicativeCipher,
    ShiftCipher,
    VigenereCipher,
    evaluate_autokey_vs_vigenere,
)
from src.classical.transposition import (
    DoubleTranspositionCipher,
    KeyedColumnarCipher,
    RailFenceCipher,
    compute_inverse_permutation,
)
from src.core_math.matrix_mod import ModularMatrix
from src.core_math.modular import (
    MultiplicativeGroupZnStar,
    ResidueSetZn,
    compare_zn_and_zn_star,
    euler_phi,
    extended_euclid,
    gcd,
    mod_inverse,
)
from src.exceptions import CryptoError
from src.modern.aes import (
    aes128_decrypt_block,
    aes128_encrypt_block,
    format_state_matrix,
)
from src.modern.des import (
    benchmark_reduced_des_scaling,
    des_decrypt_block,
    des_encrypt_block,
)


def _banner(title: str) -> None:
    print("\n" + "=" * 78)
    print(f" {title}")
    print("=" * 78)


def _sub(title: str) -> None:
    print(f"\n--- {title} ---")


def _format_duration(seconds: float) -> str:
    if seconds < 1e-3:
        return f"{seconds * 1e6:.1f} µs"
    if seconds < 1.0:
        return f"{seconds * 1000:.2f} ms"
    if seconds < 60.0:
        return f"{seconds:.2f} giây"
    if seconds < 3600.0:
        return f"{seconds / 60.0:.2f} phút"
    if seconds < 86400.0:
        return f"{seconds / 3600.0:.2f} giờ"
    years = seconds / (365.25 * 86400.0)
    if years < 1000.0:
        return f"{years:.2f} năm"
    return f"{years:.2e} năm"


def demo_bai1() -> None:
    _banner("BÀI 1: THƯ VIỆN TOÁN HỌC MẬT MÃ NỀN TẢNG (Z_n, Z_n*, EUCLID & MA TRẬN Z_26)")

    _sub("[TEST CASE THÀNH CÔNG] 1.1. Thuật toán Euclid mở rộng tìm gcd(26, 11) và 11^(-1) mod 26")
    inv, trace = mod_inverse(11, 26, return_trace=True)
    print(f"{'Bước':>4} | {'q':>4} | {'r1':>4} | {'r2':>4} | {'r':>4} | {'t1':>4} | {'t2':>4} | {'t':>4}")
    print("-" * 52)
    for row in trace:
        print(
            f"{row['step']:>4} | {row['q']:>4} | {row['r1']:>4} | {row['r2']:>4} | "
            f"{row['r']:>4} | {row['t1']:>4} | {row['t2']:>4} | {row['t']:>4}"
        )
    print(f"=> Kết quả: 11^(-1) ≡ {inv} (mod 26), kiểm chứng: (11 * {inv}) mod 26 = {(11 * inv) % 26}")

    _sub("[TEST CASE BÁO LỖI] 1.2. Thử tìm nghịch đảo của 9 trong Z_36 (không nguyên tố cùng nhau)")
    try:
        mod_inverse(9, 36)
    except CryptoError as err:
        print(f"[BẮT LỖI THÀNH CÔNG - {type(err).__name__}]: {err}")

    _sub("1.3. So sánh cấu trúc dữ liệu Tập số dư Z_n và Nhóm nhân Z_n* (n = 26 và n = 36)")
    for n in (26, 36):
        comp = compare_zn_and_zn_star(n)
        print(f"* Không gian n = {n}:")
        print(f"  - Tập Z_{n}  ({comp['zn_size']} phần tử): {comp['zn_definition']}")
        print(f"    Phép toán: {comp['zn_operations']} | Ứng dụng: {comp['zn_applications']}")
        print(f"  - Tập Z_{n}* (φ({n}) = {comp['zn_star_size']} phần tử): {comp['zn_star_elements']}")
        print(f"    Phép toán: {comp['zn_star_operations']} | Ứng dụng: {comp['zn_star_applications']}")
    zn = ResidueSetZn(26)
    zn_star = MultiplicativeGroupZnStar(26)
    print(f"  Kiểm thử phép toán: Z_26.add(20, 10) = {zn.add(20, 10)}, Z_26*.div(5, 11) = {zn_star.div(5, 11)}")
    print(f"  Hàm Euler φ(26) = {euler_phi(26)}, φ(36) = {euler_phi(36)}")

    _sub("[TEST CASE THÀNH CÔNG] 1.4. Tính định thức và ma trận nghịch đảo trên Z_26")
    a_valid = ModularMatrix([[3, 3], [2, 5]], 26)
    det_v = a_valid.determinant()
    inv_mat = a_valid.inverse()
    prod = a_valid.matmul(inv_mat)
    print(f"Ma trận A (det(A) ≡ {det_v} mod 26, gcd({det_v}, 26) = {gcd(det_v, 26)}):")
    print(a_valid.format_grid())
    print("Ma trận nghịch đảo A^(-1) mod 26:")
    print(inv_mat.format_grid())
    print("Kiểm chứng A * A^(-1) mod 26:")
    print(prod.format_grid())

    _sub("[TEST CASE BÁO LỖI] 1.5. Từ chối ma trận không khả nghịch trên Z_26 (gcd(det(A), 26) != 1)")
    a_invalid = ModularMatrix([[2, 4], [3, 5]], 26)
    print("Ma trận B cần kiểm tra:")
    print(a_invalid.format_grid())
    try:
        a_invalid.inverse()
    except CryptoError as err:
        print(f"[BẮT LỖI THÀNH CÔNG - {type(err).__name__}]: {err}")


def demo_bai2() -> None:
    _banner("BÀI 2: HỆ MẬT MÃ THAY THẾ (ĐƠN BẢNG Z_36 & ĐA BẢNG VIGENÈRE, AUTOKEY, HILL)")

    alnum_plain = "sinh vien attt 20261"
    print(f"Không gian Z_36 (a..z -> 0..25, 0..9 -> 26..35) | Bản rõ mẫu: {alnum_plain!r}")

    _sub("[TEST CASE THÀNH CÔNG] 2.1. Mật mã Cộng (K=9) và Affine (K1=7, K2=8) trên Z_36")
    shift = ShiftCipher(key=9, alphabet=ALPHABET_Z36)
    c_shift = shift.encrypt(alnum_plain)
    print(f"Shift (K=9, Z_36)   : Bản mã = {c_shift!r} -> Giải mã = {shift.decrypt(c_shift)!r}")

    affine = AffineCipher(k1=7, k2=8, alphabet=ALPHABET_Z36)
    c_aff = affine.encrypt(alnum_plain)
    print(
        f"Affine (7, 8, Z_36) : 7^(-1) mod 36 = {affine.k1_inv} | "
        f"Bản mã = {c_aff!r} -> Giải mã = {affine.decrypt(c_aff)!r}"
    )

    _sub("[TEST CASE BÁO LỖI & ĐỐI CHIẾU] 2.2. Mật mã Nhân với K=9 trên Z_36 vs Z_26")
    try:
        MultiplicativeCipher(key=9, alphabet=ALPHABET_Z36)
    except CryptoError as err:
        print(f"[BẮT LỖI K=9 TRÊN Z_36 - {type(err).__name__}]: {err}")
    mul36 = MultiplicativeCipher(key=5, alphabet=ALPHABET_Z36)
    c_mul36 = mul36.encrypt(alnum_plain)
    print(f"Multiplicative (K=5 ∈ Z_36*, 5^(-1)={mul36.key_inv}): Bản mã = {c_mul36!r} -> Giải mã = {mul36.decrypt(c_mul36)!r}")

    mul26 = MultiplicativeCipher(key=9, alphabet=ALPHABET_Z26)
    c_mul26 = mul26.encrypt("cryptography")
    print(f"Multiplicative (K=9 ∈ Z_26*, 9^(-1)={mul26.key_inv}): 'cryptography' -> {c_mul26!r} -> {mul26.decrypt(c_mul26)!r}")

    _sub("[TEST CASE THÀNH CÔNG] 2.3. Đa bảng Vigenère & Autokey (đánh giá dòng khóa)")
    sample = "the security of the system depends on the secret key and the message"
    stats = evaluate_autokey_vs_vigenere(sample, key="key", alphabet=ALPHABET_Z26)
    print(f"Vigenère  dòng khóa (30 ký tự đầu): {str(stats['vigenere_keystream'])[:30]}...")
    print(f"  -> Bản mã (30 ký tự đầu): {str(stats['vigenere_cipher'])[:30]}... | IC={stats['vigenere_ic']} | Trigram lặp={stats['vigenere_repeated_trigrams']}")
    print(f"Autokey   dòng khóa (30 ký tự đầu): {str(stats['autokey_keystream'])[:30]}...")
    print(f"  -> Bản mã (30 ký tự đầu): {str(stats['autokey_cipher'])[:30]}... | IC={stats['autokey_ic']} | Trigram lặp={stats['autokey_repeated_trigrams']}")
    auto_z36 = AutokeyCipher("k26", alphabet=ALPHABET_Z36)
    c_auto36 = auto_z36.encrypt(alnum_plain)
    print(f"  -> Kiểm chứng giải mã Autokey (Z_36): {c_auto36!r} -> {auto_z36.decrypt(c_auto36)!r}")

    _sub("[TEST CASE THÀNH CÔNG & BÁO LỖI] 2.4. Mật mã Hill trên Z_26 (m = 3)")
    k_hill = [[17, 17, 5], [21, 18, 21], [2, 2, 19]]
    hill = HillCipher(k_hill)
    p_hill = "paymoremoney"
    c_hill = hill.encrypt(p_hill)
    print(f"Khóa Hill 3x3 hợp lệ: {k_hill}")
    print(f"Bản rõ: {p_hill!r} -> Bản mã: {c_hill!r} -> Giải mã: {hill.decrypt(c_hill)!r}")

    bad_hill = [[1, 2], [2, 4]]
    try:
        HillCipher(bad_hill)
    except CryptoError as err:
        print(f"[BẮT LỖI MA TRẬN HILL {bad_hill} - {type(err).__name__}]: {err}")


def demo_bai3() -> None:
    _banner("BÀI 3: HỆ MẬT MÃ CHUYỂN VỊ (RAIL FENCE, CHUYỂN VỊ CỘT & CHUYỂN VỊ KÉP)")

    _sub("[TEST CASE THÀNH CÔNG] 3.1. Chuyển vị Hàng rào (Rail Fence, 3 hàng)")
    rf = RailFenceCipher(rails=3)
    p_rf = "meetmeafterthetogaparty"
    print(rf.render_zigzag(p_rf))
    c_rf = rf.encrypt(p_rf)
    print(f"Bản rõ : {p_rf}")
    print(f"Bản mã : {c_rf}")
    print(f"Giải mã: {rf.decrypt(c_rf)}")

    _sub("[TEST CASE THÀNH CÔNG] 3.2. Chuyển vị Cột có khóa K = (3, 2, 6, 1, 5, 4)")
    k_std = (3, 2, 6, 1, 5, 4)
    col = KeyedColumnarCipher(k_std, pad_char="z")
    trace = col.encrypt_with_trace("enemy attacks tonight", remove_spaces=True)
    print(f"Khóa K          : {trace['key']}")
    print(f"Khóa nghịch đảo : {trace['inverse_key']} (tự động tính từ K)")
    print(f"Bản rõ sau đệm  : {trace['padded_plaintext']}")
    print("Bảng ghi theo hàng -> sau hoán vị cột:")
    for r_in, r_out in zip(trace["input_grid"], trace["permuted_grid"]):  # type: ignore[arg-type]
        print(f"  {r_in}  -->  {r_out}")
    c_col = str(trace["ciphertext"])
    print(f"Bản mã : {c_col}")
    print(f"Giải mã: {col.decrypt(c_col)}")

    _sub("[TEST CASE THÀNH CÔNG] 3.3. Chuyển vị Kép (Double Transposition)")
    dbl = DoubleTranspositionCipher(k_std, k_std, pad_char="z")
    p_dbl = "we are discovered flee at once"
    c_dbl = dbl.encrypt(p_dbl, remove_spaces=True)
    print(f"Bản rõ : {p_dbl!r}")
    print(f"Bản mã : {c_dbl!r}")
    print(f"Giải mã: {dbl.decrypt(c_dbl)!r}")

    _sub("[TEST CASE BÁO LỖI] 3.4. Khóa hoán vị không hợp lệ")
    try:
        compute_inverse_permutation((3, 2, 6, 1, 5, 5))
    except CryptoError as err:
        print(f"[BẮT LỖI THÀNH CÔNG - {type(err).__name__}]: {err}")


def demo_bai4() -> None:
    _banner("BÀI 4: KỸ THUẬT PHÂN TÍCH MẬT MÃ (TẦN SUẤT, VÉT CẠN, KASISKI)")

    sample_text = (
        "Information security is the practice of protecting information by mitigating "
        "information risks. It is part of information risk management and typically "
        "involves preventing or reducing the probability of unauthorized access to data, "
        "or the unlawful use and disclosure of confidential records in modern systems."
    )

    _sub("4.1. Tấn công Thống kê Tần suất phá Mật mã Cộng (Shift)")
    c_shift = ShiftCipher(key=19, alphabet=ALPHABET_Z26).encrypt(sample_text)
    res_shift = frequency_attack_shift(c_shift, top_k=3)
    print(f"Top 5 tần suất bản mã: {res_shift['observed_top_frequencies'][:5]}")
    print(f"Khóa tìm được: K = {res_shift['best_key']} (khóa thật: 19)")
    print(f"Bản rõ khôi phục (80 ký tự đầu): {str(res_shift['best_plaintext'])[:80]}...")

    _sub("4.2. Tấn công Thống kê Tần suất phá Affine (Giải hệ phương trình đồng dư)")
    c_aff = AffineCipher(k1=7, k2=8, alphabet=ALPHABET_Z26).encrypt(sample_text)
    res_aff = frequency_attack_affine(c_aff, top_k=3)
    print(res_aff["equation_trace"])
    print(f"=> Khóa tìm được: (K1, K2) = {res_aff['best_key']} (khóa thật: (7, 8))")
    print(f"=> Bản rõ khôi phục (80 ký tự đầu): {str(res_aff['best_plaintext'])[:80]}...")

    _sub("4.3. Tấn công Vét cạn (25 khóa Shift, 312 khóa Affine) & Phân tích vét cạn Hill")
    bf_shift = brute_force_shift(c_shift, top_k=3)
    print(f"Brute-force Shift : Đã thử {bf_shift['total_keys']} khóa trong {bf_shift['elapsed_ms']} ms -> Khóa tốt nhất: {bf_shift['best_key']}")
    bf_aff = brute_force_affine(c_aff, top_k=3)
    print(f"Brute-force Affine: Đã thử {bf_aff['total_keys']} khóa trong {bf_aff['elapsed_ms']} ms -> Khóa tốt nhất: {bf_aff['best_key']}")

    hill_stats = analyze_hill_bruteforce(max_m=5, sample_trials=2000)
    print(f"Phân tích vét cạn Hill (tốc độ đo trên Python: ~{hill_stats['measured_python_rate']} khóa/giây):")
    print(f"  {'m':>2} | {'Tổng ma trận 26^(m^2)':>24} | {'Số khóa khả nghịch |GL_m(Z26)|':>30} | {'Ước tính vét cạn (10^9 khóa/s)':>30}")
    print("  " + "-" * 94)
    for row in hill_stats["rows"]:  # type: ignore[attr-defined]
        print(
            f"  {row['m']:>2} | {row['total_matrices']:>24.3e} | "
            f"{row['invertible_keys']:>30.3e} | {_format_duration(float(row['est_1e9_keys_sec'])):>30}"
        )
    hill_ex = HillCipher([[3, 3], [2, 5]])
    p_kpa = "helpmeplease"
    c_kpa = hill_ex.encrypt(p_kpa)
    rec_mat = known_plaintext_attack_hill(p_kpa, c_kpa, 2)
    print(f"  Minh họa Known-Plaintext Attack phá Hill 2x2 từ '{p_kpa}' -> Khôi phục ma trận: {rec_mat.rows}")

    _sub("4.4. Nhận diện mẫu (Phép thử Kasiski) dự đoán độ dài khóa Vigenère")
    long_vig_text = (
        "The security of modern communication depends on the strength of the cryptographic "
        "algorithm and the secrecy of the cryptographic key. In classical cryptography, "
        "the Vigenere cipher uses the repeating key to encrypt the plaintext, and the "
        "Kasiski examination discovers the length of the secret key by analyzing repeated "
        "sequences in the ciphertext and the distances between them."
    )
    c_vig = VigenereCipher("crypto", alphabet=ALPHABET_Z26).encrypt(long_vig_text)
    kas = kasiski_test(c_vig)
    print(f"Khóa thật: 'crypto' (m = 6) | Độ dài bản mã sạch: {kas['ciphertext_length']}")
    print("Các đoạn lặp tiêu biểu phát hiện được:")
    for seq in kas["repeated_sequences"][:5]:  # type: ignore[index]
        print(f"  - Chuỗi {seq['sequence']!r}: vị trí={seq['positions']}, khoảng cách={seq['distances']}")
    print("Top dự đoán độ dài khóa m (kết hợp ước số khoảng cách & IC):")
    for pred in kas["predicted_lengths"]:  # type: ignore[attr-defined]
        print(f"  - m = {pred['m']:>2}: số ước trùng = {pred['factor_hits']:>2}, IC trung bình = {pred['avg_ic']:.4f}, độ tin cậy = {pred['confidence_score']:.4f}")


def demo_bai5() -> None:
    _banner("BÀI 5: MÔ PHỎNG DES 16 VÒNG & VÉT CẠN PHIÊN BẢN DES RÚT GỌN")

    _sub("[TEST CASE THÀNH CÔNG] 5.1. Mô phỏng 16 vòng Feistel DES (Vector chuẩn NIST FIPS 46-3)")
    plain_hex = "0123456789ABCDEF"
    key_hex = "133457799BBCDFF1"
    cipher_hex, trace = des_encrypt_block(plain_hex, key_hex, return_trace=True)
    decrypted_hex = des_decrypt_block(cipher_hex, key_hex)

    print(f"Plaintext : {plain_hex} | Key : {key_hex}")
    print(f"Sau IP    : {trace['after_ip_hex']}")
    print(f"{'Vòng':>6} | {'L_i (32-bit)':>12} | {'R_i (32-bit)':>12} | {'Khóa vòng K_i (48-bit)':>22}")
    print("-" * 62)
    for r in trace["rounds"]:  # type: ignore[attr-defined]
        print(f"{r['round']:>6} | {r['L']:>12} | {r['R']:>12} | {r['K']:>22}")
    print(f"Ciphertext (sau FP): {cipher_hex} (Chuẩn FIPS 46-3: 85E813540F0AB405)")
    print(f"Giải mã Feistel (đảo K_16..K_1): {decrypted_hex} -> Khớp bản rõ: {decrypted_hex == plain_hex}")

    _sub("[TEST CASE BÁO LỖI] 5.2. Từ chối khóa DES sai độ dài 64-bit")
    try:
        des_encrypt_block(plain_hex, "13345779")
    except CryptoError as err:
        print(f"[BẮT LỖI THÀNH CÔNG - {type(err).__name__}]: {err}")

    _sub("5.3. Thực nghiệm Tấn công Vét cạn DES rút gọn (k bit khóa chưa biết, 16 vòng)")
    scaling = benchmark_reduced_des_scaling([8, 10, 12, 14, 15], num_rounds=16)
    print(
        f"{'k (bit)':>7} | {'Không gian 2^k':>14} | {'Đã thử':>8} | "
        f"{'Thời gian':>10} | {'Tốc độ (khóa/s)':>16} | {'Khớp khóa':>9}"
    )
    print("-" * 78)
    for row in scaling:
        print(
            f"{row['active_key_bits']:>7} | {row['search_space']:>14,} | "
            f"{row['keys_tested']:>8,} | {row['elapsed_sec']:>8.4f} s | "
            f"{row['keys_per_sec']:>16,.1f} | {str(row['matched']):>9}"
        )
    last = scaling[-1]
    print(
        f"=> Ngoại suy với DES đầy đủ 56-bit (2^56 ≈ 7.21×10^16 khóa):\n"
        f"   - Trên Python thuần (~{last['keys_per_sec']:,.0f} khóa/s): ~{last['extrapolated_python_56bit_years']:,.1f} năm\n"
        f"   - Trên máy phá mã chuyên dụng (10^11 khóa/s)    : ~{last['extrapolated_1e11_asic_days']} ngày "
        f"(cho thấy không gian khóa 56-bit không còn an toàn)."
    )


def demo_bai6() -> None:
    _banner("BÀI 6: MÔ PHỎNG TIÊU CHUẨN MÃ HÓA NÂNG CAO AES-128 (CHUẨN NIST FIPS 197)")

    _sub("[TEST CASE THÀNH CÔNG] 6.1. Key Expansion & 10 vòng biến đổi State (FIPS 197 Appendix B)")
    plain_hex = "3243F6A8885A308D313198A2E0370734"
    key_hex = "2B7E151628AED2A6ABF7158809CF4F3C"
    cipher_hex, trace = aes128_encrypt_block(plain_hex, key_hex, return_trace=True)
    decrypted_hex = aes128_decrypt_block(cipher_hex, key_hex)

    print(f"Plaintext : {plain_hex}")
    print(f"CipherKey : {key_hex}")
    print("\nDanh sách 11 khóa vòng mở rộng (K_0 .. K_10):")
    for idx, rk_hex in enumerate(trace["round_keys_hex"]):  # type: ignore[arg-type]
        print(f"  K_{idx:<2} = {rk_hex}")

    print("\nVết ma trận State qua từng vòng (theo cột Hex):")
    for r in trace["rounds"]:  # type: ignore[attr-defined]
        print(f"  [{r['round']:>2}] {r['label']:<32} | State = {r['state_hex']}")

    print("\nMa trận State đầu ra (Ciphertext 4x4):")
    print(format_state_matrix(trace["rounds"][-1]["state_matrix"]))  # type: ignore[index]
    print(f"\nCiphertext : {cipher_hex} (Chuẩn FIPS 197: 3925841D02DC09FBDC118597196A0B32)")
    print(f"Giải mã AES: {decrypted_hex} -> Khớp bản rõ: {decrypted_hex == plain_hex}")

    _sub("[TEST CASE BÁO LỖI] 6.2. Từ chối khóa AES-128 sai kích thước 128-bit")
    try:
        aes128_encrypt_block(plain_hex, "2B7E151628AED2A6")
    except CryptoError as err:
        print(f"[BẮT LỖI THÀNH CÔNG - {type(err).__name__}]: {err}")


DEMOS = {
    1: demo_bai1,
    2: demo_bai2,
    3: demo_bai3,
    4: demo_bai4,
    5: demo_bai5,
    6: demo_bai6,
}


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Chạy demo kiểm thử Bài tập lớn Lý thuyết Mật mã (Bài 1 -> Bài 6)."
    )
    parser.add_argument(
        "--bai",
        type=int,
        choices=[1, 2, 3, 4, 5, 6],
        help="Chọn chạy riêng từng bài (1..6). Bỏ trống để chạy tất cả.",
    )
    args = parser.parse_args()

    if args.bai is not None:
        DEMOS[args.bai]()
    else:
        for num in sorted(DEMOS):
            DEMOS[num]()


if __name__ == "__main__":
    main()
