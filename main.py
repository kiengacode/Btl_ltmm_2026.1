"""Giao diện dòng lệnh (CLI) tương tác cho toàn bộ Bài tập lớn Lý thuyết Mật mã."""

from __future__ import annotations

import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

from run_demos import DEMOS
from src.classical.alphabet import ALPHABET_Z26, ALPHABET_Z36
from src.classical.cryptanalysis import (
    analyze_hill_bruteforce,
    brute_force_affine,
    brute_force_shift,
    frequency_attack_affine,
    frequency_attack_shift,
    kasiski_test,
)
from src.classical.substitution import (
    AffineCipher,
    AutokeyCipher,
    HillCipher,
    MultiplicativeCipher,
    ShiftCipher,
    VigenereCipher,
)
from src.classical.transposition import (
    DoubleTranspositionCipher,
    KeyedColumnarCipher,
    RailFenceCipher,
)
from src.core_math.matrix_mod import ModularMatrix
from src.core_math.modular import compare_zn_and_zn_star, mod_inverse
from src.exceptions import CryptoError
from src.modern.aes import (
    aes128_decrypt_block,
    aes128_decrypt_text,
    aes128_encrypt_block,
    aes128_encrypt_text,
)
from src.modern.des import (
    benchmark_reduced_des_scaling,
    des_decrypt_block,
    des_encrypt_block,
)


def _input_int(prompt: str) -> int:
    return int(input(prompt).strip())


def _parse_int_matrix(prompt: str) -> list[list[int]]:
    print(prompt)
    print("  (Ví dụ nhập 2x2 theo từng hàng, gõ dòng trống để kết thúc: '3 3' rồi '2 5')")
    rows: list[list[int]] = []
    while True:
        line = input("  Hàng: ").strip()
        if not line:
            break
        rows.append([int(x) for x in line.split()])
    return rows


def _menu_bai1() -> None:
    print("\n[BÀI 1] 1. Euclid mở rộng (a^-1 mod n) | 2. So sánh Z_n vs Z_n* | 3. Ma trận Z_26 | 4. Demo chuẩn")
    ch = input("Chọn: ").strip()
    if ch == "1":
        a = _input_int("Nhập a: ")
        n = _input_int("Nhập n (>= 2): ")
        inv, trace = mod_inverse(a, n, return_trace=True)
        for row in trace:
            print(f"  Bước {row['step']}: q={row['q']}, r1={row['r1']}, r2={row['r2']}, r={row['r']}, t={row['t']}")
        print(f"=> {a}^(-1) ≡ {inv} (mod {n})")
    elif ch == "2":
        n = _input_int("Nhập n (ví dụ 26 hoặc 36): ")
        comp = compare_zn_and_zn_star(n)
        print(f"Z_{n} ({comp['zn_size']} phần tử): {comp['zn_elements']}")
        print(f"Z_{n}* (φ({n}) = {comp['zn_star_size']} phần tử): {comp['zn_star_elements']}")
    elif ch == "3":
        mat = ModularMatrix(_parse_int_matrix("Nhập ma trận trên Z_26:"), 26)
        print(f"det(A) mod 26 = {mat.determinant()}")
        inv = mat.inverse()
        print("Ma trận nghịch đảo A^(-1) mod 26:")
        print(inv.format_grid())
    elif ch == "4":
        DEMOS[1]()


def _menu_bai2() -> None:
    print("\n[BÀI 2] 1. Shift (Z36) | 2. Multiplicative | 3. Affine | 4. Vigenère | 5. Autokey | 6. Hill (Z26) | 7. Demo chuẩn")
    ch = input("Chọn: ").strip()
    if ch == "7":
        DEMOS[2]()
        return
    if ch in ("1", "2", "3"):
        mode = input("Chế độ (e = mã hóa, d = giải mã): ").strip().lower()
        alpha_choice = input("Bảng (36 = Z_36 mặc định, 26 = Z_26): ").strip()
        alpha = ALPHABET_Z26 if alpha_choice == "26" else ALPHABET_Z36
        text = input("Nhập văn bản: ")
        if ch == "1":
            k = _input_int("Nhập khóa K (mặc định 9): ")
            cipher = ShiftCipher(k, alpha)
        elif ch == "2":
            k = _input_int("Nhập khóa K (ví dụ 9 hoặc 5): ")
            cipher = MultiplicativeCipher(k, alpha)
        else:
            k1 = _input_int("Nhập K1 (mặc định 7): ")
            k2 = _input_int("Nhập K2 (mặc định 8): ")
            cipher = AffineCipher(k1, k2, alpha)
        print("Kết quả:", cipher.decrypt(text) if mode == "d" else cipher.encrypt(text))
    elif ch in ("4", "5"):
        mode = input("Chế độ (e = mã hóa, d = giải mã): ").strip().lower()
        alpha = ALPHABET_Z36 if input("Bảng (26 = Z_26 mặc định, 36 = Z_36): ").strip() == "36" else ALPHABET_Z26
        key = input("Nhập từ khóa: ")
        text = input("Nhập văn bản: ")
        cipher_poly = VigenereCipher(key, alpha) if ch == "4" else AutokeyCipher(key, alpha)
        print("Kết quả:", cipher_poly.decrypt(text) if mode == "d" else cipher_poly.encrypt(text))
    elif ch == "6":
        mode = input("Chế độ (e = mã hóa, d = giải mã): ").strip().lower()
        mat = _parse_int_matrix("Nhập ma trận khóa Hill trên Z_26:")
        text = input("Nhập văn bản (a..z): ")
        hill = HillCipher(mat)
        print("Kết quả:", hill.decrypt(text) if mode == "d" else hill.encrypt(text))


def _menu_bai3() -> None:
    print("\n[BÀI 3] 1. Rail Fence | 2. Chuyển vị Cột có khóa | 3. Chuyển vị Kép | 4. Demo chuẩn")
    ch = input("Chọn: ").strip()
    if ch == "4":
        DEMOS[3]()
        return
    mode = input("Chế độ (e = mã hóa, d = giải mã): ").strip().lower()
    text = input("Nhập văn bản: ")
    if ch == "1":
        r = _input_int("Số hàng zigzag (>= 2): ")
        rf = RailFenceCipher(r)
        if mode != "d":
            print(rf.render_zigzag(text))
        print("Kết quả:", rf.decrypt(text) if mode == "d" else rf.encrypt(text))
    elif ch == "2":
        raw_k = input("Nhập khóa hoán vị (Enter để dùng 3 2 6 1 5 4): ").strip()
        k = tuple(int(x) for x in raw_k.split()) if raw_k else (3, 2, 6, 1, 5, 4)
        col = KeyedColumnarCipher(k)
        print(f"Khóa K = {col.key} -> Khóa nghịch đảo K^(-1) = {col.inverse_key}")
        print("Kết quả:", col.decrypt(text) if mode == "d" else col.encrypt(text))
    elif ch == "3":
        raw_k1 = input("Khóa vòng 1 (Enter = 3 2 6 1 5 4): ").strip()
        raw_k2 = input("Khóa vòng 2 (Enter = 3 2 6 1 5 4): ").strip()
        k1 = tuple(int(x) for x in raw_k1.split()) if raw_k1 else (3, 2, 6, 1, 5, 4)
        k2 = tuple(int(x) for x in raw_k2.split()) if raw_k2 else (3, 2, 6, 1, 5, 4)
        dbl = DoubleTranspositionCipher(k1, k2)
        print("Kết quả:", dbl.decrypt(text) if mode == "d" else dbl.encrypt(text))


def _menu_bai4() -> None:
    print("\n[BÀI 4] 1. Tần suất Shift | 2. Tần suất Affine (hệ đồng dư) | 3. Brute-force Shift/Affine | 4. Kasiski Vigenère | 5. Phân tích Hill | 6. Demo chuẩn")
    ch = input("Chọn: ").strip()
    if ch == "6":
        DEMOS[4]()
        return
    if ch == "5":
        res = analyze_hill_bruteforce(max_m=5)
        for row in res["rows"]:  # type: ignore[attr-defined]
            print(row)
        print(res["conclusion"])
        return
    c_text = input("Nhập bản mã tiếng Anh (a..z): ")
    if ch == "1":
        res = frequency_attack_shift(c_text)
        print(f"Khóa tốt nhất: {res['best_key']}\nBản rõ: {res['best_plaintext']}")
    elif ch == "2":
        res = frequency_attack_affine(c_text)
        print(res["equation_trace"])
        print(f"Khóa tốt nhất: {res['best_key']}\nBản rõ: {res['best_plaintext']}")
    elif ch == "3":
        kind = input("Chọn loại (1 = Shift 25 khóa, 2 = Affine 312 khóa): ").strip()
        res = brute_force_shift(c_text) if kind == "1" else brute_force_affine(c_text)
        for cand in res["top_candidates"]:  # type: ignore[attr-defined]
            print(f"  Key={cand['key']} | score={cand['score']} | {str(cand['plaintext'])[:60]}")
    elif ch == "4":
        res = kasiski_test(c_text)
        print("Dự đoán độ dài khóa m hàng đầu:", res["predicted_lengths"])


def _menu_bai5() -> None:
    print("\n[BÀI 5] 1. Mã hóa DES (64-bit Hex) | 2. Giải mã DES (64-bit Hex) | 3. Vét cạn DES rút gọn | 4. Demo chuẩn")
    ch = input("Chọn: ").strip()
    if ch == "4":
        DEMOS[5]()
        return
    if ch in ("1", "2"):
        block = input("Nhập khối 16 ký tự Hex (VD 0123456789ABCDEF): ").strip()
        key = input("Nhập khóa 16 ký tự Hex (VD 133457799BBCDFF1): ").strip()
        out, trace = (
            des_encrypt_block(block, key, return_trace=True)
            if ch == "1"
            else des_decrypt_block(block, key, return_trace=True)
        )
        print("Kết quả Hex:", out)
        if input("In vết 16 vòng? (y/n): ").strip().lower() == "y":
            for r in trace["rounds"]:
                print(f"  Vòng {r['round']:>6}: L={r['L']} R={r['R']} K={r['K']}")
    elif ch == "3":
        max_b = _input_int("Nhập số bit khóa tối đa để thử nghiệm (khuyên dùng 14..16): ")
        for row in benchmark_reduced_des_scaling([8, 10, 12, max_b]):
            print(row)


def _menu_bai6() -> None:
    print("\n[BÀI 6] 1. AES-128 Khối Hex (32 hex) | 2. AES-128 Văn bản UTF-8 | 3. Demo chuẩn FIPS 197")
    ch = input("Chọn: ").strip()
    if ch == "3":
        DEMOS[6]()
        return
    key = input("Nhập khóa 32 ký tự Hex (128-bit): ").strip()
    mode = input("Chế độ (e = mã hóa, d = giải mã): ").strip().lower()
    if ch == "1":
        block = input("Nhập khối 32 ký tự Hex: ").strip()
        res = aes128_decrypt_block(block, key) if mode == "d" else aes128_encrypt_block(block, key)
        print("Kết quả Hex:", res)
    elif ch == "2":
        if mode == "d":
            c_hex = input("Nhập chuỗi Hex đã mã hóa: ").strip()
            print("Văn bản gốc:", aes128_decrypt_text(c_hex, key))
        else:
            msg = input("Nhập văn bản UTF-8: ")
            print("Chuỗi Hex mã hóa:", aes128_encrypt_text(msg, key))


def main() -> None:
    handlers = {
        "1": _menu_bai1,
        "2": _menu_bai2,
        "3": _menu_bai3,
        "4": _menu_bai4,
        "5": _menu_bai5,
        "6": _menu_bai6,
        "7": lambda: [DEMOS[i]() for i in range(1, 7)],
    }

    while True:
        print("\n" + "=" * 70)
        print(" BÀI TẬP LỚN LÝ THUYẾT MẬT MÃ - PYTHON THUẦN (KHÔNG THƯ VIỆN NGOÀI)")
        print("=" * 70)
        print("  1. Bài 1: Toán học Số dư (Euclid mở rộng, Z_n/Z_n*, Ma trận Z_26)")
        print("  2. Bài 2: Hệ mật mã Thay thế (Shift/Mul/Affine Z_36, Vigenère, Autokey, Hill)")
        print("  3. Bài 3: Hệ mật mã Chuyển vị (Rail Fence, Cột có khóa, Chuyển vị kép)")
        print("  4. Bài 4: Kỹ thuật Phân tích Mật mã (Tần suất, Brute-force, Kasiski)")
        print("  5. Bài 5: Tiêu chuẩn Mã hóa Dữ liệu DES (16 vòng & Vét cạn DES rút gọn)")
        print("  6. Bài 6: Tiêu chuẩn Mã hóa Nâng cao AES-128 (GF(2^8), 10 vòng)")
        print("  7. Chạy toàn bộ Demo chuẩn (Bài 1 -> Bài 6)")
        print("  0. Thoát")
        choice = input("Chọn chức năng [0-7]: ").strip()

        if choice == "0":
            print("Đã thoát chương trình.")
            break
        action = handlers.get(choice)
        if action is None:
            print("Lựa chọn không hợp lệ, vui lòng chọn lại.")
            continue
        try:
            action()
        except (CryptoError, ValueError) as err:
            print(f"\n[LỖI HỆ THỐNG MẬT MÃ]: {err}")
        except KeyboardInterrupt:
            print("\nĐã hủy thao tác.")


if __name__ == "__main__":
    main()
