"""Bài 4: Kỹ thuật Phân tích Mật mã (Tần suất, Hệ đồng dư Affine, Vét cạn, Kasiski)."""

from __future__ import annotations

import time
from collections import Counter

from src.classical.alphabet import ALPHABET_Z26
from src.classical.substitution import AffineCipher, HillCipher, ShiftCipher
from src.core_math.matrix_mod import ModularMatrix
from src.core_math.modular import MultiplicativeGroupZnStar, gcd, mod, mod_inverse
from src.exceptions import InvalidKeyFormatError

# Bảng tần suất chữ cái tiếng Anh chuẩn (%)
ENGLISH_FREQ: dict[str, float] = {
    "e": 12.70,
    "t": 9.06,
    "a": 8.17,
    "o": 7.51,
    "i": 6.97,
    "n": 6.75,
    "s": 6.33,
    "h": 6.09,
    "r": 5.99,
    "d": 4.25,
    "l": 4.03,
    "c": 2.78,
    "u": 2.76,
    "m": 2.41,
    "w": 2.36,
    "f": 2.23,
    "g": 2.02,
    "y": 1.97,
    "p": 1.93,
    "b": 1.49,
    "v": 0.98,
    "k": 0.77,
    "j": 0.15,
    "x": 0.15,
    "q": 0.10,
    "z": 0.07,
}

COMMON_ENGLISH_NGRAMS: tuple[str, ...] = (
    "the",
    "and",
    "ing",
    "ion",
    "ent",
    "tha",
    "for",
    "tio",
    "ere",
    "her",
)


def english_fitness_score(text: str) -> float:
    """Chấm điểm độ giống tiếng Anh (giá trị CÀNG NHỎ càng giống tiếng Anh).

    Kết hợp thống kê Chi-bình phương (χ²) và điểm thưởng cho các n-gram phổ biến.
    """
    cleaned = ALPHABET_Z26.clean(text)
    n = len(cleaned)
    if n == 0:
        return float("inf")

    counts = Counter(cleaned)
    chi2 = 0.0
    for ch, pct in ENGLISH_FREQ.items():
        expected = n * (pct / 100.0)
        observed = counts.get(ch, 0)
        diff = observed - expected
        chi2 += (diff * diff) / expected

    # Thưởng nhẹ khi xuất hiện các trigram phổ biến để tăng độ phân biệt trên đoạn văn ngắn
    ngram_hits = sum(cleaned.count(ng) for ng in COMMON_ENGLISH_NGRAMS)
    bonus = min(chi2 * 0.35, ngram_hits * 3.0)
    return chi2 - bonus


def solve_linear_congruence(a: int, b: int, n: int = 26) -> list[int]:
    """Giải phương trình đồng dư bậc nhất: a * x ≡ b (mod n).

    Sử dụng Euclid mở rộng (gcd và mod_inverse tự lập trình ở Bài 1).
    Trả về danh sách các nghiệm tăng dần trong Z_n (rỗng nếu vô nghiệm).
    """
    a_m = mod(a, n)
    b_m = mod(b, n)
    if a_m == 0:
        return list(range(n)) if b_m == 0 else []

    d = gcd(a_m, n)
    if b_m % d != 0:
        return []

    a_red = a_m // d
    b_red = b_m // d
    n_red = n // d
    a_inv = mod_inverse(a_red, n_red)
    assert isinstance(a_inv, int)
    x0 = mod(b_red * a_inv, n_red)
    return sorted((x0 + k * n_red) % n for k in range(d))


def observed_frequencies(text: str) -> list[tuple[str, int, float]]:
    """Thống kê tần suất xuất hiện từng chữ cái trong bản mã (sắp giảm dần)."""
    cleaned = ALPHABET_Z26.clean(text)
    total = len(cleaned)
    if total == 0:
        return []
    counts = Counter(cleaned)
    stats = [
        (ch, cnt, round((cnt / total) * 100.0, 2))
        for ch, cnt in counts.most_common()
    ]
    return stats


def frequency_attack_shift(ciphertext: str, top_k: int = 5) -> dict[str, object]:
    """Tấn công thống kê tần suất để giải mã tự động hệ mật mã Cộng (Shift) trên Z_26."""
    obs = observed_frequencies(ciphertext)
    if not obs:
        raise InvalidKeyFormatError("Bản mã không chứa chữ cái a..z để phân tích tần suất.")

    top_cipher_chars = [ch for ch, _, _ in obs[:6]]
    top_english_chars = ["e", "t", "a", "o", "i", "n"]

    tested_keys: set[int] = set()
    candidates: list[dict[str, object]] = []

    for c_ch in top_cipher_chars:
        c_val = ALPHABET_Z26.char_to_val(c_ch)
        for p_ch in top_english_chars:
            p_val = ALPHABET_Z26.char_to_val(p_ch)
            k = mod(c_val - p_val, 26)
            if k in tested_keys:
                continue
            tested_keys.add(k)
            plain = ShiftCipher(k, ALPHABET_Z26).decrypt(ciphertext)
            score = english_fitness_score(plain)
            candidates.append(
                {
                    "key": k,
                    "assumed_pair": f"{p_ch.upper()} -> {c_ch.upper()}",
                    "score": round(score, 2),
                    "plaintext": plain,
                }
            )

    candidates.sort(key=lambda item: float(item["score"]))  # type: ignore[arg-type]
    best = candidates[0]
    return {
        "best_key": best["key"],
        "best_plaintext": best["plaintext"],
        "observed_top_frequencies": obs[:8],
        "candidates": candidates[:top_k],
    }


def frequency_attack_affine(ciphertext: str, top_k: int = 5) -> dict[str, object]:
    """Tấn công thống kê tần suất vào Mật mã Affine bằng giải hệ đồng dư tuyến tính.

    Từ cặp tần suất giả định (p1 -> c1, p2 -> c2):
        k1 * p1 + k2 ≡ c1 (mod 26)
        k1 * p2 + k2 ≡ c2 (mod 26)
    Trừ hai phương trình:
        k1 * (p1 - p2) ≡ (c1 - c2) (mod 26)
    Giải tìm k1 ∈ Z_26*, sau đó suy ra k2 = (c1 - k1 * p1) mod 26.
    """
    obs = observed_frequencies(ciphertext)
    if len(obs) < 2:
        raise InvalidKeyFormatError("Bản mã phải có ít nhất 2 chữ cái khác nhau để lập hệ đồng dư.")

    top_c = [ch for ch, _, _ in obs[:7]]
    top_p = ["e", "t", "a", "o", "i", "n", "s", "h", "r"]

    seen_keys: dict[tuple[int, int], dict[str, object]] = {}

    for i in range(len(top_c)):
        for j in range(len(top_c)):
            if i == j:
                continue
            c1_ch, c2_ch = top_c[i], top_c[j]
            c1 = ALPHABET_Z26.char_to_val(c1_ch)
            c2 = ALPHABET_Z26.char_to_val(c2_ch)

            for p1_idx in range(min(5, len(top_p))):
                for p2_idx in range(min(7, len(top_p))):
                    if p1_idx == p2_idx:
                        continue
                    p1_ch, p2_ch = top_p[p1_idx], top_p[p2_idx]
                    p1 = ALPHABET_Z26.char_to_val(p1_ch)
                    p2 = ALPHABET_Z26.char_to_val(p2_ch)

                    a_coeff = mod(p1 - p2, 26)
                    b_rhs = mod(c1 - c2, 26)
                    k1_solutions = solve_linear_congruence(a_coeff, b_rhs, 26)

                    for k1 in k1_solutions:
                        if gcd(k1, 26) != 1:
                            continue
                        k2 = mod(c1 - k1 * p1, 26)
                        if (k1, k2) in seen_keys:
                            continue

                        plain = AffineCipher(k1, k2, ALPHABET_Z26).decrypt(ciphertext)
                        score = english_fitness_score(plain)
                        trace = (
                            f"Giả sử '{p1_ch.upper()}'({p1}) -> '{c1_ch.upper()}'({c1}) "
                            f"và '{p2_ch.upper()}'({p2}) -> '{c2_ch.upper()}'({c2}):\n"
                            f"  Hệ đồng dư: {p1}*k1 + k2 ≡ {c1} (mod 26) và {p2}*k1 + k2 ≡ {c2} (mod 26)\n"
                            f"  Trừ vế theo vế: ({p1} - {p2})*k1 ≡ ({c1} - {c2}) (mod 26) "
                            f"<=> {a_coeff}*k1 ≡ {b_rhs} (mod 26)\n"
                            f"  Nghiệm hợp lệ trong Z_26*: k1 = {k1}, thay vào suy ra k2 = ({c1} - {k1}*{p1}) mod 26 = {k2}."
                        )
                        seen_keys[(k1, k2)] = {
                            "key": (k1, k2),
                            "score": round(score, 2),
                            "plaintext": plain,
                            "equation_trace": trace,
                        }

    if not seen_keys:
        # Dự phòng nếu bản mã quá lệch phân phối chuẩn
        bf = brute_force_affine(ciphertext)
        top_bf = bf["top_candidates"][0]  # type: ignore[index]
        return {
            "best_key": top_bf["key"],
            "best_plaintext": top_bf["plaintext"],
            "observed_top_frequencies": obs[:8],
            "equation_trace": "Không tìm thấy cặp tần suất khớp trực tiếp; fallback vét cạn.",
            "candidates": bf["top_candidates"][:top_k],  # type: ignore[index]
        }

    ranked = sorted(seen_keys.values(), key=lambda item: float(item["score"]))  # type: ignore[arg-type]
    best = ranked[0]
    return {
        "best_key": best["key"],
        "best_plaintext": best["plaintext"],
        "observed_top_frequencies": obs[:8],
        "equation_trace": best["equation_trace"],
        "candidates": ranked[:top_k],
    }


def brute_force_shift(ciphertext: str, top_k: int = 5) -> dict[str, object]:
    """Tấn công vét cạn thử toàn bộ 25 khóa không tầm thường (K = 1..25) của mật mã Cộng."""
    start = time.perf_counter()
    all_results: list[dict[str, object]] = []
    for k in range(1, 26):
        plain = ShiftCipher(k, ALPHABET_Z26).decrypt(ciphertext)
        all_results.append(
            {
                "key": k,
                "score": round(english_fitness_score(plain), 2),
                "plaintext": plain,
            }
        )
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    ranked = sorted(all_results, key=lambda item: float(item["score"]))  # type: ignore[arg-type]
    return {
        "total_keys": len(all_results),
        "elapsed_ms": round(elapsed_ms, 3),
        "best_key": ranked[0]["key"],
        "best_plaintext": ranked[0]["plaintext"],
        "top_candidates": ranked[:top_k],
        "all_candidates": all_results,
    }


def brute_force_affine(ciphertext: str, top_k: int = 5) -> dict[str, object]:
    """Tấn công vét cạn toàn bộ 312 cặp khóa (12 giá trị K1 ∈ Z_26* × 26 giá trị K2)."""
    start = time.perf_counter()
    zn_star = MultiplicativeGroupZnStar(26)
    all_results: list[dict[str, object]] = []

    for k1 in zn_star.elements:
        for k2 in range(26):
            plain = AffineCipher(k1, k2, ALPHABET_Z26).decrypt(ciphertext)
            all_results.append(
                {
                    "key": (k1, k2),
                    "score": round(english_fitness_score(plain), 2),
                    "plaintext": plain,
                }
            )

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    ranked = sorted(all_results, key=lambda item: float(item["score"]))  # type: ignore[arg-type]
    return {
        "total_keys": len(all_results),
        "elapsed_ms": round(elapsed_ms, 3),
        "best_key": ranked[0]["key"],
        "best_plaintext": ranked[0]["plaintext"],
        "top_candidates": ranked[:top_k],
    }


def count_invertible_hill_matrices(m: int) -> int:
    """Tính chính xác số lượng ma trận khóa Hill m×m khả nghịch trên Z_26: |GL_m(Z_26)|.

    Theo Định lý Thặng dư Trung Hoa: Z_26 ≅ F_2 × F_13, nên:
        |GL_m(Z_26)| = |GL_m(F_2)| * |GL_m(F_13)|
                     = Π_{i=0}^{m-1}(2^m - 2^i) * Π_{i=0}^{m-1}(13^m - 13^i)
    """
    if m < 1:
        raise ValueError("Kích thước ma trận m phải >= 1.")
    gl_2 = 1
    gl_13 = 1
    for i in range(m):
        gl_2 *= (2**m) - (2**i)
        gl_13 *= (13**m) - (13**i)
    return gl_2 * gl_13


def known_plaintext_attack_hill(plaintext_sample: str, ciphertext_sample: str, m: int) -> ModularMatrix:
    """Minh họa tấn công biết trước bản rõ (KPA) phá mật mã Hill bậc m trong O(m^3).

    Từ m khối bản rõ liên tiếp xếp thành ma trận P (m×m) và ma trận bản mã C (m×m):
        C ≡ P * K (mod 26) => K ≡ P^(-1) * C (mod 26).
    """
    p_clean = ALPHABET_Z26.clean(plaintext_sample)
    c_clean = ALPHABET_Z26.clean(ciphertext_sample)
    needed = m * m
    if len(p_clean) < needed or len(c_clean) < needed:
        raise InvalidKeyFormatError(f"Cần ít nhất m² = {needed} ký tự để phá Hill bậc {m} bằng KPA.")

    for start in range(0, len(p_clean) - needed + 1, m):
        p_rows = [
            [ALPHABET_Z26.char_to_val(ch) for ch in p_clean[start + r * m : start + (r + 1) * m]]
            for r in range(m)
        ]
        c_rows = [
            [ALPHABET_Z26.char_to_val(ch) for ch in c_clean[start + r * m : start + (r + 1) * m]]
            for r in range(m)
        ]
        p_mat = ModularMatrix(p_rows, 26)
        if p_mat.is_invertible():
            c_mat = ModularMatrix(c_rows, 26)
            return p_mat.inverse().matmul(c_mat)

    raise InvalidKeyFormatError("Không tìm được khối m×m bản rõ khả nghịch trên Z_26.")


def analyze_hill_bruteforce(max_m: int = 5, sample_trials: int = 20000) -> dict[str, object]:
    """Đo tốc độ thử khóa Hill 2×2 thực tế và phân tích độ phức tạp vét cạn cho m = 2..max_m."""
    # Đo throughput thực tế khi kiểm tra ứng viên ma trận Hill 2×2 trên Python
    test_p = [7, 4]  # "he"
    test_c = [7, 8]  # giả lập đối chiếu nhanh
    start = time.perf_counter()
    checked = 0
    for a in range(26):
        for b in range(26):
            for c in range(26):
                for d in range(26):
                    det = (a * d - b * c) % 26
                    if det % 2 != 0 and det % 13 != 0:
                        _ = ((test_p[0] * a + test_p[1] * c) % 26) == test_c[0]
                    checked += 1
                    if checked >= sample_trials:
                        break
                if checked >= sample_trials:
                    break
            if checked >= sample_trials:
                break
        if checked >= sample_trials:
            break
    elapsed = max(time.perf_counter() - start, 1e-6)
    py_rate = checked / elapsed
    hw_rate = 1e9  # 1 tỷ khóa/giây trên cụm GPU/CPU hiện đại

    rows: list[dict[str, object]] = []
    for m in range(2, max_m + 1):
        total_matrices = 26 ** (m * m)
        invertible_keys = count_invertible_hill_matrices(m)
        sec_py = invertible_keys / py_rate
        sec_hw = invertible_keys / hw_rate
        rows.append(
            {
                "m": m,
                "total_matrices": total_matrices,
                "invertible_keys": invertible_keys,
                "density_pct": round((invertible_keys / total_matrices) * 100.0, 2),
                "est_python_sec": sec_py,
                "est_1e9_keys_sec": sec_hw,
            }
        )

    return {
        "measured_python_rate": round(py_rate, 1),
        "rows": rows,
        "conclusion": (
            "Không gian khóa Hill tăng siêu cấp số nhân theo m² (m=2: 157.248 khóa có thể vét cạn nhanh; "
            "m>=3: > 1.63×10^12 khóa, vét cạn gần như bất khả thi). Tuy nhiên Hill vẫn KHÔNG an toàn "
            "trước tấn công biết trước bản rõ (Known-Plaintext Attack) vì chỉ cần m² ký tự để giải K = P^(-1)C trong O(m³)."
        ),
    }


def _coset_average_ic(clean_text: str, key_len: int) -> float:
    """Tính chỉ số trùng hợp trung bình (IC) trên các nhóm coset cách nhau key_len."""
    if key_len <= 0 or len(clean_text) <= key_len:
        return 0.0
    ics: list[float] = []
    for offset in range(key_len):
        sub = clean_text[offset::key_len]
        n = len(sub)
        if n < 2:
            continue
        counts = Counter(sub)
        ic = sum(c * (c - 1) for c in counts.values()) / (n * (n - 1))
        ics.append(ic)
    return sum(ics) / len(ics) if ics else 0.0


def kasiski_test(
    ciphertext: str,
    min_seq_len: int = 3,
    max_seq_len: int = 5,
    max_key_len: int = 20,
) -> dict[str, object]:
    """Phép thử Kasiski: nhận diện chuỗi bản mã lặp để dự đoán độ dài khóa m của Vigenère."""
    cleaned = ALPHABET_Z26.clean(ciphertext)
    if len(cleaned) < min_seq_len * 2:
        raise InvalidKeyFormatError("Bản mã quá ngắn để thực hiện phép thử Kasiski.")

    repeated_sequences: list[dict[str, object]] = []
    all_distances: list[int] = []
    seen_seqs: set[str] = set()

    for length in range(max_seq_len, min_seq_len - 1, -1):
        positions: dict[str, list[int]] = {}
        for idx in range(len(cleaned) - length + 1):
            sub = cleaned[idx : idx + length]
            positions.setdefault(sub, []).append(idx)

        for seq, pos_list in positions.items():
            if len(pos_list) < 2:
                continue
            # Tránh đếm trùng chuỗi con nằm trọn trong chuỗi dài hơn đã ghi nhận
            if any(seq in longer for longer in seen_seqs):
                continue
            seen_seqs.add(seq)
            dists = [pos_list[i + 1] - pos_list[i] for i in range(len(pos_list) - 1)]
            all_distances.extend(dists)
            repeated_sequences.append(
                {
                    "sequence": seq,
                    "length": length,
                    "positions": pos_list,
                    "distances": dists,
                }
            )

    factor_counts: dict[int, int] = {m: 0 for m in range(2, max_key_len + 1)}
    for dist in all_distances:
        for m in range(2, max_key_len + 1):
            if dist % m == 0:
                factor_counts[m] += 1

    ic_by_length = {
        m: round(_coset_average_ic(cleaned, m), 4)
        for m in range(2, max_key_len + 1)
    }

    # Xếp hạng độ dài khóa m: ưu tiên ước chung xuất hiện nhiều nhất + IC gần chuẩn tiếng Anh (~0.0667)
    max_hits = max(factor_counts.values()) if factor_counts else 1
    ranked_predictions: list[dict[str, object]] = []
    for m in range(2, max_key_len + 1):
        hits = factor_counts[m]
        ic_val = ic_by_length[m]
        norm_hits = (hits / max_hits) if max_hits > 0 else 0.0
        ic_bonus = max(0.0, 1.0 - abs(ic_val - 0.0667) / 0.025)
        combined = round(0.45 * norm_hits + 0.55 * ic_bonus, 4)
        ranked_predictions.append(
            {
                "m": m,
                "factor_hits": hits,
                "avg_ic": ic_val,
                "confidence_score": combined,
            }
        )

    ranked_predictions.sort(
        key=lambda item: (float(item["confidence_score"]), int(item["factor_hits"])),  # type: ignore[arg-type]
        reverse=True,
    )

    repeated_sequences.sort(
        key=lambda item: (len(item["positions"]), int(item["length"])),  # type: ignore[arg-type]
        reverse=True,
    )

    return {
        "ciphertext_length": len(cleaned),
        "repeated_sequences": repeated_sequences[:12],
        "all_distances": all_distances,
        "factor_counts": factor_counts,
        "ic_by_length": ic_by_length,
        "predicted_lengths": ranked_predictions[:5],
        "best_predicted_m": ranked_predictions[0]["m"] if ranked_predictions else None,
    }
