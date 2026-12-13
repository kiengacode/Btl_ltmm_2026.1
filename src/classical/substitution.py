"""Bài 2: Mô phỏng Hệ mật mã Thay thế (Monoalphabetic & Polyalphabetic)."""

from __future__ import annotations

from collections import Counter

from src.classical.alphabet import ALPHABET_Z26, ALPHABET_Z36, Alphabet
from src.core_math.matrix_mod import ModularMatrix
from src.core_math.modular import MultiplicativeGroupZnStar, ResidueSetZn, mod
from src.exceptions import InvalidKeyFormatError


class ShiftCipher:
    """Mật mã Cộng (Shift / Caesar) trên không gian Z_n (mặc định Z_36)."""

    def __init__(self, key: int = 9, alphabet: Alphabet = ALPHABET_Z36) -> None:
        if not isinstance(key, int) or isinstance(key, bool):
            raise InvalidKeyFormatError("Khóa mật mã Cộng phải là số nguyên.")
        self.alphabet = alphabet
        self.zn = ResidueSetZn(alphabet.modulus)
        self.key = self.zn.normalize(key)

    def encrypt(
        self, plaintext: str, preserve_non_alpha: bool = True, strict: bool = False
    ) -> str:
        """C = (P + K) mod n."""
        return self.alphabet.transform_text(
            plaintext,
            lambda p: self.zn.add(p, self.key),
            preserve_non_alpha=preserve_non_alpha,
            strict=strict,
        )

    def decrypt(
        self, ciphertext: str, preserve_non_alpha: bool = True, strict: bool = False
    ) -> str:
        """P = (C - K) mod n."""
        return self.alphabet.transform_text(
            ciphertext,
            lambda c: self.zn.sub(c, self.key),
            preserve_non_alpha=preserve_non_alpha,
            strict=strict,
        )


class MultiplicativeCipher:
    """Mật mã Nhân trên không gian Z_n (yêu cầu khóa K ∈ Z_n*)."""

    def __init__(self, key: int = 9, alphabet: Alphabet = ALPHABET_Z36) -> None:
        if not isinstance(key, int) or isinstance(key, bool):
            raise InvalidKeyFormatError("Khóa mật mã Nhân phải là số nguyên.")
        self.alphabet = alphabet
        self.zn_star = MultiplicativeGroupZnStar(alphabet.modulus)
        # Kiểm tra K ∈ Z_n* ngay khi khởi tạo; tự động ném NonInvertibleKeyError nếu gcd(K, n) != 1
        self.key_inv = self.zn_star.inverse(key)
        self.key = mod(key, alphabet.modulus)

    def encrypt(
        self, plaintext: str, preserve_non_alpha: bool = True, strict: bool = False
    ) -> str:
        """C = (P * K) mod n."""
        n = self.alphabet.modulus
        return self.alphabet.transform_text(
            plaintext,
            lambda p: mod(p * self.key, n),
            preserve_non_alpha=preserve_non_alpha,
            strict=strict,
        )

    def decrypt(
        self, ciphertext: str, preserve_non_alpha: bool = True, strict: bool = False
    ) -> str:
        """P = (C * K^(-1)) mod n."""
        n = self.alphabet.modulus
        return self.alphabet.transform_text(
            ciphertext,
            lambda c: mod(c * self.key_inv, n),
            preserve_non_alpha=preserve_non_alpha,
            strict=strict,
        )


class AffineCipher:
    """Mật mã Affine C = (K1 * P + K2) mod n với K1 ∈ Z_n* và K2 ∈ Z_n."""

    def __init__(
        self, k1: int = 7, k2: int = 8, alphabet: Alphabet = ALPHABET_Z36
    ) -> None:
        if (
            not isinstance(k1, int)
            or isinstance(k1, bool)
            or not isinstance(k2, int)
            or isinstance(k2, bool)
        ):
            raise InvalidKeyFormatError("Cặp khóa (K1, K2) của Affine phải là số nguyên.")
        self.alphabet = alphabet
        self.zn = ResidueSetZn(alphabet.modulus)
        self.zn_star = MultiplicativeGroupZnStar(alphabet.modulus)
        # Kiểm tra K1 khả nghịch trong Z_n* và tìm K1^(-1)
        self.k1_inv = self.zn_star.inverse(k1)
        self.k1 = self.zn.normalize(k1)
        self.k2 = self.zn.normalize(k2)

    def encrypt(
        self, plaintext: str, preserve_non_alpha: bool = True, strict: bool = False
    ) -> str:
        """C = (K1 * P + K2) mod n."""
        n = self.alphabet.modulus
        return self.alphabet.transform_text(
            plaintext,
            lambda p: mod(self.k1 * p + self.k2, n),
            preserve_non_alpha=preserve_non_alpha,
            strict=strict,
        )

    def decrypt(
        self, ciphertext: str, preserve_non_alpha: bool = True, strict: bool = False
    ) -> str:
        """P = ((C - K2) * K1^(-1)) mod n."""
        n = self.alphabet.modulus
        return self.alphabet.transform_text(
            ciphertext,
            lambda c: mod((c - self.k2) * self.k1_inv, n),
            preserve_non_alpha=preserve_non_alpha,
            strict=strict,
        )


class VigenereCipher:
    """Mật mã Đa bảng Vigenère sử dụng dòng khóa lặp tuần hoàn."""

    def __init__(self, key: str | list[int], alphabet: Alphabet = ALPHABET_Z26) -> None:
        self.alphabet = alphabet
        self.zn = ResidueSetZn(alphabet.modulus)
        self.key_values = self._parse_key(key, alphabet)

    @staticmethod
    def _parse_key(key: str | list[int], alphabet: Alphabet) -> list[int]:
        if isinstance(key, str):
            cleaned = alphabet.clean(key)
            if not cleaned:
                raise InvalidKeyFormatError("Từ khóa Vigenère không chứa ký tự hợp lệ nào.")
            return [alphabet.char_to_val(ch) for ch in cleaned]
        if isinstance(key, (list, tuple)) and len(key) > 0:
            return [mod(int(v), alphabet.modulus) for v in key]
        raise InvalidKeyFormatError("Khóa Vigenère phải là chuỗi ký tự hoặc danh sách số khác rỗng.")

    def encrypt_with_keystream(
        self, plaintext: str, preserve_non_alpha: bool = True
    ) -> tuple[str, str]:
        """Mã hóa và trả về đồng thời (bản_mã, dòng_khóa_đã_dùng)."""
        out: list[str] = []
        stream: list[str] = []
        m = len(self.key_values)
        key_idx = 0

        for ch in plaintext:
            if self.alphabet.contains(ch):
                p = self.alphabet.char_to_val(ch)
                k = self.key_values[key_idx % m]
                c = self.zn.add(p, k)
                out.append(self.alphabet.val_to_char(c))
                stream.append(self.alphabet.val_to_char(k))
                key_idx += 1
            elif preserve_non_alpha:
                out.append(ch)
        return "".join(out), "".join(stream)

    def encrypt(self, plaintext: str, preserve_non_alpha: bool = True) -> str:
        ciphertext, _ = self.encrypt_with_keystream(plaintext, preserve_non_alpha)
        return ciphertext

    def decrypt(self, ciphertext: str, preserve_non_alpha: bool = True) -> str:
        out: list[str] = []
        m = len(self.key_values)
        key_idx = 0

        for ch in ciphertext:
            if self.alphabet.contains(ch):
                c = self.alphabet.char_to_val(ch)
                k = self.key_values[key_idx % m]
                p = self.zn.sub(c, k)
                out.append(self.alphabet.val_to_char(p))
                key_idx += 1
            elif preserve_non_alpha:
                out.append(ch)
        return "".join(out)


class AutokeyCipher:
    """Mật mã Đa bảng Autokey: tự tạo dòng khóa nối tiếp từ chính bản rõ."""

    def __init__(
        self, key: str | int | list[int], alphabet: Alphabet = ALPHABET_Z26
    ) -> None:
        self.alphabet = alphabet
        self.zn = ResidueSetZn(alphabet.modulus)
        self.primer = self._parse_primer(key, alphabet)

    @staticmethod
    def _parse_primer(key: str | int | list[int], alphabet: Alphabet) -> list[int]:
        if isinstance(key, int) and not isinstance(key, bool):
            return [mod(key, alphabet.modulus)]
        if isinstance(key, str):
            cleaned = alphabet.clean(key)
            if not cleaned:
                raise InvalidKeyFormatError("Khóa mồi Autokey không chứa ký tự hợp lệ.")
            return [alphabet.char_to_val(ch) for ch in cleaned]
        if isinstance(key, (list, tuple)) and len(key) > 0:
            return [mod(int(v), alphabet.modulus) for v in key]
        raise InvalidKeyFormatError("Khóa mồi Autokey không hợp lệ.")

    def encrypt_with_keystream(
        self, plaintext: str, preserve_non_alpha: bool = True
    ) -> tuple[str, str]:
        """Mã hóa với dòng khóa k = primer || P_0 P_1 ...; trả về (bản_mã, dòng_khóa)."""
        out: list[str] = []
        stream_chars: list[str] = []
        dynamic_stream = list(self.primer)
        idx = 0

        for ch in plaintext:
            if self.alphabet.contains(ch):
                p = self.alphabet.char_to_val(ch)
                k = dynamic_stream[idx]
                c = self.zn.add(p, k)
                out.append(self.alphabet.val_to_char(c))
                stream_chars.append(self.alphabet.val_to_char(k))
                # Bổ sung chính ký tự bản rõ P vừa xử lý vào đuôi dòng khóa
                dynamic_stream.append(p)
                idx += 1
            elif preserve_non_alpha:
                out.append(ch)
        return "".join(out), "".join(stream_chars)

    def encrypt(self, plaintext: str, preserve_non_alpha: bool = True) -> str:
        ciphertext, _ = self.encrypt_with_keystream(plaintext, preserve_non_alpha)
        return ciphertext

    def decrypt(self, ciphertext: str, preserve_non_alpha: bool = True) -> str:
        """Giải mã cuốn chiếu: khôi phục P_i rồi đưa ngay vào dòng khóa để giải mã tiếp."""
        out: list[str] = []
        dynamic_stream = list(self.primer)
        idx = 0

        for ch in ciphertext:
            if self.alphabet.contains(ch):
                c = self.alphabet.char_to_val(ch)
                k = dynamic_stream[idx]
                p = self.zn.sub(c, k)
                out.append(self.alphabet.val_to_char(p))
                dynamic_stream.append(p)
                idx += 1
            elif preserve_non_alpha:
                out.append(ch)
        return "".join(out)


def _index_of_coincidence(clean_text: str) -> float:
    """Tính chỉ số trùng hợp IC = sum(f_i * (f_i - 1)) / (N * (N - 1))."""
    n = len(clean_text)
    if n < 2:
        return 0.0
    counts = Counter(clean_text)
    numerator = sum(c * (c - 1) for c in counts.values())
    return numerator / (n * (n - 1))


def _count_repeated_trigrams(clean_text: str) -> int:
    """Đếm số lần xuất hiện lặp lại của các trigram độ dài 3 trong bản mã."""
    if len(clean_text) < 3:
        return 0
    trigrams = [clean_text[i : i + 3] for i in range(len(clean_text) - 2)]
    counts = Counter(trigrams)
    return sum(cnt - 1 for cnt in counts.values() if cnt > 1)


def evaluate_autokey_vs_vigenere(
    plaintext: str, key: str, alphabet: Alphabet = ALPHABET_Z26
) -> dict[str, object]:
    """So sánh trực tiếp tính ngẫu nhiên giữa Vigenère (khóa lặp) và Autokey."""
    vig = VigenereCipher(key, alphabet=alphabet)
    auto = AutokeyCipher(key, alphabet=alphabet)

    vig_cipher, vig_stream = vig.encrypt_with_keystream(plaintext, preserve_non_alpha=False)
    auto_cipher, auto_stream = auto.encrypt_with_keystream(plaintext, preserve_non_alpha=False)

    return {
        "plaintext_clean": alphabet.clean(plaintext),
        "key": key,
        "vigenere_cipher": vig_cipher,
        "vigenere_keystream": vig_stream,
        "vigenere_ic": round(_index_of_coincidence(vig_cipher), 4),
        "vigenere_repeated_trigrams": _count_repeated_trigrams(vig_cipher),
        "autokey_cipher": auto_cipher,
        "autokey_keystream": auto_stream,
        "autokey_ic": round(_index_of_coincidence(auto_cipher), 4),
        "autokey_repeated_trigrams": _count_repeated_trigrams(auto_cipher),
    }


class HillCipher:
    """Mật mã Khối Hill trên Z_26 (quy ước vector hàng chuẩn Forouzan: C = P * K mod 26)."""

    def __init__(
        self,
        key_matrix: list[list[int]] | tuple[tuple[int, ...], ...],
        pad_char: str = "x",
    ) -> None:
        self.alphabet = ALPHABET_Z26
        if len(pad_char) != 1 or not self.alphabet.contains(pad_char):
            raise InvalidKeyFormatError("Ký tự đệm Hill phải là một chữ cái a..z.")
        self.pad_char = pad_char.lower()

        self.matrix = ModularMatrix(key_matrix, modulus=26)
        if not self.matrix.is_square or self.matrix.num_rows < 2:
            raise InvalidKeyFormatError("Ma trận khóa Hill phải là ma trận vuông kích thước m >= 2.")

        # Bắt buộc kiểm tra và tính K^(-1) ngay; tự động từ chối nếu gcd(det(K), 26) != 1
        self.inv_matrix = self.matrix.inverse()
        self.block_size = self.matrix.num_rows

    def _prepare_plaintext(self, plaintext: str) -> str:
        cleaned = self.alphabet.clean(plaintext)
        if not cleaned:
            raise InvalidKeyFormatError("Bản rõ Hill phải chứa ít nhất một chữ cái a..z.")
        rem = len(cleaned) % self.block_size
        if rem != 0:
            cleaned += self.pad_char * (self.block_size - rem)
        return cleaned

    def encrypt(self, plaintext: str) -> str:
        """Mã hóa từng khối kích thước m: C_block = P_block * K (mod 26)."""
        prepared = self._prepare_plaintext(plaintext)
        out: list[str] = []
        m = self.block_size
        for i in range(0, len(prepared), m):
            block_vals = [self.alphabet.char_to_val(ch) for ch in prepared[i : i + m]]
            enc_vals = self.matrix.mul_row_vector(block_vals)
            out.append(self.alphabet.decode_values(enc_vals))
        return "".join(out)

    def decrypt(self, ciphertext: str) -> str:
        """Giải mã từng khối kích thước m: P_block = C_block * K^(-1) (mod 26)."""
        cleaned = self.alphabet.clean(ciphertext)
        m = self.block_size
        if not cleaned or len(cleaned) % m != 0:
            raise InvalidKeyFormatError(
                f"Độ dài bản mã Hill ({len(cleaned)}) phải là bội số dương của m = {m}."
            )
        out: list[str] = []
        for i in range(0, len(cleaned), m):
            block_vals = [self.alphabet.char_to_val(ch) for ch in cleaned[i : i + m]]
            dec_vals = self.inv_matrix.mul_row_vector(block_vals)
            out.append(self.alphabet.decode_values(dec_vals))
        return "".join(out)
