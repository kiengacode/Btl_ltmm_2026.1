"""Quản lý không gian ký tự Z_26 và Alphanumeric Z_36."""

from __future__ import annotations

from typing import Callable

from src.exceptions import InvalidAlphabetError


class Alphabet:
    """Ánh xạ hai chiều giữa ký tự và chỉ số nguyên trong Z_n."""

    def __init__(self, chars: str, name: str) -> None:
        if not chars or len(set(chars)) != len(chars):
            raise ValueError("Bảng chữ cái không được rỗng hoặc chứa ký tự trùng lặp.")
        self.chars: str = chars
        self.name: str = name
        self.modulus: int = len(chars)
        self._char_to_idx: dict[str, int] = {ch: i for i, ch in enumerate(chars)}
        self._idx_to_char: dict[int, str] = {i: ch for i, ch in enumerate(chars)}

    def contains(self, ch: str) -> bool:
        """Kiểm tra ký tự (sau khi hạ chữ thường ASCII) có thuộc bảng không."""
        return ch.lower() in self._char_to_idx

    def char_to_val(self, ch: str) -> int:
        """Chuyển 1 ký tự sang giá trị số dư trong {0, ..., modulus - 1}."""
        low = ch.lower()
        if low not in self._char_to_idx:
            raise InvalidAlphabetError(
                f"Ký tự {ch!r} không thuộc không gian {self.name} (mod {self.modulus})."
            )
        return self._char_to_idx[low]

    def val_to_char(self, val: int) -> str:
        """Chuyển giá trị số dư về ký tự tương ứng."""
        if val not in self._idx_to_char:
            raise InvalidAlphabetError(
                f"Giá trị {val} nằm ngoài miền [0, {self.modulus - 1}] của {self.name}."
            )
        return self._idx_to_char[val]

    def clean(self, text: str) -> str:
        """Lọc và chuẩn hóa chuỗi chỉ giữ lại các ký tự hợp lệ (chữ thường)."""
        return "".join(ch.lower() for ch in text if ch.lower() in self._char_to_idx)

    def encode_text(self, text: str) -> list[int]:
        """Chuyển toàn bộ chuỗi hợp lệ thành mảng số nguyên."""
        return [self.char_to_val(ch) for ch in text]

    def decode_values(self, values: list[int]) -> str:
        """Chuyển mảng số nguyên thành chuỗi ký tự."""
        return "".join(self.val_to_char(v) for v in values)

    def transform_text(
        self,
        text: str,
        fn: Callable[[int], int],
        preserve_non_alpha: bool = True,
        strict: bool = False,
    ) -> str:
        """Áp dụng phép biến đổi số học lên từng ký tự trong chuỗi."""
        out: list[str] = []
        for ch in text:
            if self.contains(ch):
                val = self.char_to_val(ch)
                out.append(self.val_to_char(fn(val)))
            elif strict:
                raise InvalidAlphabetError(
                    f"Ký tự {ch!r} không hợp lệ trong chế độ strict của {self.name}."
                )
            elif preserve_non_alpha:
                out.append(ch)
        return "".join(out)


# Z_26: a..z -> 0..25
ALPHABET_Z26 = Alphabet("abcdefghijklmnopqrstuvwxyz", name="Z_26")

# Z_36 (Alphanumeric): a..z -> 0..25, 0..9 -> 26..35 (đúng theo bảng ánh xạ Bài 2)
ALPHABET_Z36 = Alphabet("abcdefghijklmnopqrstuvwxyz0123456789", name="Z_36")
