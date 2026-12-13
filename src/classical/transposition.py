"""Bài 3: Mô phỏng Hệ mật mã Chuyển vị (Rail Fence, Chuyển vị Cột có khóa, Chuyển vị Kép)."""

from __future__ import annotations

from src.core_math.modular import gcd
from src.exceptions import InvalidBlockSizeError, InvalidKeyFormatError


class RailFenceCipher:
    """Mật mã Chuyển vị hàng rào (Rail Fence): viết theo đường zigzag, đọc theo hàng ngang."""

    def __init__(self, rails: int = 2) -> None:
        if not isinstance(rails, int) or isinstance(rails, bool) or rails < 2:
            raise InvalidKeyFormatError(
                f"Số hàng (rails) của Rail Fence phải là số nguyên >= 2, nhận được: {rails}"
            )
        self.rails = rails

    def _zigzag_row_indices(self, length: int) -> list[int]:
        """Sinh dãy chỉ số hàng (0 .. rails-1) theo quỹ đạo zigzag cho chuỗi độ dài length."""
        rows: list[int] = []
        r = 0
        direction = 1
        for _ in range(length):
            rows.append(r)
            if r == 0:
                direction = 1
            elif r == self.rails - 1:
                direction = -1
            r += direction
        return rows

    def encrypt(self, plaintext: str, remove_spaces: bool = False) -> str:
        """Mã hóa bằng cách rải ký tự theo đường zigzag và đọc từng hàng từ trên xuống."""
        text = plaintext.replace(" ", "") if remove_spaces else plaintext
        if not text:
            return ""
        buckets: list[list[str]] = [[] for _ in range(self.rails)]
        for ch, row_idx in zip(text, self._zigzag_row_indices(len(text))):
            buckets[row_idx].append(ch)
        return "".join("".join(bucket) for bucket in buckets)

    def decrypt(self, ciphertext: str) -> str:
        """Giải mã bằng cách xác định số ký tự mỗi hàng rồi đọc lại theo đường zigzag."""
        n = len(ciphertext)
        if n == 0:
            return ""
        indices = self._zigzag_row_indices(n)
        counts = [0] * self.rails
        for row_idx in indices:
            counts[row_idx] += 1

        # Chia bản mã vào từng hàng tương ứng
        rows: list[list[str]] = []
        pos = 0
        for cnt in counts:
            rows.append(list(ciphertext[pos : pos + cnt]))
            pos += cnt

        row_cursors = [0] * self.rails
        out: list[str] = []
        for row_idx in indices:
            out.append(rows[row_idx][row_cursors[row_idx]])
            row_cursors[row_idx] += 1
        return "".join(out)

    def render_zigzag(self, plaintext: str, remove_spaces: bool = False) -> str:
        """Vẽ sơ đồ đường zigzag dạng ASCII để minh họa trực quan trên Terminal."""
        text = plaintext.replace(" ", "") if remove_spaces else plaintext
        if not text:
            return "(chuỗi rỗng)"
        grid = [["."] * len(text) for _ in range(self.rails)]
        for col, (ch, row_idx) in enumerate(zip(text, self._zigzag_row_indices(len(text)))):
            grid[row_idx][col] = ch
        return "\n".join(f"Hàng {r + 1}: " + " ".join(grid[r]) for r in range(self.rails))


def compute_inverse_permutation(key: tuple[int, ...] | list[int]) -> tuple[int, ...]:
    """Tự động tính khóa hoán vị nghịch đảo K^(-1) từ khóa K (1-indexed).

    Quy ước hoán vị cột: cột mới thứ j lấy từ cột cũ thứ K[j].
    Khi đó K^(-1)[K[j] - 1] = j + 1.
    Ví dụ: K = (3, 2, 6, 1, 5, 4) -> K^(-1) = (4, 2, 1, 6, 5, 3).
    """
    if not isinstance(key, (tuple, list)) or len(key) < 2:
        raise InvalidKeyFormatError("Khóa hoán vị phải là dãy có ít nhất 2 phần tử.")
    if any(not isinstance(x, int) or isinstance(x, bool) for x in key):
        raise InvalidKeyFormatError("Mọi phần tử trong khóa hoán vị phải là số nguyên.")
    m = len(key)
    if sorted(key) != list(range(1, m + 1)):
        raise InvalidKeyFormatError(
            f"Khóa hoán vị không hợp lệ: {tuple(key)} phải là một hoán vị của (1..{m})."
        )

    inv = [0] * m
    for j, col_num in enumerate(key):
        inv[col_num - 1] = j + 1
    return tuple(inv)


class KeyedColumnarCipher:
    """Mật mã Chuyển vị Cột có khóa (chuẩn Forouzan, mặc định K = (3, 2, 6, 1, 5, 4))."""

    def __init__(
        self,
        key: tuple[int, ...] | list[int] = (3, 2, 6, 1, 5, 4),
        pad_char: str = "z",
    ) -> None:
        if len(pad_char) != 1:
            raise InvalidKeyFormatError("Ký tự đệm phải có độ dài đúng 1 ký tự.")
        self.key: tuple[int, ...] = tuple(key)
        self.inverse_key: tuple[int, ...] = compute_inverse_permutation(self.key)
        self.width: int = len(self.key)
        self.pad_char: str = pad_char

    @staticmethod
    def _permute_columns(grid: list[list[str]], perm_key: tuple[int, ...]) -> list[list[str]]:
        """Hoán vị các cột của ma trận theo khóa perm_key (1-indexed)."""
        return [[row[col_num - 1] for col_num in perm_key] for row in grid]

    def encrypt_with_trace(
        self, plaintext: str, remove_spaces: bool = True
    ) -> dict[str, object]:
        """Mã hóa và trả về vết đầy đủ gồm bảng gốc, bảng sau hoán vị, khóa K, K^(-1)."""
        text = plaintext.replace(" ", "") if remove_spaces else plaintext
        if not text:
            raise InvalidBlockSizeError("Bản rõ chuyển vị cột không được rỗng.")

        rem = len(text) % self.width
        padded = text + (self.pad_char * (self.width - rem) if rem != 0 else "")
        num_rows = len(padded) // self.width

        # Bước 1: Ghi theo hàng ngang
        grid = [
            list(padded[r * self.width : (r + 1) * self.width])
            for r in range(num_rows)
        ]
        # Bước 2: Hoán vị cột theo khóa K
        permuted_grid = self._permute_columns(grid, self.key)
        # Bước 3: Đọc theo cột dọc từ trái sang phải
        ciphertext = "".join(
            permuted_grid[r][c] for c in range(self.width) for r in range(num_rows)
        )
        return {
            "padded_plaintext": padded,
            "key": self.key,
            "inverse_key": self.inverse_key,
            "input_grid": grid,
            "permuted_grid": permuted_grid,
            "ciphertext": ciphertext,
        }

    def encrypt(self, plaintext: str, remove_spaces: bool = True) -> str:
        return str(self.encrypt_with_trace(plaintext, remove_spaces=remove_spaces)["ciphertext"])

    def decrypt(self, ciphertext: str) -> str:
        """Giải mã bằng cách ghi theo cột, hoán vị lại bằng khóa nghịch đảo K^(-1) và đọc theo hàng."""
        n = len(ciphertext)
        if n == 0 or n % self.width != 0:
            raise InvalidBlockSizeError(
                f"Độ dài bản mã ({n}) phải là bội số dương của độ rộng khóa m = {self.width}."
            )
        num_rows = n // self.width

        # Bước 1: Ghi bản mã theo từng cột từ trên xuống dưới
        cipher_grid = [[""] * self.width for _ in range(num_rows)]
        idx = 0
        for c in range(self.width):
            for r in range(num_rows):
                cipher_grid[r][c] = ciphertext[idx]
                idx += 1

        # Bước 2: Áp dụng đúng phép hoán vị cột với khóa nghịch đảo K^(-1)
        restored_grid = self._permute_columns(cipher_grid, self.inverse_key)

        # Bước 3: Đọc theo hàng ngang từ trên xuống dưới
        return "".join("".join(row) for row in restored_grid)


class DoubleTranspositionCipher:
    """Mật mã Chuyển vị Kép: áp dụng hai lần chuyển vị cột có khóa liên tiếp."""

    def __init__(
        self,
        key1: tuple[int, ...] | list[int] = (3, 2, 6, 1, 5, 4),
        key2: tuple[int, ...] | list[int] = (3, 2, 6, 1, 5, 4),
        pad_char: str = "z",
    ) -> None:
        self.stage1 = KeyedColumnarCipher(key1, pad_char=pad_char)
        self.stage2 = KeyedColumnarCipher(key2, pad_char=pad_char)

    def encrypt(self, plaintext: str, remove_spaces: bool = True) -> str:
        """C = E_{K2}(E_{K1}(P)). Đệm tới bội chung nhỏ nhất của hai độ rộng khóa."""
        text = plaintext.replace(" ", "") if remove_spaces else plaintext
        if not text:
            raise InvalidBlockSizeError("Bản rõ chuyển vị kép không được rỗng.")
        w1, w2 = self.stage1.width, self.stage2.width
        block_lcm = (w1 * w2) // gcd(w1, w2)
        rem = len(text) % block_lcm
        if rem != 0:
            text += self.stage1.pad_char * (block_lcm - rem)
        first_pass = self.stage1.encrypt(text, remove_spaces=False)
        return self.stage2.encrypt(first_pass, remove_spaces=False)

    def decrypt(self, ciphertext: str) -> str:
        """P = D_{K1}(D_{K2}(C))."""
        after_stage2 = self.stage2.decrypt(ciphertext)
        return self.stage1.decrypt(after_stage2)
