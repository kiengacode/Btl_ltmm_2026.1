"""Xử lý ma trận trên không gian số dư Z_n (trọng tâm là Z_26 cho mật mã Hill)."""

from __future__ import annotations

from src.core_math.modular import gcd, mod, mod_inverse
from src.exceptions import InvalidKeyFormatError, NonInvertibleKeyError


class ModularMatrix:
    """Biểu diễn ma trận số nguyên trên vành Z_n (mặc định n = 26)."""

    def __init__(self, rows: list[list[int]] | tuple[tuple[int, ...], ...], modulus: int = 26) -> None:
        if not isinstance(modulus, int) or isinstance(modulus, bool) or modulus < 2:
            raise ValueError(f"Modulo phải là số nguyên >= 2, nhận được: {modulus}")
        if not rows or not isinstance(rows, (list, tuple)):
            raise InvalidKeyFormatError("Ma trận không được rỗng.")

        first_len: int | None = None
        normalized: list[list[int]] = []
        for row in rows:
            if not isinstance(row, (list, tuple)) or len(row) == 0:
                raise InvalidKeyFormatError("Mỗi hàng của ma trận phải là danh sách khác rỗng.")
            if first_len is None:
                first_len = len(row)
            elif len(row) != first_len:
                raise InvalidKeyFormatError("Ma trận không đồng nhất số cột giữa các hàng.")
            normalized.append([mod(int(val), modulus) for val in row])

        self.modulus: int = modulus
        self.rows: list[list[int]] = normalized

    @property
    def num_rows(self) -> int:
        return len(self.rows)

    @property
    def num_cols(self) -> int:
        return len(self.rows[0])

    @property
    def is_square(self) -> bool:
        return self.num_rows == self.num_cols

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ModularMatrix):
            return False
        return self.modulus == other.modulus and self.rows == other.rows

    def __repr__(self) -> str:
        return f"ModularMatrix(rows={self.rows}, modulus={self.modulus})"

    def transpose(self) -> ModularMatrix:
        """Trả về ma trận chuyển vị A^T trên Z_n."""
        transposed = [
            [self.rows[r][c] for r in range(self.num_rows)]
            for c in range(self.num_cols)
        ]
        return ModularMatrix(transposed, self.modulus)

    def matmul(self, other: ModularMatrix) -> ModularMatrix:
        """Nhân hai ma trận A * B modulo n."""
        if self.modulus != other.modulus:
            raise InvalidKeyFormatError("Hai ma trận phải có cùng modulo khi nhân.")
        if self.num_cols != other.num_rows:
            raise InvalidKeyFormatError(
                f"Kích thước nhân ma trận không khớp: ({self.num_rows}x{self.num_cols}) "
                f"với ({other.num_rows}x{other.num_cols})."
            )
        result = [
            [
                mod(
                    sum(self.rows[i][k] * other.rows[k][j] for k in range(self.num_cols)),
                    self.modulus,
                )
                for j in range(other.num_cols)
            ]
            for i in range(self.num_rows)
        ]
        return ModularMatrix(result, self.modulus)

    def mul_row_vector(self, vec: list[int]) -> list[int]:
        """Nhân vector hàng (1 x m) với ma trận (m x c) modulo n: v * A (chuẩn Forouzan)."""
        if len(vec) != self.num_rows:
            raise InvalidKeyFormatError(
                f"Độ dài vector ({len(vec)}) không khớp số hàng ma trận ({self.num_rows})."
            )
        return [
            mod(sum(vec[i] * self.rows[i][j] for i in range(self.num_rows)), self.modulus)
            for j in range(self.num_cols)
        ]

    @classmethod
    def identity(cls, size: int, modulus: int = 26) -> ModularMatrix:
        """Tạo ma trận đơn vị kích thước size x size trên Z_n."""
        if size < 1:
            raise ValueError("Kích thước ma trận đơn vị phải >= 1.")
        return cls([[1 if i == j else 0 for j in range(size)] for i in range(size)], modulus)

    @staticmethod
    def _minor_matrix(mat: list[list[int]], row_to_remove: int, col_to_remove: int) -> list[list[int]]:
        """Trích xuất ma trận con bằng cách bỏ hàng row_to_remove và cột col_to_remove."""
        return [
            [mat[r][c] for c in range(len(mat)) if c != col_to_remove]
            for r in range(len(mat))
            if r != row_to_remove
        ]

    @classmethod
    def _bareiss_int_determinant(cls, mat: list[list[int]]) -> int:
        """Thuật toán Bareiss khử nguyên chính xác tuyệt đối (không chia phân số)."""
        n = len(mat)
        work = [row[:] for row in mat]
        sign = 1
        prev_pivot = 1

        for k in range(n - 1):
            if work[k][k] == 0:
                swap_row = -1
                for r in range(k + 1, n):
                    if work[r][k] != 0:
                        swap_row = r
                        break
                if swap_row == -1:
                    return 0
                work[k], work[swap_row] = work[swap_row], work[k]
                sign = -sign

            pivot = work[k][k]
            for i in range(k + 1, n):
                for j in range(k + 1, n):
                    work[i][j] = (work[i][j] * pivot - work[i][k] * work[k][j]) // prev_pivot
                work[i][k] = 0
            prev_pivot = pivot

        return sign * work[n - 1][n - 1]

    @classmethod
    def _exact_int_determinant(cls, mat: list[list[int]]) -> int:
        """Tính định thức số nguyên chính xác (không dùng số thực float)."""
        m = len(mat)
        if m == 1:
            return mat[0][0]
        if m == 2:
            return mat[0][0] * mat[1][1] - mat[0][1] * mat[1][0]
        if m <= 4:
            # Khai triển Laplace theo hàng 0
            total = 0
            for col in range(m):
                if mat[0][col] == 0:
                    continue
                sub = cls._minor_matrix(mat, 0, col)
                cofactor_sign = 1 if col % 2 == 0 else -1
                total += cofactor_sign * mat[0][col] * cls._exact_int_determinant(sub)
            return total
        return cls._bareiss_int_determinant(mat)

    def determinant(self) -> int:
        """Tính định thức det(A) mod n."""
        if not self.is_square:
            raise InvalidKeyFormatError(
                f"Chỉ tính được định thức cho ma trận vuông, nhận được ({self.num_rows}x{self.num_cols})."
            )
        return mod(self._exact_int_determinant(self.rows), self.modulus)

    def adjugate(self) -> ModularMatrix:
        """Tính ma trận phụ hợp adj(A) = C^T mod n."""
        if not self.is_square:
            raise InvalidKeyFormatError("Chỉ tính được ma trận phụ hợp cho ma trận vuông.")
        m = self.num_rows
        if m == 1:
            return ModularMatrix([[1]], self.modulus)

        cofactor_rows: list[list[int]] = [[0] * m for _ in range(m)]
        for i in range(m):
            for j in range(m):
                minor = self._minor_matrix(self.rows, i, j)
                sign = 1 if (i + j) % 2 == 0 else -1
                cofactor_rows[i][j] = mod(sign * self._exact_int_determinant(minor), self.modulus)

        return ModularMatrix(cofactor_rows, self.modulus).transpose()

    def is_invertible(self) -> bool:
        """Kiểm tra điều kiện khả nghịch: gcd(det(A), n) == 1."""
        if not self.is_square:
            return False
        return gcd(self.determinant(), self.modulus) == 1

    def inverse(self) -> ModularMatrix:
        """Tính ma trận nghịch đảo A^(-1) = det(A)^(-1) * adj(A) mod n.

        Bắt buộc kiểm tra gcd(det(A), n) == 1 trước khi nghịch đảo.
        """
        det_val = self.determinant()
        g = gcd(det_val, self.modulus)
        if g != 1:
            raise NonInvertibleKeyError(
                f"Ma trận không khả nghịch trên Z_{self.modulus}: "
                f"det(A) ≡ {det_val} (mod {self.modulus}), "
                f"gcd({det_val}, {self.modulus}) = {g} != 1."
            )

        det_inv = mod_inverse(det_val, self.modulus)
        assert isinstance(det_inv, int)
        adj = self.adjugate()
        inv_rows = [
            [mod(det_inv * adj.rows[i][j], self.modulus) for j in range(self.num_cols)]
            for i in range(self.num_rows)
        ]
        return ModularMatrix(inv_rows, self.modulus)

    def format_grid(self) -> str:
        """Định dạng ma trận đẹp để hiển thị trên Terminal."""
        width = max(len(str(v)) for row in self.rows for v in row)
        lines = []
        for row in self.rows:
            cells = "  ".join(f"{v:>{width}}" for v in row)
            lines.append(f"[ {cells} ]")
        return "\n".join(lines)
