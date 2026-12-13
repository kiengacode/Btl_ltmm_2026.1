"""Toán học số dư (Modular Arithmetic) tự cài đặt 100% từ đầu theo giáo trình Chương 2."""

from __future__ import annotations

from src.exceptions import NonInvertibleKeyError


def mod(a: int, n: int) -> int:
    """Chuẩn hóa số nguyên a về tập thặng dư không âm {0, 1, ..., n - 1}."""
    if not isinstance(n, int) or isinstance(n, bool) or n < 2:
        raise ValueError(f"Modulo n phải là số nguyên >= 2, nhận được: {n}")
    if not isinstance(a, int) or isinstance(a, bool):
        raise TypeError(f"Toán hạng a phải là số nguyên, nhận được: {type(a).__name__}")
    return ((a % n) + n) % n


def gcd(a: int, b: int) -> int:
    """Tính ước số chung lớn nhất gcd(a, b) bằng thuật toán Euclid lặp."""
    x = abs(int(a))
    y = abs(int(b))
    while y != 0:
        x, y = y, x % y
    return x


def extended_euclid(n: int, a: int) -> tuple[int, int, int, list[dict[str, int]]]:
    """Thuật toán Euclid mở rộng theo lưu đồ Chương 2 (Forouzan).

    Tìm d = gcd(n, a) cùng hai hệ số Bézout (s, t) sao cho:
        s * n + t * a = d
    Trả về: (d, s_final, t_final, trace_steps).
    """
    if not isinstance(n, int) or isinstance(n, bool) or n < 2:
        raise ValueError(f"Modulo n phải là số nguyên >= 2, nhận được: {n}")

    # Chuẩn hóa a về Z_n để bảng vết chạy gọn trong khoảng [0, n - 1]
    # Ta có: a = k * n + a_norm => s1 * n + t1 * a_norm = s1 * n + t1 * (a - k * n)
    #                                                = (s1 - t1 * k) * n + t1 * a
    a_norm = mod(a, n)
    k = (a - a_norm) // n

    r1, r2 = n, a_norm
    s1, s2 = 1, 0
    t1, t2 = 0, 1
    trace: list[dict[str, int]] = []
    step = 1

    while r2 > 0:
        q = r1 // r2
        r = r1 - q * r2
        s = s1 - q * s2
        t = t1 - q * t2

        trace.append(
            {
                "step": step,
                "q": q,
                "r1": r1,
                "r2": r2,
                "r": r,
                "s1": s1,
                "s2": s2,
                "s": s,
                "t1": t1,
                "t2": t2,
                "t": t,
            }
        )

        r1, r2 = r2, r
        s1, s2 = s2, s
        t1, t2 = t2, t
        step += 1

    s_final = s1 - t1 * k
    t_final = t1
    return r1, s_final, t_final, trace


def mod_inverse(
    a: int, n: int, return_trace: bool = False
) -> int | tuple[int, list[dict[str, int]]]:
    """Tìm nghịch đảo nhân t của a trong Z_n sao cho (a * t) ≡ 1 (mod n).

    Ném NonInvertibleKeyError nếu gcd(a, n) != 1.
    """
    g, _, t, trace = extended_euclid(n, a)
    if g != 1:
        raise NonInvertibleKeyError(
            f"Không tồn tại nghịch đảo nhân của {a} trong Z_{n} vì gcd({a}, {n}) = {g} != 1."
        )
    inv = mod(t, n)
    if return_trace:
        return inv, trace
    return inv


def euler_phi(n: int) -> int:
    """Tính hàm Phi-Euler φ(n) bằng phân tích thừa số nguyên tố."""
    if not isinstance(n, int) or isinstance(n, bool) or n < 1:
        raise ValueError(f"Tham số n cho φ(n) phải là số nguyên >= 1, nhận được: {n}")
    if n == 1:
        return 1

    result = n
    temp = n
    p = 2
    while p * p <= temp:
        if temp % p == 0:
            while temp % p == 0:
                temp //= p
            result -= result // p
        p += 1
    if temp > 1:
        result -= result // temp
    return result


class ResidueSetZn:
    """Cấu trúc dữ liệu đại diện tập số dư Z_n = {0, 1, ..., n - 1}."""

    def __init__(self, n: int) -> None:
        if not isinstance(n, int) or isinstance(n, bool) or n < 2:
            raise ValueError(f"Modulo n phải là số nguyên >= 2, nhận được: {n}")
        self.n: int = n
        self.elements: tuple[int, ...] = tuple(range(n))
        self.size: int = n

    def contains(self, x: int) -> bool:
        """Kiểm tra phần tử x có thuộc đúng tập {0, ..., n - 1} không."""
        return isinstance(x, int) and not isinstance(x, bool) and 0 <= x < self.n

    def normalize(self, x: int) -> int:
        """Đưa số nguyên x về đại diện chuẩn trong Z_n."""
        return mod(x, self.n)

    def add(self, a: int, b: int) -> int:
        """Phép cộng modulo n: (a + b) mod n."""
        return mod(a + b, self.n)

    def sub(self, a: int, b: int) -> int:
        """Phép trừ modulo n: (a - b) mod n."""
        return mod(a - b, self.n)

    def mul(self, a: int, b: int) -> int:
        """Phép nhân modulo n: (a * b) mod n."""
        return mod(a * b, self.n)

    def additive_inverse(self, a: int) -> int:
        """Nghịch đảo cộng (-a) mod n."""
        return mod(-a, self.n)


class MultiplicativeGroupZnStar:
    """Cấu trúc dữ liệu đại diện nhóm nhân Z_n* = {x ∈ Z_n | gcd(x, n) = 1}."""

    def __init__(self, n: int) -> None:
        if not isinstance(n, int) or isinstance(n, bool) or n < 2:
            raise ValueError(f"Modulo n phải là số nguyên >= 2, nhận được: {n}")
        self.n: int = n
        self.elements: tuple[int, ...] = tuple(x for x in range(n) if gcd(x, n) == 1)
        self.phi: int = euler_phi(n)
        if len(self.elements) != self.phi:
            raise RuntimeError("Lỗi nhất quán nội bộ giữa lực lượng Z_n* và φ(n).")
        self.size: int = self.phi

    def contains(self, x: int) -> bool:
        """Kiểm tra x ∈ Z_n* (0 <= x < n và gcd(x, n) = 1)."""
        return (
            isinstance(x, int)
            and not isinstance(x, bool)
            and 0 <= x < self.n
            and gcd(x, self.n) == 1
        )

    def _require_unit(self, x: int) -> int:
        """Chuẩn hóa x về Z_n và kiểm tra tính khả nghịch trong Z_n*."""
        x_mod = mod(x, self.n)
        g = gcd(x_mod, self.n)
        if g != 1:
            raise NonInvertibleKeyError(
                f"Giá trị {x} (≡ {x_mod} mod {self.n}) không thuộc Z_{self.n}* "
                f"vì gcd({x_mod}, {self.n}) = {g} != 1."
            )
        return x_mod

    def mul(self, a: int, b: int) -> int:
        """Phép nhân đóng trong nhóm Z_n*."""
        a_u = self._require_unit(a)
        b_u = self._require_unit(b)
        return mod(a_u * b_u, self.n)

    def inverse(self, a: int) -> int:
        """Nghịch đảo nhân a^(-1) mod n (bằng Euclid mở rộng)."""
        a_u = self._require_unit(a)
        inv = mod_inverse(a_u, self.n)
        assert isinstance(inv, int)
        return inv

    def div(self, a: int, b: int) -> int:
        """Phép chia trong Z_n*: a / b ≡ a * b^(-1) (mod n)."""
        return self.mul(a, self.inverse(b))


def compare_zn_and_zn_star(n: int) -> dict[str, object]:
    """So sánh chi tiết hai tập hợp số dư Z_n và Z_n* cho một modulo n cho trước."""
    zn = ResidueSetZn(n)
    zn_star = MultiplicativeGroupZnStar(n)
    return {
        "n": n,
        "zn_definition": f"{{0, 1, ..., {n - 1}}}",
        "zn_star_definition": f"{{x ∈ Z_{n} | gcd(x, {n}) = 1}}",
        "zn_size": zn.size,
        "zn_star_size": zn_star.size,
        "zn_elements": zn.elements,
        "zn_star_elements": zn_star.elements,
        "zn_operations": ("Cộng", "Trừ", "Nhân"),
        "zn_star_operations": ("Nhân", "Chia (Nghịch đảo nhân)"),
        "zn_applications": "Mật mã cộng (Caesar/Shift), thành phần dịch K2 trong Affine",
        "zn_star_applications": "Mật mã nhân, khóa K1 trong Affine, điều kiện khả nghịch det(A) trong Hill",
    }
