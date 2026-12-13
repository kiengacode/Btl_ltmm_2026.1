# Bài Tập Lớn Lý Thuyết Mật Mã (HK 2026.1)
## Mô phỏng và Phân tích Hệ mật mã Khóa đối xứng Truyền thống và Hiện đại (DES & AES)

Dự án hiện thực hóa trọn bộ 6 bài thực hành từ nền tảng Toán học số dư, Mật mã cổ điển (Thay thế & Chuyển vị), Kỹ thuật Phân tích mật mã đến các chuẩn mã khối hiện đại (**DES** và **AES-128**).

### Thành viên nhóm
| STT | Họ và tên | MSSV | Phần phụ trách |
| :-: | :--- | :---: | :--- |
| 1 | *(Điền tên thành viên 1)* | *(MSSV)* | **Bài 1 & Bài 2**: Toán học số dư (Euclid mở rộng, $\mathbb{Z}_n / \mathbb{Z}_n^*$, ma trận $\mathbb{Z}_{26}$) & Mật mã Thay thế ($\mathbb{Z}_{36}$, Vigenère, Autokey, Hill) |
| 2 | *Phạm Minh Quân* | *20233597* | **Bài 3 & Bài 4**: Mật mã Chuyển vị (Rail Fence, Cột có khóa, Chuyển vị kép) & Phân tích mật mã (Tần suất, Hệ đồng dư Affine, Vét cạn, Kasiski) |
| 3 | *Nguyễn Trung Kiên* | *20233477* | **Bài 5 & Tích hợp hệ thống**: Mô phỏng DES 16 vòng, Tấn công vét cạn DES rút gọn, xây dựng CLI/Demo (`main.py`, `run_demos.py`) & quản lý Git |
| 4 | *(Điền tên thành viên 4)* | *(MSSV)* | **Bài 6 & Kiểm thử/Tổng hợp**: Số học trường $GF(2^8)$, Mô phỏng AES-128 (`KeyExpansion`, 4 phép biến đổi vòng), kiểm thử vector NIST & tổng hợp Báo cáo |

---

## 1. Kỹ thuật sử dụng

- **Ngôn ngữ & Thư viện chuẩn Python (`>= 3.10`)**:
  - Sử dụng **Type Hints** (`annotations`, kiểu tĩnh cho hàm/lớp) và chỉ dùng thư viện chuẩn có sẵn của Python: `argparse` (tham số dòng lệnh `--bai 1..6`), `unittest` (kiểm thử tự động), `time.perf_counter` (đo thời gian thực nghiệm vét cạn), `collections.Counter` (thống kê tần suất ký tự & $n$-gram). Toàn bộ thuật toán toán học và mật mã được cài đặt thủ công 100% từ đầu, không dùng bất kỳ thư viện ngoài hay hàm `math.gcd` / `pow(a, -1, n)` dựng sẵn nào.
- **Kỹ thuật Toán học & Đại số Mật mã**:
  - **Số học modulo & Euclid mở rộng lặp**: Chuẩn hóa lớp thặng dư không âm trên $\mathbb{Z}_n$; cài đặt vòng lặp Euclid mở rộng lưu vết từng bước tìm hệ số Bézout và nghịch đảo nhân $a^{-1} \bmod n$; phân tích thừa số nguyên tố tính hàm Phi-Euler $\varphi(n)$ và đóng gói hai cấu trúc đại số $\mathbb{Z}_n$, $\mathbb{Z}_n^*$.
  - **Đại số ma trận nguyên trên vành $\mathbb{Z}_{26}$**: Tính định thức nguyên chính xác bằng **khai triển phần bù đại số Laplace** ($m \le 4$) kết hợp **thuật toán khử nguyên không chia Bareiss** ($m > 4$, loại bỏ hoàn toàn sai số số thực `float` trên vành không nguyên tố $\mathbb{Z}_{26}$); tìm ma trận nghịch đảo qua ma trận phụ hợp $A^{-1} = (\det A)^{-1} \cdot \text{adj}(A) \bmod 26$.
  - **Số học trường hữu hạn Galois $GF(2^8)$**: Cài đặt phép cộng XOR, phép nhân đa thức qua `xtime` theo đa thức tối giản $x^8 + x^4 + x^3 + x + 1$ (`0x11B`), lũy thừa bình phương - nhân tìm nghịch đảo $a^{-1} = a^{254}$ trong $GF(2^8)^*$, và tự sinh động bảng S-box / InvS-box của AES bằng phép biến đổi Affine trên $GF(2)$.
- **Kỹ thuật Xử lý Bit & Mô phỏng Mật mã Khối**:
  - **Cấu trúc Feistel & Hoán vị Bit 1-indexed (DES)**: Xử lý chuỗi bit theo chuẩn FIPS PUB 46-3 (`IP`, `FP`, `E-box`, 8 hộp `S-box`, `P-box`, `PC-1`, `PC-2`), tái sử dụng chung một hàm lõi Feistel cho cả mã hóa và giải mã bằng cách đảo thứ tự khóa vòng ($K_{16} \dots K_1$).
  - **Tối ưu hóa Bitmask 64-bit & Bảng gộp SP-Lookup**: Bên cạnh chế độ mảng bit xuất vết chi tiết từng vòng, cài đặt thêm bộ máy dịch bit trên số nguyên 64-bit kết hợp bảng tra gộp `S-box + P-box` tiền tính toán để tăng tốc thực nghiệm vét cạn DES rút gọn.
  - **Mạng Thay thế - Hoán vị SPN (AES-128)**: Biểu diễn ma trận trạng thái `State` $4 \times 4$ byte theo cột (*column-major*), mở rộng khóa 44 từ 32-bit (`RotWord`, `SubWord`, `Rcon`), cài đặt đủ 4 phép biến đổi vòng thuận/ngược và cơ chế đệm khối **PKCS#7** cho văn bản UTF-8.
- **Kỹ thuật Thám mã & Phân tích Thống kê**:
  - **Kiểm định thống kê Chi-bình phương ($\chi^2$) kết hợp trọng số $n$-gram tiếng Anh** để chấm điểm tự động bản rõ khi phá mã Shift và Affine.
  - **Giải hệ đồng dư tuyến tính modulo 26** $a \cdot x \equiv b \pmod{26}$ (xử lý tổng quát cả trường hợp $\gcd(a, 26) > 1$) để khôi phục khóa Affine từ các cặp tần suất.
  - **Phép thử Kasiski kết hợp Chỉ số trùng hợp (IC)** trên từng nhóm coset để dự đoán độ dài khóa Vigenère; sử dụng Định lý Thặng dư Trung Hoa ($\mathbb{Z}_{26} \cong \mathbb{F}_2 \times \mathbb{F}_{13}$) tính chính xác không gian khóa khả nghịch $|GL_m(\mathbb{Z}_{26})|$ và cài đặt tấn công Known-Plaintext ($K = P^{-1}C \bmod 26$) trên mật mã Hill.
- **Kiến trúc Phần mềm & Kiểm thử**:
  - **Lập trình hướng đối tượng (OOP) & Kiến trúc phân tầng 3 lớp**: Tách biệt tầng toán lõi (`core_math`), tầng thuật toán (`classical`, `modern`) và tầng giao tiếp (`main.py`, `run_demos.py`).
  - **Quản lý ngoại lệ chuyên biệt** kế thừa từ `CryptoError` (`NonInvertibleKeyError`, `InvalidKeyFormatError`, `InvalidAlphabetError`, `InvalidBlockSizeError`) và **24 Unit Tests** kiểm chứng trực tiếp với Test Vector chuẩn quốc tế của **NIST FIPS 46-3** và **NIST FIPS 197**.

---

## 2. Cấu trúc Thư mục

```text
.
├── main.py                         # Menu CLI tương tác (nhập bản rõ, bản mã, khóa tùy ý)
├── run_demos.py                    # Trình chạy kịch bản Demo & xuất vết cho từng Bài 1..6
├── src/
│   ├── exceptions.py               # Cây ngoại lệ kiểm soát lỗi khóa và dữ liệu
│   ├── core_math/                  # [Bài 1 & nền tảng Bài 6]
│   │   ├── modular.py              # Euclid mở rộng, nghịch đảo nhân, Euler Phi, Z_n & Z_n*
│   │   ├── matrix_mod.py           # Định thức nguyên & nghịch đảo ma trận trên Z_26
│   │   └── gf256.py                # Phép toán trường GF(2^8) (đa thức 0x11B) & tự sinh S-box AES
│   ├── classical/
│   │   ├── alphabet.py             # Không gian ánh xạ Z_26 (a-z) và Alphanumeric Z_36 (a-z, 0-9)
│   │   ├── substitution.py         # [Bài 2] Shift, Multiplicative, Affine, Vigenère, Autokey, Hill
│   │   ├── transposition.py        # [Bài 3] Rail Fence, Chuyển vị cột (tự tìm K^-1), Chuyển vị kép
│   │   └── cryptanalysis.py        # [Bài 4] Tấn công tần suất, Hệ đồng dư Affine, Vét cạn, Kasiski
│   └── modern/
│       ├── bit_utils.py            # Tiện ích xử lý chuỗi bit, Hex và hoán vị chuẩn FIPS (1-indexed)
│       ├── des.py                  # [Bài 5] DES 16 vòng Feistel, tạo khóa vòng & Vét cạn DES rút gọn
│       └── aes.py                  # [Bài 6] AES-128 (SubBytes, ShiftRows, MixColumns, AddRoundKey, KeyExpansion)
└── tests/                          # 24 Unit Tests kiểm chứng theo test vector chuẩn NIST & Forouzan
    ├── test_bai1_math.py
    ├── test_bai2_substitution.py
    ├── test_bai3_transposition.py
    ├── test_bai4_cryptanalysis.py
    ├── test_bai5_des.py
    └── test_bai6_aes.py
```

---

## 3. Hướng dẫn Chạy Chương trình

Mở Terminal / PowerShell tại thư mục gốc của dự án:

### Cách 1: Chạy kịch bản Demo chuẩn (phục vụ kiểm thử & chụp kết quả báo cáo)
```powershell
# Chạy toàn bộ Demo từ Bài 1 đến Bài 6
python run_demos.py

# Hoặc chạy riêng từng bài (từ 1 đến 6)
python run_demos.py --bai 1
python run_demos.py --bai 2
python run_demos.py --bai 3
python run_demos.py --bai 4
python run_demos.py --bai 5
python run_demos.py --bai 6
```

### Cách 2: Chạy Menu CLI tương tác (nhập dữ liệu tùy ý khi demo / vấn đáp)
```powershell
python main.py
```

### Cách 3: Chạy toàn bộ bộ kiểm thử tự động (Unit Tests)
```powershell
python -m unittest discover -s tests -v
```

---

## 4. Mô tả Kết quả Đầu ra (Output) của Từng Mô-đun

Mỗi lệnh `python run_demos.py --bai <N>` đều xuất đầy đủ **Trường hợp thành công** và **Trường hợp bắt lỗi khóa không khả nghịch / sai quy cách**:

1. **Bài 1 (`--bai 1`) — Thư viện Toán học Mật mã Nền tảng**:
   - **Euclid mở rộng**: Xuất bảng vết từng bước `(q, r1, r2, r, t1, t2, t)` tìm $11^{-1} \equiv 19 \pmod{26}$; bắt lỗi `NonInvertibleKeyError` khi thử tìm $9^{-1} \pmod{36}$ do $\gcd(9, 36) = 9 \neq 1$.
   - **Cấu trúc $\mathbb{Z}_n$ và $\mathbb{Z}_n^*$**: Liệt kê phần tử, kích thước ($\varphi(26) = 12$, $\varphi(36) = 12$), phép toán hỗ trợ và kiểm thử chia modulo trên $\mathbb{Z}_{26}^*$.
   - **Ma trận trên $\mathbb{Z}_{26}$**: Tính $\det(A) \equiv 9 \pmod{26}$ và nghịch đảo ma trận `[[3, 3], [2, 5]]` thành `[[15, 17], [20, 9]]`, nhân kiểm chứng ra ma trận đơn vị $I_2$; từ chối và báo lỗi ma trận `[[2, 4], [3, 5]]` vì $\det \equiv 24 \pmod{26}$, $\gcd(24, 26) = 2 \neq 1$.

2. **Bài 2 (`--bai 2`) — Hệ mật mã Thay thế**:
   - **Đơn bảng trên $\mathbb{Z}_{36}$**: Mã hóa & giải mã chuỗi chữ kèm số `'sinh vien attt 20261'` với Shift ($K = 9$) và Affine ($K_1 = 7, K_2 = 8$, với $7^{-1} \equiv 31 \pmod{36}$). Bắt lỗi `NonInvertibleKeyError` khi thử Multiplicative $K = 9$ trên $\mathbb{Z}_{36}$ ($\gcd(9, 36) = 9$), đồng thời đối chiếu chạy thành công với $K = 5 \in \mathbb{Z}_{36}^*$ và $K = 9 \in \mathbb{Z}_{26}^*$.
   - **Đa bảng**: Đối chiếu dòng khóa, chỉ số trùng hợp (IC) và số trigram lặp lại giữa **Vigenère** và **Autokey**; mô phỏng **Mật mã Hill** $3 \times 3$ (`'paymoremoney'` $\to$ `'rrlmwbkaspdh'`) và bắt lỗi từ chối ma trận khóa suy biến `[[1, 2], [2, 4]]`.

3. **Bài 3 (`--bai 3`) — Hệ mật mã Chuyển vị**:
   - **Rail Fence**: Vẽ sơ đồ đường zigzag ASCII 3 hàng và kiểm chứng mã hóa/giải mã.
   - **Chuyển vị Cột có khóa**: Với $K = (3, 2, 6, 1, 5, 4)$, tự động tính khóa nghịch đảo $K^{-1} = (4, 2, 1, 6, 5, 3)$, in bảng trước/sau hoán vị cột và giải mã khớp bản rõ.
   - **Chuyển vị Kép & Kiểm lỗi**: Mã hóa/giải mã chuyển vị 2 vòng liên tiếp; bắt lỗi `InvalidKeyFormatError` với khóa trùng chỉ số `(3, 2, 6, 1, 5, 5)`.

4. **Bài 4 (`--bai 4`) — Kỹ thuật Phân tích Mật mã**:
   - **Tấn công Tần suất**: Tự động khôi phục khóa Shift ($K = 19$) và in chi tiết các bước lập, trừ vế và giải hệ phương trình đồng dư tuyến tính modulo 26 để tìm lại cặp khóa Affine $(K_1, K_2) = (7, 8)$.
   - **Tấn công Vét cạn**: Thử toàn bộ 25 khóa Shift và 312 khóa Affine (kèm thời gian chạy ms); xuất bảng số lượng khóa khả nghịch $|GL_m(\mathbb{Z}_{26})|$ và thời gian vét cạn ước tính của Mật mã Hill cho $m = 2 \dots 5$, đối chiếu với tấn công Known-Plaintext khôi phục trực tiếp ma trận khóa.
   - **Phép thử Kasiski**: Liệt kê các chuỗi con lặp lại, khoảng cách, tần suất ước số và kết hợp chỉ số IC để dự đoán chính xác độ dài khóa Vigenère `m = 6` ở vị trí hạng 1.

5. **Bài 5 (`--bai 5`) — Tiêu chuẩn Mã hóa Dữ liệu (DES)**:
   - **Mô phỏng 16 vòng**: Xuất vết `IP` và từng vòng $(L_i, R_i, K_i)$ cho `Plain = 0123456789ABCDEF`, `Key = 133457799BBCDFF1` ra đúng `Cipher = 85E813540F0AB405` (chuẩn NIST FIPS 46-3); giải mã thành công bằng cùng cấu trúc Feistel với khóa vòng đảo ngược `K_16..K_1`; bắt lỗi khi khóa sai độ dài 64-bit.
   - **Vét cạn DES rút gọn**: Bảng thực nghiệm đo thời gian và tốc độ thử khóa khi số bit khóa chưa biết tăng dần ($k = 8, 10, 12, 14, 15$ bit), từ đó ngoại suy thời gian phá DES 56-bit đầy đủ.

6. **Bài 6 (`--bai 6`) — Tiêu chuẩn Mã hóa Nâng cao (AES-128)**:
   - **Mở rộng khóa & 10 vòng biến đổi**: Xuất đủ 11 khóa vòng $K_0 \dots K_{10}$, vết ma trận State $4 \times 4$ qua Pre-round và 10 vòng cho vector chuẩn NIST FIPS 197 Appendix B (`Plain = 3243F6A8885A308D313198A2E0370734`, `Key = 2B7E151628AED2A6ABF7158809CF4F3C` $\to$ `Cipher = 3925841D02DC09FBDC118597196A0B32`), giải mã khôi phục 100% bản rõ và bắt lỗi khi khóa không đúng 128-bit.
