"""Bài 6: Mô phỏng Tiêu chuẩn Mã hóa Nâng cao AES-128 (phi-Feistel, chuẩn FIPS 197 / Hình 7.1)."""

from __future__ import annotations

from src.core_math.gf256 import generate_aes_sboxes, gf_mul, xtime
from src.exceptions import InvalidBlockSizeError
from src.modern.bit_utils import validate_hex_string

# Sinh động S-box và InvS-box từ trường hữu hạn GF(2^8)
S_BOX, INV_S_BOX = generate_aes_sboxes()


def _generate_rcon(num_rounds: int = 10) -> tuple[int, ...]:
    """Sinh hằng số vòng Rcon[1..num_rounds] bằng phép nhân lặp với x trong GF(2^8)."""
    rcon = [0]
    val = 0x01
    for _ in range(num_rounds):
        rcon.append(val)
        val = xtime(val)
    return tuple(rcon)


RCON: tuple[int, ...] = _generate_rcon(10)


def bytes_to_state(block: bytes) -> list[list[int]]:
    """Chuyển mảng 16 byte sang ma trận State 4x4 xếp theo cột (column-major)."""
    if len(block) != 16:
        raise InvalidBlockSizeError(f"Khối AES-128 phải đúng 16 byte, nhận được {len(block)} byte.")
    return [[block[row + 4 * col] for col in range(4)] for row in range(4)]


def state_to_bytes(state: list[list[int]]) -> bytes:
    """Chuyển ma trận State 4x4 (column-major) về mảng 16 byte liên tiếp."""
    return bytes(state[row][col] for col in range(4) for row in range(4))


def state_to_hex(state: list[list[int]]) -> str:
    """Biểu diễn State 4x4 thành chuỗi 32 ký tự Hex viết hoa."""
    return state_to_bytes(state).hex().upper()


def format_state_matrix(state: list[list[int]]) -> str:
    """Định dạng ma trận State 4x4 theo hàng/cột Hex để hiển thị trực quan."""
    return "\n".join(" ".join(f"{state[r][c]:02X}" for c in range(4)) for r in range(4))


# ==============================================================================
# 4 phép biến đổi vòng AES và 4 phép biến đổi nghịch đảo
# ==============================================================================

def sub_bytes(state: list[list[int]]) -> list[list[int]]:
    """SubBytes: Thay thế phi tuyến từng byte dựa trên bảng S-box."""
    return [[S_BOX[state[r][c]] for c in range(4)] for r in range(4)]


def inv_sub_bytes(state: list[list[int]]) -> list[list[int]]:
    """InvSubBytes: Thay thế ngược từng byte dựa trên InvS-box."""
    return [[INV_S_BOX[state[r][c]] for c in range(4)] for r in range(4)]


def shift_rows(state: list[list[int]]) -> list[list[int]]:
    """ShiftRows: Dịch vòng trái hàng r đi r byte (r = 0, 1, 2, 3)."""
    return [state[r][r:] + state[r][:r] for r in range(4)]


def inv_shift_rows(state: list[list[int]]) -> list[list[int]]:
    """InvShiftRows: Dịch vòng phải hàng r đi r byte (r = 0, 1, 2, 3)."""
    return [state[r][-r:] + state[r][:-r] if r > 0 else state[0][:] for r in range(4)]


def mix_columns(state: list[list[int]]) -> list[list[int]]:
    """MixColumns: Nhân từng cột với ma trận hằng số trên trường GF(2^8)."""
    out = [[0] * 4 for _ in range(4)]
    for c in range(4):
        s0, s1, s2, s3 = state[0][c], state[1][c], state[2][c], state[3][c]
        out[0][c] = gf_mul(0x02, s0) ^ gf_mul(0x03, s1) ^ s2 ^ s3
        out[1][c] = s0 ^ gf_mul(0x02, s1) ^ gf_mul(0x03, s2) ^ s3
        out[2][c] = s0 ^ s1 ^ gf_mul(0x02, s2) ^ gf_mul(0x03, s3)
        out[3][c] = gf_mul(0x03, s0) ^ s1 ^ s2 ^ gf_mul(0x02, s3)
    return out


def inv_mix_columns(state: list[list[int]]) -> list[list[int]]:
    """InvMixColumns: Nhân từng cột với ma trận nghịch đảo {0E, 0B, 0D, 09} trên GF(2^8)."""
    out = [[0] * 4 for _ in range(4)]
    for c in range(4):
        s0, s1, s2, s3 = state[0][c], state[1][c], state[2][c], state[3][c]
        out[0][c] = gf_mul(0x0E, s0) ^ gf_mul(0x0B, s1) ^ gf_mul(0x0D, s2) ^ gf_mul(0x09, s3)
        out[1][c] = gf_mul(0x09, s0) ^ gf_mul(0x0E, s1) ^ gf_mul(0x0B, s2) ^ gf_mul(0x0D, s3)
        out[2][c] = gf_mul(0x0D, s0) ^ gf_mul(0x09, s1) ^ gf_mul(0x0E, s2) ^ gf_mul(0x0B, s3)
        out[3][c] = gf_mul(0x0B, s0) ^ gf_mul(0x0D, s1) ^ gf_mul(0x09, s2) ^ gf_mul(0x0E, s3)
    return out


def add_round_key(state: list[list[int]], round_key: list[list[int]]) -> list[list[int]]:
    """AddRoundKey: XOR từng byte của ma trận State với ma trận khóa vòng."""
    return [[state[r][c] ^ round_key[r][c] for c in range(4)] for r in range(4)]


# ==============================================================================
# Key Expansion (Mở rộng khóa AES-128 thành 11 khóa vòng K_0..K_10)
# ==============================================================================

def _rot_word(word: list[int]) -> list[int]:
    return word[1:] + word[:1]


def _sub_word(word: list[int]) -> list[int]:
    return [S_BOX[b] for b in word]


def key_expansion(key_bytes: bytes) -> list[list[list[int]]]:
    """Mở rộng khóa 128-bit (16 bytes) thành 44 từ 32-bit -> 11 ma trận khóa vòng 4x4."""
    if len(key_bytes) != 16:
        raise InvalidBlockSizeError(
            f"Khóa AES-128 phải dài đúng 16 byte (128 bit), nhận được {len(key_bytes)} byte."
        )

    words: list[list[int]] = [list(key_bytes[4 * i : 4 * (i + 1)]) for i in range(4)]

    for i in range(4, 44):
        temp = words[i - 1][:]
        if i % 4 == 0:
            temp = _sub_word(_rot_word(temp))
            temp[0] ^= RCON[i // 4]
        prev = words[i - 4]
        words.append([prev[b] ^ temp[b] for b in range(4)])

    # Gom mỗi 4 từ thành một ma trận State 4x4 (column-major)
    round_keys: list[list[list[int]]] = []
    for r in range(11):
        w_slice = words[4 * r : 4 * (r + 1)]
        rk_state = [[w_slice[col][row] for col in range(4)] for row in range(4)]
        round_keys.append(rk_state)
    return round_keys


# ==============================================================================
# Mã hóa & Giải mã khối 128-bit AES-128 (10 vòng)
# ==============================================================================

def aes128_encrypt_block(
    plaintext_hex: str, key_hex: str, return_trace: bool = False
) -> str | tuple[str, dict[str, object]]:
    """Mã hóa 1 khối 128-bit (32 ký tự Hex) theo kiến trúc 10 vòng AES-128."""
    p_clean = validate_hex_string(plaintext_hex, 32, label="Khối Plaintext AES-128")
    k_clean = validate_hex_string(key_hex, 32, label="Khóa AES-128")

    state = bytes_to_state(bytes.fromhex(p_clean))
    round_keys = key_expansion(bytes.fromhex(k_clean))

    trace_rounds: list[dict[str, object]] = []
    # Biến đổi trước vòng (Pre-round transformation)
    state = add_round_key(state, round_keys[0])
    if return_trace:
        trace_rounds.append(
            {
                "round": 0,
                "label": "Pre-round (AddRoundKey K_0)",
                "round_key": state_to_hex(round_keys[0]),
                "state_hex": state_to_hex(state),
                "state_matrix": [row[:] for row in state],
            }
        )

    # Vòng 1 .. 9: SubBytes -> ShiftRows -> MixColumns -> AddRoundKey
    for rnd in range(1, 10):
        state = sub_bytes(state)
        state = shift_rows(state)
        state = mix_columns(state)
        state = add_round_key(state, round_keys[rnd])
        if return_trace:
            trace_rounds.append(
                {
                    "round": rnd,
                    "label": f"Vòng {rnd} (SB->SR->MC->ARK)",
                    "round_key": state_to_hex(round_keys[rnd]),
                    "state_hex": state_to_hex(state),
                    "state_matrix": [row[:] for row in state],
                }
            )

    # Vòng 10 (không có MixColumns)
    state = sub_bytes(state)
    state = shift_rows(state)
    state = add_round_key(state, round_keys[10])
    out_hex = state_to_hex(state)
    if return_trace:
        trace_rounds.append(
            {
                "round": 10,
                "label": "Vòng 10 (SB->SR->ARK, không MC)",
                "round_key": state_to_hex(round_keys[10]),
                "state_hex": out_hex,
                "state_matrix": [row[:] for row in state],
            }
        )
        return out_hex, {
            "plaintext_hex": p_clean,
            "key_hex": k_clean,
            "round_keys_hex": [state_to_hex(rk) for rk in round_keys],
            "rounds": trace_rounds,
            "ciphertext_hex": out_hex,
        }

    return out_hex


def aes128_decrypt_block(
    ciphertext_hex: str, key_hex: str, return_trace: bool = False
) -> str | tuple[str, dict[str, object]]:
    """Giải mã 1 khối 128-bit (32 ký tự Hex) theo kiến trúc nghịch đảo AES-128."""
    c_clean = validate_hex_string(ciphertext_hex, 32, label="Khối Ciphertext AES-128")
    k_clean = validate_hex_string(key_hex, 32, label="Khóa AES-128")

    state = bytes_to_state(bytes.fromhex(c_clean))
    round_keys = key_expansion(bytes.fromhex(k_clean))

    trace_rounds: list[dict[str, object]] = []
    state = add_round_key(state, round_keys[10])
    if return_trace:
        trace_rounds.append(
            {
                "round": 10,
                "label": "Khởi tạo (AddRoundKey K_10)",
                "state_hex": state_to_hex(state),
            }
        )

    for rnd in range(9, 0, -1):
        state = inv_shift_rows(state)
        state = inv_sub_bytes(state)
        state = add_round_key(state, round_keys[rnd])
        state = inv_mix_columns(state)
        if return_trace:
            trace_rounds.append(
                {
                    "round": rnd,
                    "label": f"Vòng ngược {rnd}",
                    "state_hex": state_to_hex(state),
                }
            )

    state = inv_shift_rows(state)
    state = inv_sub_bytes(state)
    state = add_round_key(state, round_keys[0])
    out_hex = state_to_hex(state)

    if return_trace:
        trace_rounds.append(
            {
                "round": 0,
                "label": "Kết thúc (InvSR->InvSB->ARK K_0)",
                "state_hex": out_hex,
            }
        )
        return out_hex, {"rounds": trace_rounds, "plaintext_hex": out_hex}

    return out_hex


def aes128_encrypt_text(plaintext: str, key_hex: str) -> str:
    """Mã hóa chuỗi UTF-8 độ dài bất kỳ bằng AES-128 ECB + đệm PKCS#7 (trả về Hex)."""
    raw = plaintext.encode("utf-8")
    pad_len = 16 - (len(raw) % 16)
    padded = raw + bytes([pad_len] * pad_len)
    blocks: list[str] = []
    for i in range(0, len(padded), 16):
        block_hex = padded[i : i + 16].hex().upper()
        enc = aes128_encrypt_block(block_hex, key_hex)
        assert isinstance(enc, str)
        blocks.append(enc)
    return "".join(blocks)


def aes128_decrypt_text(ciphertext_hex: str, key_hex: str) -> str:
    """Giải mã chuỗi Hex AES-128 ECB + gỡ đệm PKCS#7 về UTF-8."""
    cleaned = ciphertext_hex.strip().replace(" ", "").upper()
    if len(cleaned) == 0 or len(cleaned) % 32 != 0:
        raise InvalidBlockSizeError("Chuỗi Hex AES phải có độ dài là bội số dương của 32 ký tự.")
    raw_chunks: list[bytes] = []
    for i in range(0, len(cleaned), 32):
        dec = aes128_decrypt_block(cleaned[i : i + 32], key_hex)
        assert isinstance(dec, str)
        raw_chunks.append(bytes.fromhex(dec))
    raw = b"".join(raw_chunks)
    pad_len = raw[-1]
    if not (1 <= pad_len <= 16) or raw[-pad_len:] != bytes([pad_len] * pad_len):
        raise InvalidBlockSizeError("Dữ liệu đệm PKCS#7 không hợp lệ hoặc sai khóa.")
    return raw[:-pad_len].decode("utf-8")
