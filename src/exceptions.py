"""Hệ thống ngoại lệ chuyên biệt cho các thuật toán mật mã."""


class CryptoError(Exception):
    """Lớp ngoại lệ cơ sở cho toàn bộ hệ thống mật mã."""


class NonInvertibleKeyError(CryptoError):
    """Ném ra khi khóa hoặc ma trận khóa không có nghịch đảo nhân trên tập số dư."""


class InvalidAlphabetError(CryptoError):
    """Ném ra khi ký tự nằm ngoài không gian bảng chữ cái đang sử dụng."""


class InvalidKeyFormatError(CryptoError):
    """Ném ra khi định dạng, kích thước hoặc giá trị khóa không hợp lệ."""


class InvalidBlockSizeError(CryptoError):
    """Ném ra khi độ dài khối dữ liệu không đúng quy chuẩn của thuật toán."""
