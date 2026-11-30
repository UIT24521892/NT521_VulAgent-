"""Tiện ích chạy được trên cả POSIX (macOS/Linux) và Windows, chỉ dùng thư viện chuẩn.

- `setup_stdio()`: đưa stdout/stderr về UTF-8 để in tiếng Việt/emoji không chết khi Windows
  redirect/pipe dùng cp1252.
- `lock_exclusive_nonblocking()` / `unlock()`: khóa file độc quyền, không chặn. POSIX dùng
  `fcntl.flock`, Windows dùng `msvcrt.locking`; khi file đã bị khóa thì cả hai hệ đều ném
  `BlockingIOError`.
- `posix_str()` / `path_from_meta()`: ghi đường dẫn vào JSON ở dạng dấu `/` (trên POSIX giá trị
  giữ nguyên như `str(path)`), và đọc lại được đường dẫn do hệ điều hành kia ghi.

Module không import `fcntl`/`msvcrt` ở cấp module nên import được trên mọi hệ điều hành.
"""
from __future__ import annotations

import io
import os
import sys
from pathlib import Path, PureWindowsPath

# Tách thành hằng để test giả lập nhánh Windows mà không phải sửa os.name toàn cục.
IS_WINDOWS = os.name == "nt"


def setup_stdio() -> None:
    """Chuyển sys.stdout/sys.stderr sang UTF-8 nếu stream hỗ trợ `reconfigure`.

    Không ném lỗi với stream không hỗ trợ (ví dụ `io.StringIO` trong test, hoặc None khi chạy
    bằng pythonw). Gọi nhiều lần vẫn an toàn.
    """
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name, None)
        reconfigure = getattr(stream, "reconfigure", None)
        if not callable(reconfigure):
            continue
        try:
            reconfigure(encoding="utf-8")
        except (AttributeError, ValueError, OSError, TypeError, io.UnsupportedOperation):
            pass


def lock_exclusive_nonblocking(f) -> None:
    """Khóa độc quyền, không chặn, file đang mở `f`; ném BlockingIOError nếu đã bị khóa.

    Trên Windows, `msvcrt.locking` khóa vùng byte tính từ con trỏ hiện tại, nên luôn khóa byte 0
    (seek về đầu trước) để mọi tiến trình khóa cùng một vùng dù file mở kiểu "a". Windows cho
    phép khóa vùng vượt quá cuối file nên file rỗng vẫn khóa được.
    """
    if IS_WINDOWS:
        import msvcrt
        f.seek(0)
        try:
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as e:
            raise BlockingIOError(getattr(e, "errno", None) or 0,
                                  f"file đang bị khóa: {getattr(f, 'name', f)}") from e
    else:
        import fcntl
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise
        except OSError as e:  # một số hệ trả EACCES/EAGAIN dưới dạng OSError thường
            raise BlockingIOError(e.errno or 0, f"file đang bị khóa: {getattr(f, 'name', f)}") from e


def unlock(f) -> None:
    """Mở khóa đã đặt bằng `lock_exclusive_nonblocking`; bỏ qua lỗi nếu file đã đóng/không khóa."""
    try:
        if f.closed:
            return
        if IS_WINDOWS:
            import msvcrt
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(f, fcntl.LOCK_UN)
    except (OSError, ValueError):
        pass


def posix_str(path) -> str:
    """Chuỗi đường dẫn dùng dấu `/`. Trên POSIX trùng `str(path)` nên giá trị cũ không đổi."""
    return Path(path).as_posix()


def path_from_meta(value: str) -> Path:
    """Đọc đường dẫn lấy từ run_meta.json, chấp nhận cả dạng Windows (`\\`) lẫn POSIX (`/`).

    Trên POSIX, dấu `\\` trong chuỗi được hiểu là dấu phân cách do Windows ghi (repo không đặt
    tên file chứa `\\`). Trên Windows, `Path` vốn đã nhận cả `/` lẫn `\\`.
    """
    if not IS_WINDOWS and "\\" in value:
        return Path(PureWindowsPath(value).as_posix())
    return Path(value)
