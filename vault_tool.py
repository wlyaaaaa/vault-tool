"""
保险库工具 - vault_tool.py

加密：source/ 下任意文件（含子目录）-> vault.enc，默认保留原件
解密：vault.enc -> 终端显示（不落盘）或 decrypted/（阅后安全删除）

加密方案（VAULT03，Windows 零第三方依赖）：
  - 密钥派生：scrypt（内存硬，抗 GPU/ASIC 暴力破解）
  - 对称加密：AES-256-GCM（带认证标签，可检测篡改）
  - 压缩：tar + gzip（节省空间，并消除明文统计特征）
  - 双因子：可选「密钥文件」混入密钥派生（密码 + 文件）
  - 抗胁迫：可选「诱饵密码」——双层容器，不使用显式隐藏层标志；不作现实不可识别保证
  - 抗量子：AES-256 对 Grover 算法仍有等效 128 位强度，足够安全
仍兼容解密旧版 VAULT02（scrypt+GCM）与 VAULT01（PBKDF2 + AES-CBC）。

跨平台：Windows 使用内置 bcrypt.dll；Linux/macOS 需 pip install cryptography。

⚠️ 安全的真正天花板是"密码本身的熵"，不是算法。
   请使用足够长的口令（建议 6+ 随机单词，或 16+ 位随机串）。
"""

__version__ = "2.3.1"

import os
import tempfile
import copy
from contextlib import contextmanager
import stat
import sys
import math
import hashlib
import secrets
import tarfile
import gzip
import io
import struct
import shutil
import ctypes
import atexit
import signal
import argparse
import time
import logging
import threading
import subprocess
import gc
import json
import ast
import re
from collections import Counter
from pathlib import Path
from getpass import getpass
from datetime import datetime, timezone


def _configure_stdio():
    """Prefer UTF-8 output even when imported by tests on a GBK console."""
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError, ValueError):
            pass


_configure_stdio()

# ───────────────────────── 平台检测 ─────────────────────────

_IS_WINDOWS = sys.platform == "win32"
_HAS_CRYPTOGRAPHY = False

if not _IS_WINDOWS:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
        from cryptography.hazmat.primitives.ciphers import (
            Cipher as _Cipher, algorithms as _alg, modes as _modes,
        )
        _HAS_CRYPTOGRAPHY = True
    except ImportError:
        pass

# Argon2id（可选，PHC 竞赛冠军）：装了 argon2-cffi 才可用，否则回退 scrypt。
_HAS_ARGON2 = False
try:
    from argon2.low_level import hash_secret_raw as _argon2_raw, Type as _Argon2Type
    _HAS_ARGON2 = True
except ImportError:
    pass

# ───────────────────────── 常量 ─────────────────────────

BASE = Path(__file__).parent
SOURCE_DIR = BASE / "source"
DECOY_SOURCE_DIR = BASE / "decoy_source"
DECRYPTED_DIR = BASE / "decrypted"
VAULT_FILE = BASE / "vault.enc"
LOG_FILE = BASE / "vault.log"

MAGIC_V3 = b"VAULT03"
MAGIC_V2 = b"VAULT02"
MAGIC_V1 = b"VAULT01"

# VAULT03 头部标志位
FLAG_KEYFILE = 0x01      # 需要密钥文件
FLAG_COMPRESSED = 0x02   # 内层 tar 使用 gzip 压缩
# 注意：绝不用标志位记录「是否含诱饵层」——那会破坏可否认性。

# 隐写术尾部魔数（追加到封面图片末尾）
STEG_MAGIC = b"VLTSTEG1"

# scrypt 默认参数（直接调用 _pack_vault_v3 / 测试时的回退；交互加密会自动校准更强）
SCRYPT_N = 1 << 17        # 131072，约 128 MB/次
SCRYPT_R = 8
SCRYPT_P = 1

# KDF 自动校准目标与上限
KDF_TARGET_SECONDS = 0.6           # 校准目标耗时（牺牲速度换内存硬度）
SCRYPT_N_CAP = 1 << 20             # 校准上限 N=2^20（r=8 → 约 1 GB/次）
ARGON2_TIME_COST = 3               # Argon2id 迭代轮数
ARGON2_PARALLELISM = 4             # Argon2id 并行度
ARGON2_MEM_CAP_KIB = 1 << 20       # 校准上限 1 GiB（KiB 计）
MAX_KDF_MEM = 4 * 1024 * 1024 * 1024  # 解密时拒绝超过 4 GiB 的 KDF 参数（防篡改 DoS）

# 解压总大小上限（防压缩炸弹；超过时询问是否继续）
MAX_EXTRACT_SIZE = 4 * 1024 * 1024 * 1024  # 4 GiB

# 剪贴板自动清除秒数
CLIPBOARD_CLEAR_SECONDS = 20

# 尺寸分桶：让容器总大小只由"可见层"决定，尾部大小不泄露是否有隐藏卷
PAD_FLOOR = 64 * 1024              # 最小桶 64 KiB（保证总有可信的自由空间）

# 进程内缓存的已校准 KDF 参数：{("scrypt"/"argon2"): (kdf_id, a, b, c)}
_KDF_PARAMS_CACHE = {}

# 解密时直接打印到终端的文本类型与上限
TEXT_EXT = {".txt", ".md", ".csv", ".log", ".json", ".ini", ".conf",
            ".cfg", ".yaml", ".yml", ".py", ".html", ".xml", ".tex"}
TEXT_PRINT_LIMIT = 64 * 1024

# 密码重试
MAX_RETRIES = 5
RETRY_BASE_DELAY = 2  # 秒


class VaultLocked(Exception):
    """连续密码错误达上限——可恢复异常。

    菜单模式下捕获后返回菜单（程序不退出）；CLI 模式下转为退出码 1。
    """


# ───────────────────────── ANSI 终端样式（零依赖） ─────────────────────────

_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_RED = "\033[31m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"
_BLUE = "\033[34m"
_MAGENTA = "\033[35m"
_CYAN = "\033[36m"
_GREY = "\033[90m"

_COLOR = False          # 由 _init_colors() 决定
_NO_COLOR_FLAG = False  # CLI --no-color


def _init_colors():
    """检测并启用 ANSI 颜色。非 TTY、NO_COLOR、--no-color 时自动禁用。"""
    global _COLOR
    if _NO_COLOR_FLAG or os.environ.get("NO_COLOR") is not None:
        _COLOR = False
        return
    if not (hasattr(sys.stdout, "isatty") and sys.stdout.isatty()):
        _COLOR = False
        return
    if _IS_WINDOWS:
        try:
            k = ctypes.WinDLL("kernel32")
            k.GetStdHandle.restype = ctypes.c_void_p
            h = k.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
            mode = ctypes.c_ulong()
            if k.GetConsoleMode(ctypes.c_void_p(h), ctypes.byref(mode)):
                # ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
                k.SetConsoleMode(ctypes.c_void_p(h), mode.value | 0x0004)
        except Exception:
            pass
    _COLOR = True


def _c(text, *codes):
    """给文本套上 ANSI 颜色/样式（未启用颜色时原样返回）。"""
    if not _COLOR or not codes:
        return text
    return "".join(codes) + text + _RESET


def _rule(char="─", color=_CYAN, width=54):
    print(_c(char * width, color))


def _banner(subtitle=""):
    """统一的标题横幅。"""
    _rule("━", _CYAN)
    print("  " + _c("🗄️  Vault 保险库", _BOLD) + _c(f"   v{__version__}", _GREY))
    if subtitle:
        print("  " + _c(subtitle, _GREY))
    _rule("━", _CYAN)


def _ok(msg):
    print(_c("✅ " + msg, _GREEN))


def _warn(msg):
    print(_c("⚠️  " + msg, _YELLOW))


def _err(msg):
    print(_c("❌ " + msg, _RED))


def _info(msg):
    print(_c("ℹ️  " + msg, _BLUE))


# ───────────────────────── 密码强度评估 ─────────────────────────

def _password_entropy_bits(pw):
    """粗略估算密码熵（按字符池大小×长度）。仅用于给用户直观反馈。"""
    if not pw:
        return 0.0
    pool = 0
    if any(c.islower() for c in pw):
        pool += 26
    if any(c.isupper() for c in pw):
        pool += 26
    if any(c.isdigit() for c in pw):
        pool += 10
    if any(c == " " for c in pw):
        pool += 1
    if any((not c.isalnum()) and c != " " for c in pw):
        pool += 33
    if pool == 0:
        return 0.0
    return len(pw) * math.log2(pool)


def _strength_bar(pw):
    """返回一行可视化的密码强度条。"""
    bits = _password_entropy_bits(pw)
    if bits < 40:
        label, color = "弱", _RED
    elif bits < 60:
        label, color = "中", _YELLOW
    elif bits < 80:
        label, color = "强", _GREEN
    else:
        label, color = "很强", _GREEN
    filled = max(0, min(20, int(bits / 5)))
    bar = "█" * filled + "░" * (20 - filled)
    return f"  强度 {_c(bar, color)} {_c(label, color)}  (仅长度与字符种类提示，非密码熵)"


# ───────────────────────── 日志 ─────────────────────────

def _setup_logging():
    """初始化操作日志（仅记录操作类型和时间，不记录密码或内容）。"""
    try:
        logging.basicConfig(
            filename=str(LOG_FILE),
            level=logging.INFO,
            format="%(asctime)s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
    except Exception:
        pass


def _log(action):
    """写入一条操作日志，异常不影响主流程。"""
    try:
        logging.info(action)
    except Exception:
        pass


# ───────────────────────── 平台检查 ─────────────────────────

def _check_platform():
    """确保当前平台有可用的加密后端。"""
    if not _IS_WINDOWS and not _HAS_CRYPTOGRAPHY:
        _err("非 Windows 系统需要安装 cryptography 库：")
        print("   pip install cryptography")
        print("   （Windows 使用内置 bcrypt.dll，无需额外安装）")
        sys.exit(1)


# ───────────────────────── 密钥派生 ─────────────────────────

def _password_material(password, keyfile_hash):
    material = password.encode("utf-8") if isinstance(password, str) else bytes(password)
    if keyfile_hash:
        material = material + keyfile_hash
    return material


def derive_key_scrypt(password, salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P,
                      keyfile_hash=None):
    """scrypt 派生 32 字节密钥。

    password 可以是 str 或 bytes。若提供 keyfile_hash（SHA-256 摘要），
    则把它拼到密码材料之后实现"密码 + 密钥文件"双因子。
    maxmem 按 N、r 动态计算，使任意（合法）参数都能工作。
    """
    _validate_kdf(1, n, r, p)
    material = _password_material(password, keyfile_hash)
    maxmem = 128 * n * r + (1 << 24)  # 实际需求 + 16 MB 余量
    return hashlib.scrypt(
        material, salt=salt, n=n, r=r, p=p, dklen=32, maxmem=maxmem,
    )


def derive_key_argon2id(password, salt, time_cost, memory_cost_kib, parallelism,
                        keyfile_hash=None):
    """Argon2id 派生 32 字节密钥（需 argon2-cffi）。"""
    if not _HAS_ARGON2:
        raise ValueError("此库使用 Argon2id 加密，请先安装：pip install argon2-cffi")
    material = _password_material(password, keyfile_hash)
    return _argon2_raw(
        secret=material, salt=salt, time_cost=time_cost,
        memory_cost=memory_cost_kib, parallelism=parallelism,
        hash_len=32, type=_Argon2Type.ID,
    )


def _derive_key(kdf_id, password, salt, a, b, c, keyfile_hash=None):
    """按 kdf_id 分派密钥派生。

    kdf_id=1 scrypt：a=N, b=r, c=p（走 derive_key_scrypt，便于测试替身）。
    kdf_id=2 argon2id：a=time_cost, b=memory_cost(KiB), c=parallelism。
    """
    if kdf_id == 1:
        return derive_key_scrypt(password, salt, a, b, c, keyfile_hash)
    if kdf_id == 2:
        return derive_key_argon2id(password, salt, a, b, c, keyfile_hash)
    raise ValueError("未知的 KDF id")


def _validate_kdf(kdf_id, a, b, c):
    _validate_container_kdf(kdf_id, a, b, c)
    if kdf_id == 2 and not _HAS_ARGON2:
        raise ValueError('Argon2id unavailable; install argon2-cffi. No KDF downgrade performed.')


def _calibrate_kdf(kind):
    """校准 KDF 参数到约 KDF_TARGET_SECONDS。返回 (kdf_id, a, b, c)。"""
    salt = b"calibration-salt"
    if kind == "argon2" and _HAS_ARGON2:
        mem = 1 << 16  # 64 MiB（KiB）
        while True:
            t0 = time.perf_counter()
            _derive_key(2, "calib", salt, ARGON2_TIME_COST, mem, ARGON2_PARALLELISM)
            if time.perf_counter() - t0 >= KDF_TARGET_SECONDS or mem >= ARGON2_MEM_CAP_KIB:
                break
            mem <<= 1
        return (2, ARGON2_TIME_COST, min(mem, ARGON2_MEM_CAP_KIB), ARGON2_PARALLELISM)
    # scrypt
    n = 1 << 14
    while True:
        t0 = time.perf_counter()
        _derive_key(1, "calib", salt, n, SCRYPT_R, SCRYPT_P)
        if time.perf_counter() - t0 >= KDF_TARGET_SECONDS or n >= SCRYPT_N_CAP:
            break
        n <<= 1
    return (1, min(n, SCRYPT_N_CAP), SCRYPT_R, SCRYPT_P)


def _get_kdf_params(kind="scrypt"):
    """取已校准的 KDF 参数（进程内缓存，避免每次加密都重新校准）。"""
    if kind == "argon2" and not _HAS_ARGON2:
        raise ValueError(
            "已请求 Argon2id，但本机未安装 argon2-cffi；"
            "请安装后重试，或显式选择 --kdf scrypt。"
        )
    if kind not in _KDF_PARAMS_CACHE:
        print(_c(f"⏳ 正在校准密钥派生强度（{kind}，目标约 {KDF_TARGET_SECONDS}s）...", _GREY))
        _KDF_PARAMS_CACHE[kind] = _calibrate_kdf(kind)
        kid, a, b, c = _KDF_PARAMS_CACHE[kind]
        if kid == 1:
            print(_c(f"   scrypt N=2^{a.bit_length()-1}, r={b}（约 {128*a*b//1024//1024} MB/次）", _GREY))
        else:
            print(_c(f"   Argon2id t={a}, m={b//1024} MiB, p={c}", _GREY))
    return _KDF_PARAMS_CACHE[kind]


def _bucket_size(visible_len):
    """根据"可见层"长度算出容器目标总大小。

    关键不变量：总大小只由可见层（slot0 / 诱饵）决定，与隐藏层是否存在、多大无关。
    这样尾部大小不会泄露隐藏卷的存在——这是似真否认成立的前提。
    同时保证有"与可见内容相当"的自由空间（≈visible_len），让每个库都"可能藏着"隐藏卷。
    """
    target = max(visible_len * 2, PAD_FLOOR)
    if target <= 64 * 1024 * 1024:
        p = PAD_FLOOR
        while p < target:
            p <<= 1
        return p
    step = 16 * 1024 * 1024
    return ((target + step - 1) // step) * step


def derive_key_pbkdf2(password, salt):  # 仅用于兼容旧版 VAULT01
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 600000)


# ───────────────────────── 密钥文件 ─────────────────────────

def _keyfile_hash(path):
    """读取密钥文件并返回其 SHA-256 摘要。空文件视为错误。"""
    data = Path(path).expanduser().read_bytes()
    if not data:
        raise ValueError("密钥文件为空，无法作为第二因子")
    return hashlib.sha256(data).digest()


def _prompt_keyfile_for_encrypt(keyfile_path):
    """加密时（可选）获取密钥文件摘要。返回摘要 bytes 或 None。"""
    if keyfile_path:
        h = _keyfile_hash(keyfile_path)
        _ok(f"已使用密钥文件：{keyfile_path}")
        return h
    ans = input("是否使用密钥文件（双因子：密码 + 文件）？[y/N]: ").strip().lower()
    if ans not in ("y", "yes"):
        return None
    while True:
        path = input("密钥文件路径（任意文件，如一张照片）: ").strip().strip('"')
        if not path:
            return None
        try:
            h = _keyfile_hash(path)
            _ok("密钥文件已绑定。今后解密必须同时提供它。")
            return h
        except Exception as e:
            _err(f"读取失败：{e}，请重试（直接回车放弃）。")


def _prompt_keyfile_for_decrypt(blob, keyfile_path):
    """解密时按需获取密钥文件摘要。

    若库头声明需要密钥文件（FLAG_KEYFILE），则必须提供。
    """
    needs = blob[:7] == MAGIC_V3 and bool(blob[7] & FLAG_KEYFILE)
    if keyfile_path:
        return _keyfile_hash(keyfile_path)
    if not needs:
        return None
    print(_c("🔑 此保险库启用了密钥文件（双因子），必须提供它才能解密。", _MAGENTA))
    while True:
        path = input("密钥文件路径: ").strip().strip('"')
        if not path:
            _err("必须提供密钥文件。")
            continue
        try:
            return _keyfile_hash(path)
        except Exception as e:
            _err(f"读取失败：{e}，请重试。")


# ───────────────────────── 内存清除 / 锁页 ─────────────────────────

def _secure_zero(buf):
    """用 memset 快速清零 bytearray（比逐字节赋值快得多）。"""
    if not isinstance(buf, bytearray) or len(buf) == 0:
        return
    try:
        ctypes.memset((ctypes.c_char * len(buf)).from_buffer(buf), 0, len(buf))
    except Exception:
        for i in range(len(buf)):
            buf[i] = 0


def _clear_bytes(data):
    """尽力清零内存中的敏感数据。bytearray 可靠清除；bytes/str 受 Python 限制无法保证。"""
    if data is None:
        return
    if isinstance(data, bytearray):
        _secure_zero(data)


def _lock_pages(buf):
    """尽力把明文缓冲区锁进物理内存，防止被换页到 pagefile/swap。

    返回一个句柄（dict）供 _unlock_pages 释放；失败返回 None。
    局限：Python GC 可能在别处复制对象，锁不住所有副本；但锁住主缓冲区
    已消除绝大部分 pagefile 泄露风险。
    """
    if not isinstance(buf, bytearray) or len(buf) == 0:
        return None
    try:
        view = (ctypes.c_char * len(buf)).from_buffer(buf)
        addr = ctypes.addressof(view)
        size = len(buf)
        locked = False
        if _IS_WINDOWS:
            k = ctypes.WinDLL("kernel32")
            k.VirtualLock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            k.VirtualLock.restype = ctypes.c_int
            # 尝试放宽工作集上限，提升可锁定的页数（best-effort）
            try:
                k.GetCurrentProcess.restype = ctypes.c_void_p
                proc = k.GetCurrentProcess()
                k.SetProcessWorkingSetSize.argtypes = [
                    ctypes.c_void_p, ctypes.c_size_t, ctypes.c_size_t]
                want = max(size + (1 << 20), 8 << 20)
                k.SetProcessWorkingSetSize(proc, ctypes.c_size_t(want),
                                           ctypes.c_size_t(want * 2))
            except Exception:
                pass
            locked = bool(k.VirtualLock(ctypes.c_void_p(addr), ctypes.c_size_t(size)))
        else:
            libc = ctypes.CDLL(None, use_errno=True)
            libc.mlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            locked = (libc.mlock(ctypes.c_void_p(addr), ctypes.c_size_t(size)) == 0)
        return {"view": view, "addr": addr, "size": size, "locked": locked}
    except Exception:
        return None


def _unlock_pages(handle):
    """解锁 _lock_pages 锁定的内存并释放缓冲区视图。"""
    if not handle:
        return
    try:
        if handle.get("locked"):
            if _IS_WINDOWS:
                k = ctypes.WinDLL("kernel32")
                k.VirtualUnlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
                k.VirtualUnlock(ctypes.c_void_p(handle["addr"]),
                                ctypes.c_size_t(handle["size"]))
            else:
                libc = ctypes.CDLL(None, use_errno=True)
                libc.munlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
                libc.munlock(ctypes.c_void_p(handle["addr"]),
                             ctypes.c_size_t(handle["size"]))
    except Exception:
        pass
    finally:
        handle["view"] = None  # 释放对 bytearray 的缓冲区导出


# ───────────────────────── 终端清屏 ─────────────────────────

def _clear_terminal():
    """清除终端屏幕及回滚缓冲区，防止明文残留在终端历史中。"""
    if _IS_WINDOWS:
        os.system("cls")
    else:
        os.system("clear")
    # ANSI 转义：清屏 + 清回滚 + 光标归位（Windows Terminal / 新版 cmd 均支持）
    print("\033[2J\033[3J\033[H", end="", flush=True)


# ───────────────────────── 紧急销毁热键 ─────────────────────────

def _pause_or_panic(prompt, panic_cb):
    """显示 prompt 并等待按键：

      - Enter           → 正常返回
      - Ctrl+X (\\x18)   → 调用 panic_cb（紧急销毁，通常不会返回）
      - Ctrl+C (\\x03)   → 抛 KeyboardInterrupt（走正常清理）

    单线程逐键读取，避免与 input() 抢 stdin 造成竞态。无 TTY 时退化为 input()。
    """
    sys.stdout.write(prompt)
    sys.stdout.flush()

    # 无交互终端（重定向 / pythonw）时退化为普通 input，避免阻塞
    if not (hasattr(sys.stdin, "isatty") and sys.stdin.isatty()):
        try:
            input()
        except EOFError:
            pass
        return

    if _IS_WINDOWS:
        try:
            import msvcrt
        except ImportError:
            input()
            return
        while True:
            ch = msvcrt.getwch()
            if ch in ("\r", "\n"):
                sys.stdout.write("\n")
                return
            if ch == "\x18":      # Ctrl+X
                panic_cb()
                return
            if ch == "\x03":      # Ctrl+C
                raise KeyboardInterrupt
            # 其它键忽略
    else:
        if not (hasattr(sys.stdin, "isatty") and sys.stdin.isatty()):
            input()
            return
        import termios
        import tty
        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
        try:
            tty.setraw(fd)
            while True:
                ch = sys.stdin.read(1)
                if ch in ("\r", "\n"):
                    return
                if ch == "\x18":
                    panic_cb()
                    return
                if ch == "\x03":
                    raise KeyboardInterrupt
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)
            sys.stdout.write("\n")


# ───────────────────────── 剪贴板（取密码 + 自动清除） ─────────────────────────

_clipboard_lock = threading.RLock()
_clipboard_marker = None


def _set_clipboard_data(user, kernel, fmt, data):
    """Transfer a moveable block only on success. Windows owns it thereafter."""
    handle = kernel.GlobalAlloc(0x0002, len(data))  # GMEM_MOVEABLE
    if not handle:
        return False
    try:
        ptr = kernel.GlobalLock(handle)
        if not ptr:
            return False
        try:
            ctypes.memmove(ptr, data, len(data))
        finally:
            kernel.GlobalUnlock(handle)
        if not user.SetClipboardData(fmt, handle):
            return False
        handle = None
        return True
    finally:
        if handle:
            kernel.GlobalFree(handle)


def _windows_clipboard(text):
    """An empty string requests a conditional clear, never a new clipboard item."""
    global _clipboard_marker
    if not text and _clipboard_marker is None:
        return True
    u = ctypes.WinDLL("user32")
    k = ctypes.WinDLL("kernel32")
    ptr = ctypes.c_void_p
    u.OpenClipboard.argtypes = [ptr]
    u.GetClipboardSequenceNumber.restype = ctypes.c_uint32
    u.GetClipboardOwner.restype = ptr
    k.GlobalLock.argtypes = k.GlobalUnlock.argtypes = [ptr]
    k.GlobalLock.restype = ptr
    if not text:
        fmt, marker, sequence, owner = _clipboard_marker
        u.GetClipboardData.argtypes = [ctypes.c_uint]
        u.GetClipboardData.restype = ptr
        k.GlobalSize.argtypes = [ptr]
        k.GlobalSize.restype = ctypes.c_size_t
        for attempt in range(6):
            if u.OpenClipboard(None):
                break
            if attempt < 5:
                time.sleep(0.02)
        else:
            return False
        try:
            # Never request data from a later owner. A delayed format may block
            # GetClipboardData even if it has the same name as our marker.
            current = u.GetClipboardSequenceNumber()
            if not current:
                return False
            if (current != sequence or u.GetClipboardOwner() not in (None, 0, owner)
                    or not u.IsClipboardFormatAvailable(fmt)):
                _clipboard_marker = None
                return True
            handle = u.GetClipboardData(fmt)
            size = k.GlobalSize(handle) if handle else 0
            if not size:
                return False
            if size >= len(marker):
                address = k.GlobalLock(handle)
                if not address:
                    return False
                try:
                    ours = ctypes.string_at(address, len(marker)) == marker
                finally:
                    k.GlobalUnlock(handle)
                if ours and not u.EmptyClipboard():
                    return False
            _clipboard_marker = None
            return True
        finally:
            u.CloseClipboard()

    u.RegisterClipboardFormatW.argtypes = [ctypes.c_wchar_p]
    exclude = u.RegisterClipboardFormatW("ExcludeClipboardContentFromMonitorProcessing")
    history = u.RegisterClipboardFormatW("CanIncludeInClipboardHistory")
    if not exclude or not history:
        return False
    # Windows accepts arbitrary bytes in the exclusion format. Use a per-copy
    # marker so another copy (even of identical text) survives our cleanup.
    marker = secrets.token_bytes(16)
    data = text.encode("utf-16-le") + b"\0\0"
    k.GlobalAlloc.restype = ptr
    k.GlobalAlloc.argtypes = [ctypes.c_uint, ctypes.c_size_t]
    k.GlobalFree.argtypes = [ptr]
    k.GlobalFree.restype = ptr
    u.SetClipboardData.argtypes = [ctypes.c_uint, ptr]
    u.SetClipboardData.restype = ptr
    # EmptyClipboard needs a non-NULL owner for SetClipboardData. HWND_MESSAGE
    # creates a message-only window even when there is no console window.
    u.CreateWindowExW.restype = ptr
    u.DestroyWindow.argtypes = [ptr]
    owner = u.CreateWindowExW(0, "STATIC", None, 0, 0, 0, 0, 0, ptr(-3), None, None, None)
    if not owner:
        return False
    try:
        if not u.OpenClipboard(owner):
            return False
        try:
            if not u.EmptyClipboard():
                return False
            _clipboard_marker = None
            # Only publish CF_UNICODETEXT (13) after both exclusions succeed.
            for fmt, block in ((exclude, marker), (history, b"\0" * 4), (13, data)):
                if not _set_clipboard_data(u, k, fmt, block):
                    u.EmptyClipboard()
                    return False
            sequence = u.GetClipboardSequenceNumber()
            if not sequence:
                u.EmptyClipboard()
                return False
            _clipboard_marker = (exclude, marker, sequence, owner)
        finally:
            u.CloseClipboard()
        # Include any formats synthesized on close, but never adopt the
        # sequence number of a subsequent writer once we release the clipboard.
        closed_sequence = u.GetClipboardSequenceNumber()
        if closed_sequence and closed_sequence != sequence and u.GetClipboardOwner() == owner:
            _clipboard_marker = (exclude, marker, closed_sequence, owner)
        return True
    finally:
        u.DestroyWindow(owner)


def _copy_to_clipboard(text):
    """复制文本到系统剪贴板。成功返回 True。"""
    if _IS_WINDOWS:
        try:
            with _clipboard_lock:
                return _windows_clipboard(text)
        except Exception:
            return False
    # macOS / Linux
    for cmd in (["pbcopy"], ["xclip", "-selection", "clipboard"],
                ["xsel", "--clipboard", "--input"]):
        try:
            subprocess.run(cmd, input=text.encode("utf-8"), check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        except Exception:
            continue
    return False


_CLIPBOARD_WARNING = "未能确认剪贴板已清除，请检查本次复制的内容是否仍在。"


def _clear_owned_clipboard(*, report=True):
    if _IS_WINDOWS and _clipboard_marker is not None:
        if _copy_to_clipboard(""):
            return True
        if report:
            _warn(_CLIPBOARD_WARNING)
        return False


def _finish_panic(message, clipboard_result):
    _clear_terminal()
    print(_c(message, _RED, _BOLD))
    if clipboard_result is False:
        _warn(_CLIPBOARD_WARNING)
    elif clipboard_result:
        _info("本次剪贴板内容已清除或已被替换。")
    sys.stdout.flush()
    os._exit(2)


def _clear_clipboard_later(seconds):
    """An earlier timeout must not clear a subsequent copy."""
    marker = _clipboard_marker
    def worker():
        time.sleep(seconds)
        with _clipboard_lock:
            if marker is _clipboard_marker:
                if marker is not None:
                    _clear_owned_clipboard()
                else:
                    _copy_to_clipboard("")
    threading.Thread(target=worker, daemon=True).start()


# ───────────────────────── 安全删除 ─────────────────────────

def _is_reparse_point(file_stat):
    flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(flag and (getattr(file_stat, "st_file_attributes", 0) & flag))


def _validate_secure_delete_file(filepath):
    filepath = Path(filepath)
    file_stat = filepath.lstat()
    if stat.S_ISLNK(file_stat.st_mode) or _is_reparse_point(file_stat):
        raise ValueError(f"拒绝安全删除链接或重解析点: {filepath}")
    if not stat.S_ISREG(file_stat.st_mode):
        raise ValueError(f"安全删除只接受普通文件: {filepath}")
    if file_stat.st_nlink != 1:
        raise ValueError(f"拒绝安全删除具有多个硬链接的文件: {filepath}")
    return file_stat


def _validate_secure_delete_dir(dirpath):
    dirpath = Path(dirpath)
    dir_stat = dirpath.lstat()
    if stat.S_ISLNK(dir_stat.st_mode) or _is_reparse_point(dir_stat):
        raise ValueError(f"拒绝安全删除链接或重解析目录: {dirpath}")
    if not stat.S_ISDIR(dir_stat.st_mode):
        raise ValueError(f"安全删除目录需要普通目录: {dirpath}")
    return dir_stat


def _secure_file_identity(file_stat):
    return (
        file_stat.st_dev,
        file_stat.st_ino,
        file_stat.st_mode,
        file_stat.st_nlink,
        file_stat.st_size,
    )


def _preflight_secure_delete_dir(dirpath):
    root = Path(dirpath)
    try:
        root_stat = _validate_secure_delete_dir(root)
    except FileNotFoundError:
        return None
    root_resolved = root.resolve(strict=True)
    root_key = os.path.normcase(str(root_resolved))
    files = []
    directories = [(root, (root_stat.st_dev, root_stat.st_ino))]

    def visit(current):
        with os.scandir(current) as entries:
            for entry in sorted(entries, key=lambda item: item.name):
                path = Path(entry.path)
                path_stat = path.lstat()
                if stat.S_ISLNK(path_stat.st_mode) or _is_reparse_point(path_stat):
                    raise ValueError(f"拒绝安全删除包含链接或重解析点的目录: {path}")
                resolved_key = os.path.normcase(str(path.resolve(strict=True)))
                try:
                    contained = os.path.commonpath((root_key, resolved_key)) == root_key
                except ValueError:
                    contained = False
                if not contained:
                    raise ValueError(f"安全删除路径越出目标目录: {path}")
                if stat.S_ISDIR(path_stat.st_mode):
                    directories.append((path, (path_stat.st_dev, path_stat.st_ino)))
                    visit(path)
                elif stat.S_ISREG(path_stat.st_mode):
                    if path_stat.st_nlink != 1:
                        raise ValueError(f"拒绝安全删除具有多个硬链接的文件: {path}")
                    files.append((path, _secure_file_identity(path_stat)))
                else:
                    raise ValueError(f"安全删除目录包含非普通文件: {path}")

    visit(root)
    return files, directories


def secure_delete(filepath, _expected_identity=None):
    """覆写一遍随机数据后删除。
    注意：在 SSD 上由于磨损均衡/TRIM，覆写不保证抹掉原始数据，
    真正可靠的做法是"明文尽量不落盘"。机械硬盘上一遍随机即足够。"""
    filepath = Path(filepath)
    try:
        file_stat = _validate_secure_delete_file(filepath)
    except FileNotFoundError:
        if _expected_identity is not None:
            raise
        return
    identity = _secure_file_identity(file_stat)
    if _expected_identity is not None and identity != _expected_identity:
        raise RuntimeError(f"安全删除文件在预检后发生变化: {filepath}")
    with open(filepath, "r+b", buffering=0) as fh:
        opened_stat = os.fstat(fh.fileno())
        if _secure_file_identity(opened_stat) != identity:
            raise RuntimeError(f"安全删除打开的文件与预检对象不一致: {filepath}")
        remaining = max(file_stat.st_size, 512)
        while remaining:
            size = min(remaining, 1024 * 1024)
            fh.write(secrets.token_bytes(size))
            remaining -= size
        fh.flush()
        os.fsync(fh.fileno())
    filepath.unlink()


def secure_delete_dir(dirpath):
    dirpath = Path(dirpath)
    preflight = _preflight_secure_delete_dir(dirpath)
    if preflight is None:
        return
    files, directories = preflight
    for filepath, identity in files:
        secure_delete(filepath, _expected_identity=identity)
    for directory, identity in reversed(directories):
        current_stat = _validate_secure_delete_dir(directory)
        if (current_stat.st_dev, current_stat.st_ino) != identity:
            raise RuntimeError(f"安全删除目录在预检后发生变化: {directory}")
        directory.rmdir()


# ───────────────────── AES-256-GCM / AES-256-CBC ─────────────────────

if _IS_WINDOWS:
    # ── Windows CNG (bcrypt.dll) 实现 ──

    class _AUTHINFO(ctypes.Structure):
        _fields_ = [
            ("cbSize", ctypes.c_ulong), ("dwInfoVersion", ctypes.c_ulong),
            ("pbNonce", ctypes.c_void_p), ("cbNonce", ctypes.c_ulong),
            ("pbAuthData", ctypes.c_void_p), ("cbAuthData", ctypes.c_ulong),
            ("pbTag", ctypes.c_void_p), ("cbTag", ctypes.c_ulong),
            ("pbMacContext", ctypes.c_void_p), ("cbMacContext", ctypes.c_ulong),
            ("cbAAD", ctypes.c_ulong), ("cbData", ctypes.c_ulonglong),
            ("dwFlags", ctypes.c_ulong),
        ]

    def _aes_gcm(mode, key, nonce, data, aad=b"", tag=None):
        bcrypt = ctypes.WinDLL("bcrypt")
        hAlg = ctypes.c_void_p()
        hKey = ctypes.c_void_p()

        if bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(hAlg), "AES", None, 0) != 0:
            raise OSError("OpenAlgorithmProvider failed")
        try:
            prop = "ChainingMode".encode("utf-16-le") + b"\x00\x00"
            val = "ChainingModeGCM".encode("utf-16-le") + b"\x00\x00"
            if bcrypt.BCryptSetProperty(hAlg, prop, val, len(val), 0) != 0:
                raise OSError("SetProperty GCM failed")

            key_buf = (ctypes.c_ubyte * len(key)).from_buffer_copy(key)
            if bcrypt.BCryptGenerateSymmetricKey(
                hAlg, ctypes.byref(hKey), None, 0, key_buf, len(key), 0
            ) != 0:
                raise OSError("GenerateSymmetricKey failed")
            try:
                nonce_buf = (ctypes.c_ubyte * len(nonce)).from_buffer_copy(nonce)
                tag_buf = (ctypes.c_ubyte * 16)()
                if mode == "decrypt":
                    if tag is None or len(tag) != 16:
                        raise OSError("bad tag")
                    ctypes.memmove(tag_buf, tag, 16)
                aad_buf = (ctypes.c_ubyte * len(aad)).from_buffer_copy(aad) if aad else None

                info = _AUTHINFO()
                info.cbSize = ctypes.sizeof(_AUTHINFO)
                info.dwInfoVersion = 1
                info.pbNonce = ctypes.cast(nonce_buf, ctypes.c_void_p)
                info.cbNonce = len(nonce)
                info.pbTag = ctypes.cast(tag_buf, ctypes.c_void_p)
                info.cbTag = 16
                if aad_buf is not None:
                    info.pbAuthData = ctypes.cast(aad_buf, ctypes.c_void_p)
                    info.cbAuthData = len(aad)

                in_buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data) if data else (ctypes.c_ubyte * 0)()
                out_buf = (ctypes.c_ubyte * len(data))()
                out_len = ctypes.c_ulong(0)
                fn = bcrypt.BCryptEncrypt if mode == "encrypt" else bcrypt.BCryptDecrypt

                st = fn(hKey, in_buf, len(data), ctypes.byref(info), None, 0,
                        out_buf, len(data), ctypes.byref(out_len), 0)
                if st != 0:
                    raise OSError(f"{mode} failed: {st & 0xffffffff:#x}")

                result = bytes(out_buf[:out_len.value])
                if mode == "encrypt":
                    return result, bytes(tag_buf)
                return result
            finally:
                bcrypt.BCryptDestroyKey(hKey)
        finally:
            bcrypt.BCryptCloseAlgorithmProvider(hAlg, 0)

    def _aes_cbc_decrypt(ciphertext, key, iv):
        """旧版 AES-256-CBC 解密（仅用于兼容 VAULT01）。"""
        bcrypt = ctypes.WinDLL("bcrypt")
        hAlg = ctypes.c_void_p()
        hKey = ctypes.c_void_p()
        if bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(hAlg), "AES", None, 0) != 0:
            raise OSError("OpenAlgorithm failed")
        try:
            prop = "ChainingMode".encode("utf-16-le") + b"\x00\x00"
            val = "ChainingModeCBC".encode("utf-16-le") + b"\x00\x00"
            if bcrypt.BCryptSetProperty(hAlg, prop, val, len(val), 0) != 0:
                raise OSError("SetProperty CBC failed")
            key_buf = (ctypes.c_ubyte * len(key)).from_buffer_copy(key)
            if bcrypt.BCryptGenerateSymmetricKey(
                hAlg, ctypes.byref(hKey), None, 0, key_buf, len(key), 0
            ) != 0:
                raise OSError("GenerateKey failed")
            try:
                iv_buf = (ctypes.c_ubyte * len(iv)).from_buffer_copy(iv)
                iv_prop = "IV".encode("utf-16-le") + b"\x00\x00"
                if bcrypt.BCryptSetProperty(hKey, iv_prop, iv_buf, len(iv), 0) != 0:
                    raise OSError("SetProperty IV failed")
                data_buf = (ctypes.c_ubyte * len(ciphertext)).from_buffer_copy(ciphertext)
                out_len = ctypes.c_ulong(0)
                bcrypt.BCryptDecrypt(hKey, data_buf, len(ciphertext), None, None, 0,
                                     None, 0, ctypes.byref(out_len), 0)
                out_buf = (ctypes.c_ubyte * out_len.value)()
                st = bcrypt.BCryptDecrypt(hKey, data_buf, len(ciphertext), None, None, 0,
                                          out_buf, out_len.value, ctypes.byref(out_len), 0)
                if st != 0:
                    raise OSError("decrypt failed")
                return bytes(out_buf[:out_len.value])
            finally:
                bcrypt.BCryptDestroyKey(hKey)
        finally:
            bcrypt.BCryptCloseAlgorithmProvider(hAlg, 0)

else:
    # ── 跨平台实现（cryptography 库） ──

    def _aes_gcm(mode, key, nonce, data, aad=b"", tag=None):
        _check_platform()
        aesgcm = _AESGCM(key)
        if mode == "encrypt":
            result = aesgcm.encrypt(nonce, data, aad)
            return result[:-16], result[-16:]  # ciphertext, tag
        else:
            return aesgcm.decrypt(nonce, data + tag, aad)

    def _aes_cbc_decrypt(ciphertext, key, iv):
        """旧版 AES-256-CBC 解密（仅用于兼容 VAULT01）。"""
        _check_platform()
        cipher = _Cipher(_alg.AES(key), _modes.CBC(iv))
        d = cipher.decryptor()
        return d.update(ciphertext) + d.finalize()


def _try_gcm_decrypt(key, nonce, ct, aad, tag):
    """尝试 GCM 解密；认证失败（任何后端的异常）统一返回 None。"""
    try:
        return _aes_gcm("decrypt", key, nonce, ct, aad=aad, tag=tag)
    except Exception:
        return None


# ───────────────────────── 容器读写 ─────────────────────────

def _pack_vault(password, plaintext):
    """用 scrypt + AES-256-GCM 打包成 VAULT02 字节（保留：兼容与测试）。"""
    salt = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    key = derive_key_scrypt(password, salt)
    header = (MAGIC_V2
              + struct.pack(">BIII", 1, SCRYPT_N, SCRYPT_R, SCRYPT_P)
              + struct.pack(">H", len(salt)) + salt
              + struct.pack(">H", len(nonce)) + nonce)
    pt = bytes(plaintext) if isinstance(plaintext, bytearray) else plaintext
    ciphertext, tag = _aes_gcm("encrypt", key, nonce, pt, aad=header)
    return header + tag + struct.pack(">Q", len(ciphertext)) + ciphertext


def _unpack_vault(password, blob):
    """解密 VAULT02 或 VAULT01，返回明文字节（bytearray，方便后续清零）。失败抛 ValueError。"""
    _inspect_vault_stream(io.BytesIO(blob))
    magic = blob[:7]
    if magic == MAGIC_V2:
        pos = 7
        kdf_id, n, r, p = struct.unpack(">BIII", blob[pos:pos + 13]); pos += 13
        salt_len = struct.unpack(">H", blob[pos:pos + 2])[0]; pos += 2
        salt = blob[pos:pos + salt_len]; pos += salt_len
        nonce_len = struct.unpack(">H", blob[pos:pos + 2])[0]; pos += 2
        nonce = blob[pos:pos + nonce_len]; pos += nonce_len
        header = blob[:pos]
        tag = blob[pos:pos + 16]; pos += 16
        ct_len = struct.unpack(">Q", blob[pos:pos + 8])[0]; pos += 8
        ciphertext = blob[pos:pos + ct_len]
        if kdf_id != 1:
            raise ValueError("unknown KDF id")
        _validate_kdf(kdf_id, n, r, p)
        key = derive_key_scrypt(password, salt, n=n, r=r, p=p)
        pt = _try_gcm_decrypt(key, nonce, ciphertext, header, tag)
        if pt is None:
            raise ValueError("密码错误或文件已被篡改")
        return bytearray(pt)

    if magic == MAGIC_V1:
        pos = 7
        salt_len = struct.unpack(">I", blob[pos:pos + 4])[0]; pos += 4
        salt = blob[pos:pos + salt_len]; pos += salt_len
        iv_len = struct.unpack(">I", blob[pos:pos + 4])[0]; pos += 4
        iv = blob[pos:pos + iv_len]; pos += iv_len
        data_len = struct.unpack(">I", blob[pos:pos + 4])[0]; pos += 4
        ciphertext = blob[pos:pos + data_len]
        key = derive_key_pbkdf2(password, salt)
        try:
            padded = _aes_cbc_decrypt(ciphertext, key[:32], iv)
            pad_len = padded[-1]
            if pad_len < 1 or pad_len > 16 or padded[-pad_len:] != bytes([pad_len]) * pad_len:
                raise ValueError
            return bytearray(padded[:-pad_len])
        except Exception:
            raise ValueError("密码错误或文件损坏")

    raise ValueError("文件格式无法识别")


def _pack_vault_v3(real_password, real_plaintext, *,
                   decoy_password=None, decoy_plaintext=None,
                   keyfile_hash=None, kdf=None):
    """打包成 VAULT03 双槽容器（含尺寸分桶 + 密文内填充的隐藏层）。

    布局：
      header_prefix = MAGIC(7) + flags(1) + KDF 参数(13: id,a,b,c)   = 21 bytes
      slot0 = salt_len(2)+salt(32) + nonce_len(2)+nonce(12)
              + tag(16) + ct_len(8) + ciphertext0                 ← 显式定长（"被交出"的那层）
      slot1 = salt(32) + nonce(12) + tag(16) + ciphertext...到 EOF ← 长度不标注（隐藏层 / 随机填充）

    关键设计：
      - 总大小 = _bucket_size(header+slot0)，只由"可见层"决定，与隐藏层无关 → 尾部大小不泄露。
      - 隐藏层明文 = 真实长度(8) + 真实数据 + 随机填充，整体加密；尾部因此被占满，
        与"纯随机填充"在密文上不可区分。
      - 若提供 decoy_*：slot0=诱饵、slot1=真实（隐藏）；否则 slot0=真实、slot1=纯随机。
      - VAULT03 的 slot1 AAD 固定为 salt1 + nonce1，读写和单槽更新都须沿用此格式。
    """
    if kdf is None:
        kdf = (1, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    kdf_id, a, b, c = kdf

    flags = FLAG_COMPRESSED
    if keyfile_hash:
        flags |= FLAG_KEYFILE
    header_prefix = MAGIC_V3 + bytes([flags]) + struct.pack(">BIII", kdf_id, a, b, c)

    if decoy_password is not None:
        s0_pw, s0_pt = decoy_password, decoy_plaintext
        s1_pw, s1_pt = real_password, real_plaintext
    else:
        s0_pw, s0_pt = real_password, real_plaintext
        s1_pw, s1_pt = None, None

    # ── slot0（定长、可被交出的一层） ──
    salt0 = secrets.token_bytes(32)
    nonce0 = secrets.token_bytes(12)
    key0 = _derive_key(kdf_id, s0_pw, salt0, a, b, c, keyfile_hash)
    aad0 = header_prefix + salt0 + nonce0
    pt0 = bytes(s0_pt) if isinstance(s0_pt, bytearray) else s0_pt
    ct0, tag0 = _aes_gcm("encrypt", key0, nonce0, pt0, aad=aad0)
    slot0 = (struct.pack(">H", len(salt0)) + salt0
             + struct.pack(">H", len(nonce0)) + nonce0
             + tag0 + struct.pack(">Q", len(ct0)) + ct0)

    # ── 尾部目标长度：由"可见层"经分桶决定（与隐藏层无关 → 不泄露隐藏卷） ──
    visible_len = len(header_prefix) + len(slot0)
    slot1_len = max(_bucket_size(visible_len) - visible_len, 60)

    if s1_pw is None:
        # 无诱饵：尾部纯随机填充
        slot1 = secrets.token_bytes(slot1_len)
    else:
        # 有诱饵：真实层加密进尾部，并用"密文内填充"占满，使尾部长度与无诱饵时一致
        salt1 = secrets.token_bytes(32)
        nonce1 = secrets.token_bytes(12)
        key1 = _derive_key(kdf_id, s1_pw, salt1, a, b, c, keyfile_hash)
        pt1 = bytes(s1_pt) if isinstance(s1_pt, bytearray) else s1_pt
        inner_len = slot1_len - 60          # = len(明文) = len(密文)
        need = 8 + len(pt1)
        if need > inner_len:
            cap = max(0, inner_len - 8)
            raise ValueError(
                f"诱饵容量不足：真实数据约 {len(pt1)//1024} KB，但当前诱饵只能藏下约 "
                f"{cap//1024} KB。请在 decoy_source/ 放入更多/更大的诱饵文件"
                "（诱饵应不小于真实数据），再重试。")
        inner = struct.pack(">Q", len(pt1)) + pt1 + secrets.token_bytes(inner_len - need)
        ct1, tag1 = _aes_gcm("encrypt", key1, nonce1, inner, aad=salt1 + nonce1)
        slot1 = salt1 + nonce1 + tag1 + ct1

    return header_prefix + slot0 + slot1


def _unpack_vault_v3(password, blob, keyfile_hash=None):
    """解密 VAULT03。返回 (明文 bytearray, layer)。

    layer=0 表示命中 slot0（普通库的真实层 / 诱饵层）；
    layer=1 表示命中 slot1（隐藏的真实层）。失败抛 ValueError。
    """
    _inspect_vault_stream(io.BytesIO(blob))
    if blob[:7] != MAGIC_V3:
        raise ValueError("不是 VAULT03 容器")
    kdf_id, a, b, c = struct.unpack(">BIII", blob[8:21])
    _validate_kdf(kdf_id, a, b, c)
    header_prefix = blob[:21]
    pos = 21

    salt_len = struct.unpack(">H", blob[pos:pos + 2])[0]; pos += 2
    salt0 = blob[pos:pos + salt_len]; pos += salt_len
    nonce_len = struct.unpack(">H", blob[pos:pos + 2])[0]; pos += 2
    nonce0 = blob[pos:pos + nonce_len]; pos += nonce_len
    tag0 = blob[pos:pos + 16]; pos += 16
    ct_len0 = struct.unpack(">Q", blob[pos:pos + 8])[0]; pos += 8
    ct0 = blob[pos:pos + ct_len0]; pos += ct_len0
    slot1_region = blob[pos:]

    # 尝试 slot0
    key0 = _derive_key(kdf_id, password, salt0, a, b, c, keyfile_hash)
    aad0 = header_prefix + salt0 + nonce0
    pt0 = _try_gcm_decrypt(key0, nonce0, ct0, aad0, tag0)
    if pt0 is not None:
        return bytearray(pt0), 0

    # 尝试 slot1（隐藏层）。若是纯随机填充，认证必然失败 → 视为填充。
    if len(slot1_region) >= 60:
        salt1 = slot1_region[0:32]
        nonce1 = slot1_region[32:44]
        tag1 = slot1_region[44:60]
        ct1 = slot1_region[60:]
        key1 = _derive_key(kdf_id, password, salt1, a, b, c, keyfile_hash)
        inner = _try_gcm_decrypt(key1, nonce1, ct1, salt1 + nonce1, tag1)
        if inner is not None and len(inner) >= 8:
            real_len = struct.unpack(">Q", inner[:8])[0]
            if real_len <= len(inner) - 8:   # 防御旧格式 / 垃圾：长度前缀必须自洽
                return bytearray(inner[8:8 + real_len]), 1

    raise ValueError("密码错误或文件已被篡改")


def _decrypt_blob(password, blob, keyfile_hash=None):
    """统一解密入口：按魔数分派到 V3 / V2 / V1。返回 (bytearray, layer)。"""
    if blob[:7] == MAGIC_V3:
        return _unpack_vault_v3(password, blob, keyfile_hash)
    return _unpack_vault(password, blob), 0


_MAX_CONTAINER_FIELD_SIZE = 4096


def _read_exact(fh, size, label):
    data = fh.read(size)
    if len(data) != size:
        raise ValueError(f"truncated {label}")
    return data


def _read_length(fh, fmt, label):
    return struct.unpack(fmt, _read_exact(fh, struct.calcsize(fmt), label))[0]


def _skip_container_field(fh, file_size, size, label, *, maximum=_MAX_CONTAINER_FIELD_SIZE):
    if size <= 0 or (maximum is not None and size > maximum):
        raise ValueError(f"invalid {label} length")
    end = fh.tell() + size
    if end > file_size:
        raise ValueError(f"truncated {label}")
    fh.seek(size, os.SEEK_CUR)


def _validate_container_kdf(kdf_id, a, b, c):
    """Validate encoded resource requirements without running a password KDF."""
    if any(type(v) is not int or v <= 0 or v > 0xffffffff for v in (a, b, c)):
        raise ValueError('invalid KDF parameters')
    if kdf_id == 1:
        if a < 2 or a & (a - 1) or a.bit_length() - 1 >= 16 * b or b * c >= 1 << 30 or 128 * a * b > MAX_KDF_MEM:
            raise ValueError('invalid scrypt parameters')
        if not ALLOW_EXPENSIVE_KDF and (c > 16 or a * b * c > 1 << 25):
            raise ValueError('KDF work budget exceeded; explicit --allow-expensive-kdf recovery required')
    elif kdf_id == 2:
        if b < 8 * c or b * 1024 > MAX_KDF_MEM:
            raise ValueError('invalid Argon2 parameters')
        if not ALLOW_EXPENSIVE_KDF and (a > 16 or c > 64 or a * b > 1 << 24):
            raise ValueError('KDF work budget exceeded; explicit --allow-expensive-kdf recovery required')
    else:
        raise ValueError('unknown KDF id')


def _inspect_vault_structure(path):
    with open(path, "rb") as stream:
        stream.seek(0, os.SEEK_END)
        file_size = stream.tell()
        stream.seek(0)
        head = stream.read(7)
        if file_size >= 16 and head not in (MAGIC_V1, MAGIC_V2, MAGIC_V3):
            stream.seek(file_size - 16)
            tail = stream.read(16)
            if tail[8:] == STEG_MAGIC:
                payload_len = struct.unpack(">Q", tail[:8])[0]
                if 0 < payload_len <= file_size - 16:
                    cover_len = file_size - 16 - payload_len
                    stream.seek(cover_len)
                    payload = stream.read(payload_len)
                    metadata = _inspect_vault_stream(io.BytesIO(payload))
                    metadata["image_carrier"] = True
                    metadata["cover_bytes"] = cover_len
                    return metadata
        stream.seek(0)
        return _inspect_vault_stream(stream)


def _inspect_vault_stream(fh):
    fh.seek(0, os.SEEK_END)
    file_size = fh.tell()
    fh.seek(0)
    magic = _read_exact(fh, 7, "vault magic")

    if magic == MAGIC_V3:
        flags = _read_exact(fh, 1, "VAULT03 flags")[0]
        if flags & ~(FLAG_KEYFILE | FLAG_COMPRESSED):
            raise ValueError("unknown VAULT03 flags")
        kdf_id, a, b, c = struct.unpack(">BIII", _read_exact(fh, 13, "VAULT03 KDF header"))
        _validate_container_kdf(kdf_id, a, b, c)
        salt_len = _read_length(fh, ">H", "VAULT03 salt length")
        _skip_container_field(fh, file_size, salt_len, "VAULT03 salt")
        nonce_len = _read_length(fh, ">H", "VAULT03 nonce length")
        _skip_container_field(fh, file_size, nonce_len, "VAULT03 nonce")
        _read_exact(fh, 16, "VAULT03 authentication tag")
        ciphertext_len = _read_length(fh, ">Q", "VAULT03 ciphertext length")
        visible_end = fh.tell() + ciphertext_len
        if visible_end > file_size:
            raise ValueError("truncated VAULT03 ciphertext")
        if file_size != _bucket_size(visible_end):
            raise ValueError("invalid VAULT03 padded container size")
        return {
            "version": 3,
            "vault_format": "VAULT03",
            "flags": flags,
            "kdf_id": kdf_id,
            "kdf_params_raw": (a, b, c),
        }

    if magic == MAGIC_V2:
        kdf_id, a, b, c = struct.unpack(">BIII", _read_exact(fh, 13, "VAULT02 KDF header"))
        if kdf_id != 1:
            raise ValueError("unknown VAULT02 KDF id")
        _validate_container_kdf(kdf_id, a, b, c)
        salt_len = _read_length(fh, ">H", "VAULT02 salt length")
        _skip_container_field(fh, file_size, salt_len, "VAULT02 salt")
        nonce_len = _read_length(fh, ">H", "VAULT02 nonce length")
        _skip_container_field(fh, file_size, nonce_len, "VAULT02 nonce")
        _read_exact(fh, 16, "VAULT02 authentication tag")
        ciphertext_len = _read_length(fh, ">Q", "VAULT02 ciphertext length")
        if fh.tell() + ciphertext_len != file_size:
            raise ValueError("truncated or malformed VAULT02 ciphertext")
        return {
            "version": 2,
            "vault_format": "VAULT02",
            "flags": None,
            "kdf_id": kdf_id,
            "kdf_params_raw": (a, b, c),
        }

    if magic == MAGIC_V1:
        salt_len = _read_length(fh, ">I", "VAULT01 salt length")
        _skip_container_field(fh, file_size, salt_len, "VAULT01 salt")
        iv_len = _read_length(fh, ">I", "VAULT01 IV length")
        if iv_len != 16:
            raise ValueError("invalid VAULT01 IV length")
        _skip_container_field(fh, file_size, iv_len, "VAULT01 IV")
        ciphertext_len = _read_length(fh, ">I", "VAULT01 ciphertext length")
        if ciphertext_len <= 0 or ciphertext_len % 16 != 0:
            raise ValueError("invalid VAULT01 ciphertext length")
        if fh.tell() + ciphertext_len != file_size:
            raise ValueError("truncated or malformed VAULT01 ciphertext")
        return {
            "version": 1,
            "vault_format": "VAULT01",
            "flags": None,
            "kdf_id": None,
            "kdf_params_raw": (),
        }

    raise ValueError("vault format not recognized")


def _preserved_kdf_for_rewrite(metadata):
    """Return an existing V2/V3 KDF tuple, or None for a legacy V1 rewrite."""
    if metadata["version"] == 1:
        return None
    kdf = (metadata["kdf_id"], *metadata["kdf_params_raw"])
    _validate_kdf(*kdf)
    return kdf


def _detected_vault_format(path):
    try:
        with open(path, "rb") as fh:
            magic = fh.read(7)
    except OSError:
        return "unknown"
    return {MAGIC_V1: "VAULT01", MAGIC_V2: "VAULT02", MAGIC_V3: "VAULT03"}.get(
        magic, "unknown"
    )


def vault_version(path):
    if not path.exists():
        return None
    try:
        return _inspect_vault_structure(path)["version"]
    except (OSError, ValueError, struct.error):
        return 0


def vault_flags(path):
    """读取 VAULT03 的标志位字节；非 V3 返回 None。"""
    if not path.exists():
        return None
    try:
        metadata = _inspect_vault_structure(path)
    except (OSError, ValueError, struct.error):
        return None
    return metadata["flags"] if metadata["version"] == 3 else None


def _kdf_metadata(kdf_id, a, b, c):
    if kdf_id == 1:
        return "scrypt", {"n": a, "r": b, "p": c}
    if kdf_id == 2:
        return "argon2id", {"time_cost": a, "memory_cost_kib": b, "parallelism": c}
    return "unknown", {"id": kdf_id, "a": a, "b": b, "c": c}


def collect_vault_info(path=None):
    """Return AI-safe vault metadata without reading or decrypting plaintext."""
    path = Path(VAULT_FILE if path is None else path)
    info = {
        "ok": False,
        "vault_file": str(path),
        "exists": path.exists(),
    }
    if not path.exists():
        info["message"] = "vault file not found"
        return info

    stat = path.stat()
    info["size"] = stat.st_size

    try:
        metadata = _inspect_vault_structure(path)
        version = metadata["version"]
        if version in (2, 3):
            a, b, c = metadata["kdf_params_raw"]
            kdf, kdf_params = _kdf_metadata(metadata["kdf_id"], a, b, c)
        else:
            kdf, kdf_params = "pbkdf2", {}
        flags = metadata["flags"] or 0
        result = {
            **info,
            "ok": True,
            "structure_valid": True,
            "vault_format": metadata["vault_format"],
            "kdf": kdf,
            "kdf_params": kdf_params,
            "keyfile_required": bool(flags & FLAG_KEYFILE),
            "compressed": bool(flags & FLAG_COMPRESSED) if version == 3 else False,
        }
        if metadata.get("image_carrier"):
            result["image_carrier"] = True
            result["cover_bytes"] = metadata["cover_bytes"]
        return result
    except (OSError, ValueError, struct.error):
        return {
            **info,
            "structure_valid": False,
            "vault_format": _detected_vault_format(path),
            "message": "vault container is truncated or malformed",
        }


def collect_doctor_info(base=None, vault_file=None):
    """Return AI-safe environment metadata without reading plaintext files."""
    explicit_vault = vault_file
    if base is None:
        base_path = BASE
        source_dir = SOURCE_DIR
        decrypted_dir = DECRYPTED_DIR
        vault_file = VAULT_FILE
        log_file = LOG_FILE
    else:
        base_path = Path(base)
        source_dir = base_path / "source"
        decrypted_dir = base_path / "decrypted"
        vault_file = base_path / "vault.enc"
        log_file = base_path / "vault.log"

    if explicit_vault is not None:
        vault_file = Path(explicit_vault)
    return {
        "ok": True,
        "base": str(base_path),
        "vault_file": str(vault_file),
        "source_exists": source_dir.exists(),
        "decrypted_exists": decrypted_dir.exists(),
        "vault_log_exists": log_file.exists(),
        "is_old_default_path": str(base_path).rstrip("\\/").lower() == "e:\\vault",
        "platform": sys.platform,
        "has_cryptography": _HAS_CRYPTOGRAPHY,
        "has_argon2": _HAS_ARGON2,
        "messages": [],
    }


def _live_file(path):
    try:
        meta = Path(path).stat()
        if stat.S_ISREG(meta.st_mode):
            return dict(text=f"在，{meta.st_size / 1024:g} KB", exists=True, bytes=meta.st_size,
                        modified=datetime.fromtimestamp(meta.st_mtime, timezone.utc).isoformat())
    except FileNotFoundError:
        return dict(text="不在", exists=False, bytes=None, modified=None)
    except OSError:
        pass
    return dict(error="文件元数据不可读或不是普通文件", modified=None)


def write_live_snapshots(output, owner_output=None, vault_file=None, base=None, *, live_carrier=None):
    """On-demand public source counts; optional private stat/log-prefix summary, never vault bytes."""
    if owner_output and not vault_file:
        raise ValueError("owner live output requires an explicit --vault-file")
    root = Path(base) if base else BASE
    if owner_output and (Path(owner_output).resolve().is_relative_to(root.resolve()) or Path(owner_output).resolve() == Path(output).resolve()):
        raise ValueError("owner live output must stay outside the public source tree and public output")
    if any(Path(p).suffix.lower() != ".json" for p in (output, owner_output) if p):
        raise ValueError("live outputs must be JSON files")
    if any(Path(src).resolve() == Path(dst).resolve() for src in (vault_file, live_carrier) if src
           for dst in (output, owner_output) if dst):
        raise ValueError("live output must not replace its vault input")
    now = datetime.now(timezone.utc).isoformat()
    names = subprocess.check_output(["git", "-C", str(root), "ls-files", "-z"]).decode("utf-8").split("\0")[:-1]
    groups = {"docs": [], "code": []}
    tests = 0
    for name in names:
        suffix = Path(name).suffix.lower()
        if suffix not in {".md", ".py", ".ps1"}:
            continue
        text = (root / name).read_text(encoding="utf-8-sig")
        groups["docs" if suffix == ".md" else "code"].append(text)
        if suffix == ".py":
            tests += sum(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_") for n in ast.walk(ast.parse(text)))
    metrics = {"tracked_files": len(names), "test_definitions": tests,
               "windows_required_packages": 0, "slot_capacity": 2}
    for group, texts in groups.items():
        metrics[group + "_files"] = len(texts)
        metrics[group + "_chars"] = sum(len(re.sub(r"\s", "", t)) for t in texts)
        metrics[group + "_words"] = sum(len(re.findall(r"[\u4e00-\u9fff]|[A-Za-z0-9_]+", t)) for t in texts)
    data = dict(v=1, inputs_sha256=hashlib.sha256("\0".join(names + groups["docs"] + groups["code"]).encode("utf-8")).hexdigest(), scope="Git 跟踪的自有 Markdown、Python、PowerShell，含测试；按夜检更新；字数不计空白，词数按汉字和英文数字串计。设计参数不是使用记录。",
                metrics=metrics, size=dict(docs_chars=metrics.pop("docs_chars"), code_chars=metrics["code_chars"],
                                           code_lines=sum(len(t.splitlines()) for t in groups["code"])), artifacts=[])
    def _atomic_write_text(dest: Path, text: str) -> None:
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_name(f".{dest.name}.{os.getpid()}.tmp")
        try:
            tmp.write_text(text, encoding="utf-8")
            os.replace(tmp, dest)
        finally:
            tmp.unlink(missing_ok=True)

    target = Path(output)
    previous = {}
    if target.exists():
        try:
            loaded = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                previous = loaded
        except (OSError, UnicodeError, json.JSONDecodeError):
            previous = {}
    old_at = previous.pop("at", None)
    prev_size = previous.get("size")
    if isinstance(prev_size, dict):
        prev_size.pop("at", None)
    at = old_at if previous == data and isinstance(old_at, str) and old_at else now
    data["at"] = data["size"]["at"] = at
    serialized = "{\n" + ",\n".join("  " + json.dumps(k) + ": " + json.dumps(v, ensure_ascii=False) for k, v in data.items()) + "\n}\n"
    existing_text = None
    if target.exists():
        try:
            existing_text = target.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            existing_text = None
    if existing_text != serialized:
        _atomic_write_text(target, serialized)
    if owner_output:
        private = dict(v=1, at=now, scope="每晚检查文件是否存在、大小和改动时间，并按旧日志统计操作次数，不打开保险箱。", metrics={})
        values = private["metrics"]
        local = _live_file(live_carrier or vault_file)
        if live_carrier:
            local.update(kind="image", standalone=_live_file(vault_file))
        values.update(local_file=local, modified=local.pop("modified"))
        if "error" in local:
            values["file_note"] = local["error"]
            if not live_carrier:
                values["local_file"] = None
        try:
            log = Path(vault_file).parent / "vault.log"
            actions = Counter(m.decode("ascii") for m in re.findall(rb"(?m)^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d \| ([A-Z_]+):", log.read_bytes()) if m in {b"INFO", b"MIGRATE", b"ENCRYPT", b"DECRYPT", b"UPDATE", b"PASSWD", b"STEG_HIDE", b"STEG_EXTRACT"})
            values.update(legacy_ops=sum(actions.values()), legacy_rows=[dict(text=k, count=v, state_text="旧日志已记载") for k, v in sorted(actions.items())],
                          log_modified=datetime.fromtimestamp(log.stat().st_mtime, timezone.utc).isoformat())
        except OSError:
            values.update(legacy_ops=None, legacy_rows=None, log_modified=None, log_note="旧日志缺失或不可读")
        _atomic_write_text(Path(owner_output), json.dumps(private, ensure_ascii=False, indent=2) + "\n")


def _ai_safe_contract(mode):
    return {
        "ok": True,
        "mode": mode,
        "safe_for_ai": True,
        "password_seen_by_ai": False,
        "plaintext_read": False,
        "plaintext_written": False,
        "decryption_attempted": False,
    }


def _risk(code, severity, message):
    return {"code": code, "severity": severity, "message": message}


def _action(action, reason, requires_password=False):
    return {
        "action": action,
        "reason": reason,
        "requires_password": bool(requires_password),
    }


def collect_vault_assessment(base=None, vault_file=None):
    """Return AI-safe vault risk assessment without decrypting or listing files."""
    if base is None:
        base_path = BASE
        vault_path = VAULT_FILE
    else:
        base_path = Path(base)
        vault_path = base_path / "vault.enc"

    if vault_file is not None:
        vault_path = Path(vault_file)
    vault = collect_vault_info(vault_path)
    environment = collect_doctor_info(base_path, vault_file=vault_path)
    risks = []
    actions = []

    vault_exists = bool(vault.get("exists"))
    vault_format = vault.get("vault_format")
    source_exists = bool(environment.get("source_exists"))
    decrypted_exists = bool(environment.get("decrypted_exists"))

    if environment.get("is_old_default_path"):
        risks.append(_risk(
            "old_default_path",
            "critical",
            "The base path is the deprecated E:\\Vault location.",
        ))
        actions.append(_action(
            "move_vault_root",
            "Use the maintained vault-tool directory before operating.",
        ))

    if decrypted_exists:
        risks.append(_risk(
            "stale_decrypted_dir",
            "warning",
            "A decrypted/ directory exists; clean it before other work.",
        ))
        actions.append(_action(
            "clean_decrypted",
            "Remove stale decrypted output before continuing.",
        ))

    if not vault_exists:
        risks.append(_risk(
            "vault_missing",
            "info",
            "No vault.enc exists in the current vault-tool directory.",
        ))
        if source_exists:
            risks.append(_risk(
                "source_ready",
                "info",
                "source/ exists; local encryption may be the next action.",
            ))
            actions.append(_action(
                "encrypt",
                "source/ exists and can be encrypted locally.",
                requires_password=True,
            ))
        else:
            actions.append(_action(
                "create_source",
                "Create source/ and add files before encryption.",
            ))
    elif not vault.get("ok") or not vault.get("structure_valid"):
        risks.append(_risk(
            "invalid_vault_structure",
            "critical",
            "The vault container is truncated or structurally malformed.",
        ))
        actions.append(_action(
            "manual_review",
            "Do not decrypt, migrate, or overwrite this vault until its container is recovered.",
        ))
    elif vault_format in ("VAULT01", "VAULT02"):
        risks.append(_risk(
            "legacy_vault_format",
            "warning",
            f"{vault_format} is readable but should be migrated to VAULT03.",
        ))
        actions.append(_action(
            "migrate",
            "Upgrade the legacy vault to VAULT03.",
            requires_password=True,
        ))
    elif vault_format == "VAULT03":
        if not vault.get("keyfile_required"):
            risks.append(_risk(
                "keyfile_not_required",
                "warning",
                "The VAULT03 file is password-only; consider adding a keyfile for higher assurance.",
            ))
            actions.append(_action(
                "consider_keyfile",
                "Re-encrypt or change credentials with a keyfile if the vault protects high-value secrets.",
                requires_password=True,
            ))
        actions.append(_action(
            "inspect_or_decrypt",
            "A modern vault exists; inspect metadata or decrypt locally only when needed.",
            requires_password=True,
        ))
    else:
        risks.append(_risk(
            "unknown_vault_format",
            "critical",
            "The vault header is unknown or malformed; manual review is required.",
        ))
        actions.append(_action(
            "manual_review",
            "Do not attempt automated operations until the vault file is reviewed.",
        ))

    if source_exists and vault_exists and vault.get("ok") and vault.get("structure_valid"):
        risks.append(_risk(
            "source_ready",
            "info",
            "source/ exists; new local encryption or merge may be appropriate.",
        ))
        actions.append(_action(
            "encrypt",
            "source/ exists and can be merged or encrypted locally.",
            requires_password=True,
        ))
    if not environment.get("has_argon2"):
        risks.append(_risk(
            "argon2_unavailable",
            "info",
            "Argon2id support is unavailable; scrypt remains usable without third-party dependencies.",
        ))

    return {
        **_ai_safe_contract("assess"),
        "vault": vault,
        "environment": environment,
        "risks": risks,
        "recommended_actions": actions,
    }


def collect_vault_plan(base=None, vault_file=None):
    """Return one deterministic next-action plan from AI-safe assessment metadata."""
    assessment = collect_vault_assessment(base, vault_file=vault_file)
    risk_codes = {risk["code"] for risk in assessment["risks"]}
    action_map = {action["action"]: action for action in assessment["recommended_actions"]}

    if ("invalid_vault_structure" in risk_codes
            or "unknown_vault_format" in risk_codes
            or "old_default_path" in risk_codes):
        decision = "manual_review"
    elif "stale_decrypted_dir" in risk_codes:
        decision = "clean_decrypted"
    elif "legacy_vault_format" in risk_codes:
        decision = "migrate"
    elif "source_ready" in risk_codes:
        decision = "encrypt"
    elif assessment["vault"].get("exists") and assessment["vault"].get("ok"):
        decision = "inspect_or_decrypt"
    else:
        decision = "create_source"

    chosen = action_map.get(decision)
    if chosen is None:
        chosen = _action(decision, "Follow the selected assessment decision.")

    return {
        **_ai_safe_contract("plan"),
        "decision": decision,
        "reason": chosen["reason"],
        "requires_password": bool(chosen["requires_password"]),
        "assessment": assessment,
    }


# ───────────────────── tar 安全处理 ─────────────────────

def _tar_total_size(tar):
    """tar 内所有成员声明的解压后总大小（用于压缩炸弹防护，无需真正解压）。"""
    return sum(m.size for m in _bounded_members(tar) if m.isfile())


def _confirm_if_huge(total):
    """若解压总大小超过上限，提示并要求确认。返回是否继续。"""
    if total <= MAX_EXTRACT_SIZE:
        return True
    _warn(f"解压后总大小约 {total/1024/1024:.0f} MB，超过安全上限 "
          f"{MAX_EXTRACT_SIZE/1024/1024:.0f} MB（可能是异常/压缩炸弹）。")
    return input("仍要继续吗？(yes/no): ").strip().lower() in ("y", "yes")


def _safe_extractall(tar, dest, name_filter=None, preserve_existing=False):
    # Compatibility API: all exports now preserve both existing and concurrent files.
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w', format=tarfile.PAX_FORMAT) as output:
        for member in _bounded_members(tar):
            stream = tar.extractfile(member) if member.isfile() else None
            try:
                output.addfile(member, stream)
            finally:
                if stream is not None:
                    stream.close()
    return export_archive(buffer.getvalue(), dest, name_filter)


def _collect_source_files(src_dir=None):
    src_dir = src_dir or SOURCE_DIR
    if not src_dir.exists():
        return []
    return [p for p in sorted(src_dir.rglob("*")) if p.is_file()]


def _make_tar(files, src_dir=None):
    payload, _, _ = archive_explicit_inputs(files, relative_to=src_dir or SOURCE_DIR)
    return payload


# ───────────────────── 密码输入（带重试延迟） ─────────────────────

def _get_password_with_retry(prompt, vault_blob, keyfile_hash=None):
    """带递增延迟的密码验证。

    成功返回 (password, plaintext_bytearray, layer)，耗尽则退出。
    """
    for attempt in range(MAX_RETRIES):
        if attempt > 0:
            delay = RETRY_BASE_DELAY * (2 ** (attempt - 1))
            print(_c(f"⏳ 请等待 {delay} 秒后重试 ...", _GREY))
            time.sleep(delay)

        password = getpass(f"\n{prompt}")
        if not password:
            _err("密码不能为空")
            continue

        try:
            print(_c("⏳ 正在校验密码并解密 ...", _GREY))
            plaintext, layer = _decrypt_blob(password, vault_blob, keyfile_hash)
            return password, plaintext, layer
        except ValueError as e:
            remaining = MAX_RETRIES - attempt - 1
            if remaining > 0:
                _err(f"{e}（还剩 {remaining} 次机会）")
            else:
                _err(str(e))

    print()
    print(_c(f"🔒 连续 {MAX_RETRIES} 次密码错误。", _RED, _BOLD))
    _log("LOCKED: 连续密码错误达上限")
    raise VaultLocked(f"连续 {MAX_RETRIES} 次密码错误，已中止本次操作。")


def _warn_weak_password(password):
    print(_strength_bar(password))
    if len(password) < 12:
        _warn("密码偏短（<12 位）。算法再强也救不了弱密码——")
        print("   建议改用更长的口令（如 6+ 随机单词，或 16+ 位随机串）。")


def _read_password_twice(prompt1, prompt2):
    """读取两次密码并确认一致。返回密码 str 或 None。"""
    pw = getpass(prompt1)
    if not pw:
        _err("密码不能为空")
        return None
    _warn_weak_password(pw)
    if getpass(prompt2) != pw:
        _err("两次密码不一致")
        return None
    return pw


# ───────────────────────── 加密 ─────────────────────────

def encrypt_mode(overwrite=False, keyfile_path=None, kdf_choice='scrypt', cleanup_source=False):
    _check_platform()
    _init_colors()
    _banner('加密模式（默认保留原件）')
    if not SOURCE_DIR.is_dir():
        _err('source/ 不存在')
        return False
    original = VAULT_FILE.read_bytes() if VAULT_FILE.exists() else None
    if original is not None and not overwrite:
        if input('已有库。新建将替换整份容器并保留密文恢复副本，继续？(yes/no): ').strip().lower() not in ('y', 'yes'):
            return False
    keyfile_hash = _prompt_keyfile_for_encrypt(keyfile_path)
    password = _read_password_twice('请输入加密密码：', '请再次确认密码：')
    if not password:
        return False
    plaintext = None
    try:
        kdf = _get_kdf_params('argon2' if kdf_choice == 'argon2' else 'scrypt')
        plaintext, count, snapshots = archive_explicit_inputs([SOURCE_DIR], relative_to=SOURCE_DIR)
        if not count:
            _err('没有待加密的普通文件')
            return False
        plaintext = reserve_edit_capacity(plaintext)
        blob = _pack_vault_v3(password, plaintext, keyfile_hash=keyfile_hash, kdf=kdf)
        if original is not None:
            recovery = VAULT_FILE.with_name(VAULT_FILE.name + '.replaced.' + secrets.token_hex(4) + '.enc')
            commit_ciphertext(recovery, None, original, lambda value: _inspect_vault_stream(io.BytesIO(value)))
            _info('原密文恢复副本：' + str(recovery))
        commit_ciphertext(VAULT_FILE, original, blob, lambda value: verify_rewrite(value, password, keyfile_hash, 0, plaintext))
        if cleanup_source:
            preserved = cleanup_archived_snapshot(snapshots)
            if preserved:
                _warn(f'{len(preserved)} 个新增、变化或无法核对的原件未删除。')
        _ok(f'已验证保存 {count} 个文件；' + ('仅清理已验证快照。' if cleanup_source else '原文件保持不变。'))
        _log('ENCRYPT: verified ciphertext committed; source cleanup=' + str(bool(cleanup_source)))
        return True
    except (ValueError, OSError, tarfile.TarError) as exc:
        _err('加密未完成：' + str(exc))
        return False
    finally:
        _secure_zero(plaintext)


# ───────────────────────── 解密 ─────────────────────────

def decrypt_mode(force_no_disk=False, force_extract=False, keyfile_path=None):
    _check_platform()
    _init_colors()
    _banner("🔓 解密模式")

    if not VAULT_FILE.exists():
        _err(f"未找到加密文件：{VAULT_FILE}")
        return False

    ver = vault_version(VAULT_FILE)
    ver_label = {3: "VAULT03 (scrypt+GCM, 支持密钥文件/诱饵)",
                 2: "VAULT02 (scrypt + AES-256-GCM)",
                 1: "VAULT01 (旧版 PBKDF2 + AES-CBC)"}.get(ver, "未知")
    print(f"\n当前保险库格式：{_c(ver_label, _CYAN)}")

    with open(VAULT_FILE, "rb") as fh:
        raw = fh.read()
    _, blob = unwrap_vault_bytes(raw)

    keyfile_hash = _prompt_keyfile_for_decrypt(blob, keyfile_path)
    password, plaintext, layer = _get_password_with_retry(
        "请输入解密密码：", blob, keyfile_hash)
    # 注：password 是 Python str（不可变），无法可靠清零；尽早 del 缩小暴露窗口
    del password
    if keyfile_hash:
        keyfile_hash = None  # 不再需要，尽早释放

    # 锁定明文页，尽量不让其被换页到 pagefile
    lock = _lock_pages(plaintext)

    try:
        if force_extract:
            choice = "2"
        elif force_no_disk:
            choice = "1"
        else:
            print("\n请选择查看方式：")
            print("  " + _c("[1]", _BOLD) + " 不落盘安全查看（默认）— 明文只在内存，不主动导出；不保证系统不存在其他副本")
            print("  " + _c("[2]", _BOLD) + " 解压到 decrypted/ 文件夹 — 可用外部程序打开任意文件")
            print("      （正常退出/Ctrl+C 会自动安全删除；但强行杀进程仍可能残留明文）")
            choice = input("选择 [1/2，回车=1]: ").strip() or "1"

        if choice == "2":
            name_filter = None
            if not force_extract:
                name_filter = input(
                    "要提取哪些文件？(回车=全部，或输入关键字只提取匹配的): "
                ).strip() or None
            _extract_to_folder(plaintext, name_filter)
        else:
            _view_in_memory(plaintext)
    finally:
        _secure_zero(plaintext)
        _unlock_pages(lock)
        del plaintext
        gc.collect()
    _log("DECRYPT: local viewing completed")
    return True


def _print_member_text(tar, m):
    """打印单个文本成员的内容。"""
    data = tar.extractfile(m).read()
    print("  " + _c(f"📄 {m.name}", _BOLD, _CYAN))
    print(f"     {_c('─' * 44, _GREY)}")
    try:
        for line in data.decode("utf-8").splitlines():
            print(f"     {line}")
    except UnicodeDecodeError:
        print(_c("     （二进制内容，无法以文本显示）", _GREY))
    print()


def _view_in_memory(plaintext):
    """只在内存中解析并显示，绝不写硬盘。支持按文件名/内容搜索（选择性查看）。"""
    print(_c("\n🛡️  不落盘安全查看模式：明文不写入硬盘\n", _GREEN))

    def panic():
        clipboard_result = _clear_owned_clipboard(report=False)
        _clear_terminal()
        _secure_zero(plaintext)
        secure_delete_dir(DECRYPTED_DIR)
        _finish_panic("🔥 内存已清零、临时明文已清除。", clipboard_result)

    with tarfile.open(fileobj=io.BytesIO(bytes(plaintext)), mode="r") as tar:
        members = [m for m in _bounded_members(tar) if m.isfile()]
        text_ok = {m.name: (Path(m.name).suffix.lower() in TEXT_EXT
                            and m.size <= TEXT_PRINT_LIMIT) for m in members}
        print(f"共 {_c(str(len(members)), _BOLD)} 个文件。")
        print(_c("命令：关键字=按文件名搜索  /关键字=按内容搜索  "
                 ":copy 名字=复制到剪贴板  回车=全部  :q 结束", _GREY))

        def copy_member(term):
            """把首个匹配的文本文件内容复制到剪贴板，并安排自动清除。"""
            cands = [m for m in members if term.lower() in m.name.lower()
                     and text_ok.get(m.name)]
            if not cands:
                _warn(f"没有匹配 “{term}” 的可复制文本文件。")
                return
            m = sorted(cands, key=lambda x: x.name)[0]
            try:
                content = tar.extractfile(m).read().decode("utf-8")
            except Exception:
                _err("无法读取该文件内容。")
                return
            if not content:
                _warn("文本文件为空，剪贴板未改动。")
                return
            if _copy_to_clipboard(content):
                _clear_clipboard_later(CLIPBOARD_CLEAR_SECONDS)
                expiry = "或退出时自动清除。" if _IS_WINDOWS else "自动清除（请勿在此前关闭程序）。"
                _ok(f"已复制 {m.name} 到剪贴板，{CLIPBOARD_CLEAR_SECONDS} 秒后{expiry}")
            else:
                _err("复制失败：当前环境无法访问剪贴板。")

        def show(selected):
            if not selected:
                _warn("没有匹配的文件。")
                return
            shown, skipped = 0, []
            for m in sorted(selected, key=lambda x: x.name):
                if text_ok.get(m.name):
                    _print_member_text(tar, m)
                    shown += 1
                else:
                    skipped.append((m.name, m.size))
            if skipped:
                print(_c("  以下为二进制/超大文件，安全查看模式无法显示，", _GREY))
                print(_c("  如需打开请重新解密并选择 [2] 解压到文件夹：", _GREY))
                for name, size in skipped:
                    print(f"    📦 {name}  ({size} bytes)")
                print()
            print(_c(f"  （本次显示 {shown} 个文本文件）", _GREY))

        first = True
        while True:
            prompt = "🔎 搜索: " if not first else "🔎 搜索（回车看全部）: "
            first = False
            try:
                q = input(prompt).strip()
            except EOFError:
                break
            if q == ":q":
                break
            if q.startswith(":copy"):  # 复制到剪贴板
                term = q[len(":copy"):].strip()
                if term:
                    copy_member(term)
                else:
                    _warn("用法：:copy 文件名关键字")
                continue
            if not q:
                show(members)
                continue
            if q.startswith("/"):  # 按内容搜索
                term = q[1:].lower()
                matched = []
                for m in members:
                    if not text_ok.get(m.name):
                        continue
                    try:
                        body = tar.extractfile(m).read().decode("utf-8").lower()
                    except Exception:
                        continue
                    if term in body:
                        matched.append(m)
                print(_c(f"  内容匹配 “{term}”：{len(matched)} 个文件", _BLUE))
                show(matched)
            else:  # 按文件名搜索
                term = q.lower()
                matched = [m for m in members if term in m.name.lower()]
                print(_c(f"  文件名匹配 “{q}”：{len(matched)} 个文件", _BLUE))
                show(matched)

    _rule("─", _CYAN)
    print("全程未写入硬盘。" + _c("（按 Ctrl+X 可紧急销毁并退出）", _GREY))
    _pause_or_panic("📖 阅读完毕后按 Enter 清屏退出（内存内容随进程结束消失）...", panic)

    # 清除终端屏幕及回滚缓冲区，防止明文残留在终端历史中
    _clear_terminal()
    _ok("屏幕已清除。明文仅存在于刚才的显示中，本次查看结束；不保证系统不存在其他副本。\n")


def _extract_to_folder(plaintext, name_filter=None):
    """解压到 decrypted/，看完安全删除。
    清理兜底：正常退出、Ctrl+C（→ KeyboardInterrupt，由 finally 清理后返回菜单）、
    SIGTERM/SIGBREAK（强杀信号，清理后退出）、未捕获异常、atexit 都会清除；
    但 taskkill /F、任务管理器"结束任务"、断电无法运行清理代码。"""
    if DECRYPTED_DIR.exists():
        secure_delete_dir(DECRYPTED_DIR)
    DECRYPTED_DIR.mkdir(exist_ok=True)

    state = {"cleaned": False}

    def cleanup(*_a):
        if not state["cleaned"]:
            state["cleaned"] = True
            secure_delete_dir(DECRYPTED_DIR)

    def panic():
        clipboard_result = _clear_owned_clipboard(report=False)
        cleanup()
        _secure_zero(plaintext)
        _finish_panic("🔥 decrypted/ 已删除、内存已清零。", clipboard_result)

    atexit.register(cleanup)
    prev_handlers = {}
    # SIGINT(Ctrl+C) 不接管：交给默认 KeyboardInterrupt，下面的 finally 会清理并冒泡回菜单。
    # 只接管真正的强杀信号 SIGTERM/SIGBREAK：清理后退出。
    for signame in ("SIGTERM", "SIGBREAK"):
        sig = getattr(signal, signame, None)
        if sig is None:
            continue
        try:
            prev_handlers[sig] = signal.signal(sig, lambda *_a: (cleanup(), sys.exit(1)))
        except (ValueError, OSError):
            pass

    try:
        with tarfile.open(fileobj=io.BytesIO(bytes(plaintext)), mode="r") as tar:
            if not _confirm_if_huge(_tar_total_size(tar)):
                _warn("已取消解压。")
                return
            _safe_extractall(tar, DECRYPTED_DIR, name_filter)

        extracted = sorted(p for p in DECRYPTED_DIR.rglob("*") if p.is_file())
        if name_filter and not extracted:
            _warn(f"没有文件名匹配 “{name_filter}”，未提取任何文件。")
            return
        _ok(f"已解密 {len(extracted)} 个文件到：{DECRYPTED_DIR}"
            + (f"（筛选：{name_filter}）" if name_filter else "") + "\n")
        for f in extracted:
            rel = f.relative_to(DECRYPTED_DIR).as_posix()
            size = f.stat().st_size
            if f.suffix.lower() in TEXT_EXT and size <= TEXT_PRINT_LIMIT:
                print("  " + _c(f"📄 {rel}", _BOLD, _CYAN))
                print(f"     {_c('─' * 44, _GREY)}")
                try:
                    for line in f.read_text(encoding="utf-8").splitlines():
                        print(f"     {line}")
                except UnicodeDecodeError:
                    print(_c("     （二进制内容，已跳过显示）", _GREY))
                print()
            else:
                print(f"  📦 {rel}  ({size} bytes) — 请在文件夹中用对应程序打开")

        try:
            if _IS_WINDOWS:
                os.startfile(DECRYPTED_DIR)
        except Exception:
            pass

        _rule("─", _CYAN)
        _warn("此模式下若被强行杀进程/断电，decrypted/ 明文可能残留。")
        print(_c("（按 Ctrl+X 可立即紧急销毁）", _GREY))
        _pause_or_panic("📖 阅读完毕后按 Enter，本次导出明文将被清理...", panic)
    finally:
        cleanup()
        for sig, handler in prev_handlers.items():
            try:
                signal.signal(sig, handler)
            except (ValueError, OSError):
                pass
    _ok("已安全删除")


def _cleanup_stale_plaintext():
    """启动时清除上次崩溃/强杀残留的明文目录。"""
    if DECRYPTED_DIR.exists() and any(DECRYPTED_DIR.iterdir()):
        _warn("检测到上次残留的明文目录 decrypted/（可能上次被强行关闭）")
        secure_delete_dir(DECRYPTED_DIR)
        _ok("已安全清除残留明文\n")
        _log("CLEANUP: 清除上次残留明文")


# ───────────────────────── 诱饵密码（抗胁迫） ─────────────────────────

def setup_decoy_mode(keyfile_path=None):
    """为现有保险库设置诱饵密码（双层 / 似真否认）。

    流程：真密码验证身份 → 设置诱饵密码 → 把诱饵文件放进 decoy_source/ →
    生成 VAULT03 双层容器：诱饵层（被胁迫时交出）+ 隐藏的真实层。
    """
    _check_platform()
    _init_colors()
    _banner("🎭 设置诱饵密码（Plausible Deniability）")

    if not VAULT_FILE.exists():
        _err(f"未找到加密文件：{VAULT_FILE}")
        return False

    try:
        source, cover, blob, metadata = _read_vault_for_rewrite()
        target_kdf = _preserved_kdf_for_rewrite(metadata)
    except (OSError, ValueError, struct.error) as e:
        _err(f"无法保留当前保险库的 KDF（{e}）；未改动原库。")
        return False

    print(_c(
        "\n原理：生成一个双层容器。被胁迫时你交出『诱饵密码』，对方解出一组\n"
        "看似合理的假文件；你的真实数据在另一层，容器不记录其存在标志；不保证日志、历史或多次快照下不可识别。\n", _GREY))

    keyfile_hash = _prompt_keyfile_for_decrypt(blob, keyfile_path)

    # Opening slot 0 says nothing about the presence of a second password.
    real_password, real_plaintext, _ = _get_password_with_retry(
        "请输入要保留的那层内容的密码：", blob, keyfile_hash)
    lock = _lock_pages(real_plaintext)

    try:
        _warn("将原地重建双层库。旧库中只保留本次打开的内容，作为新库的真实层。"
              "其他密码对应的内容不会迁入新库，可能只剩旧库备份。")
        try:
            confirmed = input("确认以本次打开的内容和新诱饵替换原库？输入 REPLACE，其他输入取消：")
        except EOFError:
            confirmed = ""
        if confirmed.strip() != "REPLACE":
            _info("已取消，原库未改动。")
            return False

        # 2) 准备诱饵文件
        decoy_files = _collect_source_files(DECOY_SOURCE_DIR)
        if not decoy_files:
            _err(f"未找到诱饵文件。请把『看起来合理的假文件』放进：{DECOY_SOURCE_DIR}")
            print("   （例如几张普通照片、一份无聊的备忘录）然后重试。")
            return False
        print(f"\n诱饵文件（{len(decoy_files)} 个）：")
        for f in decoy_files[:30]:
            print(f"   • {f.relative_to(DECOY_SOURCE_DIR).as_posix()}")

        # 3) 诱饵密码
        print()
        decoy_password = _read_password_twice(
            "请输入诱饵密码（被胁迫时交出，必须与真密码不同）：",
            "请再次确认诱饵密码：")
        if not decoy_password:
            return
        if decoy_password == real_password:
            _err("诱饵密码不能与真实密码相同。")
            return False

        decoy_plaintext = _make_tar(decoy_files, DECOY_SOURCE_DIR)

        # 4) 打包双层容器：slot0=诱饵（被交出），slot1=隐藏的真实层
        print(_c("\n⏳ 生成双层容器（内存硬 KDF × 2，可能需要数秒）...", _GREY))
        new_blob = _pack_vault_v3(
            real_password, real_plaintext,
            decoy_password=decoy_password, decoy_plaintext=decoy_plaintext,
            keyfile_hash=keyfile_hash,
            kdf=target_kdf if target_kdf is not None else _get_kdf_params("scrypt"))

        # 5) 双向自检：真密码→真实数据，诱饵密码→诱饵数据
        try:
            chk_real, lyr_real = _decrypt_blob(real_password, new_blob, keyfile_hash)
            chk_decoy, lyr_decoy = _decrypt_blob(decoy_password, new_blob, keyfile_hash)
            ok = (bytes(chk_real) == bytes(real_plaintext)
                  and bytes(chk_decoy) == bytes(decoy_plaintext))
            _secure_zero(chk_real)
            _secure_zero(chk_decoy)
            if not ok:
                raise ValueError("自检内容不一致")
        except Exception as e:
            _err(f"双层自检失败（{e}），已中止，未改动原库。")
            return False
        # Both source and prior ciphertext are retained. Never replace a prior backup.
        backup = preserve_ciphertext_backup(VAULT_FILE, source)
        def verify(value):
            verify_rewrite(value, real_password, keyfile_hash, 1, bytes(real_plaintext))
            verify_rewrite(value, decoy_password, keyfile_hash, 0, bytes(decoy_plaintext))
        _commit_vault(VAULT_FILE, source, cover, new_blob, verify)

        _ok(f"诱饵已设置！新库 {len(new_blob)/1024:.1f} KB（VAULT03 双层）")
        print(_c("\n  记住：", _BOLD))
        print(_c("   • 被胁迫时交出『诱饵密码』→ 该密码只打开相应内容；本工具不保证现实中的抗胁迫效果。", _GREY))
        print(_c("   • 你的真实数据用『真实密码』打开，不保证在现实胁迫或历史快照中不可识别。", _GREY))
        print(_c(f"   • 请保留完整旧库备份 {backup.name}。未迁入新库的内容可能只在这份备份里。", _YELLOW))
        _log("UPDATE: verified container saved")
        return True
    finally:
        _secure_zero(real_plaintext)
        _unlock_pages(lock)
        del real_plaintext
        gc.collect()


# ───────────────────────── 隐写术 ─────────────────────────

def hide_in_image(cover_path, payload_path, out_path):
    """把 payload（默认 vault.enc）追加到封面图片末尾，外观仍是正常图片。

    结构：cover_bytes || payload || payload_len(uint64) || STEG_MAGIC
    JPEG/PNG 查看器在各自的结束标记处停止解析，追加数据对其透明。
    """
    cover = Path(cover_path).read_bytes()
    payload = Path(payload_path).read_bytes()
    blob = pack_stego_image(cover, payload)
    _publish_new_stego_output(out_path, blob)
    return len(payload), len(blob)


def pack_stego_image(cover, payload):
    return cover + payload + struct.pack(">Q", len(payload)) + STEG_MAGIC


def split_stego_image(data):
    """Separate the original cover bytes from the appended payload."""
    if len(data) < 16 or data[-8:] != STEG_MAGIC:
        raise ValueError("该文件尾部没有 Vault 隐写标记，可能不含隐藏数据。")
    plen = struct.unpack(">Q", data[-16:-8])[0]
    start = len(data) - 16 - plen
    if start < 0:
        raise ValueError("隐写数据长度异常，文件可能已损坏。")
    return data[:start], data[start:-16]


def unwrap_vault_bytes(data):
    """若输入是图片载体则分离 (cover, vault_bytes)，否则返回 (None, data)。"""
    if data.endswith(STEG_MAGIC) and not data.startswith((MAGIC_V1, MAGIC_V2, MAGIC_V3)):
        return split_stego_image(data)
    return None, data


def _read_vault_for_rewrite():
    """Use one snapshot for the envelope, credentials, KDF and change check."""
    source = VAULT_FILE.read_bytes()
    cover, blob = unwrap_vault_bytes(source)
    return source, cover, blob, _inspect_vault_stream(io.BytesIO(blob))


def _commit_vault(path, original, cover, payload, verify):
    """Compare and replace whole files, verifying the cover and inner vault on readback."""
    if cover is None:
        return commit_ciphertext(path, original, payload, verify)

    def verify_image(value):
        checked_cover, blob = split_stego_image(value)
        if checked_cover != cover:
            raise VaultOperationError('ciphertext_self_check_failed')
        verify(blob)

    return commit_ciphertext(path, original, pack_stego_image(cover, payload), verify_image)


def extract_from_image(stego_path, out_path):
    """从隐写图片中提取 payload 并写出。"""
    _, payload = split_stego_image(Path(stego_path).read_bytes())
    _publish_new_stego_output(out_path, payload)
    return len(payload)


def _publish_new_stego_output(out_path, blob):
    """Stage a complete output, then publish it without replacing an old file."""
    out = _reject_reparse_chain(out_path)
    if out.exists():
        raise FileExistsError(f"输出文件已存在：{out}")
    candidate = _write_ciphertext_temp(out, '.stego-pending', blob)
    try:
        if candidate.read_bytes() != blob:
            raise VaultOperationError('stego_candidate_readback_failed')
        publish_no_replace(candidate, out)
    finally:
        candidate.unlink(missing_ok=True)


def hide_mode_interactive():
    _init_colors()
    _banner("🖼️  隐写：把 vault.enc 藏进图片")
    if not VAULT_FILE.exists():
        _err(f"未找到 {VAULT_FILE.name}，请先加密。")
        return
    cover = input("封面图片路径（jpg/png）: ").strip().strip('"')
    if not cover or not Path(cover).exists():
        _err("封面图片不存在。")
        return
    default_out = str(BASE / ("hidden" + Path(cover).suffix))
    out = input(f"输出文件路径 [回车={Path(default_out).name}]: ").strip().strip('"') or default_out
    try:
        plen, total = hide_in_image(cover, VAULT_FILE, out)
    except Exception as e:
        _err(f"隐写失败：{e}")
        return
    _ok(f"已生成：{out}（{total/1024:.1f} KB，内含 {plen/1024:.1f} KB 加密数据）")
    print(_c("   图片查看器看到的是一张正常图片；提取需用本工具的 unhide。", _GREY))
    _log("STEG_HIDE: vault.enc -> image")


def unhide_mode_interactive():
    _init_colors()
    _banner("🖼️  隐写：从图片提取 vault.enc")
    stego = input("隐写图片路径: ").strip().strip('"')
    if not stego or not Path(stego).exists():
        _err("文件不存在。")
        return
    default_out = str(BASE / "vault.recovered.enc")
    out = input(f"还原到 [回车={Path(default_out).name}]: ").strip().strip('"') or default_out
    try:
        plen = extract_from_image(stego, out)
    except Exception as e:
        _err(f"提取失败：{e}")
        return
    _ok(f"已提取 {plen/1024:.1f} KB 到：{out}")
    print(_c("   把它改名为 vault.enc 即可用本工具解密。", _GREY))
    _log("STEG_EXTRACT: image -> vault.enc")


# ───────────────────────── 一键升级 ─────────────────────────

def migrate_mode(keyfile_path=None):
    _check_platform()
    _init_colors()
    _banner("⬆️  升级加密方案（→ VAULT03，明文不落盘）")

    try:
        source, cover, blob, metadata = _read_vault_for_rewrite()
        target_kdf = _preserved_kdf_for_rewrite(metadata)
    except (OSError, ValueError, struct.error) as e:
        _err(f"无法保留当前保险库的 KDF（{e}）；未改动原库。")
        return False
    ver = metadata["version"]
    if ver == 3:
        _info("当前保险库已是最新格式（VAULT03），无需升级。")
        return True

    password, plaintext, _ = _get_password_with_retry("请输入现有密码：", blob)
    lock = _lock_pages(plaintext)

    try:
        keyfile_hash = _prompt_keyfile_for_encrypt(keyfile_path)

        backup = preserve_ciphertext_backup(VAULT_FILE, source)
        print(_c(f"📦 已备份旧库到：{backup.name}", _GREY))

        print(_c("⏳ 用 VAULT03（内存硬 KDF + AES-256-GCM）重新加密 ...", _GREY))
        new_blob = _pack_vault_v3(password, plaintext, keyfile_hash=keyfile_hash,
                                  kdf=target_kdf if target_kdf is not None
                                  else _get_kdf_params("scrypt"))

        # 自检
        try:
            check, _ = _decrypt_blob(password, new_blob, keyfile_hash)
            if bytes(check) != bytes(plaintext):
                raise ValueError("自检不一致")
            _secure_zero(check)
        except Exception:
            _err("升级自检失败，原库未改动，恢复副本保留。")
            return False

        _commit_vault(VAULT_FILE, source, cover, new_blob,
                      lambda value: verify_rewrite(value, password, keyfile_hash, 0, bytes(plaintext)))
        _ok(f"升级完成！新格式 VAULT03（{len(new_blob)/1024:.1f} KB）")
        print(_c(f"   确认新库可正常解密后，可手动删除备份：{backup.name}", _GREY))
        _log(f"MIGRATE: V{ver} -> V3")
        return True
    finally:
        _secure_zero(plaintext)
        _unlock_pages(lock)
        del plaintext, password
        gc.collect()


# ───────────────────────── 修改密码 ─────────────────────────

def change_password_mode(keyfile_path=None):
    _check_platform()
    if not VAULT_FILE.is_file():
        _err('未找到保险库')
        return False
    plaintext = None
    try:
        source, cover, original, metadata = _read_vault_for_rewrite()
        if metadata['version'] != 3:
            _err('请先明确执行旧格式迁移；改密不会隐式迁移格式。')
            return False
        _preserved_kdf_for_rewrite(metadata)
        key_hash = _prompt_keyfile_for_decrypt(original, keyfile_path)
        old_password, plaintext, layer = _get_password_with_retry('请输入当前密码：', original, key_hash)
        ans = input('是否更改密钥文件设置？[y/N]: ').strip().lower()
        if ans in ('y', 'yes'):
            _info('密钥文件影响共享头部。请用 rebuild --out 创建凭据变更副本；原库保留。')
            return False
        password = _read_password_twice('请输入新密码：', '请再次确认新密码：')
        if not password:
            return False
        if password == old_password:
            _info('凭据未变化，未重写密文。')
            return True
        new_blob, expected = replace_unlocked_slot(original, password, key_hash, layer, bytes(plaintext))
        _commit_vault(VAULT_FILE, source, cover, new_blob,
                      lambda value: verify_rewrite(value, password, key_hash, layer, expected))
        _ok('密码修改成功，另一槽位与原 KDF 保持不变。')
        _log('PASSWD: selected content re-encrypted')
        return True
    except (ValueError, OSError) as exc:
        _err('改密未完成：' + str(exc))
        return False
    finally:
        _secure_zero(plaintext)


# ───────────────────────── 查看库信息 ─────────────────────────

def vault_info():
    """显示 vault.enc 元信息（不需要密码），读取文件头即可。"""
    _init_colors()
    _banner("📋 保险库信息")

    if not VAULT_FILE.exists():
        _err(f"未找到加密文件：{VAULT_FILE}")
        return False

    stat = VAULT_FILE.stat()
    size = stat.st_size
    mtime = datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
    ver = vault_version(VAULT_FILE)
    if ver == 0:
        _err("保险库容器不完整或格式无法识别；请先人工检查，勿覆盖。")
        return False

    print(f"\n  文件：{VAULT_FILE.name}")
    print(f"  大小：{size:,} bytes（{size/1024:.1f} KB）")
    print(f"  修改时间：{mtime}")

    with open(VAULT_FILE, "rb") as fh:
        raw = fh.read()
    cover, blob = unwrap_vault_bytes(raw)
    if cover is not None:
        print(f"  载体：图片隐写载体（封面 {len(cover):,} bytes + 密文 {len(blob):,} bytes）")

    if ver == 3:
        flags = blob[7]
        kdf_id, a, b, c = struct.unpack(">BIII", blob[8:21])
        pos = 21
        salt_len = struct.unpack(">H", blob[pos:pos + 2])[0]; pos += 2 + salt_len
        nonce_len = struct.unpack(">H", blob[pos:pos + 2])[0]; pos += 2 + nonce_len
        pos += 16
        ct_len0 = struct.unpack(">Q", blob[pos:pos + 8])[0]; pos += 8
        slot1_len = len(blob) - (pos + ct_len0)

        if kdf_id == 1:
            kdf_desc = (f"scrypt（N=2^{a.bit_length()-1}, r={b}, p={c}，"
                        f"约 {a * b * 128 // 1024 // 1024} MB/次）")
        elif kdf_id == 2:
            kdf_desc = (f"Argon2id（t={a}, m={b//1024} MiB, p={c}）"
                        + ("" if _HAS_ARGON2 else _c("  ⚠️ 本机未装 argon2-cffi，无法解密", _RED)))
        else:
            kdf_desc = f"未知（id={kdf_id}）"

        print(f"  格式：{_c('VAULT03（' + ('Argon2id' if kdf_id == 2 else 'scrypt') + ' + AES-256-GCM）', _GREEN)}")
        print(f"  KDF：{kdf_desc}")
        print(f"  压缩：{'是（tar+gzip）' if flags & FLAG_COMPRESSED else '否'}")
        print(f"  密钥文件：{_c('需要（双因子）', _MAGENTA) if flags & FLAG_KEYFILE else '否'}")
        print(f"  主层密文：{ct_len0:,} bytes（{ct_len0/1024:.1f} KB）")
        print(f"  尾部区域：{slot1_len:,} bytes "
              + _c("（随机填充 或 隐藏卷——无法区分）", _GREY))
    elif ver == 2:
        pos = 7
        kdf_id, n, r, p = struct.unpack(">BIII", blob[pos:pos + 13]); pos += 13
        salt_len = struct.unpack(">H", blob[pos:pos + 2])[0]; pos += 2 + salt_len
        nonce_len = struct.unpack(">H", blob[pos:pos + 2])[0]; pos += 2 + nonce_len
        pos += 16
        ct_len = struct.unpack(">Q", blob[pos:pos + 8])[0]
        n_exp = n.bit_length() - 1
        print(f"  格式：{_c('VAULT02（scrypt + AES-256-GCM）', _YELLOW)} —— 可升级到 V3")
        print(f"  KDF：scrypt（N=2^{n_exp}, r={r}, p={p}）")
        print(f"  密文：{ct_len:,} bytes（{ct_len/1024:.1f} KB）")
    elif ver == 1:
        print(f"  格式：{_c('VAULT01（旧版 PBKDF2 + AES-CBC）', _RED)} ⚠️ 建议升级")
    else:
        print("  格式：未知")

    print()
    _log("INFO: 查看库信息")
    return True


def _find_backups():
    files = set()
    for pattern in ('vault.enc.bak', 'vault.enc.v1bak', 'vault.enc.pwbak', 'vault.enc.replaced.*.enc',
                    'vault.enc.recovery.*.enc', '.vault.enc.*.rollback.enc'):
        files.update(BASE.glob(pattern))
    return sorted(p for p in files if p.is_file() and not p.is_symlink())


def clean_backups_mode():
    """安全删除升级 / 改密码留下的库备份文件。"""
    _init_colors()
    _banner("🧹 清理备份文件")
    backups = _find_backups()
    if not backups:
        _info("没有发现备份文件，无需清理。")
        return
    print("\n以下备份可能含有现库没有的内容。请先确认每份备份里需要保留的内容都有其他副本。")
    total = 0
    for b in backups:
        sz = b.stat().st_size
        total += sz
        print(f"   • {b.name}  ({sz/1024:.1f} KB)")
    ans = input(_c(f"\n确定安全删除这 {len(backups)} 个备份（共 {total/1024:.1f} KB）？(yes/no): ",
                   _YELLOW)).strip().lower()
    if ans not in ("y", "yes"):
        print("已取消")
        return
    for b in backups:
        secure_delete(b)
    _ok(f"已安全删除 {len(backups)} 个备份文件。")
    _log(f"CLEAN_BACKUPS: 删除 {len(backups)} 个备份")


# ───────────────────────── 加密 / 添加文件（引导式） ─────────────────────────

def add_files_mode(keyfile_path=None):
    """Merge in memory; never decrypt an existing vault into the source folder."""
    _check_platform()
    source = cover = original = plaintext = None
    try:
        if VAULT_FILE.exists():
            source, cover, original, metadata = _read_vault_for_rewrite()
            if metadata['version'] != 3:
                _err('添加文件需要 VAULT03，请先用 migrate 升级旧库。')
                return False
            if input('在当前密码对应内容中合并文件？[Y/n]: ').strip().lower() not in ('', 'y', 'yes'):
                _info('已取消；整体重建请使用 encrypt 或 rebuild，新副本不会删除原库。')
                return False
            key_hash = _prompt_keyfile_for_decrypt(original, keyfile_path)
            password, plaintext, layer = _get_password_with_retry('请输入现有库密码：', original, key_hash)
        SOURCE_DIR.mkdir(exist_ok=True)
        selected = sorted(SOURCE_DIR.iterdir())
        while True:
            line = input('添加路径（一行一个，回车结束）：').strip().strip('"').strip("'")
            if not line:
                break
            selected.append(Path(line).expanduser())
        if not selected:
            return False
        added, count, _ = archive_explicit_inputs(selected)
        if original is None:
            key_hash = _prompt_keyfile_for_encrypt(keyfile_path)
            password = _read_password_twice('新密码：', '确认新密码：')
            if not password:
                return False
            added = reserve_edit_capacity(added)
            candidate = _pack_vault_v3(password, added, keyfile_hash=key_hash, kdf=_get_kdf_params())
            expected, layer = added, 0
        else:
            packed = _merge_archives(plaintext, added)
            candidate, expected = replace_unlocked_slot(original, password, key_hash, layer, packed)
        _commit_vault(VAULT_FILE, source, cover, candidate,
                      lambda value: verify_rewrite(value, password, key_hash, layer, expected))
        _ok(f'已添加/合并 {count} 个文件；原件保留，未解锁槽位保留。')
        return True
    except (ValueError, OSError, tarfile.TarError) as exc:
        _err('合并未完成：' + _merge_failure(exc))
        return False
    finally:
        _secure_zero(plaintext)


# ───────────────────────── 交互菜单 ─────────────────────────

def _menu():
    _init_colors()
    ver = vault_version(VAULT_FILE)
    flags = vault_flags(VAULT_FILE)
    has_vault = VAULT_FILE.exists()

    print()
    _banner()
    if has_vault:
        ver_names = {
            3: "VAULT03 (scrypt+GCM, 支持密钥文件/诱饵)",
            2: "VAULT02 (scrypt + AES-256-GCM)",
            1: "VAULT01 (旧版，建议升级)",
            0: "未知",
        }
        status = ver_names.get(ver, "未知")
        statusc = _GREEN if ver in (2, 3) else (_YELLOW if ver == 1 else _GREY)
        print("  " + _c("当前保险库：", _GREY) + _c(status, statusc))
        if ver == 3 and flags and (flags & FLAG_KEYFILE):
            print("  " + _c("🔑 已启用密钥文件（双因子）", _MAGENTA))
    else:
        print("  " + _c("当前没有保险库——选「加密 / 添加文件」来创建第一个。", _GREY))
    _rule("━", _CYAN)

    # 按分组收集动作；编号在最后统一连续分配，杜绝空号
    groups = []  # (组名, [(label, fn), ...])

    common = []
    if has_vault:
        common.append(("🔓 解密查看 / 搜索内容", lambda: decrypt_mode()))
    common.append((
        "🔐 加密 / 添加文件" + ("" if has_vault else "（创建保险库）"),
        lambda: add_files_mode(),
    ))
    groups.append(("常用", common))

    manage = []
    if ver in (1, 2):
        manage.append(("⬆️  升级到 VAULT03（明文不落盘）", lambda: migrate_mode()))
    if has_vault:
        manage.append(("🔑 修改密码 / 密钥文件", lambda: change_password_mode()))
        manage.append(("📋 查看库信息（不需要密码）", vault_info))
    if _find_backups():
        manage.append(("🧹 清理备份文件", clean_backups_mode))
    if manage:
        groups.append(("管理", manage))

    advanced = []
    if has_vault:
        advanced.append(("🎭 设置诱饵密码（抗胁迫 / 似真否认）", lambda: setup_decoy_mode()))
        advanced.append(("🖼️  隐写：把 vault.enc 藏进图片", hide_mode_interactive))
    advanced.append(("🖼️  隐写：从图片提取 vault.enc", unhide_mode_interactive))
    if advanced:
        groups.append(("进阶", advanced))

    # 连续编号渲染
    numbered = {}
    n = 0
    print()
    for gname, items in groups:
        if not items:
            continue
        print("  " + _c(gname, _BOLD, _BLUE))
        for label, fn in items:
            n += 1
            numbered[str(n)] = fn
            print("    " + _c(f"[{n}]", _BOLD, _CYAN) + f" {label}")
    print("    " + _c("[0]", _BOLD, _CYAN) + " 退出")

    # 旧版备份提醒
    for suffix in (".enc.bak", ".enc.v1bak"):
        bak = VAULT_FILE.with_suffix(suffix)
        if bak.exists():
            print(_c(f"\n  💡 备份 {bak.name}（{bak.stat().st_size/1024:.1f} KB）仍在磁盘上；"
                     "请先核对备份中是否还有现库缺少的内容。", _GREY))

    choice = input("\n请选择: ").strip()
    if choice == "0":
        return "exit"
    fn = numbered.get(choice)
    if fn:
        fn()
    else:
        _err("无效选择。")
    return None


def _menu_loop():
    """持久菜单：只有选 [0] 或强制退出（关终端 / taskkill）才结束。

    设计目标（用户明确要求）：除了 [0] 或强制退出，程序不主动退出。
      - 操作正常结束 / 无效输入 / 操作抛异常 → 都回到菜单。
      - 密码连续错误（VaultLocked）→ 提示后回菜单，而不是杀掉程序。
      - Ctrl+C → 取消当前操作并回菜单（不退出）。
      - 输入流结束（EOF，例如管道喂完）→ 退出，避免死循环。
    """
    while True:
        try:
            if _menu() == "exit":
                break
        except KeyboardInterrupt:
            print(_c("\n已取消，返回菜单（要退出请选 [0]）。", _GREY))
            continue
        except EOFError:
            break
        except VaultLocked as e:
            _err(str(e))
        except Exception as e:
            _err(f"操作出错：{e}")
            _log(f"ERROR: {e!r}")
        try:
            input(_c("\n按 Enter 返回菜单…", _GREY))
        except EOFError:
            break
        except KeyboardInterrupt:
            print(_c("\n已取消，返回菜单（要退出请选 [0]）。", _GREY))
            continue


# ───────────────────────── CLI 参数 ─────────────────────────

def _parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Vault 保险库 — 本地加密工具",
        epilog="不带子命令运行则进入交互菜单。",
    )
    parser.add_argument("--version", action="version", version=f"vault_tool {__version__}")
    parser.add_argument("--allow-expensive-kdf", action="store_true", help="Explicit recovery opt-in beyond ordinary KDF work budget; memory ceiling still applies")
    parser.add_argument("--no-color", action="store_true", help="禁用彩色输出")
    sub = parser.add_subparsers(dest="command")

    enc = sub.add_parser("encrypt", help="加密 source/ 到 vault.enc")
    enc.add_argument("--keyfile", help="使用密钥文件作为第二因子")
    enc.add_argument("--kdf", choices=["scrypt", "argon2"], default="scrypt",
                     help="密钥派生算法（argon2 需 argon2-cffi；默认 scrypt 零依赖）")

    dec = sub.add_parser("decrypt", help="解密查看 vault.enc")
    dec_group = dec.add_mutually_exclusive_group()
    dec_group.add_argument("--no-disk", action="store_true", help="不落盘安全查看（默认）")
    dec_group.add_argument("--extract", action="store_true", help="解压到 decrypted/ 文件夹")
    dec.add_argument("--keyfile", help="提供密钥文件（若库需要）")

    mig = sub.add_parser("migrate", help="升级旧版 → VAULT03")
    mig.add_argument("--keyfile", help="升级时绑定密钥文件")

    info = sub.add_parser("info", help="查看库信息（不需要密码）")
    info.add_argument("--json", action="store_true", help="输出 AI-safe JSON 元数据")

    doctor = sub.add_parser("doctor", help="检查本地 vault-tool 环境")
    doctor.add_argument("--json", action="store_true", help="输出 AI-safe JSON 元数据")
    doctor.add_argument("--live-output", help="按需更新公开实况快照（只统计自有源码）")
    doctor.add_argument("--owner-live-output", help="另存本人元数据快照；须明确 --vault-file，输出保存在私有位置")
    doctor.add_argument("--live-carrier", help="实况主读数使用指定图片的外部属性；另列独立文件，旧日志位置不变")

    assess = sub.add_parser("assess", help="AI-safe 风险评估（不解密）")
    assess.add_argument("--json", action="store_true", help="输出 AI-safe JSON 元数据")

    plan = sub.add_parser("plan", help="AI-safe 下一步计划（不执行）")
    plan.add_argument("--json", action="store_true", help="输出 AI-safe JSON 元数据")

    pw = sub.add_parser("passwd", help="修改密码 / 密钥文件")
    pw.add_argument("--keyfile", help="当前密钥文件（若库需要）")

    dec2 = sub.add_parser("decoy", help="设置诱饵密码（抗胁迫）")
    dec2.add_argument("--keyfile", help="当前密钥文件（若库需要）")

    hide = sub.add_parser("hide", help="把 vault.enc 藏进封面图片")
    hide.add_argument("--cover", required=True, help="封面图片路径")
    hide.add_argument("--out", help="输出文件路径")

    unhide = sub.add_parser("unhide", help="从图片提取 vault.enc")
    unhide.add_argument("--in", dest="infile", required=True, help="隐写图片路径")
    unhide.add_argument("--out", help="还原输出路径")

    enc.add_argument("--cleanup-source", action="store_true", help="Delete only unchanged, verified archived source files after ciphertext readback")
    for command in (info, doctor, assess, plan):
        command.add_argument("--vault-file", help="Exact vault to inspect; no fallback when supplied")
    plan.add_argument("--operation", choices=['encrypt','decrypt-export','change-password','local-edit','migrate','rebuild','hide','unhide'])
    plan.add_argument("--input-path", action="append", default=[])
    plan.add_argument("--output-path")
    cp = sub.add_parser("credential-plan", help="Read-only password/keyfile/migration plan")
    cp.add_argument("--vault-file", required=True)
    cp.add_argument("--change", choices=['password','keyfile','migrate','rebuild'], default='password')
    cp.add_argument("--json", action='store_true')
    rc = sub.add_parser("recovery-check", help="Read-only runtime and optional in-memory synthetic recovery test")
    rc.add_argument("--vault-file")
    rc.add_argument("--self-test", action='store_true')
    rc.add_argument("--json", action='store_true')
    rebuild = sub.add_parser("rebuild", help="Create an expanded/credential-changed copy, preserving the original")
    rebuild.add_argument("--out", required=True)
    rebuild.add_argument("--keyfile")
    rebuild.add_argument("--input-path", action='append', default=[])
    clean = sub.add_parser("clean-plaintext", help="Explicit cleanup of the local decrypted directory")
    clean.add_argument("--confirm", action='store_true', help="Explicitly authorize this cleanup")
    return parser.parse_args(argv)


# ───────────────────────── 入口 ─────────────────────────

def _print_json(data):
    print(json.dumps(data, ensure_ascii=False))


def _print_doctor_info(data):
    _init_colors()
    _banner("🩺 环境检查")
    print(f"\n  根目录：{data['base']}")
    print(f"  保险库：{data['vault_file']}")
    print(f"  source/：{'存在' if data['source_exists'] else '不存在'}")
    print(f"  decrypted/：{'存在' if data['decrypted_exists'] else '不存在'}")
    print(f"  vault.log：{'存在' if data['vault_log_exists'] else '不存在'}")
    print(f"  平台：{data['platform']}")
    print(f"  cryptography：{'可用' if data['has_cryptography'] else '不可用/不需要'}")
    print(f"  argon2-cffi：{'可用' if data['has_argon2'] else '不可用'}")


def _print_assessment(data):
    _init_colors()
    _banner("🧭 AI-safe 风险评估")
    print(f"\n  保险库：{data['vault'].get('vault_file')}")
    print(f"  格式：{data['vault'].get('vault_format', 'missing')}")
    print(f"  风险数：{len(data['risks'])}")
    for item in data["risks"]:
        print(f"  - [{item['severity']}] {item['code']}: {item['message']}")
    print(f"  推荐动作：{', '.join(a['action'] for a in data['recommended_actions']) or '无'}")


def _print_plan(data):
    _init_colors()
    _banner("🧭 AI-safe 下一步计划")
    print(f"\n  决策：{data['decision']}")
    print(f"  原因：{data['reason']}")
    print(f"  需要本地密码：{'是' if data['requires_password'] else '否'}")


def main(argv=None):
    try:
        return _run_cli(argv)
    finally:
        _clear_owned_clipboard()


def _run_cli(argv):
    # Windows 控制台可能使用 GBK 编码，emoji 会导致 UnicodeEncodeError
    _configure_stdio()

    args = _parse_args(argv)
    json_mode = (
        args.command in ("credential-plan", "recovery-check") or
        (args.command == "info" and getattr(args, "json", False))
        or (args.command == "doctor" and getattr(args, "json", False))
        or (args.command == "assess" and getattr(args, "json", False))
        or (args.command == "plan" and getattr(args, "json", False))
    )
    global _NO_COLOR_FLAG, ALLOW_EXPENSIVE_KDF
    ALLOW_EXPENSIVE_KDF = args.allow_expensive_kdf
    _NO_COLOR_FLAG = args.no_color
    _init_colors()

    if args.command not in ("info", "doctor", "assess", "plan", "credential-plan", "recovery-check"):
        print()
        _setup_logging()

    if args.command:
      # CLI 模式：单次执行；密码锁定 / 中断转为干净的退出码
      try:
        if args.command == "encrypt":
            if encrypt_mode(keyfile_path=args.keyfile, kdf_choice=args.kdf, cleanup_source=args.cleanup_source) is False:
                return 1
        elif args.command == "decrypt":
            if decrypt_mode(force_no_disk=args.no_disk, force_extract=args.extract,
                            keyfile_path=args.keyfile) is False:
                return 1
        elif args.command == "migrate":
            if migrate_mode(keyfile_path=args.keyfile) is False:
                return 1
        elif args.command == "info":
            if args.json or args.vault_file:
                data = collect_vault_info(Path(args.vault_file) if args.vault_file else VAULT_FILE)
                _print_json(data)
                if not args.json and (not data.get("ok") or not data.get("exists")):
                    return 1
            elif vault_info() is False:
                return 1
        elif args.command == "doctor":
            if args.owner_live_output and not args.live_output:
                raise ValueError("--owner-live-output requires --live-output")
            if args.live_output:
                write_live_snapshots(args.live_output, args.owner_live_output, args.vault_file, live_carrier=args.live_carrier)
            data = collect_doctor_info(vault_file=args.vault_file)
            if args.json:
                _print_json(data)
            else:
                _print_doctor_info(data)
        elif args.command == "assess":
            data = collect_vault_assessment(vault_file=args.vault_file)
            if args.json:
                _print_json(data)
            else:
                _print_assessment(data)
        elif args.command == "plan":
            data = (collect_operation_plan(args.operation, args.vault_file, args.input_path, args.output_path) if args.operation else collect_vault_plan(vault_file=args.vault_file))
            if args.json:
                _print_json(data)
            else:
                _print_json(data) if args.operation else _print_plan(data)
        elif args.command == "credential-plan":
            _print_json(collect_credential_plan(args.vault_file, args.change))
        elif args.command == "recovery-check":
            _print_json(collect_recovery_check(args.vault_file, args.self_test))
        elif args.command == "rebuild":
            return 0 if rebuild_mode(args.out, args.keyfile, args.input_path) else 1
        elif args.command == "clean-plaintext":
            if not args.confirm:
                _err("Cleanup requires explicit --confirm; no files changed.")
                return 1
            _cleanup_stale_plaintext()
        elif args.command == "passwd":
            if change_password_mode(keyfile_path=args.keyfile) is False:
                return 1
        elif args.command == "decoy":
            if setup_decoy_mode(keyfile_path=args.keyfile) is False:
                return 1
        elif args.command == "hide":
            _init_colors()
            out = args.out or str(BASE / ("hidden" + Path(args.cover).suffix))
            try:
                plen, total = hide_in_image(args.cover, VAULT_FILE, out)
                _ok(f"已生成 {out}（内含 {plen/1024:.1f} KB 加密数据）")
            except Exception as e:
                _err(f"隐写失败：{e}")
                return 1
        elif args.command == "unhide":
            _init_colors()
            out = args.out or str(BASE / "vault.recovered.enc")
            try:
                plen = extract_from_image(args.infile, out)
                _ok(f"已提取 {plen/1024:.1f} KB 到 {out}")
            except Exception as e:
                _err(f"提取失败：{e}")
                return 1
      except VaultLocked as e:
          _err(str(e))
          return 1
      except KeyboardInterrupt:
          print()
          return 130
    else:
        # 持久交互菜单：除了 [0] 或强制退出，程序不主动退出
        _menu_loop()
    if not json_mode:
        print()
    return 0




MAX_ARCHIVE_MEMBERS = 10000


MAX_ARCHIVE_BYTES = 4 * 1024 * 1024 * 1024


MAX_LOCAL_TEXT_BYTES = 64 * 1024 * 1024


ALLOW_EXPENSIVE_KDF = False


def reserve_edit_capacity(payload):
    """Reserve bounded room in newly created gzip slots, not in existing opaque slots."""
    if not payload.startswith(b"\x1f\x8b"):
        return payload
    extra = max(16384, min(len(payload) // 2, 1024 * 1024))
    extra = min(extra, max(0, MAX_ARCHIVE_BYTES - len(payload)))
    return payload + b"\0" * extra


class VaultOperationError(ValueError):
    def __init__(self, code, recovery_copy=None, *, count=0, skipped_count=0,
                 plaintext_written=False, residual_count=0):
        super().__init__(code)
        self.code = code
        self.recovery_copy = recovery_copy
        self.count = count
        self.skipped_count = skipped_count
        self.plaintext_written = plaintext_written
        self.residual_count = residual_count


# PCConfig registers the few encrypted-vault mount points and junctions it
# created and verified (for example C:\ExampleData).  The file is absent until
# PCConfig attaches the vault; without it every reparse point stays rejected.
PERSONAL_VAULT_LINKS_REGISTRY = Path(r"C:\ProgramData\PCConfig\PersonalVault\vault-links.json")
PERSONAL_VAULT_LINKS_SCHEMA = 'pcconfig.personal-vault-links.v1'
IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003


def _strip_extended_prefix(value):
    return value[4:] if value.startswith('\\\\?\\') else value


def _vault_link_path_key(value):
    return os.path.normcase(os.path.abspath(_strip_extended_prefix(value)))


def _vault_link_target_key(value):
    return os.path.normcase(_strip_extended_prefix(value))


def _load_trusted_vault_links():
    """Return {normalised path: normalised target}, or None when unusable."""
    try:
        document = json.loads(Path(PERSONAL_VAULT_LINKS_REGISTRY).read_bytes().decode('utf-8-sig'))
        if not isinstance(document, dict) or document.get('schema') != PERSONAL_VAULT_LINKS_SCHEMA:
            return None
        links = document.get('links')
        if not isinstance(links, list):
            return None
        trusted = {}
        for entry in links:
            if not isinstance(entry, dict):
                return None
            link_path, target = entry.get('path'), entry.get('target')
            if not isinstance(link_path, str) or not isinstance(target, str) or not link_path or not target:
                return None
            if not os.path.isabs(_strip_extended_prefix(link_path)):
                return None
            key, value = _vault_link_path_key(link_path), _vault_link_target_key(target)
            if trusted.get(key, value) != value:
                return None
            trusted[key] = value
        return trusted
    except Exception:
        return None


def _is_trusted_vault_link(part, info, trusted):
    """A registered mount point/junction (never a symlink) whose target matches."""
    if not _IS_WINDOWS or not trusted or stat.S_ISLNK(info.st_mode):
        return False
    if getattr(info, 'st_reparse_tag', None) != IO_REPARSE_TAG_MOUNT_POINT:
        return False
    try:
        expected = trusted.get(_vault_link_path_key(os.fspath(part)))
        return expected is not None and _vault_link_target_key(os.readlink(part)) == expected
    except Exception:
        return False


def _reject_reparse_chain(path):
    """Check the original lexical path before resolve() discards link identity.

    Only PCConfig-registered vault links whose actual target matches are
    allowed; every component below them is still checked on its own.
    """
    path = Path(os.path.abspath(os.fspath(path)))
    trusted = None
    for part in (path, *path.parents):
        try:
            info = part.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode):
            raise VaultOperationError('reparse_point_rejected')
        if _is_reparse_point(info):
            if trusted is None:
                trusted = _load_trusted_vault_links() or {}
            if not _is_trusted_vault_link(part, info, trusted):
                raise VaultOperationError('reparse_point_rejected')
    return path


def _file_snapshot(path):
    path = _reject_reparse_chain(path)
    meta = path.lstat()
    if not stat.S_ISREG(meta.st_mode):
        raise VaultOperationError('special_entry_rejected')
    return (meta.st_dev, meta.st_ino, meta.st_mode, meta.st_nlink,
            meta.st_size, meta.st_mtime_ns)


def _safe_member_name(name):
    if not isinstance(name, str) or not name or '\x00' in name or '\\' in name:
        raise VaultOperationError('unsafe_archive_path')
    parts = name.rstrip('/').split('/')
    reserved = {'CON', 'PRN', 'AUX', 'NUL', *(f'COM{i}' for i in range(1, 10)),
                *(f'LPT{i}' for i in range(1, 10))}
    if any(not p or p in ('.', '..') or ':' in p or p.endswith((' ', '.'))
           or p.split('.')[0].upper() in reserved for p in parts):
        raise VaultOperationError('unsafe_archive_path')
    return '/'.join(parts)


def _bounded_members(archive, *, max_bytes=None):
    limit = MAX_ARCHIVE_BYTES if max_bytes is None else max_bytes
    total = 0
    members = []
    for member in archive:
        if len(members) >= MAX_ARCHIVE_MEMBERS or member.size < 0:
            raise VaultOperationError('archive_budget_exceeded')
        total += member.size
        if total > limit:
            raise VaultOperationError('archive_budget_exceeded')
        members.append(member)
    return members


def _merge_archives(existing, added):
    """Validate the final member set before copying any file data into the new archive."""
    entries = {}
    buffer = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(existing), mode='r:*') as old, \
         tarfile.open(fileobj=io.BytesIO(added), mode='r:*') as new:
        for source in (old, new):
            for member in _bounded_members(source):
                name = _safe_member_name(member.name)
                if not (member.isfile() or member.isdir()) or member.sparse is not None:
                    raise VaultOperationError('unsupported_archive')
                entries[name.casefold()] = (source, member)
        _bounded_members(member for _, member in entries.values())
        with gzip.GzipFile(fileobj=buffer, mode='wb', mtime=0) as zipped, \
             tarfile.open(fileobj=zipped, mode='w', format=tarfile.PAX_FORMAT) as output:
            for source, member in entries.values():
                if member.isfile():
                    with source.extractfile(member) as stream:
                        output.addfile(copy.deepcopy(member), stream)
                else:
                    output.addfile(copy.deepcopy(member))
    return buffer.getvalue()


def _merge_failure(exc):
    if getattr(exc, 'code', None) == 'archive_budget_exceeded':
        return (f'归档超限。最多 {MAX_ARCHIVE_MEMBERS} 项，解压后总大小不能超过 {MAX_ARCHIVE_BYTES} 字节。'
                '请减少要合并的内容。')
    if getattr(exc, 'code', None) == 'slot_capacity_exceeded':
        return '槽位容量不足，请用 rebuild 创建新副本。'
    return str(exc)


def archive_explicit_inputs(inputs, *, relative_to=None):
    """Pack an exact stable selection; metadata snapshots never leave the process."""
    roots = [_reject_reparse_chain(item) for item in inputs]
    if not roots:
        raise VaultOperationError('input_path_required')
    selection = []
    seen = set()
    total = 0
    for root in roots:
        if not root.exists():
            raise VaultOperationError('input_path_unavailable')
        base = Path(relative_to).absolute() if relative_to is not None else root.parent
        pending = [root]
        while pending:
            item = pending.pop()
            _reject_reparse_chain(item)
            meta = item.lstat()
            if stat.S_ISDIR(meta.st_mode):
                children = sorted(item.iterdir(), key=lambda p: p.name.casefold(), reverse=True)
                pending.extend(children)
                if relative_to is not None and item == base:
                    continue
            elif not stat.S_ISREG(meta.st_mode):
                raise VaultOperationError('special_entry_rejected')
            name = _safe_member_name(item.relative_to(base).as_posix())
            if name.casefold() in seen:
                raise VaultOperationError('duplicate_input_name')
            seen.add(name.casefold())
            total += meta.st_size if stat.S_ISREG(meta.st_mode) else 0
            if total > MAX_ARCHIVE_BYTES or len(selection) >= MAX_ARCHIVE_MEMBERS:
                raise VaultOperationError('archive_budget_exceeded')
            selection.append((item, name, meta))
    buffer = io.BytesIO()
    snapshots = []
    with gzip.GzipFile(fileobj=buffer, mode='wb', compresslevel=6, mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode='w', format=tarfile.PAX_FORMAT) as archive:
            for item, name, meta in selection:
                member = tarfile.TarInfo(name)
                member.mode, member.mtime = stat.S_IMODE(meta.st_mode), meta.st_mtime
                if stat.S_ISDIR(meta.st_mode):
                    member.type = tarfile.DIRTYPE
                    archive.addfile(member)
                    continue
                before = _file_snapshot(item)
                if (before[0], before[1], before[4], before[5]) != (meta.st_dev, meta.st_ino, meta.st_size, meta.st_mtime_ns):
                    raise VaultOperationError('source_changed')
                member.size = before[4]
                digest = hashlib.sha256()
                with item.open('rb') as source:
                    opened = os.fstat(source.fileno())
                    if (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns) != (before[0], before[1], before[4], before[5]):
                        raise VaultOperationError('source_changed')
                    class Reader:
                        def read(self, size=-1):
                            block = source.read(size)
                            digest.update(block)
                            return block
                    archive.addfile(member, Reader())
                if _file_snapshot(item) != before:
                    raise VaultOperationError('source_changed')
                snapshots.append((item, before, digest.hexdigest()))
    if any(_file_snapshot(path) != identity for path, identity, digest in snapshots):
        raise VaultOperationError('source_changed')
    return buffer.getvalue(), len(snapshots), snapshots


def _hash_file(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def _delete_archived_file(path, identity, expected_digest):
    """Verify and remove one archived Windows file under an exclusive handle.

    This is logical deletion, not a physical-media wiping claim. If the host
    cannot guarantee exclusive handle deletion, keep the original instead.
    """
    path = _reject_reparse_chain(path)
    if os.name != 'nt':
        raise VaultOperationError('snapshot_cleanup_exclusive_delete_unavailable')
    import msvcrt
    from ctypes import wintypes
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                  ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.SetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                                  ctypes.c_void_p, wintypes.DWORD]
    kernel.SetFileInformationByHandle.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    # GENERIC_READ | DELETE; sharing=0; OPEN_EXISTING; open the reparse object
    # itself if the final component was replaced between lexical checks.
    handle = kernel.CreateFileW(str(path), 0x80010000, 0, None, 3, 0x00200000, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    transferred = False
    try:
        descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        transferred = True  # The descriptor now owns the Windows handle.
        try:
            stream = os.fdopen(descriptor, 'rb')
        except BaseException:
            os.close(descriptor)
            raise
        with stream:
            opened = os.fstat(stream.fileno())
            actual = (opened.st_dev, opened.st_ino, opened.st_mode, opened.st_nlink,
                      opened.st_size, opened.st_mtime_ns)
            if actual != identity or opened.st_nlink != 1 or not stat.S_ISREG(opened.st_mode):
                raise VaultOperationError('source_changed')
            digest = hashlib.sha256()
            for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                digest.update(chunk)
            after = os.fstat(stream.fileno())
            if (after.st_dev, after.st_ino, after.st_mode, after.st_nlink,
                after.st_size, after.st_mtime_ns) != identity or digest.hexdigest() != expected_digest:
                raise VaultOperationError('source_changed')
            class Disposition(ctypes.Structure):
                _fields_ = [('DeleteFile', ctypes.c_ubyte)]
            disposition = Disposition(1)
            if not kernel.SetFileInformationByHandle(handle, 4, ctypes.byref(disposition), ctypes.sizeof(disposition)):
                raise ctypes.WinError(ctypes.get_last_error())
            # Deletion occurs when this exclusively held handle closes. Never
            # call path.unlink() after releasing it: a new pathname may exist.
    finally:
        if not transferred:
            kernel.CloseHandle(handle)


def cleanup_archived_snapshot(snapshots):
    """Delete only authenticated archived objects; preserve busy/changed inputs."""
    preserved = []
    for path, identity, digest in snapshots:
        try:
            _delete_archived_file(path, identity, digest)
        except (OSError, ValueError, RuntimeError):
            preserved.append(path)
    return preserved


@contextmanager
def _vault_write_lock(path):
    """Serialize this product's concurrent commits; no password/authorization state."""
    name = hashlib.sha256(os.path.normcase(str(Path(path).absolute())).encode('utf-8')).hexdigest()
    if sys.platform == 'win32':
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
        kernel.CreateMutexW.restype = ctypes.c_void_p
        kernel.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        kernel.ReleaseMutex.argtypes = [ctypes.c_void_p]
        kernel.CloseHandle.argtypes = [ctypes.c_void_p]
        handle = kernel.CreateMutexW(None, False, 'Local\\VaultToolWrite-' + name)
        if not handle:
            raise VaultOperationError('vault_busy')
        acquired = False
        try:
            acquired = kernel.WaitForSingleObject(handle, 0) in (0, 0x80)
            if not acquired:
                raise VaultOperationError('vault_busy')
            yield
        finally:
            if acquired:
                kernel.ReleaseMutex(handle)
            kernel.CloseHandle(handle)
    else:
        import fcntl
        # Stable lock inode is intentionally kept in the OS temporary directory.
        lock_path = Path(tempfile.gettempdir()) / ('vault-tool-write-' + name + '.lock')
        with lock_path.open('a+b') as stream:
            try:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise VaultOperationError('vault_busy') from exc
            try:
                yield
            finally:
                fcntl.flock(stream, fcntl.LOCK_UN)


def publish_no_replace(candidate, output):
    candidate, output = Path(candidate), _reject_reparse_chain(output)
    if sys.platform == 'win32':
        os.rename(candidate, output)
    else:
        os.link(candidate, output)
        candidate.unlink()


def _write_ciphertext_temp(path, suffix, blob):
    descriptor, name = tempfile.mkstemp(prefix='.' + Path(path).name + '.', suffix=suffix, dir=Path(path).parent)
    candidate = Path(name)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(blob)
            stream.flush()
            os.fsync(stream.fileno())
        return candidate
    except BaseException:
        candidate.unlink(missing_ok=True)
        raise


def _replace_with_backup(staged, path, displaced):
    """Capture the actual file displaced by this operation, not a prior snapshot."""
    if sys.platform == 'win32':
        replace = ctypes.WinDLL('kernel32', use_last_error=True).ReplaceFileW
        replace.argtypes = [ctypes.c_wchar_p] * 3 + [ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p]
        if not replace(str(path), str(staged), str(displaced), 0, None, None):
            raise ctypes.WinError(ctypes.get_last_error())
        return
    # Exchange under a separate name: an interrupt must never put the
    # displaced file under the staging name used by unconditional cleanup.
    libc = ctypes.CDLL(None, use_errno=True)
    exchange = libc.renamex_np if sys.platform == 'darwin' else libc.renameat2
    os.rename(staged, displaced)
    a, b = os.fsencode(displaced), os.fsencode(path)
    if sys.platform == 'darwin':
        result = exchange(a, b, 2)  # RENAME_SWAP
    else:
        result = exchange(-100, a, -100, b, 2)  # AT_FDCWD, RENAME_EXCHANGE
    if result:
        raise OSError(ctypes.get_errno(), 'cannot exchange vault files')


def _replace_unchanged(staged, path, expected):
    displaced = path.with_name(path.name + '.recovery.' + secrets.token_hex(12) + '.enc')
    if displaced.exists():
        raise VaultOperationError('output_exists')
    try:
        for attempt in range(5):
            try:
                if path.read_bytes() != expected:
                    raise VaultOperationError('vault_changed')
                _replace_with_backup(staged, path, displaced)
                break
            except OSError as exc:
                if attempt == 4 or getattr(exc, 'winerror', None) not in (5, 32, 33) or displaced.exists():
                    raise
                time.sleep(0.025 * (attempt + 1))
        if displaced.read_bytes() != expected:
            raise VaultOperationError('vault_changed', str(displaced))
        displaced.unlink()
    except BaseException as exc:
        # A second interrupt during the probe must not hide the first one
        # or the only location of the displaced version.
        failure = exc
        try:
            present = displaced.exists()
        except BaseException as probe_error:
            present = None
            if isinstance(exc, Exception) and not isinstance(probe_error, Exception):
                failure = probe_error
        if not present:
            # exists() may also return False on a filesystem access error.
            try:
                displaced.stat()
                present = True
            except FileNotFoundError:
                pass
            except BaseException as status_error:
                present = None
                if isinstance(failure, Exception) and not isinstance(status_error, Exception):
                    failure = status_error
        if present is not False:
            failure.conflict_copy = str(displaced)
            failure.conflict_copy_pending = present is None
            if present:
                _err(f'替换时的文件版本未通过核对，已保留在：{displaced}')
            else:
                _err(f'无法确认冲突副本是否存在，待核对路径：{displaced}')
        if failure is not exc:
            raise failure from None
        raise


def _with_conflict_copy(failure, *causes):
    for cause in causes:
        if getattr(cause, 'conflict_copy', None):
            failure.conflict_copy = cause.conflict_copy
            failure.conflict_copy_pending = getattr(cause, 'conflict_copy_pending', False)
            break
    return failure


def commit_ciphertext(path, original, candidate, verify):
    """One canonical readback/rollback implementation for CLI and local GUI."""
    path = _reject_reparse_chain(path)
    pending = backup = restoration = None
    replaced = False
    protect_backup = False
    with _vault_write_lock(path):
        try:
            verify(candidate)
            pending = _write_ciphertext_temp(path, '.pending.enc', candidate)
            if pending.read_bytes() != candidate:
                raise VaultOperationError('ciphertext_self_check_failed')
            verify(pending.read_bytes())
            if original is None:
                publish_no_replace(pending, path)
            else:
                if path.read_bytes() != original:
                    raise VaultOperationError('vault_changed')
                backup = _write_ciphertext_temp(path, '.rollback.enc', original)
                if backup.read_bytes() != original:
                    raise VaultOperationError('vault_changed')
                protect_backup = True
                _replace_unchanged(pending, path, original)
            replaced = True
            current = path.read_bytes()
            if current != candidate:
                raise VaultOperationError('vault_changed')
            verify(current)
            protect_backup = False
        except BaseException as exc:
            if original is None and (replaced or (pending is not None and not pending.exists())):
                try:
                    if path.read_bytes() == candidate:
                        path.unlink()
                except OSError:
                    if isinstance(exc, Exception):
                        raise VaultOperationError('save_failed', str(path)) from None
                    _err(f'未能确认新副本已撤销，请核对：{path}')
            if protect_backup:
                try:
                    # Status probes can themselves be interrupted after a rename.
                    consumed = replaced or not pending.exists()
                    current = path.read_bytes()
                    if current != original:
                        if not consumed or current != candidate:
                            raise OSError('concurrent target change')
                        restoration = _write_ciphertext_temp(path, '.restore.enc', original)
                        if restoration.read_bytes() != original:
                            raise OSError('rollback precondition failed')
                        _replace_unchanged(restoration, path, candidate)
                        if path.read_bytes() != original:
                            raise OSError('rollback verification failed')
                    protect_backup = False
                except BaseException as rollback_error:
                    failure = exc if not isinstance(exc, Exception) else rollback_error
                    if isinstance(failure, Exception):
                        failure = VaultOperationError('rollback_failed')
                    failure.recovery_copy = str(backup)
                    raise _with_conflict_copy(failure, rollback_error, exc) from None
            if not isinstance(exc, Exception) or isinstance(exc, VaultOperationError):
                raise
            code = 'output_exists' if isinstance(exc, FileExistsError) else 'save_failed'
            raise _with_conflict_copy(VaultOperationError(code), exc) from None
        finally:
            if protect_backup:
                _err(f'无法确认原库已恢复，完整旧库保留在：{backup}')
            residual = []
            for item in (pending, None if protect_backup else backup, restoration):
                if item is not None:
                    try:
                        item.unlink(missing_ok=True)
                    except OSError:
                        residual.append(item)
            if residual and sys.exc_info()[0] is None:
                raise VaultOperationError('ciphertext_cleanup_failed', str(residual[0]), residual_count=len(residual))


def preserve_ciphertext_backup(path, original):
    path = Path(path)
    backup = path.with_suffix(".enc.bak")
    if backup.exists():
        backup = path.with_name(path.name + ".recovery." + secrets.token_hex(6) + ".enc")
    commit_ciphertext(backup, None, original,
                      lambda value: _inspect_vault_stream(io.BytesIO(unwrap_vault_bytes(value)[1])))
    return backup


def vault_slot_layout(blob):
    try:
        _inspect_vault_stream(io.BytesIO(blob))
        if blob[:7] != MAGIC_V3 or blob[7] & ~(FLAG_COMPRESSED | FLAG_KEYFILE) or not blob[7] & FLAG_COMPRESSED:
            raise ValueError('unsupported flags')
        if struct.unpack('>H', blob[21:23])[0] != 32 or struct.unpack('>H', blob[55:57])[0] != 12:
            raise ValueError('unsupported layout')
        capacity = struct.unpack('>Q', blob[85:93])[0]
        visible_end = 93 + capacity
        if visible_end + 60 > len(blob):
            raise ValueError('truncated slot')
        return visible_end, capacity, struct.unpack('>BIII', blob[8:21])
    except (ValueError, IndexError, struct.error):
        raise VaultOperationError('unsupported_edit_format') from None


def slot_capacity(blob, layer):
    end, capacity, _ = vault_slot_layout(blob)
    if layer not in (0, 1):
        raise VaultOperationError('unsupported_edit_format')
    return capacity if layer == 0 else len(blob) - end - 68


def replace_unlocked_slot(blob, password, keyfile_hash, layer, packed):
    end, capacity, kdf = vault_slot_layout(blob)
    if bool(blob[7] & FLAG_KEYFILE) != bool(keyfile_hash):
        raise VaultOperationError('keyfile_policy_conflict')
    available = slot_capacity(blob, layer)
    if len(packed) > available:
        raise VaultOperationError('slot_capacity_exceeded')
    salt, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
    key = _derive_key(kdf[0], password, salt, *kdf[1:], keyfile_hash)
    if layer == 0:
        expected = packed + b'\0' * (capacity - len(packed))
        ciphertext, tag = _aes_gcm('encrypt', key, nonce, expected, aad=blob[:21] + salt + nonce)
        result = blob[:21] + struct.pack('>H', 32) + salt + struct.pack('>H', 12) + nonce + tag + struct.pack('>Q', capacity) + ciphertext + blob[end:]
    else:
        expected = packed
        inner = struct.pack('>Q', len(packed)) + packed + secrets.token_bytes(available - len(packed))
        ciphertext, tag = _aes_gcm('encrypt', key, nonce, inner, aad=salt + nonce)
        result = blob[:end] + salt + nonce + tag + ciphertext
    return result, expected


def expand_unlocked_slot(blob, password, keyfile_hash, layer, packed, *,
                         other_password=None, allow_single_layer=False):
    """Rebuild VAULT03 with expanded slot capacity after explicit dual- or single-layer confirmation."""
    if layer == 1 and other_password is None:
        raise VaultOperationError('other_password_required_for_hidden_slot')
    _, _, kdf = vault_slot_layout(blob)
    if bool(blob[7] & FLAG_KEYFILE) != bool(keyfile_hash):
        raise VaultOperationError('keyfile_policy_conflict')
    if layer not in (0, 1) or not packed.startswith(b'\x1f\x8b'):
        raise VaultOperationError('unsupported_edit_format')
    if len(packed) > MAX_ARCHIVE_BYTES:
        raise VaultOperationError('archive_budget_exceeded')
    if other_password is not None:
        try:
            other_bytes, other_layer = _decrypt_blob(other_password, blob, keyfile_hash)
        except ValueError:
            raise VaultOperationError('credentials_rejected') from None
        try:
            if other_layer == layer:
                raise VaultOperationError('same_slot_selected_twice')
            visible, hidden = (packed, bytes(other_bytes)) if layer == 0 else (bytes(other_bytes), packed)
            visible_password, hidden_password = (
                (password, other_password) if layer == 0 else (other_password, password)
            )
        finally:
            _secure_zero(other_bytes)
        if layer == 0:
            visible = reserve_edit_capacity(visible)
        hidden_target = len(hidden) + max(4096, min(len(hidden) // 4, 1024 * 1024))
        bucket = _bucket_size(93 + len(visible))
        available_hidden = bucket - (93 + len(visible)) - 68
        while available_hidden < hidden_target:
            if not visible.startswith(b'\x1f\x8b'):
                raise VaultOperationError('unsupported_edit_format')
            if bucket <= 64 * 1024 * 1024:
                bump = max(bucket // 2 - (93 + len(visible)) + 1, 4096)
            else:
                bump = max(hidden_target - available_hidden, 65536)
            visible += b'\0' * bump
            if len(visible) > MAX_ARCHIVE_BYTES:
                raise VaultOperationError('archive_budget_exceeded')
            bucket = _bucket_size(93 + len(visible))
            available_hidden = bucket - (93 + len(visible)) - 68
        result = _pack_vault_v3(
            hidden_password, hidden,
            decoy_password=visible_password, decoy_plaintext=visible,
            keyfile_hash=keyfile_hash, kdf=kdf,
        )
        return result, [(visible_password, 0, visible), (hidden_password, 1, hidden)]
    if not allow_single_layer:
        raise VaultOperationError('slot_capacity_exceeded')
    expanded = reserve_edit_capacity(packed)
    result = _pack_vault_v3(password, expanded, keyfile_hash=keyfile_hash, kdf=kdf)
    return result, [(password, 0, expanded)]


def verify_rewrite(blob, password, keyfile_hash, layer, expected):
    checked, actual_layer = _decrypt_blob(password, blob, keyfile_hash)
    try:
        if actual_layer != layer or bytes(checked) != expected:
            raise VaultOperationError('ciphertext_self_check_failed')
    finally:
        _secure_zero(checked)


def export_archive(payload, destination, name_filter=None):
    """Atomic per-file export; retries verify equal files and preserve conflicts."""
    destination = _reject_reparse_chain(destination)
    destination.mkdir(parents=True, exist_ok=True)
    count = already = conflicts = skipped = 0
    wrote = False
    pending = None
    residual = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(payload), mode='r:*') as archive:
            members = _bounded_members(archive)
            for member in members:
                if name_filter and name_filter.casefold() not in member.name.casefold():
                    continue
                if member.name.rstrip('/') in ('', '.') and member.isdir():
                    continue
                try:
                    relative = _safe_member_name(member.name)
                except VaultOperationError:
                    skipped += 1
                    continue
                target = _reject_reparse_chain(destination / relative)
                try:
                    target.relative_to(destination)
                except ValueError:
                    skipped += 1
                    continue
                if member.isdir():
                    if target.exists() and not target.is_dir():
                        conflicts += 1
                    else:
                        target.mkdir(parents=True, exist_ok=True)
                    continue
                if not member.isfile() or member.sparse is not None:
                    skipped += 1
                    continue
                with archive.extractfile(member) as source:
                    if target.exists():
                        digest = hashlib.sha256()
                        for chunk in iter(lambda: source.read(1024 * 1024), b''):
                            digest.update(chunk)
                        if target.is_file() and target.stat().st_size == member.size and _hash_file(target) == digest.hexdigest():
                            already += 1
                        else:
                            conflicts += 1
                        continue
                    target.parent.mkdir(parents=True, exist_ok=True)
                    descriptor, temp_name = tempfile.mkstemp(prefix='.vault-export-', suffix='.part', dir=target.parent)
                    pending = Path(temp_name)
                    digest, written = hashlib.sha256(), 0
                    with os.fdopen(descriptor, 'wb') as output:
                        while chunk := source.read(1024 * 1024):
                            wrote = True  # Conservatively true even if the OS reports a partial write error.
                            output.write(chunk)
                            written += len(chunk)
                            digest.update(chunk)
                        output.flush()
                        os.fsync(output.fileno())
                    if written != member.size or _hash_file(pending) != digest.hexdigest():
                        raise VaultOperationError('export_verification_failed')
                    try:
                        publish_no_replace(pending, target)
                        count += 1
                        try:
                            os.utime(target, (member.mtime, member.mtime))
                        except OSError:
                            pass
                    except FileExistsError:
                        conflicts += 1
                    finally:
                        pending.unlink(missing_ok=True)
                        pending = None
    except Exception as exc:
        if pending is not None:
            try:
                pending.unlink(missing_ok=True)
            except OSError:
                residual += 1
        raise VaultOperationError('export_failed', count=count,
                                  skipped_count=already + conflicts + skipped,
                                  plaintext_written=wrote, residual_count=residual) from exc
    return {'count': count, 'already_count': already, 'conflict_count': conflicts,
            'skipped_count': already + conflicts + skipped, 'unsupported_count': skipped,
            'plaintext_written_to_disk': wrote, 'residual_count': residual,
            'status': 'partial' if conflicts or skipped else 'pass'}


def collect_operation_plan(operation, vault_file=None, inputs=None, output_path=None):
    allowed = {'encrypt', 'decrypt-export', 'change-password', 'local-edit', 'migrate', 'rebuild', 'hide', 'unhide'}
    result = {**_ai_safe_contract('operation-plan'), 'operation': operation,
              'vault_file': str(vault_file) if vault_file else None,
              'input_paths': [str(p) for p in (inputs or [])],
              'output_path': str(output_path) if output_path else None,
              'requires_password': operation not in ('hide', 'unhide'),
              'will_write_plaintext': operation == 'decrypt-export',
              'source_files_preserved': True, 'credentials_verified': False,
              'content_verified': False, 'target_validated': False,
              'planned': True, 'errors': [], 'input_count': 0, 'input_bytes': 0,
               'validation_scope': 'metadata_paths_and_resource_budget',
               'execution_requires_revalidation': True, 'input_entries': 0,
              'resource_limits': {'archive_bytes': MAX_ARCHIVE_BYTES, 'archive_members': MAX_ARCHIVE_MEMBERS,
                                  'local_text_bytes': MAX_LOCAL_TEXT_BYTES},
              'other_slot_policy': 'preserve_opaque' if operation in ('change-password', 'local-edit') else 'original_preserved_in_new_copy' if operation == 'rebuild' else 'not_applicable'}
    if operation not in allowed:
        result['errors'].append('operation_required')
    if operation in ('decrypt-export', 'change-password', 'local-edit', 'migrate', 'rebuild', 'hide'):
        if not vault_file:
            result['errors'].append('vault_file_required')
        else:
            result['vault'] = collect_vault_info(Path(vault_file))
            if not result['vault'].get('structure_valid'):
                result['errors'].append('vault_structure_invalid')
            if operation in ('change-password', 'local-edit') and result['vault'].get('vault_format') != 'VAULT03':
                result['errors'].append('unsupported_edit_format')
    if operation in ('encrypt', 'rebuild', 'decrypt-export', 'hide', 'unhide'):
        if not output_path:
            result['errors'].append('output_path_required')
        else:
            out = Path(output_path)
            try:
                _reject_reparse_chain(out)
                if operation != 'decrypt-export' and out.exists():
                    result['errors'].append('output_exists')
                if operation == 'decrypt-export' and out.exists() and not out.is_dir():
                    result['errors'].append('output_not_directory')
                if operation != 'decrypt-export' and not out.parent.is_dir():
                    result['errors'].append('output_parent_missing')
            except (ValueError, OSError):
                result['errors'].append('output_path_invalid')
    if operation == 'encrypt':
        if not inputs:
            result['errors'].append('input_path_required')
        else:
            try:
                names = set()
                for value in inputs:
                    root = _reject_reparse_chain(value)
                    if not root.exists():
                        raise VaultOperationError('input_path_unavailable')
                    if root.name.casefold() in names:
                        raise VaultOperationError('duplicate_input_name')
                    names.add(root.name.casefold())
                    pending = [root]
                    while pending:
                        item = pending.pop()
                        _reject_reparse_chain(item)
                        _safe_member_name(item.relative_to(root.parent).as_posix())
                        result['input_entries'] += 1
                        if item.is_dir():
                            pending.extend(item.iterdir())
                        elif item.is_file():
                            result['input_count'] += 1
                            result['input_bytes'] += item.stat().st_size
                        else:
                            raise VaultOperationError('special_entry_rejected')
                        if result['input_entries'] > MAX_ARCHIVE_MEMBERS or result['input_bytes'] > MAX_ARCHIVE_BYTES:
                            raise VaultOperationError('archive_budget_exceeded')
            except (ValueError, OSError) as exc:
                result['errors'].append(getattr(exc, 'code', 'input_path_unavailable'))
    if operation in ('hide', 'unhide'):
        if not inputs or len(inputs) != 1:
            result['errors'].append('exact_cover_or_carrier_required')
        else:
            try:
                selected = _reject_reparse_chain(inputs[0])
                if not selected.is_file():
                    raise VaultOperationError('input_path_unavailable')
                result['input_count'] = result['input_entries'] = 1
                result['input_bytes'] = selected.stat().st_size
                if result['input_bytes'] > MAX_ARCHIVE_BYTES:
                    raise VaultOperationError('archive_budget_exceeded')
            except (ValueError, OSError) as exc:
                result['errors'].append(getattr(exc, 'code', 'input_path_unavailable'))
    result['ok'] = not result['errors']
    result['target_validated'] = result['ok']
    return result


def collect_credential_plan(vault_file, change='password'):
    result = {**_ai_safe_contract('credential-plan'), 'vault_file': str(vault_file) if vault_file else None,
              'change': change, 'credentials_verified': False, 'requires_password': True,
              'changes_shared_header': change == 'keyfile', 'source_preserved': True,
              'other_slot_presence': 'unknown', 'errors': []}
    if change not in ('password', 'keyfile', 'migrate', 'rebuild'):
        result['errors'].append('invalid_credential_change')
    if not vault_file:
        result['errors'].append('vault_file_required')
        result['ok'] = False
        return result
    result['vault'] = collect_vault_info(Path(vault_file))
    if not result['vault'].get('structure_valid'):
        result['errors'].append('vault_structure_invalid')
    version = result['vault'].get('vault_format')
    result['in_place_supported'] = change == 'password' and version == 'VAULT03'
    result['requires_new_output'] = not result['in_place_supported']
    result['entry'] = 'passwd' if result['in_place_supported'] else 'rebuild --out <new.enc>'
    result['other_slot_policy'] = 'preserve_opaque' if result['in_place_supported'] else 'authenticate_selected_slots_and_preserve_original'
    result['ok'] = not result['errors']
    return result


def collect_recovery_check(vault_file=None, self_test=False):
    result = {**_ai_safe_contract('recovery-check'), 'python_supported': sys.version_info >= (3, 11),
              'python_version': '.'.join(map(str, sys.version_info[:3])),
              'crypto_backend': 'windows-cng' if _IS_WINDOWS else 'cryptography',
              'backend_available': _IS_WINDOWS or _HAS_CRYPTOGRAPHY,
              'argon2_available': _HAS_ARGON2, 'credentials_verified': False,
              'real_vault_decrypted': False, 'self_test_executed': False,
              'self_test_passed': None, 'errors': []}
    if vault_file:
        result['vault'] = collect_vault_info(Path(vault_file))
        if not result['vault'].get('structure_valid'):
            result['errors'].append('vault_structure_invalid')
        if result['vault'].get('kdf') == 'argon2id' and not _HAS_ARGON2:
            result['errors'].append('argon2_unavailable')
    if not result['python_supported'] or not result['backend_available']:
        result['errors'].append('recovery_runtime_unavailable')
    if self_test and not result['errors']:
        result['self_test_executed'] = True
        try:
            # Fictional, one-use credentials and payload; no disk, UI or real vault.
            password = secrets.token_hex(24)
            plaintext = b'Vault recovery environment synthetic roundtrip v1'
            blob = _pack_vault_v3(password, plaintext, kdf=(1, 1 << 14, 8, 1))
            check, layer = _decrypt_blob(password, blob)
            try:
                result['self_test_passed'] = bytes(check) == plaintext and layer == 0
            finally:
                _secure_zero(check)
            try:
                _decrypt_blob(password + '-wrong', blob)
            except ValueError:
                pass
            else:
                result['self_test_passed'] = False
            if not result['self_test_passed']:
                result['errors'].append('recovery_self_test_failed')
        except Exception:
            result['self_test_passed'] = False
            result['errors'].append('recovery_self_test_failed')
    result['ok'] = not result['errors']
    return result


def rebuild_mode(output_path, keyfile_path=None, added_inputs=None):
    """Create an explicitly selected credential/capacity copy, never replace its source."""
    first = second = None
    try:
        source, cover, original, metadata = _read_vault_for_rewrite()
        output = _reject_reparse_chain(output_path)
        if output.exists() or not output.parent.is_dir():
            _err('需要新的、父目录存在的输出文件。')
            return False
        old_key = _prompt_keyfile_for_decrypt(original, keyfile_path)
        _pw, first, first_layer = _get_password_with_retry('原库密码：', original, old_key)
        _info('原库始终保留。只迁移本次已打开的内容时，未打开内容仍只在原库。')
        second_password = getpass('同时保留另一个已知密码对应内容时输入该密码；否则直接回车：') if original[:7] == MAGIC_V3 else ''
        if second_password:
            second, second_layer = _decrypt_blob(second_password, original, old_key)
            if second_layer == first_layer:
                raise VaultOperationError('same_slot_selected_twice')
        elif input('确认只复制已打开内容并保留原库？输入 COPY：').strip() != 'COPY':
            return False
        payload = bytes(first)
        if added_inputs:
            added, _, _ = archive_explicit_inputs(added_inputs)
            payload = _merge_archives(payload, added)
        new_key = _prompt_keyfile_for_encrypt(None)
        new_password = _read_password_twice('新副本中本次内容的密码：', '确认新密码：')
        if not new_password:
            return False
        kdf = _preserved_kdf_for_rewrite(metadata) or _get_kdf_params()
        checks = []
        if second is None:
            payload = reserve_edit_capacity(payload)
            candidate = _pack_vault_v3(new_password, payload, keyfile_hash=new_key, kdf=kdf)
            checks.append((new_password, 0, payload))
        else:
            new_second_password = _read_password_twice('新副本中另一份内容的密码：', '确认另一密码：')
            if not new_second_password or new_second_password == new_password:
                raise VaultOperationError('distinct_passwords_required')
            visible, hidden = (payload, bytes(second)) if first_layer == 0 else (bytes(second), payload)
            visible_password, hidden_password = (new_password, new_second_password) if first_layer == 0 else (new_second_password, new_password)
            visible = reserve_edit_capacity(visible)
            # Padding is inside the visible gzip slot; no archive member is fabricated.
            while _bucket_size(93 + len(visible)) - (93 + len(visible)) - 68 < len(hidden):
                if not visible.startswith(b'\x1f\x8b'):
                    raise VaultOperationError('unsupported_edit_format')
                visible += b'\0' * max(len(hidden), 65536)
                if len(visible) > MAX_ARCHIVE_BYTES:
                    raise VaultOperationError('archive_budget_exceeded')
            candidate = _pack_vault_v3(hidden_password, hidden, decoy_password=visible_password,
                                      decoy_plaintext=visible, keyfile_hash=new_key, kdf=kdf)
            checks.extend(((visible_password, 0, visible), (hidden_password, 1, hidden)))
        def verify(value):
            for password, layer, expected in checks:
                verify_rewrite(value, password, new_key, layer, expected)
        if VAULT_FILE.read_bytes() != source:
            raise VaultOperationError('vault_changed')
        _commit_vault(output, None, cover, candidate, verify)
        _ok('新副本已写回验证；原库未替换：' + str(output))
        return True
    except (ValueError, OSError, tarfile.TarError) as exc:
        _err('新副本未完成：' + _merge_failure(exc))
        return False
    finally:
        _secure_zero(first)
        _secure_zero(second)


if __name__ == "__main__":
    sys.exit(main())
