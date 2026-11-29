#!/usr/bin/env python3
"""公共路径与辅助函数：让所有 exp 可以从任意工作目录启动。"""
from pathlib import Path
import os

ROOT = Path(__file__).resolve().parent
BIN = ROOT / "bin"


def binary(name: str) -> str:
    """返回 bin/ 下题目二进制的绝对路径。"""
    p = BIN / name
    if not p.exists():
        raise FileNotFoundError(f"缺少题目二进制：{p}")
    return str(p)


def libc_i386() -> str:
    """ret2libc3 使用的 32 位 libc，可用环境变量 LIBC_I386 覆盖。"""
    env = os.environ.get("LIBC_I386")
    if env:
        return env
    for candidate in (
        "/lib/i386-linux-gnu/libc.so.6",
        "/lib32/libc.so.6",
        "/usr/lib32/libc.so.6",
    ):
        if Path(candidate).exists():
            return candidate
    return "/lib/i386-linux-gnu/libc.so.6"


def libc_amd64() -> str:
    """ret2csu level5 使用的 64 位 libc，可用环境变量 LIBC_AMD64 覆盖。"""
    env = os.environ.get("LIBC_AMD64")
    if env:
        return env
    local = BIN / "libc.so.6"
    if local.exists():
        return str(local)
    return "/lib/x86_64-linux-gnu/libc.so.6"
