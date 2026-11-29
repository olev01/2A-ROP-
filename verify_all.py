#!/usr/bin/env python3
"""
无人值守验证：依次运行 7 个 exp，拿到 shell 后自动执行
echo __PWNED_<题目>__ 并确认回显，然后关闭进程。
用法：python3 verify_all.py
"""
import importlib
import os
import sys
from pwn import tube

CASES = [
    "ret2text",
    "ret2shellcode",
    "ret2syscall",
    "ret2libc1",
    "ret2libc2",
    "ret2libc3",
    "ret2csu_level5",
]

_current = {"name": ""}


def _fake_interactive(self, *args, **kwargs):
    tag = b"__PWNED_" + _current["name"].encode() + b"__"
    self.sendline(b"echo " + tag)
    try:
        data = self.recvuntil(tag, timeout=8)
        print(f"\n[VERIFY] {_current['name']}: SUCCESS (got shell)")
        _current["ok"] = True
    except EOFError:
        print(f"\n[VERIFY] {_current['name']}: FAILED (EOF, no shell)")
        _current["ok"] = False
    self.close()


tube.interactive = _fake_interactive

if __name__ == "__main__":
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    sys.path.insert(0, os.getcwd())
    results = {}
    for name in CASES:
        print(f"\n===== {name} =====")
        _current["name"] = name
        _current["ok"] = False
        try:
            importlib.import_module(name).main()
        except Exception as exc:  # noqa: BLE001
            print(f"[VERIFY] {name}: ERROR {exc!r}")
        results[name] = _current["ok"]
    print("\n===== SUMMARY =====")
    for name, ok in results.items():
        print(f"{name:18s} {'OK' if ok else 'FAILED'}")
    sys.exit(0 if all(results.values()) else 1)
