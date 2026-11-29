#!/usr/bin/env bash
# 实验 2A 环境准备（在 32/64 位兼容的 Linux 上执行）
set -euo pipefail

echo "[*] 安装 pwntools 与 32 位运行库（需要 sudo）"
sudo dpkg --add-architecture i386
sudo apt update
sudo apt install -y python3 python3-pip gdb libc6:i386 libstdc++6:i386
python3 -m pip install --user --upgrade pwntools

echo "[*] 赋予题目二进制可执行权限"
cd "$(dirname "$0")"
chmod +x bin/ret2text bin/ret2shellcode bin/rop \
         bin/ret2libc1 bin/ret2libc2 bin/ret2libc3 bin/level5
chmod +x *.py

echo "[*] checksec 结果"
for f in bin/ret2text bin/ret2shellcode bin/rop bin/ret2libc1 \
         bin/ret2libc2 bin/ret2libc3 bin/level5; do
    echo "---- $f ----"
    checksec --file="$f" || python3 -m pwnlib.commandline.checksec "$f" || true
done

echo "[*] 完成。逐个运行：python3 ret2text.py / ret2shellcode.py / ... / ret2csu_level5.py"
