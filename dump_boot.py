#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dump_boot.py —— 通过 jdwp_socket.py 的 root 通道，把设备块分区 dump 到本地。

只读：源是块设备（/dev/block/...），目标是 /data/local/tmp 下的普通文件。
全程不向块设备写任何一个字节。

用法：
    python3 dump_boot.py -s 192.168.1.6:5555
    python3 dump_boot.py -s 192.168.1.6:5555 --part /dev/block/mmcblk0p6 --out boot.img
    python3 dump_boot.py --dry-run          # 只看要执行的命令，不连设备
"""

import argparse
import hashlib
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SOCK = os.path.join(HERE, "jdwp_socket.py")

DEFAULT_PART = "/dev/block/mmcblk0p6"
REMOTE_DIR = "/data/local/tmp"
REMOTE_NAME = "boot.img"
MAX_ARGS = 16


def count_args(cmd):
    return len(cmd.split())


def check(cmd):
    n = count_args(cmd)
    if n > MAX_ARGS:
        raise SystemExit("[!] 内部错误：命令被切成 %d 段，超过 cmdexecutor 上限 %d：\n    %s"
                         % (n, MAX_ARGS, cmd))
    return cmd


def dev_run(serial, adb, cmd, timeout=240, quiet=False):
    """跑一条设备命令，返回 (rc, stdout, stderr)。rc!=0 由调用方决定怎么处理。"""
    check(cmd)
    argv = [sys.executable, SOCK, "--adb", adb, "--timeout", "60"]
    if serial:
        argv += ["-s", serial]
    argv += [cmd]
    if not quiet:
        print("  $ %s" % cmd)
        print("    (%d 段)" % count_args(cmd))
    p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def parse_size(text, name):
    """从 /proc/partitions 里取该分区的字节数。失败返回 None。"""
    for line in text.splitlines():
        f = line.split()
        if len(f) == 4 and f[3] == name and f[0].isdigit():
            try:
                return int(f[2]) * 1024, f[0], f[1]
            except ValueError:
                continue
    return None, None, None


def parse_avail(text):
    """从 df -k 输出里取 Available（KB）。失败返回 None。"""
    for line in text.splitlines():
        f = line.split()
        if len(f) >= 4 and f[3].isdigit():
            return int(f[3])
    return None


def human(n):
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return "%.1f %s" % (n, u) if u != "B" else "%d B" % n
        n /= 1024.0
    return str(n)


def main():
    ap = argparse.ArgumentParser(description="通过 root 通道 dump 设备块分区到本地（只读）")
    ap.add_argument("-s", "--serial")
    ap.add_argument("--adb", default="adb")
    ap.add_argument("--part", default=DEFAULT_PART, help="块设备路径（默认 %s）" % DEFAULT_PART)
    ap.add_argument("--out", default="boot.img", help="本地保存文件名（默认 boot.img）")
    ap.add_argument("--keep", action="store_true", help="保留设备上的临时文件")
    ap.add_argument("--dry-run", action="store_true", help="只打印命令，不连设备")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()

    dev = os.path.basename(a.part)
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", dev):
        raise SystemExit("[!] 分区名不合法：%s" % a.part)

    remote = "%s/%s" % (REMOTE_DIR, REMOTE_NAME)

    probe = check("cat /proc/partitions;df -k %s" % REMOTE_DIR)
    dump = check(
        "dd if=%s of=%s bs=4096 2>/dev/null;"
        "chmod 644 %s 2>&1;"
        "md5sum %s 2>&1;"
        "ls -l %s 2>&1" % (a.part, remote, remote, remote, remote))

    if a.dry_run:
        print("part  : %s" % a.part)
        print("remote: %s" % remote)
        print("out   : %s" % os.path.abspath(a.out))
        print("\n[1] 探测（分区大小 + 剩余空间）")
        print("  $ %s    (%d 段)" % (probe, count_args(probe)))
        print("\n[2] dump + 校验")
        print("  $ %s    (%d 段)" % (dump, count_args(dump)))
        print("\n[3] 拉回本地")
        print("  $ %s pull %s %s" % (a.adb, remote, a.out))
        if not a.keep:
            print("\n[4] 清理设备临时文件")
            print("  $ rm -f %s" % remote)
        return 0

    # ---------- 1) 探测 ----------
    print("== 1/4 探测 ==")
    rc, out, err = dev_run(a.serial, a.adb, probe, timeout=120)
    if a.verbose:
        print(out)
    if rc != 0:
        sys.stderr.write(err)
        return 1

    size, major, minor = parse_size(out, dev)
    avail_kb = parse_avail(out)
    text = out

    if size is None:
        # 回退：sysfs 里的扇区数（512 字节/扇区）
        print("  /proc/partitions 里没找到 %s，改用 sysfs" % dev)
        rc2, out2, err2 = dev_run(a.serial, a.adb,
                                  "cat /sys/class/block/%s/size 2>&1" % dev, timeout=90)
        if rc2 == 0:
            m = re.search(r"^\s*(\d+)\s*$", out2, re.M)
            if m:
                size = int(m.group(1)) * 512
        if size is None:
            sys.stderr.write("[!] 拿不到 %s 的大小。原始输出：\n%s%s\n"
                             % (a.part, text, out2 if rc2 == 0 else err2))
            return 1

    print("  分区 %s：%s (%d 字节)" % (dev, human(size), size))
    if major:
        print("  设备号：%s:%s" % (major, minor))
    if avail_kb is not None:
        print("  %s 可用：%s" % (REMOTE_DIR, human(avail_kb * 1024)))
        if avail_kb * 1024 < size * 1.05:
            # 只警告不退出：df 的列在不同 toybox 版本上偶有差异，
            # 万一解析错就把能跑的事拦掉了。真不够时 dd 会自己报 ENOSPC。
            print("  [!] 可用空间小于分区大小，仅在解析正确时才需要在意",
                  file=sys.stderr)
    else:
        print("  [!] 没解析到剩余空间，继续（dd 失败时会报错）", file=sys.stderr)

    # ---------- 2) dump ----------
    print("\n== 2/4 dump ==")
    rc, out, err = dev_run(a.serial, a.adb, dump, timeout=max(240, size // 200000))
    if a.verbose:
        sys.stderr.write(err)
    lines = [l.strip() for l in out.splitlines() if l.strip()]
    dev_md5 = None
    got_size = None
    for l in lines:
        # md5sum 的输出是 "hash  /path/boot.img"，不能整行匹配
        f = l.split()
        if len(f) >= 2 and re.fullmatch(r"[0-9a-f]{32}", f[0]) \
                and f[-1].endswith(REMOTE_NAME):
            dev_md5 = f[0]
        # ls -l 的字段：权限 链接数 属主 属组 大小 日期 时间 路径
        # 大小是第 5 列；不能用正则跨空格匹配，日期里有空格。
        if len(f) >= 5 and f[-1].endswith(REMOTE_NAME) \
                and f[0][:1] in "-bc" and f[4].isdigit():
            got_size = int(f[4])
    if rc != 0:
        sys.stderr.write(err)
        print("[!] dump 执行失败（rc=%d）" % rc, file=sys.stderr)
        print("    设备输出：%s" % (" / ".join(lines) or "(空)"), file=sys.stderr)
        return 1
    if not dev_md5:
        print("[!] 没拿到设备侧 md5，dump 很可能失败。设备输出：", file=sys.stderr)
        for l in lines:
            print("    " + l, file=sys.stderr)
        return 1
    print("  设备 md5：%s" % dev_md5)
    if got_size is None:
        print("[!] 没读到文件大小，无法校验完整性", file=sys.stderr)
        return 1
    print("  设备大小：%d 字节" % got_size)
    if got_size != size:
        print("[!] 大小不符：分区 %d，文件 %d，请重跑" % (size, got_size), file=sys.stderr)
        return 1

    # ---------- 3) pull ----------
    print("\n== 3/4 拉回本地 ==")
    if os.path.exists(a.out):
        print("  覆盖已存在的 %s" % a.out)
    argv = [a.adb] + (["-s", a.serial] if a.serial else []) + ["pull", remote, a.out]
    print("  $ %s" % " ".join(argv))
    p = subprocess.run(argv, capture_output=True, text=True)
    if p.returncode != 0:
        sys.stderr.write(p.stdout + p.stderr)
        return 1
    if p.stdout.strip():
        print("  " + p.stdout.strip().splitlines()[-1])

    # ---------- 4) 本地校验 ----------
    print("\n== 4/4 本地校验 ==")
    h = hashlib.md5()
    n = 0
    with open(a.out, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
            n += len(chunk)
    loc_md5 = h.hexdigest()
    print("  本地大小：%d 字节" % n)
    print("  本地 md5：%s" % loc_md5)
    if n != size or loc_md5 != dev_md5:
        print("[!] 校验失败：大小或 md5 不一致", file=sys.stderr)
        return 1
    print("  大小与 md5 全部一致")

    if not a.keep:
        print("\n== 清理 ==")
        rc, out, err = dev_run(a.serial, a.adb, "rm -f %s" % remote,
                               timeout=90, quiet=True)
        print("  已删除设备上的 %s" % remote)

    print("\n完成：%s" % os.path.abspath(a.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
