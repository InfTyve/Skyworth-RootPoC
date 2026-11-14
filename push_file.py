#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""push_file.py —— 用 root 通道把文件写进/替换到设备上的任意目录。

为什么不用 `adb push`：adbd 是 shell 身份，`adb push /system/bin/pm` 直接被拒。
所以走两步——先用 adb 把内容放到 /data/local/tmp（shell 可写），再由
cmdexecutor（uid 0, u:r:cmdexecutor:s0）搬到目标位置。

设备侧命令有 16 段判词限制，所以动作全写成脚本推上去执行（每份脚本
占 2 段）。涉及的操作：备份 → 写入（cp，失败退化为 cat 重定向）→
chmod/chown → 回读 sha256 比对。

用法：
    python3 push_file.py --src ./pm --dst /system/bin/pm
    python3 push_file.py --text "hello" --dst /data/local/tmp/a.txt --mode 644
    python3 push_file.py --src ./x.apk --dst-dir /data/local/tmp/shizuku/
    python3 push_file.py --src ./pm --dst /system/bin/pm --bind   # 只读分区
    python3 push_file.py --restore /system/bin/pm
    python3 push_file.py --ls-bak
    python3 push_file.py --src ./pm --dst /system/bin/pm --dry-run
"""

import argparse
import base64
import hashlib
import os
import posixpath
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from jdwp_shi import sh as dev_sh, TMP  # noqa: E402

STAGE_DIR = TMP + "/.push"
BAK_DIR = STAGE_DIR + "/bak"
ERR = STAGE_DIR + "/err"
B64_CHUNK = 428          # 4 的倍数，否则每段 base64 -d 都报 invalid input
SAFE_PATH = "/system/bin:/system/xbin:/vendor/bin"


# ---------------------------------------------------------------- 小工具

def human(n):
    for u in ("B", "K", "M", "G"):
        if n < 1024 or u == "G":
            return "%.0f%s" % (n, u) if u == "B" else "%.1f%s" % (n, u)
        n /= 1024.0


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def bak_name(target):
    return target.strip("/").replace("/", "_")


def run_script(serial, adb, text, name, verbose=False, timeout=180):
    """推脚本 → 执行。返回 (rc, stdout, stderr)。"""
    remote = "%s/%s" % (STAGE_DIR, name)
    push_bytes(serial, adb, text.encode("utf-8"), remote, verbose)
    return dev_sh(serial, adb, "/system/bin/sh %s" % remote,
                  timeout=timeout, quiet=not verbose)


def push_bytes(serial, adb, data, remote, verbose=False):
    """把字节流推到设备（base64 分段 echo，每段 3 个 token）。"""
    b64 = base64.b64encode(data).decode("ascii")
    chunks = [b64[i:i + B64_CHUNK] for i in range(0, len(b64), B64_CHUNK)]
    for i, part in enumerate(chunks):
        op = ">" if i == 0 else ">>"
        rc, out, err = dev_sh(serial, adb,
                              "echo %s|base64 -d%s%s" % (part, op, remote),
                              timeout=90, quiet=True)
        if rc != 0:
            raise RuntimeError("推送 %s 第 %d/%d 段失败：%s"
                               % (remote, i + 1, len(chunks), (err or out).strip()))
    return len(chunks)


# ---------------------------------------------------------------- 设备脚本

MKDIR = ("export PATH=%s:$PATH;mkdir -p %s %s;echo OK" % (SAFE_PATH, STAGE_DIR, BAK_DIR))

# 备份 + 写入 + 属性 + 回读哈希。
# 参数：暂存文件 目标 模式 属主 备份名；空位一律用 "-" 占位 ——
# cmdexecutor 按空白切词，空字符串会被吃掉导致后面参数整体左移。
DEPLOY = r'''
export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH
ERR=/data/local/tmp/.push/err
S=$1; T=$2; MODE=$3; OWN=$4; BAK=$5
[ "$MODE" = "-" ] && MODE=""
[ "$OWN" = "-" ] && OWN=""
[ "$BAK" = "-" ] && BAK=""
[ -f "$S" ] || { echo "ERR 暂存文件不存在 $S"; exit 1; }
if [ -e "$T" ]; then
  echo "状态: 已存在，将被替换"
  if [ -n "$BAK" ]; then
    if cp -f "$T" "$BAK" 2>$ERR; then echo "备份: $BAK"; else echo "备份失败: $(cat $ERR)"; fi
  fi
else
  echo "状态: 新建"
fi
if cp -f "$S" "$T" 2>$ERR; then
  echo "写入: cp"
else
  if cat "$S" > "$T" 2>$ERR; then
    echo "写入: cat 重定向"
  else
    echo "ERR 写入失败: $(cat $ERR)"
    exit 1
  fi
fi
[ -n "$MODE" ] && chmod "$MODE" "$T" 2>>$ERR && echo "权限: $MODE"
[ -n "$OWN" ] && chown "$OWN" "$T" 2>>$ERR && echo "属主: $OWN"
echo "SHA $(sha256sum "$T" 2>/dev/null | cut -d' ' -f1)"
ls -l "$T" 2>&1
'''

# 只读分区走 bind：/system 写不了，但把文件盖上去不需要写权限。
BIND = r'''
export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH
ERR=/data/local/tmp/.push/err
S=$1; T=$2
[ -f "$S" ] || { echo "ERR 暂存文件不存在 $S"; exit 1; }
[ -e "$T" ] || { echo "ERR 目标不存在，bind 只能覆盖已有文件: $T"; exit 1; }
if mount -o bind "$S" "$T" 2>$ERR; then
  echo "BIND_OK $(ls -l $T)"
  echo "回滚: umount $T"
else
  echo "ERR bind 失败: $(cat $ERR)"
  exit 1
fi
'''

# 找最新备份：把目标路径转义成文件名前缀，取 mtime 最新的
FIND_BAK = r'''
export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH
P=$1
ls -t /data/local/tmp/.push/bak/$P.* 2>/dev/null | head -1
'''

LIST_BAK = r'''
export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH
ls -lt /data/local/tmp/.push/bak/ 2>/dev/null || echo "(空)"
'''


# ---------------------------------------------------------------- 取源

def read_source(a):
    if a.text is not None:
        return a.text.encode("utf-8"), "text.txt"
    if not a.src:
        raise SystemExit("[!] 需要 --src 或 --text")
    with open(a.src, "rb") as f:
        return f.read(), os.path.basename(a.src)


def resolve_target(a, default_name):
    if a.dst_dir:
        return posixpath.join(a.dst_dir.rstrip("/"), default_name)
    if not a.dst:
        raise SystemExit("[!] 需要 --dst 或 --dst-dir")
    return a.dst


# ---------------------------------------------------------------- 主流程

def do_push(a):
    data, name = read_source(a)
    target = resolve_target(a, name)
    digest = sha256_bytes(data)
    print("源   : %s %s（sha256 %s）" % (name, human(len(data)), digest[:16]))
    print("目标 : %s" % target)

    if a.dry_run:
        print("\n[dry-run] 不连设备。真实流程：")
        print("  1) mkdir %s %s" % (STAGE_DIR, BAK_DIR))
        print("  2) 推送 %d 字节到 %s/%s（base64 %d 段）"
              % (len(data), STAGE_DIR, name, (len(data) * 4 // 3) // B64_CHUNK + 1))
        print("  3) 校验暂存 sha256 == %s" % digest[:16])
        print("  4) 备份%starget → %s/%s.<ts>" % ("（若存在）" if a.backup else "跳过 ", BAK_DIR, bak_name(target)))
        print("  5) cp 写入%s，chmod %s，回读 sha256 比对"
              % ("（或 --bind 挂载）" if a.bind else "", a.mode or "-"))
        return 0

    serial, adb = a.serial, a.adb

    # 1) 目录
    rc, out, err = dev_sh(serial, adb, MKDIR, timeout=120, quiet=not a.verbose)
    if "OK" not in out:
        print("[!] 建目录失败：%s" % (err or out).strip(), file=sys.stderr)
        return 1

    # 2) 暂存
    remote = "%s/%s" % (STAGE_DIR, name)
    staged = False
    if a.adb_push and a.src:
        r = subprocess.run([adb] + (["-s", serial] if serial else [])
                           + ["push", a.src, remote],
                           capture_output=True, text=True, timeout=180)
        if r.returncode == 0:
            staged = True
            if a.verbose:
                print("[*] adb push 成功")
    if not staged:
        # base64 通道是「一段一个 JDWP 会话」，每段只带 321 字节，速度约
        # 100 B/s。超过几 KB 就别硬扛了，一定是 adb push 那头出了问题。
        if len(data) > 4096 and not a.allow_b64_large:
            print("[!] adb push 失败，而 base64 通道只适合小文件（%d 字节太慢）。"
                  % len(data), file=sys.stderr)
            print("    先确认 `adb push /etc/hosts /data/local/tmp/` 能通；"
                  "确实要走 base64 就加 --allow-b64-large。", file=sys.stderr)
            return 2
        n = push_bytes(serial, adb, data, remote, a.verbose)
        if a.verbose:
            print("[*] base64 推送 %d 段" % n)

    # 3) 校验暂存（2 段命令，直接问）
    rc, out, err = dev_sh(serial, adb, "/system/bin/sha256sum %s" % remote,
                          timeout=90, quiet=True)
    got = (out.split()[0] if out.strip() else "")
    if got and got != digest:
        print("[!] 暂存文件哈希不符：设备 %s ≠ 本地 %s" % (got[:16], digest[:16]),
              file=sys.stderr)
        print("    传输过程损坏，重跑一次；仍不行就加 --no-adb-push 走 base64 通道。",
              file=sys.stderr)
        return 1
    print("暂存 : %s（sha256 %s）" % (remote, (got or "?")[:16]))

    # 4) 备份 + 写入
    bak = ""
    if a.backup and not a.bind:
        bak = "%s/%s.%s" % (BAK_DIR, bak_name(target), time.strftime("%Y%m%d-%H%M%S"))
    script = BIND if a.bind else DEPLOY
    sname = "bind.sh" if a.bind else "deploy.sh"
    args = "%s %s %s %s %s" % (remote, target,
                               a.mode or "-", a.owner or "-", bak or "-")
    push_bytes(serial, adb, script.encode("utf-8"),
               "%s/%s" % (STAGE_DIR, sname), a.verbose)
    rc, out, err = dev_sh(serial, adb,
                          "/system/bin/sh %s/%s %s" % (STAGE_DIR, sname, args),
                          timeout=180, quiet=not a.verbose)
    if err.strip():
        sys.stderr.write(err)
    for line in (out or "").splitlines():
        print("  " + line)
    if "ERR" in (out or "") or rc != 0:
        print("[!] 写入失败。", file=sys.stderr)
        if not a.bind:
            print("    目标是只读分区（/system、/vendor）时 cp/cat 都会失败，"
                  "改用 --bind 覆盖。", file=sys.stderr)
        return 1

    if a.bind:
        print("\n完成（bind 挂载，重启即恢复）。撤销：umount %s" % target)
        return 0

    # 5) 回读校验
    dev_hash = ""
    for line in (out or "").splitlines():
        if line.startswith("SHA "):
            dev_hash = line[4:].strip()
    if a.verify:
        if not dev_hash:
            print("[!] 没能回读目标哈希，无法确认写入结果。", file=sys.stderr)
            return 1
        if dev_hash != digest:
            print("[!] 写入后哈希不符：设备 %s ≠ 本地 %s"
                  % (dev_hash[:16], digest[:16]), file=sys.stderr)
            print("    可能被别的进程改回，或写入被截断。", file=sys.stderr)
            return 1
        print("\n校验 : sha256 一致（%s）" % digest[:16])
    if bak:
        print("备份 : %s" % bak)
        print("回滚 : python3 push_file.py --restore %s" % target)
    return 0


def do_restore(a):
    target = a.restore
    print("恢复 : %s" % target)
    push_bytes(a.serial, a.adb, FIND_BAK.encode("utf-8"), STAGE_DIR + "/find.sh",
               a.verbose)
    rc, out, err = dev_sh(a.serial, a.adb,
                          "/system/bin/sh %s/find.sh %s" % (STAGE_DIR, bak_name(target)),
                          timeout=90, quiet=not a.verbose)
    bak = (out or "").strip().splitlines()[-1].strip() if out.strip() else ""
    if not bak:
        print("[!] 没找到 %s 的备份（%s/%s.*）" % (target, BAK_DIR, bak_name(target)),
              file=sys.stderr)
        return 1
    print("备份 : %s" % bak)
    # 直接把备份当源，不再二次备份（MODE/OWN/BAK 用 "-" 占位）
    push_bytes(a.serial, a.adb, DEPLOY.encode("utf-8"), STAGE_DIR + "/deploy.sh",
               a.verbose)
    rc, out, err = dev_sh(
        a.serial, a.adb,
        "/system/bin/sh %s/deploy.sh %s %s - - -" % (STAGE_DIR, bak, target),
        timeout=180, quiet=not a.verbose)
    for line in (out or "").splitlines():
        print("  " + line)
    if "ERR" in (out or ""):
        return 1
    print("\n已恢复。")
    return 0


def main():
    ap = argparse.ArgumentParser(description="用 root 通道写入/替换设备文件")
    ap.add_argument("--src", help="本地源文件")
    ap.add_argument("--text", help="直接用这段文本作为内容")
    ap.add_argument("--dst", help="目标完整路径（文件）")
    ap.add_argument("--dst-dir", help="目标目录，文件名沿用源文件名")
    ap.add_argument("--mode", help="写入后 chmod，如 755")
    ap.add_argument("--owner", help="写入后 chown，如 root:shell")
    ap.add_argument("--bind", action="store_true",
                    help="用 mount --bind 覆盖（目标在只读分区时必须）")
    ap.add_argument("--no-backup", dest="backup", action="store_false",
                    help="不备份原文件")
    ap.add_argument("--no-verify", dest="verify", action="store_false",
                    help="写完不回读哈希")
    ap.add_argument("--no-adb-push", dest="adb_push", action="store_false",
                    help="不用 adb push，强制走 base64 通道")
    ap.add_argument("--allow-b64-large", action="store_true",
                    help="允许用 base64 通道传大文件（很慢，约 100 B/s）")
    ap.add_argument("--restore", metavar="TARGET", help="把最近一次备份还原回去")
    ap.add_argument("--ls-bak", action="store_true", help="列出现有备份")
    ap.add_argument("-s", "--serial")
    ap.add_argument("--adb", default="adb")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.set_defaults(backup=True, verify=True, adb_push=True)
    a = ap.parse_args()

    if a.ls_bak:
        push_bytes(a.serial, a.adb, LIST_BAK.encode("utf-8"),
                   STAGE_DIR + "/lsbak.sh", a.verbose)
        rc, out, err = dev_sh(a.serial, a.adb,
                              "/system/bin/sh %s/lsbak.sh" % STAGE_DIR,
                              timeout=90, quiet=not a.verbose)
        sys.stdout.write(out)
        return 0
    if a.restore:
        return do_restore(a)
    return do_push(a)


if __name__ == "__main__":
    sys.exit(main())
