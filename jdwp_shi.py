#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""jdwp_shi.py —— 用 JDWP 注入让 Shizuku 以 root 身份启动。

原理：借 uid=1000 的 debuggable 进程（treble）的手，向 cmdexecutor 的
LocalSocket 发一条命令，由 root 的 cmdexecutor 执行 Shizuku 的 start.sh。

和直接 `sh start.sh` 的区别在这儿：start.sh 最后会 exec 成常驻进程，
cmdexecutor 是 popen 读到 EOF 才回包，前台执行必然等不到回复。所以
必须 `( ... ) >log 2>&1 &` 丢后台，再回读日志 + 查进程。

**为什么用 base64 传脚本**：cmdexecutor 的 execute() 用 isspace 切词，
第 16 段就 "too many arguments" 并且**根本不 popen**。所以任何带管道、
if、for 的复杂逻辑都没法直接当命令发。做法改成：把脚本 base64 成几段
单 token 的 `echo ...|base64 -d>>file`，再 `sh file` 执行 —— 一份脚本
永远只占 2 段。

用法：
    python3 jdwp_shi.py -s 192.168.1.6:5555          # 启动
    python3 jdwp_shi.py -s 192.168.1.6:5555 --diag   # 只做环境体检
    python3 jdwp_shi.py -s 192.168.1.6:5555 --check  # 只看状态
    python3 jdwp_shi.py -s 192.168.1.6:5555 --stop   # 停止 server
    python3 jdwp_shi.py --dry-run                    # 只看命令
"""

import argparse
import base64
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SOCK = os.path.join(HERE, "jdwp_socket.py")

PKG = "moe.shizuku.privileged.api"
LOG = "/data/local/tmp/jdwp_shi.log"
MAX_ARGS = 16

# 每条命令的载荷上限是 511 字节（含 "<pid>|" 前缀），见 root_via_jdwp.MAX_PAYLOAD
# 必须是 4 的倍数：base64 按 4 字符一组解码，切断位置不对会让每段都
# "invalid input"（本机模拟时踩过）。
B64_CHUNK = 428

# start.sh 的候选位置。顺序按实测排：
#   /storage 是 FUSE 视图，cmdexecutor 这边**能**读到（上一轮就是它命中的）；
#   /data/media/0 是真实路径，但 cmdexecutor 的 SELinux 域搜不到 /data/media
#   （test 直接返回假），所以只作后备。
CANDIDATES = [
    "/storage/emulated/0/Android/data/%s/start.sh" % PKG,
    "/data/media/0/Android/data/%s/start.sh" % PKG,
    "/data/local/tmp/shizuku/start.sh",
]

# starter 内部用 `pm path <pkg>` 找 manager 的 APK，拿不到就
# "fatal: can't get path of manager" + exit 7。
# 注意：`test -x /system/bin/pm` 通过 ≠ 真能执行。上一轮就是这么被坑的 ——
# 文件在、权限位在，但 starter 里 mksh 还是报 "inaccessible or not found"。
# 所以这里不再猜，直接造一个**自己就能回答**的 pm：path 子命令回硬编码路径，
# 其它子命令转发给 cmd package。放进 PATH 最前面，starter fork 出的 sh 继承。
SHIM_DIR = "/data/local/tmp/shizuku_bin"
SHIM_PM = SHIM_DIR + "/pm"
TMP = "/data/local/tmp"

# 不能只 grep 'shizuku'：Shizuku app 自己的进程名就是包名
# moe.shizuku.privileged.api，也含 shizuku，会被误判成「server 已运行」。
# server 只有两种形态：legacy 的 shizuku_server，或 app_process 跑的
# moe.shizuku.server.ShizukuService。按这两个精确匹配。
# 一律写绝对路径：cmdexecutor 的 PATH 只有 /vendor/bin:/vendor/xbin，
# 连 grep / sh / sleep / tail 都可能不在里面。
GREP = "/system/bin/grep"
PS_SCAN = ("for p in /proc/[0-9]*;do "
           "%s -qaE 'ShizukuService|shizuku_server' $p/cmdline"
           "&&echo ${p#/proc/};done" % GREP)
STOP_SCAN = ("for p in /proc/[0-9]*;do "
             "%s -qa 'ShizukuService' $p/cmdline&&kill $p;done" % GREP)

# 命令前缀：shim 排最前，再补上 /system/bin —— 少了它，starter 的
# popen("pm path") 直接 127，我们自己的 sh/sleep/tail 也全都找不到。
SAFE_PATH = SHIM_DIR + ":/system/bin:/system/xbin:/vendor/bin"


# ---------------------------------------------------------------- 脚本搬运

def count_args(cmd):
    return len(cmd.split())


def check(cmd):
    n = count_args(cmd)
    if n > MAX_ARGS:
        raise SystemExit("[!] 内部错误：命令 %d 段，超过上限 %d：\n    %s"
                         % (n, MAX_ARGS, cmd))
    return cmd


def sh(serial, adb, cmd, timeout=120, quiet=False):
    check(cmd)
    argv = [sys.executable, SOCK, "--adb", adb, "--timeout", "60"]
    if serial:
        argv += ["-s", serial]
    argv += [cmd]
    if not quiet:
        print("    $ %s" % cmd)
        print("      (%d 段)" % count_args(cmd))
    p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def push_script(serial, adb, text, remote, verbose=False):
    """把 text 写成设备上的 remote（base64 分段 echo，每段只有 3 个 token）。"""
    if not text.endswith("\n"):
        text += "\n"
    b64 = base64.b64encode(text.encode("utf-8")).decode("ascii")
    chunks = [b64[i:i + B64_CHUNK] for i in range(0, len(b64), B64_CHUNK)]
    for i, part in enumerate(chunks):
        op = ">" if i == 0 else ">>"
        rc, out, err = sh(serial, adb, "echo %s|base64 -d%s%s" % (part, op, remote),
                          timeout=90, quiet=not verbose)
        if rc != 0:
            raise RuntimeError("写 %s 第 %d/%d 段失败：%s"
                               % (remote, i + 1, len(chunks), (err or out).strip()))
    return len(chunks)


def run_script(serial, adb, text, name, verbose=False, timeout=180):
    """推上去再执行，返回 (rc, stdout, stderr)。

    `sh` 也写绝对路径：cmdexecutor 的 PATH 里没有 /system/bin，靠查找
    不一定落到我们想要的那个 shell 上。
    """
    remote = "%s/%s" % (TMP, name)
    push_script(serial, adb, text, remote, verbose)
    return sh(serial, adb, "/system/bin/sh %s" % remote,
              timeout=timeout, quiet=not verbose)


# ---------------------------------------------------------------- 诊断

# 一次把「为什么 pm 用不了」的证据全打出来。
# 第一行就把 PATH 补全：cmdexecutor 原始 PATH 是 /vendor/bin:/vendor/xbin，
# 没有 /system/bin，光这一条就能让 pm / grep / sh / sleep 全部失踪。
DIAG = r'''
ORIG=$PATH
export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH
echo "===== 0. PATH ====="
echo "原始: $ORIG"
echo "补后: $PATH"
echo "===== 1. 身份 ====="
id
echo "scontext=$(cat /proc/self/attr/current 2>&1)"
echo "===== 2. /system/bin ====="
ls -l /system/bin/pm /system/bin/cmd /system/bin/sh 2>&1
ls -Z /system/bin/pm 2>&1
echo "--- pm 全文（34 字节的脚本）---"
cat /system/bin/pm 2>&1
echo "--- /vendor/bin 里有什么 ---"
ls /vendor/bin 2>&1 | head -30
echo "===== 3. 真跑一次 ====="
pm path moe.shizuku.privileged.api 2>&1
echo "rc_pm=$?"
/system/bin/cmd package path moe.shizuku.privileged.api 2>&1
echo "rc_cmd=$?"
echo "===== 4. manager APK ====="
ls -d /data/app/*moe.shizuku* /data/app/*/*moe.shizuku* 2>/dev/null
ls -l /data/app/*moe.shizuku*/base.apk 2>/dev/null
echo "===== 5. starter 字串 ====="
ls -l /data/local/tmp/shizuku_starter 2>&1
grep -ao "pm path[^ ]*" /data/local/tmp/shizuku_starter 2>&1 | head -3
grep -ao "PATH=[^ ]*" /data/local/tmp/shizuku_starter 2>&1 | head -3
echo "===== 6. shim 现状 ====="
ls -l /data/local/tmp/shizuku_bin 2>&1
cat /data/local/tmp/shizuku_bin/pm 2>&1
echo "===== 7. start.sh 两个视图 ====="
ls -l /data/media/0/Android/data/moe.shizuku.privileged.api/ 2>&1
ls -l /storage/emulated/0/Android/data/moe.shizuku.privileged.api/ 2>&1
echo "===== END ====="
'''


def cmd_diag(serial, adb, verbose):
    print("== 环境体检 ==")
    try:
        rc, out, err = run_script(serial, adb, DIAG, "jdwp_diag.sh", verbose)
    except RuntimeError as e:
        print("[!] %s" % e, file=sys.stderr)
        return 1
    if err:
        sys.stderr.write(err)
    sys.stdout.write(out if out.endswith("\n") else out + "\n")
    return 0


# ---------------------------------------------------------------- pm shim

# 关键点：不要用 `test -x` 判断 —— 它只看权限位，看不出「执行时被拒」。
# 这里直接找 APK 真路径，把路径写死进 shim，path 子命令秒回，完全绕开
# pm 本体到底坏在哪。
MAKE_SHIM = r'''
export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH
D=/data/local/tmp/shizuku_bin
mkdir -p $D
APK=$(/system/bin/cmd package path moe.shizuku.privileged.api 2>/dev/null | cut -d: -f2- | head -1)
if [ -z "$APK" ]; then
  APK=$(ls /data/app/*moe.shizuku*/base.apk /data/app/*/*moe.shizuku*/base.apk 2>/dev/null | head -1)
fi
if [ -z "$APK" ]; then
  echo "NOAPK"
  exit 1
fi
{
  echo '#!/system/bin/sh'
  echo "if [ \"\$1\" = \"path\" ]; then echo \"package:$APK\"; exit 0; fi"
  echo 'exec /system/bin/cmd package "$@"'
} > $D/pm
chmod 755 $D/pm
echo "verify: $(PATH=$D:$PATH pm path moe.shizuku.privileged.api 2>&1)"
echo "SHIM_OK $APK"
'''


def install_shim(serial, adb, verbose):
    """造 pm shim。返回 APK 路径；失败返回 None。"""
    print("== 0.5 准备 pm ==")
    try:
        rc, out, err = run_script(serial, adb, MAKE_SHIM, "jdwp_shim.sh", verbose)
    except RuntimeError as e:
        print("[!] %s" % e, file=sys.stderr)
        return None
    line = ""
    for l in out.splitlines():
        if l.startswith("SHIM_OK") or l.strip() == "NOAPK":
            line = l.strip()
    if line.startswith("SHIM_OK"):
        apk = line[len("SHIM_OK"):].strip()
        print("  manager APK: %s" % apk)
        print("  pm shim 就位: %s（path -> 硬编码路径，其余转发 cmd package）" % SHIM_PM)
        print("  启动 PATH: %s:$PATH" % SAFE_PATH)
        return apk
    if err.strip():
        sys.stderr.write(err)
    print("[!] 找不到 manager APK，没法造 shim。", file=sys.stderr)
    print("    用 --diag 看第 4 节的输出。", file=sys.stderr)
    return None


# ---------------------------------------------------------------- bind 兜底

# 如果 starter 自己 setenv("PATH", ...) 把我们的前缀冲掉了，PATH 这条路就废了。
# 那时只能把 shim 直接 bind 到 /system/bin/pm 上：/system 是只读的，但 mount
# --bind 只要目标文件存在、有 CAP_SYS_ADMIN 就能盖上去，重启自动消失。
# 前提是 cmdexecutor 和 init 在同一个 mount namespace（大概率是，它是 init
# 拉起来的）；如果 starter 切到 init ns 后才失败，说明两者不共享，这条路也没用。
BIND_PM = r'''
export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH
T=/system/bin/pm
S=/data/local/tmp/shizuku_bin/pm
if [ ! -e "$T" ]; then echo "NOFILE"; exit 1; fi
if [ ! -x "$S" ]; then echo "NOSHIM"; exit 1; fi
if ! mount -o bind "$S" "$T" 2>&1; then echo "BIND_FAIL"; exit 1; fi
echo "BIND_OK $(ls -l $T 2>&1)"
echo "test : $(pm path moe.shizuku.privileged.api 2>&1)"
'''
UNBIND_PM = "umount /system/bin/pm 2>&1||echo FAIL"


def bind_pm(serial, adb, verbose):
    print("== 0.6 把 shim bind 到 /system/bin/pm ==")
    try:
        rc, out, err = run_script(serial, adb, BIND_PM, "jdwp_bind.sh", verbose)
    except RuntimeError as e:
        print("[!] %s" % e, file=sys.stderr)
        return False
    sys.stdout.write(out if out.endswith("\n") else out + "\n")
    if "BIND_OK" in out:
        print("  已覆盖（重启即恢复）。想手动撤：adb shell umount /system/bin/pm")
        return True
    if err.strip():
        sys.stderr.write(err)
    print("[!] bind 失败，看上面的 NOFILE / BIND_FAIL", file=sys.stderr)
    return False


# ---------------------------------------------------------------- 进程/日志

def pids(serial, adb, verbose=False):
    rc, out, err = sh(serial, adb, PS_SCAN, timeout=90, quiet=not verbose)
    if rc != 0:
        return []
    return [l.strip() for l in out.splitlines()
            if l.strip().isdigit() and int(l.strip()) > 0]


def probe(serial, adb, cands, verbose=False):
    """返回 cands 里真实存在的 start.sh（保持顺序）。"""
    parts = []
    for i, path in enumerate(cands, 1):
        parts.append("test -f %s&&echo %d" % (path, i))
    if not parts:
        return []
    rc, out, err = sh(serial, adb, ";".join(parts), timeout=90,
                      quiet=not verbose)
    if rc != 0:
        if verbose:
            sys.stderr.write(err)
        return []
    found = []
    for line in out.splitlines():
        s = line.strip()
        if s.isdigit() and 1 <= int(s) <= len(cands):
            found.append(cands[int(s) - 1])
    return found


def start_cmd(path, wait, shim):
    # 9 段。全部绝对路径 + 显式 PATH：
    #   - /system/bin/sh 不靠查找，避免 PATH 里没有 /system/bin 时连 shell 都起不来
    #   - PATH 里补上 /system/bin，starter 的 popen("pm path") 才有得找
    #   - 先 echo RUN，这样「日志为空」就能区分「子 shell 没跑」和「跑了但没输出」
    p = SAFE_PATH if shim else "/system/bin:/system/xbin:/vendor/bin"
    return ("(echo RUN;PATH=%s:$PATH /system/bin/sh %s)>%s 2>&1 & "
            "/system/bin/sleep %d;/system/bin/cat %s"
            % (p, path, LOG, wait, LOG))


def show_log(text, limit=16):
    lines = [l for l in text.splitlines() if l.strip()]
    if not lines:
        print("    (日志为空——脚本可能根本没打开，或输出被 SELinux 拦掉)")
        return
    for l in lines[-limit:]:
        print("    " + l)


# ---------------------------------------------------------------- 命令

def cmd_check(serial, adb, verbose):
    print("== 检查 Shizuku server ==")
    ps = pids(serial, adb, verbose)
    if not ps:
        print("  未运行")
        return 1
    print("  运行中：pid %s" % ", ".join(ps))
    return 0


def cmd_stop(serial, adb, verbose):
    print("== 停止 Shizuku server ==")
    ps = pids(serial, adb, verbose)
    if not ps:
        print("  本来就没在跑")
        return 0
    print("  当前 pid：%s" % ", ".join(ps))
    sh(serial, adb, STOP_SCAN, timeout=90, quiet=not verbose)
    left = pids(serial, adb, verbose)
    if left:
        print("  仍存活：%s（可能需要 --restart 或重启 app）" % ", ".join(left))
        return 1
    print("  已停止")
    return 0


def cmd_start(serial, adb, wait, verbose, cands, restart=False, no_shim=False,
              do_bind=False):
    print("== 0/3 当前状态 ==")
    ps = pids(serial, adb, verbose)
    if ps and not restart:
        print("  server 已在运行：pid %s" % ", ".join(ps))
        print("  想换模式重来就加 --restart")
        return 0
    if ps:
        print("  按 --restart 先停：pid %s" % ", ".join(ps))
        sh(serial, adb, STOP_SCAN, timeout=90, quiet=not verbose)
        time.sleep(1.5)
        left = pids(serial, adb, verbose)
        if left:
            print("  [!] 没停干净，仍存活：%s" % ", ".join(left), file=sys.stderr)
            return 1
        print("  已停止")
    else:
        print("  未运行")

    shim = False
    if not no_shim:
        if install_shim(serial, adb, verbose) is None:
            return 1
        shim = True
        if do_bind and not bind_pm(serial, adb, verbose):
            return 1

    print("\n== 1/3 定位 start.sh ==")
    found = probe(serial, adb, cands, verbose)
    for path in cands:
        print("  %-72s %s" % (path, "✓" if path in found else "✗"))
    if not found:
        print("\n[!] 候选位置都不存在。", file=sys.stderr)
        print("    start.sh 是 Shizuku app 在「通过 root 启动」时写出来的。",
              file=sys.stderr)
        print("    先手动打开 Shizuku，选一次 root 方式启动（可以失败），"
              "它会把脚本落盘，然后再跑本脚本。", file=sys.stderr)
        return 1

    print("\n== 2/3 启动 ==")
    tried = []
    last_out = ""
    for path in found:
        print("  尝试 %s" % path)
        rc, out, err = sh(serial, adb, start_cmd(path, wait, shim), timeout=180,
                          quiet=not verbose)
        if rc != 0:
            sys.stderr.write(err)
        last_out = out
        show_log(out)
        ps = pids(serial, adb, verbose)
        tried.append((path, bool(ps)))
        if ps:
            print("\n== 3/3 验证 ==")
            print("  server 已起来：pid %s" % ", ".join(ps))
            print("\n完成。到 Shizuku 里把「通过 root 启动」的服务授权给需要的应用即可。")
            return 0
        print("  ✗ 这个位置没起来，换下一个")

    print("\n== 3/3 验证 ==")
    print("[!] 所有候选都试过，server 仍然没起来：", file=sys.stderr)
    for path, _ in tried:
        print("    %s" % path, file=sys.stderr)
    print("    日志在 %s。" % LOG, file=sys.stderr)

    last = last_out
    if "can't get path of manager" in last:
        print("\n[i] 报错依旧是 pm 拿不到 manager 路径 —— 说明 starter 没用上我们的"
              " shim（多半它自己 setenv 了 PATH）。", file=sys.stderr)
        print("    下一条命令：python3 jdwp_shi.py -s <serial> --bind-pm --restart",
              file=sys.stderr)
    elif "denied" in last or "Permission" in last:
        print("\n[i] 像是 SELinux / 权限问题，看上面 avc 那一行的 scontext。",
              file=sys.stderr)

    print("\n---- 自动跑一次环境体检，把下面这段整个贴回来 ----", file=sys.stderr)
    cmd_diag(serial, adb, verbose)
    return 1


def main():
    ap = argparse.ArgumentParser(
        description="通过 JDWP 注入，让 Shizuku 以 root 身份启动")
    ap.add_argument("-s", "--serial")
    ap.add_argument("--adb", default="adb")
    ap.add_argument("--check", action="store_true", help="只看 server 状态")
    ap.add_argument("--stop", action="store_true", help="停止 server")
    ap.add_argument("--diag", action="store_true",
                    help="只做环境体检（pm / APK / starter / PATH）")
    ap.add_argument("--path", help="手动指定 start.sh 路径，跳过探测")
    ap.add_argument("--no-shim", action="store_true",
                    help="不造 pm shim（默认总是造，因为 test -x 骗过人）")
    ap.add_argument("--bind-pm", action="store_true",
                    help="把 shim bind 到 /system/bin/pm（starter 重置 PATH 时用）")
    ap.add_argument("--unbind-pm", action="store_true",
                    help="撤掉 bind（umount /system/bin/pm）")
    ap.add_argument("--restart", action="store_true",
                    help="先停掉已有的 server 再启动（换模式时用）")
    ap.add_argument("--wait", type=int, default=3, help="启动后等待秒数（默认 3）")
    ap.add_argument("--dry-run", action="store_true", help="只打印命令")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--force", action="store_true", help=argparse.SUPPRESS)
    a = ap.parse_args()

    if a.dry_run:
        paths = [a.path] if a.path else CANDIDATES
        print("体检脚本（%d 字节，base64 分段推送）：" % len(DIAG))
        for l in DIAG.strip().splitlines()[:6]:
            print("    " + l)
        print("    ...")
        print("\npm shim（%d 字节）：" % len(MAKE_SHIM))
        for l in MAKE_SHIM.strip().splitlines()[:5]:
            print("    " + l)
        print("    ...")
        print("\n查找：")
        print("    $ " + ";".join("test -f %s&&echo %d" % (p, i)
                                 for i, p in enumerate(paths, 1)))
        print("查进程：")
        print("    $ " + PS_SCAN)
        for p in paths:
            print("启动（%s）：" % p)
            print("    $ " + start_cmd(p, a.wait, True))
        print("停止：")
        print("    $ " + STOP_SCAN)
        for name, c in [("探测", ";".join("test -f %s&&echo %d" % (p, i)
                                       for i, p in enumerate(paths, 1))),
                        ("查进程", PS_SCAN),
                        ("启动", start_cmd(paths[0], a.wait, True)),
                        ("停止", STOP_SCAN)]:
            print("  %-6s %2d 段  %d 字符" % (name, count_args(c), len(c)))
        return 0

    if not os.path.exists(SOCK):
        print("[!] 找不到 %s，两个脚本要放在同一目录" % SOCK, file=sys.stderr)
        return 2

    if a.check:
        return cmd_check(a.serial, a.adb, a.verbose)
    if a.stop:
        return cmd_stop(a.serial, a.adb, a.verbose)
    if a.diag:
        return cmd_diag(a.serial, a.adb, a.verbose)
    if a.unbind_pm:
        rc, out, err = sh(a.serial, a.adb, UNBIND_PM, timeout=60, quiet=not a.verbose)
        sys.stdout.write(out)
        return rc

    cands = [a.path] if a.path else CANDIDATES
    return cmd_start(a.serial, a.adb, a.wait, a.verbose, cands, a.restart,
                     a.no_shim, a.bind_pm)


if __name__ == "__main__":
    sys.exit(main())
