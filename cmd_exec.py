#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
cmd_exec.py —— /vendor/bin/cmdexecutor 的客户端

背景
----
cmdexecutor 是 init 托管的 unix domain socket 守护进程（socket 名 cmdexecutor，
路径 /dev/socket/cmdexecutor）。它把收到的报文交给 popen()，即
/system/bin/sh -c <command> 执行，执行身份就是守护进程自身的 uid
（见 --doctor 的 process 行，正常情况下是 root）。

协议（静态逆向所得，细节见 分析报告.md）
----------------------------------------
请求:  uint16 LE 长度 N (1..511) + N 字节文本，格式 "<pid>|<shell 命令>"
回复:  uint16 LE 长度 M + M 字节文本（仅 stdout，最多 4090 字节）
权限:  只校验 <pid> 对应的 /proc/<pid>/status 里 Uid 是否为 1000，
       不校验 SO_PEERCRED，因此 pid 字段可填任意存活的 system uid 进程。

用法
----
  ./cmd_exec.py doctor                 # 先跑这个：socket / 权限 / 守护进程 uid / 通道自检
  ./cmd_exec.py                        # 默认执行 Shizuku starter
  ./cmd_exec.py exec "id; getprop ro.build.type"
  ./cmd_exec.py sh                     # 交互式 root shell（一个连接跑多条命令）
  ./cmd_exec.py -s 1234567890 doctor   # 指定设备
"""

from __future__ import annotations

import argparse
import queue
import shutil
import struct
import subprocess
import sys
import threading

SOCK_PATH = "/dev/socket/cmdexecutor"
SYSTEM_UID = 1000
MAX_REQUEST = 511          # readbuf: 1 <= size <= 0x1ff
MAX_REPLY = 0x1000         # reply_client: min(strlen, 0x1000)
TRUNC_HINT = 4000

SHIZUKU_SO = ("/data/app/~~8k6HTeW6df260nvGCchbOw==/"
              "moe.shizuku.privileged.api-5BczI1N0kqd0dReHBrzF1Q==/"
              "lib/arm64/libshizuku.so")
DEFAULT_CMD = "shell " + SHIZUKU_SO

NC_CANDIDATES = (["nc", "-U"], ["toybox", "nc", "-U"], ["busybox", "nc", "-U"])
TIMEOUT = object()         # recv() 哨兵，用来区分「空回复」和「超时」

C_RED, C_GRN, C_YEL, C_DIM, C_RST = "\033[31m", "\033[32m", "\033[33m", "\033[2m", "\033[0m"


def _c(txt: str, color: str) -> str:
    return color + txt + C_RST if sys.stdout.isatty() else txt


class AdbError(RuntimeError):
    pass


# --------------------------------------------------------------------------- #
# adb
# --------------------------------------------------------------------------- #
class Adb:
    def __init__(self, serial: str | None = None, binary: str = "adb"):
        if shutil.which(binary) is None:
            raise AdbError("找不到 adb（%s），请确认它在 PATH 中或用 --adb 指定" % binary)
        self.base = [binary] + (["-s", serial] if serial else [])

    def shell(self, cmd: str, timeout: int = 20) -> tuple[int, str]:
        try:
            p = subprocess.run(self.base + ["shell", cmd], capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return 124, "timeout"
        return p.returncode, (p.stdout + p.stderr).decode("utf-8", "replace").strip()

    def check(self) -> str:
        rc, out = self.shell("getprop ro.product.model")
        if rc != 0 or not out or "not found" in out:
            raise AdbError("设备未连接或 adb 不可用（%s）" % (out or "no output"))
        return out

    def popen_exec_out(self, remote_argv: list[str]) -> subprocess.Popen:
        # exec-out 不经过 pty，stdout 是原始字节，避免 CR/LF 被改写
        return subprocess.Popen(
            self.base + ["exec-out"] + remote_argv,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            bufsize=0,
        )


# --------------------------------------------------------------------------- #
# 帧收发
# --------------------------------------------------------------------------- #
class FrameIO:
    """把 uint16 长度前缀的帧流拆成一条条 payload。"""

    def __init__(self, proc: subprocess.Popen):
        self.proc = proc
        self._buf = bytearray()
        self._q: queue.Queue[bytes | None] = queue.Queue()
        self.eof = False
        threading.Thread(target=self._reader, daemon=True).start()

    def _reader(self) -> None:
        try:
            while True:
                chunk = self.proc.stdout.read(4096)
                if not chunk:
                    break
                self._buf += chunk
                while len(self._buf) >= 2:
                    n = struct.unpack_from("<H", self._buf, 0)[0]
                    if n == 0:                      # 合法空帧：命令没有任何输出
                        del self._buf[:2]
                        self._q.put(b"")
                        continue
                    if len(self._buf) < 2 + n:
                        break
                    payload = bytes(self._buf[2:2 + n])
                    del self._buf[:2 + n]
                    self._q.put(payload)
        finally:
            self.eof = True
            self._q.put(None)

    def send(self, text: str) -> None:
        data = text.encode("utf-8")
        if not data:
            raise ValueError("命令为空")
        if len(data) > MAX_REQUEST:
            raise ValueError("请求 %d 字节，超过守护进程上限 %d" % (len(data), MAX_REQUEST))
        self.proc.stdin.write(struct.pack("<H", len(data)) + data)
        self.proc.stdin.flush()

    def recv(self, timeout: float = 10.0):
        """bytes（可能为空）/ None（对端关闭）/ TIMEOUT（等待超时）"""
        try:
            return self._q.get(timeout=timeout)
        except queue.Empty:
            return TIMEOUT

    def close(self) -> None:
        try:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
        except Exception:
            pass


# --------------------------------------------------------------------------- #
# 业务封装
# --------------------------------------------------------------------------- #
class CmdExecutor:
    def __init__(self, adb: Adb, pid: int, sock: str = SOCK_PATH, nc: list[str] | None = None):
        self.adb, self.pid, self.sock = adb, pid, sock
        self.nc = nc or list(NC_CANDIDATES[0])
        self.io: FrameIO | None = None

    def __enter__(self) -> "CmdExecutor":
        self.io = FrameIO(self.adb.popen_exec_out(self.nc + [self.sock]))
        return self

    def __exit__(self, *exc) -> None:
        if self.io:
            self.io.close()

    def run(self, command: str, timeout: float = 15.0) -> bytes:
        assert self.io is not None
        self.io.send("%d|%s" % (self.pid, command))
        payload = self.io.recv(timeout)
        if payload is None:
            raise RuntimeError("对端关闭连接（守护进程读到 EOF，或 socket 打不开）")
        if payload is TIMEOUT:
            raise TimeoutError("等待回复超时（%.0fs）" % timeout)
        if payload.strip() == b"permission check fail":
            raise PermissionError(
                "守护进程拒绝：pid=%d 的 uid 不是 %d。用 --pid 指定一个存活的 system uid 进程"
                % (self.pid, SYSTEM_UID))
        return payload


# --------------------------------------------------------------------------- #
# 连通性：逐个 netcat 候选做真连接验证
# --------------------------------------------------------------------------- #
def connect(adb: Adb, pid: int, sock: str, quiet: bool = False) -> CmdExecutor:
    errs: list[str] = []
    for nc in NC_CANDIDATES:
        ex = CmdExecutor(adb, pid, sock, list(nc))
        try:
            ex.__enter__()
            ex.run("true", 6)            # 真走一遍协议，能拿到空帧即说明通道可用
            return ex
        except PermissionError:
            ex.__exit__(None, None, None)
            raise                    # 通道没问题，是 pid 不合格
        except (RuntimeError, TimeoutError, ValueError, OSError) as e:
            ex.__exit__(None, None, None)
            errs.append("  %-22s %s" % (" ".join(nc), e))
            if not quiet:
                print(_c("  [-] %-22s %s" % (" ".join(nc), e), C_DIM), file=sys.stderr)
    raise AdbError("所有 netcat 候选都失败：\n" + "\n".join(errs))


# --------------------------------------------------------------------------- #
# 设备探测
# --------------------------------------------------------------------------- #
def uid_of(adb: Adb, pid: int | str) -> int | None:
    rc, out = adb.shell("cat /proc/%s/status 2>/dev/null | grep -m1 '^Uid:'" % pid, timeout=10)
    if rc != 0 or not out.startswith("Uid:"):
        return None
    try:
        return int(out.split()[1])
    except (IndexError, ValueError):
        return None


def pick_pid(adb: Adb) -> tuple[int | None, str]:
    """挑一个 uid=1000 的存活进程。只用于过校验，不决定命令的执行身份。"""
    for name in ("system_server", "me.phh.treble.app"):
        rc, out = adb.shell("pidof %s" % name, timeout=10)
        cand = out.split()[0] if rc == 0 and out.strip().split() else ""
        if cand.isdigit() and uid_of(adb, cand) == SYSTEM_UID:
            return int(cand), name
    rc, out = adb.shell("ps -A -o PID,USER 2>/dev/null | grep -w system | head -20", timeout=15)
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].isdigit():
            pid = int(parts[0])
            if uid_of(adb, pid) == SYSTEM_UID:
                return pid, "ps:%s" % parts[-1]
    return None, "未找到 uid=1000 的进程"


def _ps_daemon(adb: Adb) -> str:
    """不同 toybox 版本的 ps 列名差异较大，逐个试。"""
    for cols in ("PID,USER,NAME", "PID,USER,CMD", "PID,USER,ARGS"):
        line = adb.shell("ps -A -o %s 2>/dev/null | grep -w [c]mdexecutor" % cols)[1]
        if line:
            return line
    return adb.shell("ps -A 2>/dev/null | grep -w [c]mdexecutor")[1]


def daemon_info(adb: Adb, sock: str) -> dict[str, str]:
    out: dict[str, str] = {}
    out["build"] = adb.shell("getprop ro.build.type; getprop ro.debuggable")[1].replace("\n", " / ")
    out["selinux"] = adb.shell("getenforce 2>/dev/null")[1] or "unknown"
    out["client"] = adb.shell("id")[1]
    out["process"] = _ps_daemon(adb) or "(未运行)"
    out["socket"] = adb.shell("ls -lZ %s 2>&1" % sock)[1] or "(不存在)"
    return out


def cmd_doctor(adb: Adb, sock: str = SOCK_PATH) -> int:
    ok = True
    print(_c("== 设备 ==", C_DIM))
    print("  model      : %s" % adb.check())
    info = daemon_info(adb, sock)
    for k in ("build", "selinux", "client", "process", "socket"):
        print("  %-11s: %s" % (k, info[k]))

    if "No such file" in info["socket"]:
        print(_c("\n[!] socket 不存在：该 ROM 没启用 cmdexecutor，或 socket 名不是 cmdexecutor", C_RED))
        ok = False
    if "(未运行)" in info["process"]:
        print(_c("\n[!] 守护进程未运行：看 /vendor/etc/init/*.rc 里的 service 是否被 disable", C_RED))
        ok = False
    elif "root" not in info["process"]:
        print(_c("\n[!] 守护进程的 USER 不是 root，popen 出来的命令只有该 uid 的权限", C_YEL))

    print(_c("\n== 通道自检 ==", C_DIM))
    pid, who = pick_pid(adb)
    print("  caller pid : %s (%s)  uid=%s" % (pid, who, uid_of(adb, pid) if pid else "-"))
    if not pid:
        return 1
    try:
        ex = connect(adb, pid, sock, quiet=True)
    except (AdbError, PermissionError) as e:
        print(_c("  [!] %s" % e, C_RED))
        print("  常见原因：\n"
              "   - socket 权限 660 root:system，adb shell(uid 2000) 打不开 → 先 adb root\n"
              "   - SELinux 拒绝：adb shell 'dmesg | grep avc' 或 adb logcat | grep avc\n"
              "   - 设备上没有支持 -U 的 netcat（toybox/busybox 版本差异）")
        return 1
    try:
        print("  netcat     : %s" % " ".join(ex.nc))
        out = ex.run("id 2>&1", 10).decode("utf-8", "replace").strip()
        print("  执行 id    : %s" % out)
        print("  %s" % (_c("通道可用", C_GRN) if out.startswith("uid=0") else
                       _c("通道可用，但身份不是 root", C_YEL)))
    finally:
        ex.__exit__(None, None, None)
    return 0 if ok else 1


# --------------------------------------------------------------------------- #
# 入口
# --------------------------------------------------------------------------- #
def main() -> int:
    ap = argparse.ArgumentParser(
        description="cmdexecutor 客户端：借用守护进程身份跑 shell 命令",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n"
               "  %(prog)s doctor\n"
               "  %(prog)s exec 'id; getprop ro.build.type'\n"
               "  %(prog)s --pid 812 --cmd 'sh /data/local/tmp/x.sh'\n")
    ap.add_argument("action", nargs="?", default="default",
                    choices=["default", "doctor", "exec", "sh", "shizuku"],
                    help="doctor=探测；exec=执行 --cmd；sh=交互；缺省=执行 Shizuku starter")
    ap.add_argument("rest", nargs="*", help="exec 时的命令（等价于 --cmd）")
    ap.add_argument("-s", "--serial", help="adb 序列号")
    ap.add_argument("--adb", default="adb", help="adb 可执行文件（默认 adb）")
    ap.add_argument("--pid", type=int, help="冒充的 caller pid（默认自动挑 uid=1000 的进程）")
    ap.add_argument("--cmd", help="要执行的命令")
    ap.add_argument("--sock", default=SOCK_PATH, help="socket 路径")
    ap.add_argument("-e", "--stderr", action="store_true",
                    help="把 stderr 合并进 stdout（守护进程只捕获 stdout）")
    ap.add_argument("-t", "--timeout", type=float, default=20.0, help="单条命令等待秒数")
    a = ap.parse_args()

    try:
        adb = Adb(a.serial, a.adb)
    except AdbError as e:
        print(_c(str(e), C_RED))
        return 2

    if a.action == "doctor":
        try:
            return cmd_doctor(adb, a.sock)
        except AdbError as e:
            print(_c(str(e), C_RED))
            return 2

    pid = a.pid
    if pid is None:
        pid, who = pick_pid(adb)
        if pid is None:
            print(_c("[!] 找不到 uid=1000 的进程：%s" % who, C_RED))
            return 2
        print(_c("[*] caller pid = %d (%s)" % (pid, who), C_DIM))

    if a.action == "exec":
        cmd = a.cmd or " ".join(a.rest)
        if not cmd:
            print(_c("exec 需要一条命令", C_RED))
            return 2
    elif a.action in ("shizuku", "default"):
        cmd = a.cmd or DEFAULT_CMD
    else:
        cmd = ""

    if a.stderr and cmd:
        cmd = "{ %s ; } 2>&1" % cmd

    try:
        ex = connect(adb, pid, a.sock)
    except PermissionError as e:
        print(_c(str(e), C_RED))
        return 3
    except AdbError as e:
        print(_c(str(e), C_RED))
        return 4

    try:
        if cmd:
            # 目标命令以 "shell " 开头时，先确认设备上真有这个命令；
            # 没有就退回 sh，否则 sh -c 只会把 not found 写到 stderr，
            # 而守护进程只回 stdout —— 表现为「空回复 + 看似成功」。
            if cmd.startswith("shell ") and not a.cmd:
                if not ex.run("command -v shell", 8).strip():
                    cmd = "sh " + cmd[len("shell "):]
                    print(_c("[*] 设备上没有 shell 命令，改用 sh", C_YEL))
            print(_c("$ %s" % cmd, C_DIM))
            out = ex.run(cmd, a.timeout)
            if len(out) >= TRUNC_HINT:
                print(_c("[!] 回复 %d 字节，可能已被守护进程截断（上限 4090）" % len(out), C_YEL))
            text = out.decode("utf-8", "replace")
            if not text.strip():
                print(_c("[!] 空回复：命令可能不存在，或输出全在 stderr（试 -e）", C_YEL))
            sys.stdout.write(text if (not text or text.endswith("\n")) else text + "\n")
            return 0

        print(_c("已连接 cmdexecutor（caller pid=%d）。输入 exit 或 Ctrl-D 退出。" % pid, C_GRN))
        while True:
            try:
                line = input(_c("root# ", C_GRN)).strip()
            except EOFError:
                print()
                return 0
            if not line:
                continue
            if line in ("exit", "quit"):
                return 0
            try:
                out = ex.run(line, a.timeout)
            except (TimeoutError, RuntimeError) as e:
                print(_c("错误: %s" % e, C_RED))
                return 4
            sys.stdout.write(out.decode("utf-8", "replace"))
            sys.stdout.flush()
    except PermissionError as e:
        print(_c(str(e), C_RED))
        return 3
    except (TimeoutError, RuntimeError, ValueError) as e:
        print(_c(str(e), C_RED))
        return 4
    except KeyboardInterrupt:
        return 130
    finally:
        ex.__exit__(None, None, None)


if __name__ == "__main__":
    sys.exit(main())
