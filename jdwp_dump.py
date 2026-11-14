#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
jdwp_dump.py —— 通过 JDWP 让 me.phh.treble.app 导出系统日志到 /sdcard

工作原理
  直连 adb forward 出来的 JDWP 端口，走标准协议：
    1. 握手 -> 取 IDSizes
    2. Suspend（或等断点事件）
    3. Runtime.getRuntime().exec("/system/bin/logcat -d ... -f <path>")
    4. Resume
  app 以 uid 1000 运行，logd 对 AID_SYSTEM 放行，logcat 可读全部 buffer；
  /sdcard 对 system uid 也可写，全程不需要 root。

用法
  python3 jdwp_dump.py                    # 一次性：连上就导出
  python3 jdwp_dump.py --watch            # 常驻：点「Sponsor phh」时导出
  python3 jdwp_dump.py -s <serial>        # 多设备时指定
  python3 jdwp_dump.py --connect 127.0.0.1:8700   # 已手动 forward 过

  --watch 的断点默认打在 android.app.Activity.startActivity(Intent)：
  该页面上只有「Sponsor phh」这一项带内嵌 intent，点击它才会走到这里。
"""

import argparse
import datetime
import os
import socket
import struct
import subprocess
import sys
import time

HANDSHAKE = b"JDWP-Handshake"
DEFAULT_PKG = "me.phh.treble.app"

try:                       # 管道/重定向时也保证实时输出
    sys.stdout.reconfigure(line_buffering=True)
except Exception:
    pass

# 事件种类
EVENT_BREAKPOINT = 2
SUSPEND_ALL = 2

ERR_NAMES = {
    0: "NONE", 10: "INVALID_THREAD", 11: "INVALID_OBJECT", 12: "INVALID_CLASS",
    13: "CLASS_NOT_PREPARED", 20: "INVALID_METHODID", 21: "INVALID_LOCATION",
    23: "INVALID_FIELDID", 30: "INVALID_TAG", 31: "ALREADY_INVOKING",
    32: "INVALID_INDEX", 33: "INVALID_LENGTH", 34: "INVALID_STRING",
    35: "INVALID_CLASS_LOADER", 40: "INVALID_THREAD_STATE", 41: "INVALID_MONITOR",
    50: "NOT_IMPLEMENTED", 100: "NULL_POINTER", 101: "ABSENT_INFORMATION",
    102: "INVALID_EVENT_TYPE", 103: "ILLEGAL_ARGUMENT", 110: "OUT_OF_MEMORY",
    111: "ACCESS_DENIED", 112: "VM_DEAD", 113: "INTERNAL", 500: "UNATTACHED",
    502: "NOT_AVAILABLE",
}


class JdwpError(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__("JDWP error %d (%s)" % (code, ERR_NAMES.get(code, "?")))


class Reader:
    def __init__(self, data, obj_size):
        self.d = data
        self.p = 0
        self.obj = obj_size

    def u1(self):
        v = self.d[self.p]
        self.p += 1
        return v

    def u2(self):
        v = struct.unpack_from(">H", self.d, self.p)[0]
        self.p += 2
        return v

    def u4(self):
        v = struct.unpack_from(">I", self.d, self.p)[0]
        self.p += 4
        return v

    def u8(self):
        v = struct.unpack_from(">Q", self.d, self.p)[0]
        self.p += 8
        return v

    def raw(self, n):
        v = self.d[self.p:self.p + n]
        self.p += n
        return v

    def oid(self, size=None):
        size = size or self.obj
        v = int.from_bytes(self.raw(size), "big")
        return v

    def string(self):
        n = self.u4()
        return self.raw(n).decode("utf-8", "replace")

    def tagged(self):
        tag = self.u1()
        if tag == 0x56:                      # 'V' void
            return tag, None
        if tag in (0x4C, 0x5B, 0x73, 0x74, 0x67, 0x63):   # L [ s t g c
            return tag, self.oid()
        if tag in (0x5A, 0x42):              # Z B
            return tag, self.u1()
        if tag in (0x43, 0x53):              # C S
            return tag, self.u2()
        if tag in (0x49, 0x46):              # I F
            return tag, self.u4()
        if tag in (0x4A, 0x44):              # J D
            return tag, self.u8()
        raise JdwpError(30)


def jstr(s):
    b = s.encode("utf-8")
    return struct.pack(">I", len(b)) + b


class Jdwp:
    def __init__(self, sock):
        self.sock = sock
        self.rid = 0
        self.obj = 8        # objectID 长度
        self.mid = 8        # methodID 长度
        self.rtid = 8       # referenceTypeID 长度
        self.fid = 8
        self.frame = 4
        self._handshake()

    # ---------- 底层 ----------
    def _read_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("JDWP 连接已关闭")
            buf += chunk
        return buf

    def _handshake(self):
        self.sock.sendall(HANDSHAKE)
        if self._read_exact(len(HANDSHAKE)) != HANDSHAKE:
            raise RuntimeError("JDWP 握手失败：目标不是调试端口")

    def send(self, cmdset, cmd, data=b""):
        self.rid += 1
        pkt = struct.pack(">IIBB", 11 + len(data), self.rid, 0, cmdset) + bytes([cmd]) + data
        self.sock.sendall(pkt)
        return self.rid

    def recv(self):
        hdr = self._read_exact(11)
        length, rid, flags = struct.unpack(">IIB", hdr[:9])
        if flags & 0x80:                       # 回复包
            err = struct.unpack(">H", hdr[9:11])[0]
            cmdset = cmd = 0
        else:                                  # 命令/事件包
            err = 0
            cmdset = hdr[9]
            cmd = hdr[10]
        body = self._read_exact(length - 11) if length > 11 else b""
        return rid, flags, err, cmdset, cmd, body

    def command(self, cmdset, cmd, data=b""):
        self.send(cmdset, cmd, data)
        while True:
            rid, flags, err, cs, c, body = self.recv()
            if flags & 0x80:
                if err:
                    raise JdwpError(err)
                return body
            # 命令等待期间到达的事件，丢弃（仅在 watch 模式下会遇见）

    # ---------- 基础命令 ----------
    def id_bytes(self, v, size=None):
        size = size or self.obj
        return int(v).to_bytes(size, "big")

    def idsizes(self):
        b = self.command(1, 7)
        r = Reader(b, 8)
        self.fid = r.u4()
        self.mid = r.u4()
        self.obj = r.u4()
        self.rtid = r.u4()
        self.frame = r.u4()

    def classes_by_signature(self, sig):
        b = self.command(1, 2, jstr(sig))
        r = Reader(b, self.obj)
        n = r.u4()
        if n == 0:
            raise RuntimeError("类未加载: %s" % sig)
        r.u1()                                 # refTypeTag
        return r.oid(self.rtid)

    def methods(self, rtid):
        b = self.command(2, 5, self.id_bytes(rtid, self.rtid))
        r = Reader(b, self.obj)
        n = r.u4()
        out = []
        for _ in range(n):
            mid = r.oid(self.mid)
            name = r.string()
            sig = r.string()
            r.u4()                             # modBits
            out.append((mid, name, sig))
        return out

    def find_method(self, rtid, name, sig):
        for mid, n, s in self.methods(rtid):
            if n == name and s == sig:
                return mid
        raise RuntimeError("找不到方法 %s%s" % (name, sig))

    def all_threads(self):
        b = self.command(1, 4)
        r = Reader(b, self.obj)
        return [r.oid() for _ in range(r.u4())]

    def thread_name(self, tid):
        b = self.command(11, 1, self.id_bytes(tid))
        return Reader(b, self.obj).string()

    def create_string(self, s):
        b = self.command(1, 11, jstr(s))
        return Reader(b, self.obj).oid()

    def suspend(self):
        self.command(1, 8)

    def resume(self):
        self.send(1, 9)

    def invoke(self, target, is_static, thread, mid, args=()):
        """args: [(tag, raw_bytes), ...]"""
        head = self.id_bytes(target, self.rtid if is_static else self.obj)
        data = head + self.id_bytes(thread) + self.id_bytes(mid, self.mid)
        data += struct.pack(">I", len(args))
        for tag, val in args:
            data += bytes([tag]) + val
        data += struct.pack(">I", 0)            # options
        b = self.command(3, 3, data) if is_static else self.command(9, 6, data)
        r = Reader(b, self.obj)
        ret = r.tagged()
        exc = r.tagged()
        if exc[1]:
            raise RuntimeError("被调用方法抛出异常 (objectID=%#x)" % exc[1])
        return ret

    def set_breakpoint(self, rtid, mid, code_index=0, req_id=1):
        body = struct.pack(">I", req_id) + bytes([EVENT_BREAKPOINT, SUSPEND_ALL])
        body += struct.pack(">I", 1)                                  # 1 个 modifier
        body += bytes([7, 1])                                         # LocationOnly, CLASS
        body += self.id_bytes(rtid, self.rtid)
        body += self.id_bytes(mid, self.mid)
        body += struct.pack(">Q", code_index)
        b = self.command(15, 1, body)
        return Reader(b, self.obj).u4()


def pick_thread(j):
    """优先主线程：JDWP 调用要求线程处于挂起状态，主线程栈最稳定。"""
    threads = j.all_threads()
    for t in threads:
        try:
            if j.thread_name(t) == "main":
                return t
        except JdwpError:
            continue
    if not threads:
        raise RuntimeError("取不到线程列表")
    return threads[0]


def do_dump(j, thread, path):
    rt = j.classes_by_signature("Ljava/lang/Runtime;")
    get_runtime = j.find_method(rt, "getRuntime", "()Ljava/lang/Runtime;")
    exec_str = j.find_method(rt, "exec", "(Ljava/lang/String;)Ljava/lang/Process;")

    cmd = ("/system/bin/logcat -d -v threadtime "
           "-b main -b system -b crash -b events -f " + path)
    sid = j.create_string(cmd)

    _, runtime_obj = j.invoke(rt, True, thread, get_runtime)
    j.invoke(runtime_obj, False, thread, exec_str, [(0x73, j.id_bytes(sid))])
    return cmd


# ---------------- adb ----------------
def adb(serial, *args, timeout=60):
    cmd = ["adb"] + (["-s", serial] if serial else []) + list(args)
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def first_device():
    out = adb(None, "devices").stdout.strip().splitlines()[1:]
    for line in out:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            return parts[0]
    raise RuntimeError("没有可用的 adb 设备")


def resolve_pid(serial, pkg):
    pids = adb(serial, "shell", "pidof", pkg).stdout.split()
    if not pids:
        raise RuntimeError("进程未运行：%s" % pkg)
    debuggable = set(adb(serial, "jdwp").stdout.split())
    for pid in pids:
        if pid in debuggable:
            return pid
    raise RuntimeError("pid %s 不在 adb jdwp 列表里，检查 debuggable 与 adbd 权限" % ",".join(pids))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def connect(host, port, timeout=5.0):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            return socket.create_connection((host, port), timeout=3)
        except OSError as e:
            last = e
            time.sleep(0.2)
    raise ConnectionError("连不上 %s:%d (%s)" % (host, port, last))


def wait_file(serial, path, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = adb(serial, "shell", "[ -s %s ] && echo ok || echo no" % path)
        if "ok" in r.stdout:
            return True
        time.sleep(0.5)
    return False


def main():
    ap = argparse.ArgumentParser(description="通过 JDWP 让 app 导出 logcat 到 /sdcard")
    ap.add_argument("-s", "--serial", help="adb 序列号")
    ap.add_argument("-p", "--pkg", default=DEFAULT_PKG)
    ap.add_argument("--path", help="目标文件路径（默认 /sdcard/phh_logs_<时间戳>.txt）")
    ap.add_argument("--connect", help="跳过 adb，直接连 host:port（调试用）")
    ap.add_argument("--watch", action="store_true", help="常驻，点击时触发导出")
    ap.add_argument("--break-class", default="android.app.Activity")
    ap.add_argument("--break-method", default="startActivity")
    ap.add_argument("--break-sig", default="(Landroid/content/Intent;)V")
    args = ap.parse_args()

    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    path = args.path or "/sdcard/phh_logs_%s.txt" % stamp

    serial = args.serial
    port = None
    sock = None
    try:
        if args.connect:
            host, p = args.connect.rsplit(":", 1)
            sock = connect(host, int(p))
            pid = "?"
        else:
            serial = serial or first_device()
            pid = resolve_pid(serial, args.pkg)
            print("[*] 设备 %s  包 %s  pid %s" % (serial, args.pkg, pid))
            port = free_port()
            r = adb(serial, "forward", "tcp:%d" % port, "jdwp:%s" % pid)
            if r.returncode != 0:
                raise RuntimeError("adb forward 失败: %s" % r.stderr.strip())
            sock = connect("127.0.0.1", port)

        j = Jdwp(sock)
        j.idsizes()
        sock.settimeout(None)      # watch 模式要长时间等待事件，清掉握手阶段的超时
        print("[*] 已连接 JDWP  (objectID=%d, methodID=%d)" % (j.obj, j.mid))

        if not args.watch:
            j.suspend()
            thread = pick_thread(j)
            print("[*] 已在 %s 线程上挂起，注入 exec" % j.thread_name(thread))
            cmd = do_dump(j, thread, path)
            print("[*] 执行: %s" % cmd)
            j.resume()
            print("[*] 已恢复 VM")

            if serial and wait_file(serial, path, 20):
                size = adb(serial, "shell", "ls -l", path).stdout.strip()
                print("[+] 完成: %s" % size)
                print("[+] 拉取: adb pull %s" % path)
            elif serial:
                print("[!] 文件未出现，检查 adb logcat -s PHH 与 /sdcard 权限")
            return 0

        # ---- watch 模式 ----
        rt = j.classes_by_signature("L%s;" % args.break_class.replace(".", "/"))
        mid = j.find_method(rt, args.break_method, args.break_sig)
        req = j.set_breakpoint(rt, mid, 0)
        print("[*] 断点已设置: %s.%s%s  (requestID=%d)" % (args.break_class, args.break_method, args.break_sig, req))
        print("[*] 现在去设置里点「Sponsor phh」，Ctrl-C 退出")

        count = 0
        while True:
            rid, flags, err, cs, c, body = j.recv()
            if flags & 0x80:
                continue
            if cs != 64:
                continue
            r = Reader(body, j.obj)
            r.u1()                                    # suspendPolicy
            n = r.u4()
            thread = None
            for _ in range(n):
                kind = r.u1()
                r.u4()                                # requestID
                if kind == EVENT_BREAKPOINT:
                    thread = r.oid()
                    r.u1()                            # location typeTag
                    r.oid(j.rtid)                     # classID
                    r.oid(j.mid)                      # methodID
                    r.u8()                            # index
                else:
                    raise RuntimeError("收到未预期事件 kind=%d" % kind)
            if thread is None:
                continue
            count += 1
            tpath = ("/sdcard/phh_logs_%s_%d.txt"
                     % (datetime.datetime.now().strftime("%Y%m%d_%H%M%S"), count))
            try:
                do_dump(j, thread, tpath)
                print("[+] #%d 命中，导出到 %s" % (count, tpath))
            except (JdwpError, RuntimeError) as e:
                print("[!] 注入失败: %s" % e)
            finally:
                j.resume()

    except KeyboardInterrupt:
        print("\n[*] 退出")
    except Exception as e:
        print("[!] %s" % e)
        return 1
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass
        if port:
            adb(serial, "forward", "--remove", "tcp:%d" % port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
