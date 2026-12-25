#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Chỉ kiểm tra môi trường a-Shell Python có đủ nền tảng cho hotd0g hay không.
# Không thực hiện sandbox escape, không ghi/xóa file.

import os, sys, ctypes, ctypes.util, stat, plistlib

def p(*a): print(*a, flush=True)

p("=== probe_hotd0g_env.py ===")
p("uid=%d pid=%d python=%s" % (os.getuid(), os.getpid(), sys.version.split()[0]))

# ------------------------------------------------------------
# 1. Entitlements (App Group, siri, mach-lookup)
# ------------------------------------------------------------
def dump_entitlements():
    try:
        CF = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        SEC = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")

        CF.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
        CF.CFStringCreateWithCString.restype = ctypes.c_void_p
        CF.CFStringGetCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_long, ctypes.c_uint32]
        CF.CFStringGetCString.restype = ctypes.c_bool
        CF.CFArrayGetCount.argtypes = [ctypes.c_void_p]
        CF.CFArrayGetCount.restype = ctypes.c_long
        CF.CFArrayGetValueAtIndex.argtypes = [ctypes.c_void_p, ctypes.c_long]
        CF.CFArrayGetValueAtIndex.restype = ctypes.c_void_p
        CF.CFBooleanGetValue.argtypes = [ctypes.c_void_p]
        CF.CFBooleanGetValue.restype = ctypes.c_bool
        CF.CFGetTypeID.argtypes = [ctypes.c_void_p]
        CF.CFGetTypeID.restype = ctypes.c_ulong
        CF.CFBooleanGetTypeID.restype = ctypes.c_ulong
        CF.CFArrayGetTypeID.restype = ctypes.c_ulong
        CF.CFStringGetTypeID.restype = ctypes.c_ulong
        CF.CFRelease.argtypes = [ctypes.c_void_p]

        SEC.SecTaskCreateFromSelf.argtypes = [ctypes.c_void_p]
        SEC.SecTaskCreateFromSelf.restype = ctypes.c_void_p
        SEC.SecTaskCopyValueForEntitlement.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p
        ]
        SEC.SecTaskCopyValueForEntitlement.restype = ctypes.c_void_p

        UTF8 = 0x08000100
        task = SEC.SecTaskCreateFromSelf(None)
        if not task:
            p("[ENT] SecTaskCreateFromSelf failed")
            return

        def cfstr(s):
            return CF.CFStringCreateWithCString(None, s.encode(), UTF8)

        def cstr(cf):
            buf = ctypes.create_string_buffer(2048)
            if CF.CFStringGetCString(cf, buf, 2048, UTF8):
                return buf.value.decode("utf-8", "replace")
            return None

        # Các key quan trọng với hotd0g
        for key in [
            "com.apple.security.application-groups",
            "com.apple.developer.siri",
            "com.apple.security.exception.mach-lookup.global-name",
            "com.apple.private.security.storage",
        ]:
            k = cfstr(key)
            v = SEC.SecTaskCopyValueForEntitlement(task, k, None)
            CF.CFRelease(k)
            if not v:
                p(f"[ENT] {key}: <absent>")
                continue

            tid = CF.CFGetTypeID(v)
            if tid == CF.CFBooleanGetTypeID():
                p(f"[ENT] {key}: bool={bool(CF.CFBooleanGetValue(v))}")
            elif tid == CF.CFArrayGetTypeID():
                n = CF.CFArrayGetCount(v)
                vals = []
                for i in range(n):
                    s = cstr(CF.CFArrayGetValueAtIndex(v, i))
                    vals.append(s)
                p(f"[ENT] {key}: array[{n}] = {vals}")
            elif tid == CF.CFStringGetTypeID():
                p(f"[ENT] {key}: string={cstr(v)!r}")
            else:
                p(f"[ENT] {key}: <other type>")
            CF.CFRelease(v)

        CF.CFRelease(task)
    except Exception as e:
        p("[ENT] error:", e)

dump_entitlements()

# ------------------------------------------------------------
# 2. Python ObjC bridge?
# ------------------------------------------------------------
p("\n--- Python ObjC bridge ---")
for mod in ("objc", "Foundation", "Quartz", "CoreFoundation"):
    try:
        __import__(mod)
        p(f"[PY] import {mod}: OK")
    except Exception as e:
        p(f"[PY] import {mod}: FAIL ({type(e).__name__}: {e})")

# ------------------------------------------------------------
# 3. dlopen runtime + private frameworks
# ------------------------------------------------------------
p("\n--- dlopen ---")
paths = [
    "/usr/lib/libobjc.A.dylib",
    "/System/Library/Frameworks/Foundation.framework/Foundation",
    "/System/Library/Frameworks/FileProvider.framework/FileProvider",
    "/System/Library/PrivateFrameworks/VoiceShortcuts.framework/VoiceShortcuts",
    "/System/Library/PrivateFrameworks/LinkServices.framework/LinkServices",
    "/System/Library/PrivateFrameworks/LinkMetadata.framework/LinkMetadata",
    "/System/Library/PrivateFrameworks/WorkflowKit.framework/WorkflowKit",
    "/usr/lib/system/libsystem_sandbox.dylib",
    "/usr/lib/system/libxpc.dylib",
    "/usr/lib/system/libsystem_containermanager.dylib",
]

handles = {}
for path in paths:
    try:
        handles[path] = ctypes.CDLL(path)
        p(f"[DL] OK   {path}")
    except Exception as e:
        p(f"[DL] FAIL {path}: {e}")

# ------------------------------------------------------------
# 4. Objective-C runtime: class + protocol + selector check
# ------------------------------------------------------------
p("\n--- ObjC runtime ---")
objc = handles.get("/usr/lib/libobjc.A.dylib")
if objc:
    try:
        objc.objc_getClass.argtypes = [ctypes.c_char_p]
        objc.objc_getClass.restype = ctypes.c_void_p
        objc.sel_registerName.argtypes = [ctypes.c_char_p]
        objc.sel_registerName.restype = ctypes.c_void_p

        for cls in (
            b"NSXPCConnection",
            b"NSXPCInterface",
            b"NSURL",
            b"NSData",
            b"NSFileManager",
            b"FPSandboxingURLWrapper",
        ):
            c = objc.objc_getClass(cls)
            p(f"[OBJC] class {cls.decode()}: {'OK' if c else 'ABSENT'}")

        for sel in (
            b"initWithMachServiceName:options:",
            b"setRemoteObjectInterface:",
            b"resume",
            b"invalidate",
            b"remoteObjectProxyWithErrorHandler:",
            b"resolveBookmarkData:completion:",
            b"getVoiceShortcutsWithCompletion:",
        ):
            s = objc.sel_registerName(sel)
            p(f"[OBJC] selector {sel.decode()}: {'OK' if s else 'FAIL'}")
    except Exception as e:
        p("[OBJC] runtime error:", e)
else:
    p("[OBJC] libobjc not loaded")

# NSProtocolFromString nằm trong Foundation/objc? Thường Foundation hoặc libobjc
try:
    fnd = handles.get("/System/Library/Frameworks/Foundation.framework/Foundation")
    if fnd:
        fnd.NSProtocolFromString.argtypes = [ctypes.c_void_p]  # NSString*
        fnd.NSProtocolFromString.restype = ctypes.c_void_p
        # tạo NSString bằng objc_msgSend rất phức tạp; đây chỉ check symbol tồn tại
        p("[OBJC] symbol NSProtocolFromString: present")
except Exception as e:
    p("[OBJC] NSProtocolFromString check error:", e)

# ------------------------------------------------------------
# 5. Block/trampoline: tạo callback ctypes + thử mmap PROT_EXEC
# ------------------------------------------------------------
p("\n--- Block / executable memory ---")
try:
    CB = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int)
    def cb(x): return x + 1
    f = CB(cb)
    p("[BLK] ctypes CFUNCTYPE callback: OK ->", f(41))
except Exception as e:
    p("[BLK] CFUNCTYPE FAIL:", e)

try:
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                          ctypes.c_int, ctypes.c_int, ctypes.c_long]
    libc.mmap.restype = ctypes.c_void_p
    libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    PROT_READ, PROT_WRITE, PROT_EXEC = 1, 2, 4
    MAP_PRIVATE, MAP_ANON = 0x02, 0x1000
    addr = libc.mmap(None, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_PRIVATE | MAP_ANON, -1, 0)
    ok = addr not in (None, 0, -1, 0xFFFFFFFFFFFFFFFF)
    p(f"[BLK] mmap RWX: {'OK' if ok else 'DENIED'} addr={hex(addr) if isinstance(addr,int) else addr}")
    if ok:
        libc.munmap(addr, 4096)
except Exception as e:
    p("[BLK] mmap test error:", e)

# ------------------------------------------------------------
# 6. Mach service discovery (bootstrap_look_up)
# ------------------------------------------------------------
p("\n--- Mach service discovery ---")
try:
    launch = ctypes.CDLL("/usr/lib/system/liblaunch.dylib")
    # task_get_bootstrap_port có trong libsystem_kernel
    kern = ctypes.CDLL("/usr/lib/system/libsystem_kernel.dylib")
    kern.task_get_bootstrap_port.argtypes = [ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
    kern.task_get_bootstrap_port.restype = ctypes.c_int
    kern.mach_task_self.restype = ctypes.c_uint32
    kern.mach_task_self.argtypes = []

    bp = ctypes.c_uint32(0)
    kr = kern.task_get_bootstrap_port(kern.mach_task_self(), ctypes.byref(bp))
    p(f"[MACH] task_get_bootstrap_port -> kr={kr} port={bp.value}")

    launch.bootstrap_look_up.argtypes = [ctypes.c_uint32, ctypes.c_char_p, ctypes.POINTER(ctypes.c_uint32)]
    launch.bootstrap_look_up.restype = ctypes.c_int

    for svc in (
        b"com.apple.siri.VoiceShortcuts.xpc",
        b"com.apple.FileProvider",
        b"com.apple.filesystems.userfs.FileProvider",
        b"com.apple.cloudd",
    ):
        sp = ctypes.c_uint32(0)
        r = launch.bootstrap_look_up(bp.value, svc, ctypes.byref(sp))
        # BOOTSTRAP_SUCCESS=0; 1102=UNKNOWN_SERVICE; 1103=NOT_PRIVILEGED; etc.
        p(f"[MACH] lookup {svc.decode()} -> ret={r} port={sp.value}")
except Exception as e:
    p("[MACH] error:", e)

# ------------------------------------------------------------
# 7. syscall fsgetpath (557) + sandbox_extension symbols
# ------------------------------------------------------------
p("\n--- fsgetpath / sandbox_extension ---")
try:
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    libc.syscall.argtypes = [ctypes.c_long, ctypes.c_void_p, ctypes.c_size_t,
                             ctypes.c_void_p, ctypes.c_uint64]
    libc.syscall.restype = ctypes.c_long
    libc.statfs.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
    buf = ctypes.create_string_buffer(1024)
    # Lấy fsid của /private/var/mobile
    class StatFS(ctypes.Structure):
        _fields_ = [("f_bsize", ctypes.c_int32),
                    ("f_iosize", ctypes.c_int32),
                    ("f_blocks", ctypes.c_uint64),
                    ("f_bfree", ctypes.c_uint64),
                    ("f_bavail", ctypes.c_uint64),
                    ("f_files", ctypes.c_uint64),
                    ("f_ffree", ctypes.c_uint64),
                    ("f_fsid", ctypes.c_int32 * 2),
                    ("f_owner", ctypes.c_uint32),
                    ("f_type", ctypes.c_int32),
                    ("f_flags", ctypes.c_int32),
                    ("f_fssubtype", ctypes.c_int32),
                    ("f_fstypename", ctypes.c_char * 16),
                    ("f_mntonname", ctypes.c_char * 1024),
                    ("f_mntfromname", ctypes.c_char * 1024)]
    sfs = StatFS()
    rc = libc.statfs(b"/private/var/mobile", ctypes.byref(sfs))
    p(f"[FS] statfs rc={rc} fsid={sfs.f_fsid[0]:#x},{sfs.f_fsid[1]:#x}")
    if rc == 0:
        fsid_bytes = ctypes.create_string_buffer(ctypes.string_at(ctypes.byref(sfs.f_fsid), 8), 8)
        ret = libc.syscall(557, buf, 1024, ctypes.byref(fsid_bytes), 2)
        p(f"[FS] fsgetpath(ino=2) ret={ret} errno={ctypes.get_errno()} path={buf.value!r}")

    sb = handles.get("/usr/lib/system/libsystem_sandbox.dylib")
    p("[SB] sandbox_extension_consume:", "OK" if sb and hasattr(sb, "sandbox_extension_consume") else "MISSING")
    p("[SB] sandbox_extension_release:", "OK" if sb and hasattr(sb, "sandbox_extension_release") else "MISSING")
except Exception as e:
    p("[FS/SB] error:", e)

p("\n=== done ===")
