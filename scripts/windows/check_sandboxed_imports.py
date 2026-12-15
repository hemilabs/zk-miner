#!/usr/bin/env python3
"""Fail if a witness-sandboxed binary imports a DLL that sits beside it in the package.

The witness sandbox (zkminer-witness-winsandbox) grants each AppContainer read and execute on the
program file only, and refuses to start a program that imports a DLL from its own directory: the
DLLs there are the GPU workers' (the MSVC runtime among them), and an AppContainer entry on them
stopped the Low-integrity workers from loading them. So these binaries are built with
`-C target-feature=+crt-static` and must import system DLLs only. This is the same test the
sandbox makes at run time (`imported_local_dlls`), made on the package before it ships.

The sandbox also disables win32k system calls, and a DLL whose initialisation needs them (user32 and
the DLLs that import it, such as shell32 and ole32) fails the process at start with
STATUS_DLL_INIT_FAILED, before any of its code runs. So these binaries must not import one at load
either: one a library needs on some path is delay-loaded (`/DELAYLOAD`, which puts it in the
delay-import directory this does not read) and so is loaded only if that path runs. The list is of
direct imports, the common ones; the sandbox self-test and the execute tests catch the rest.

Usage: check_sandboxed_imports.py <package dir> <exe> [<exe> ...]
"""
import os
import struct
import sys

# System DLLs whose initialisation needs win32k, directly or through what they import.
NEEDS_WIN32K = {
    "user32.dll", "gdi32.dll", "gdi32full.dll", "win32u.dll", "shell32.dll", "ole32.dll",
    "oleaut32.dll", "comctl32.dll", "comdlg32.dll", "imm32.dll", "uxtheme.dll", "dwmapi.dll",
    "shlwapi.dll", "userenv.dll",
}


def imports(path):
    """The DLL names in a PE image's import directory."""
    b = open(path, "rb").read()
    u16 = lambda o: struct.unpack_from("<H", b, o)[0]
    u32 = lambda o: struct.unpack_from("<I", b, o)[0]
    pe = u32(0x3C)
    if b[pe:pe + 4] != b"PE\0\0":
        raise SystemExit(f"{path}: not a PE image")
    nsec, opt_size = u16(pe + 6), u16(pe + 20)
    opt = pe + 24
    dirs = opt + (112 if u16(opt) == 0x20B else 96)
    import_rva = u32(dirs + 8)
    sections = opt + opt_size

    def off(rva):
        for i in range(nsec):
            s = sections + 40 * i
            vsize, va, raw = u32(s + 8), u32(s + 12), u32(s + 20)
            if va <= rva < va + max(vsize, 1):
                return rva - va + raw
        return None

    out = []
    d = off(import_rva) if import_rva else None
    while d is not None and u32(d + 12):
        o = off(u32(d + 12))
        if o is not None:
            out.append(b[o:b.index(b"\0", o)].decode("ascii", "replace"))
        d += 20
    return out


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    pkg = sys.argv[1]
    beside = {f.lower() for f in os.listdir(pkg) if f.lower().endswith(".dll")}
    bad = False
    for exe in sys.argv[2:]:
        path = os.path.join(pkg, exe)
        local, win32k = [], []
        for d in imports(path):
            name = d.lower()
            # API-set names resolve inside the loader, never to a file beside the program.
            if name.startswith("api-ms-") or name.startswith("ext-ms-"):
                continue
            # An import named without an extension is `<name>.dll` to the loader.
            if "." not in name:
                name += ".dll"
            if name in beside:
                local.append(d)
            if name in NEEDS_WIN32K:
                win32k.append(d)
        if local:
            print(f"::error title=witness sandbox::{exe} imports {', '.join(local)} from its own "
                  f"directory; build it with RUSTFLAGS='-C target-feature=+crt-static'")
            bad = True
        if win32k:
            print(f"::error title=witness sandbox::{exe} imports {', '.join(win32k)} at load, which "
                  f"fails its start with win32k off; delay-load it (/DELAYLOAD)")
            bad = True
        if not local and not win32k:
            print(f"{exe}: imports no DLL from the package directory and none that needs win32k")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
