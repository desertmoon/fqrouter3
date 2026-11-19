#!/usr/bin/env python3
"""Rewrite a Termux ELF's DT_RUNPATH to the fqrouter2 python directory.

ELF64 little-endian only (all Termux aarch64 binaries are).  The replacement
string must fit inside the existing DT_RUNPATH string; both paths here are
similar length, and we pad with NULs when shorter.
"""
import os
import struct
import sys

OLD = b'/data/data/com.termux/files/usr/lib'
NEW = b'/data/data/fq.router2/python/lib'


def patch(path):
    with open(path, 'rb') as f:
        data = bytearray(f.read())
    if data[:4] != b'\x7fELF' or data[4] != 2 or data[5] != 1:
        return False, 'not ELF64 LE'
    e_shoff = struct.unpack_from('<Q', data, 0x28)[0]
    e_shentsize = struct.unpack_from('<H', data, 0x3a)[0]
    e_shnum = struct.unpack_from('<H', data, 0x3c)[0]
    e_shstrndx = struct.unpack_from('<H', data, 0x3e)[0]
    if not e_shoff or not e_shnum:
        return False, 'no section headers'

    def sh(i):
        off = e_shoff + i * e_shentsize
        return struct.unpack_from('<IIQQQQIIQQ', data, off)

    shstr = sh(e_shstrndx)
    shstr_data = bytes(data[shstr[4]:shstr[4] + shstr[5]])
    dyn = None
    dynstr = None
    for i in range(e_shnum):
        s = sh(i)
        name_off = s[0]
        end = shstr_data.find(b'\0', name_off)
        name = shstr_data[name_off:end if end >= 0 else None]
        if name == b'.dynamic':
            dyn = s
        elif name == b'.dynstr':
            dynstr = s
    if dyn is None or dynstr is None:
        return False, 'no .dynamic/.dynstr'

    dyn_off, dyn_size = dyn[4], dyn[5]
    str_data = bytearray(data[dynstr[4]:dynstr[4] + dynstr[5]])
    patched = 0
    for off in range(dyn_off, dyn_off + dyn_size, 16):
        tag, val = struct.unpack_from('<qQ', data, off)
        if tag == 0:  # DT_NULL
            break
        if tag in (15, 29):  # DT_RPATH / DT_RUNPATH
            rel = val
            end = str_data.find(b'\0', rel)
            if end < 0:
                continue
            old = bytes(str_data[rel:end])
            if OLD not in old:
                continue
            # support the doubled "path:path" form
            new = old.replace(OLD, NEW)
            if len(new) > len(old):
                # fall back to a single path, padded with NULs
                new = NEW + b'\0' * (len(old) - len(NEW))
                new = new[:len(old)]
            else:
                new = new + b'\0' * (len(old) - len(new))
            str_data[rel:rel + len(old)] = new
            patched += 1
    if not patched:
        return False, 'no matching DT_RUNPATH'
    data[dynstr[4]:dynstr[4] + dynstr[5]] = str_data
    with open(path, 'wb') as f:
        f.write(data)
    return True, 'patched %d RUNPATH entry/entries' % patched


if __name__ == '__main__':
    targets = sys.argv[1:]
    count = 0
    failed = []
    for t in targets:
        ok, msg = patch(t)
        if ok:
            count += 1
        else:
            failed.append((t, msg))
    print('patched=%d failed=%d' % (count, len(failed)))
    for t, msg in failed[:20]:
        print(' ', t, msg)
    sys.exit(1 if failed else 0)
