#!/usr/bin/env python3
"""Extract a Termux .deb (ar + data.tar.xz) and normalize its prefix.

Termux debs are rooted at ./data/data/com.termux/files/usr/.  This script
rewrites that to ./usr/ so the payload can be relocated to
/data/data/fq.router2/python via PYTHONHOME/LD_LIBRARY_PATH.
"""
import os
import sys
import tarfile
import io


def ar_members(path):
    with open(path, 'rb') as f:
        magic = f.read(8)
        if magic != b'!<arch>\n':
            raise ValueError('not an ar archive: %r' % magic)
        while True:
            header = f.read(60)
            if not header:
                return
            if len(header) < 60:
                raise ValueError('truncated ar header')
            name = header[0:16].decode('ascii', 'replace').strip().rstrip('/')
            size = int(header[48:58].decode('ascii').strip() or '0')
            data = f.read(size)
            if len(data) != size:
                raise ValueError('truncated ar member %s' % name)
            yield name, data
            if size % 2:
                f.read(1)


def extract(deb, dest):
    os.makedirs(dest, exist_ok=True)
    for name, data in ar_members(deb):
        if name.startswith('data.tar'):
            tf = tarfile.open(fileobj=io.BytesIO(data), mode='r:*')
            for member in tf.getmembers():
                parts = member.name.lstrip('./').split('/')
                # strip data/data/com.termux/files/usr -> usr
                if parts[:5] == ['data', 'data', 'com.termux', 'files', 'usr']:
                    member.name = '/'.join(['usr'] + parts[5:])
                elif parts[:4] == ['data', 'data', 'com.termux', 'files']:
                    member.name = '/'.join(parts[4:])
                else:
                    member.name = '/'.join(parts)
                if not member.name or member.name in ('.', '..'):
                    continue
                target = os.path.join(dest, member.name)
                # never allow traversal
                if not os.path.abspath(target).startswith(os.path.abspath(dest) + os.sep):
                    continue
                if member.isdir():
                    os.makedirs(target, exist_ok=True)
                elif member.issym() or member.islnk():
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    link = member.linkname
                    if link.startswith('/data/data/com.termux/files/usr'):
                        link = '/data/data/fq.router2/python' + link[len('/data/data/com.termux/files/usr'):]
                    try:
                        os.symlink(link, target)
                    except FileExistsError:
                        os.unlink(target)
                        os.symlink(link, target)
                elif member.isfile():
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    src = tf.extractfile(member)
                    if src is None:
                        continue
                    with open(target, 'wb') as out:
                        out.write(src.read())
                    os.chmod(target, member.mode & 0o777 | 0o600)
            tf.close()
            return
    raise ValueError('no data.tar.* member in %s' % deb)


if __name__ == '__main__':
    extract(sys.argv[1], sys.argv[2])
    print('OK', sys.argv[1], '->', sys.argv[2])
