#!/usr/bin/env python3
"""Build the sia-s3 whole-VM app image: sia-s3 under stock wasmtime, behind the platform's front.

python3 -I sia-s3/vm/build_image.py SPEC.json

SPEC.json (every field required; unknown fields refuse):
  out         new directory for the app image
  enclave     a checkout of the platform repository (the whole-VM front is built from isolation/vmboot/front)
  wasm        {"path", "sha256"}: the released sia-s3 component (the bytes of its catalog CID)
  wasmtime    {"path", "sha256"}: the official wasmtime release binary (linux/host/image/prebuild.sh pins the same one)
  kernelRoot  {"image", "sha256"}: the platform kernel's root image (ext4), the one build_boot.py takes its modules
              from. The guest's userland comes out of it too: its static busybox, the C library wasmtime links
              against, and its CA bundle. Read with debugfs; nothing is mounted.
  mksquashfs  {"path", "sha256"}: the pinned packer

What comes out:
  root.img     squashfs: /vm (start, the front, the launcher, wasmtime, sia-s3.wasm, sia-s3.json), busybox, the C
               library, the CA bundle. No kernel, no module, nothing that names a platform.
  root.verity  its dm-verity tree
  APP.json     the root hash and geometry (enclave-vm-app/1), and the digests of every input

The app's config (sia-s3.json) is in the image, so a config change is a new image. It holds no secret: the
credentials and the app key are "$NAME" references, filled from the deployment's Secrets in the guest (launch/).
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
FIELDS = {'out', 'enclave', 'wasm', 'wasmtime', 'kernelRoot', 'mksquashfs'}
SALT_LABEL = b'enclave-sia-s3-vm-root/1\n'
EPOCH = '0'
# out of the kernel root: what wasmtime links against (ldd of the official release build), busybox, the CA bundle
LIBS = ['ld-linux-x86-64.so.2', 'libc.so.6', 'libm.so.6', 'libgcc_s.so.1', 'libdl.so.2', 'libpthread.so.0']
APPLETS = ['sh', 'ip', 'mount', 'mkdir', 'cat', 'echo', 'kill', 'sleep', 'wget']


def sha(path):
    with open(path, 'rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def run(argv, **kw):
    return subprocess.run([str(a) for a in argv], check=True, **kw)


def pinned(item, key='path'):
    p = Path(item[key]).resolve(strict=True)
    if not re.fullmatch('[0-9a-f]{64}', str(item.get('sha256'))) or sha(p) != item['sha256']:
        raise ValueError('pinned input differs: %s' % p)
    return p


def dump(image, src, dst):
    """One file out of an ext4 image, following one level of symlink (debugfs dumps a link as its target text)."""
    out = run(['debugfs', '-R', 'stat %s' % src, image], capture_output=True, text=True).stdout
    if 'Type: symlink' in out:
        m = re.search(r'Fast link dest: "([^"]+)"', out)
        if not m:
            raise ValueError('%s is a link debugfs does not resolve' % src)
        target = m.group(1)
        src = target if target.startswith('/') else os.path.join(os.path.dirname(src), target)
        return dump(image, src, dst)
    if 'Type: regular' not in out:
        raise ValueError('%s is not a regular file in the kernel root' % src)
    run(['debugfs', '-R', 'dump %s %s' % (src, dst), image], capture_output=True)
    if not Path(dst).is_file() or Path(dst).stat().st_size == 0:
        raise ValueError('%s did not come out of the kernel root' % src)


def main():
    spec = json.loads(Path(sys.argv[1]).read_text())
    if set(spec) != FIELDS:
        raise ValueError('spec fields must be exactly %s' % sorted(FIELDS))
    out, enclave = Path(spec['out']), Path(spec['enclave']).resolve(strict=True)
    wasm, wasmtime, tool = pinned(spec['wasm']), pinned(spec['wasmtime']), pinned(spec['mksquashfs'])
    kroot = pinned(spec['kernelRoot'], 'image')
    out.mkdir(mode=0o700)
    work = Path(tempfile.mkdtemp(prefix='sia-s3-vm-'))
    try:
        goenv = {**os.environ, 'CGO_ENABLED': '0', 'HOME': os.environ.get('HOME', '/tmp'), 'GOPROXY': 'off'}
        gobuild = ['go', 'build', '-trimpath', '-buildvcs=false', '-ldflags=-s -w -buildid=', '-o']
        run([*gobuild, work/'vmfront', './front'], cwd=enclave/'isolation/vmboot', env={**goenv, 'GOFLAGS': '-mod=mod'})
        run([*gobuild, work/'launch', '.'], cwd=HERE/'launch', env=goenv)

        r = work/'root'
        for d in ('bin', 'vm', 'etc/ssl/certs', 'lib/x86_64-linux-gnu', 'lib64', 'proc', 'sys', 'dev', 'tmp', 'run', 'models'):
            (r/d).mkdir(parents=True)
        dump(kroot, '/usr/bin/busybox', r/'bin/busybox')
        if b'statically linked' not in run(['file', '-b', r/'bin/busybox'], capture_output=True).stdout:
            raise ValueError("the kernel root's busybox is not static")
        for a in APPLETS:
            (r/'bin'/a).symlink_to('busybox')
        for lib in LIBS:
            dump(kroot, '/usr/lib/x86_64-linux-gnu/' + lib, r/'lib/x86_64-linux-gnu'/lib)
        (r/'lib64/ld-linux-x86-64.so.2').symlink_to('../lib/x86_64-linux-gnu/ld-linux-x86-64.so.2')
        dump(kroot, '/etc/ssl/certs/ca-certificates.crt', r/'etc/ssl/certs/ca-certificates.crt')
        os.chmod(r/'bin/busybox', 0o555)   # debugfs dumps without the mode
        for lib in LIBS:
            os.chmod(r/'lib/x86_64-linux-gnu'/lib, 0o555)
        (r/'etc/hosts').write_text('127.0.0.1 localhost\n')
        (r/'etc/nsswitch.conf').write_text('hosts: files dns\n')
        for src, dst, mode in ((HERE/'start', 'vm/start', 0o555), (work/'vmfront', 'vm/vmfront', 0o555),
                               (work/'launch', 'vm/launch', 0o555), (wasmtime, 'vm/wasmtime', 0o555),
                               (wasm, 'vm/sia-s3.wasm', 0o444), (HERE/'sia-s3.json', 'vm/sia-s3.json', 0o444)):
            shutil.copyfile(src, r/dst)
            os.chmod(r/dst, mode)
        json.loads((r/'vm/sia-s3.json').read_text())
        for p in r.rglob('*'):
            if not p.is_symlink():
                os.chmod(p, 0o755 if p.is_dir() else (p.stat().st_mode & 0o777) | 0o444)
        os.chmod(r/'tmp', 0o1777)
        run([tool, r, out/'root.img', '-noappend', '-comp', 'xz', '-b', '1M', '-processors', '4',
             '-mkfs-time', EPOCH, '-all-time', EPOCH, '-all-root', '-no-xattrs', '-no-progress'], stdout=subprocess.DEVNULL)
        size = (out/'root.img').stat().st_size
        if size % 4096:
            raise RuntimeError('the root image is not a whole number of blocks')
        blocks, salt = size // 4096, hashlib.sha256(SALT_LABEL).hexdigest()
        options = ['--no-superblock', '--format=1', '--hash=sha256', '--hash-offset=0', '--data-block-size=4096',
                   '--hash-block-size=4096', '--data-blocks=%d' % blocks, '--salt='+salt]
        fmt = run(['veritysetup', 'format', *options, out/'root.img', out/'root.verity'], capture_output=True, text=True).stdout
        root_hash = re.search(r'^Root hash:\s*([0-9a-f]{64})$', fmt, re.M).group(1)
        run(['veritysetup', 'verify', *options, out/'root.img', out/'root.verity', root_hash], capture_output=True)
        os.chmod(out/'root.verity', 0o644)
        app = {'schema': 'enclave-vm-app/1', 'rootHash': root_hash, 'rootBlocks': blocks, 'rootSalt': salt,
               'artifacts': {n: {'bytes': (out/n).stat().st_size, 'sha256': sha(out/n)} for n in ('root.img', 'root.verity')},
               'kernelModules': [],
               'inputs': {'wasmSha256': spec['wasm']['sha256'], 'wasmtimeSha256': spec['wasmtime']['sha256'],
                          'kernelRootSha256': spec['kernelRoot']['sha256'], 'mksquashfsSha256': spec['mksquashfs']['sha256'],
                          'vmfrontSha256': sha(work/'vmfront'), 'launchSha256': sha(work/'launch'),
                          'sources': {n: sha(HERE/n) for n in ('start', 'sia-s3.json', 'build_image.py', 'launch/main.go')}}}
        (out/'APP.json').write_text(json.dumps(app, indent=1)+'\n')
        print(json.dumps({'rootHash': root_hash, 'rootBytes': size}))
    finally:
        shutil.rmtree(work)


if __name__ == '__main__':
    main()
