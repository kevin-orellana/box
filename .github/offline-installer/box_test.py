"""Exercise first-use Gatekeeper on the released Box runtime and Box CLI installer."""
import hashlib
import os
from pathlib import Path
import re
import runpy
import sys
import time
import uuid
from check import offline, package_bytes, run

TEAM = '94KV3E626L'
RUNTIME_HASH = '8e78fcdaa043167ad6e681e9fafdca910c3fa385780e648886cca1ccc8c261b7'
CLI_HASH = '7744ea80b5b996247a6b45242760ffc281cc1398d62a8095fb8baa9ba6a87183'
BUILDER_HASH = '26c46e77862efb776103d02098a2c3207030e76e6067cd18f6c8388d6b0e4d09'


def verify_digest(path, expected):
    if not re.fullmatch('[0-9a-f]{64}', expected) or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError(f'Unexpected digest for {path.name}')


def mark_download(path):
    run('/usr/bin/xattr', '-w', 'com.apple.quarantine',
        f'0083;{int(time.time()):x};OfflineTest;{uuid.uuid4()}', str(path))


def verify_code(path):
    run('/usr/bin/codesign', '--verify', '--strict', '--deep', str(path))
    detail = run('/usr/bin/codesign', '-dv', '--verbose=4', str(path)).stdout
    if f'TeamIdentifier={TEAM}' not in detail.splitlines():
        raise ValueError('Unexpected code signing team')
    print(f'{path.name}: code signature verified for {TEAM}', flush=True)


def assess(path, kind, expect_accept):
    mark_download(path)
    result = run('/usr/sbin/spctl', '--assess', '--type', kind, '--verbose=4', str(path), check=False, timeout=75)
    print(f'Offline {kind} assessment: {result.returncode} {result.stdout.strip()}', flush=True)
    if expect_accept is None:
        if result.returncode == 0 and 'accepted' in result.stdout.lower():
            return True
        if result.returncode and 'rejected' in result.stdout.lower():
            return False
        raise RuntimeError('No definite Gatekeeper decision')
    if expect_accept:
        if result.returncode != 0 or 'source=Notarized Developer ID' not in result.stdout:
            raise RuntimeError('Expected acceptance as notarized software')
    elif result.returncode == 0 or 'rejected' not in result.stdout.lower():
        raise RuntimeError('Expected an explicit Gatekeeper rejection')
    return result.returncode == 0


def launch(binary, version):
    observed = run(str(binary), '--version').stdout.strip()
    print('Offline first launch:', observed, flush=True)
    if not re.search(r'(?<![\w.])' + re.escape(version) + r'(?![\w.])', observed):
        raise RuntimeError(f'Expected Box version {version}')


def check_fixture(case, root):
    archive = root / 'staged-bytes'
    runtime = case.startswith('runtime-')
    verify_digest(archive, RUNTIME_HASH if runtime else CLI_HASH)
    extracted = root / 'box-payload'
    extracted.mkdir()
    run('/usr/bin/tar', '-xzf', str(archive), '-C', str(extracted))
    if runtime:
        app = extracted / 'Box.app'
        ticket = app / 'Contents' / 'CodeResources'
        if not ticket.is_file() or ticket.is_symlink():
            raise RuntimeError('The released app has no stapled ticket file')
        if case == 'runtime-absent':
            ticket.rename(root / 'withheld-ticket')
        verify_code(app)
        # The unstapled runtime is observational. Its policy can differ from Installer.
        expected = True if case == 'runtime-attached' else None
        if assess(app, 'execute', expected):
            launch(app / 'Contents/MacOS/box', '0.4.1')
    else:
        for binary in ('box', 'strands-box-contain-trampoline', 'strands-box-sock-alias'):
            verify_code(extracted / binary)
        tool = root / 'builder.py'
        verify_digest(tool, BUILDER_HASH)
        package = root / 'box-cli.pkg'
        runpy.run_path(str(tool))['build_installer'](extracted, '0.4.1', package)
        signature = run('/usr/sbin/pkgutil', '--check-signature', str(package), check=False).stdout
        print(signature.strip(), flush=True)
        if 'no signature' not in signature.lower() and 'unsigned' not in signature.lower():
            raise RuntimeError('Expected an unsigned outer installer')
        assess(package, 'install', False)


def check_signed_installer(case, root):
    variant = case.split('-')[1]
    package = root / 'box-cli.pkg'
    # Stage the exact installer as opaque bytes before cutting networking.
    data = (root / 'staged-bytes').read_bytes()
    package.write_bytes(package_bytes(data, variant, os.environ['BOX_INSTALLER_SHA256']))
    signature = run('/usr/sbin/pkgutil', '--check-signature', str(package)).stdout
    if not re.search(r'^\s*1\. Developer ID Installer: .+ \(' + TEAM + r'\)\s*$', signature, re.M):
        raise RuntimeError('Unexpected package signer')
    print(f'Installer signature verified for {TEAM}', flush=True)
    assess(package, 'install', variant == 'attached')
    if variant == 'attached':
        binary = Path('/Library/Strands/Box/cli/box')
        if binary.exists():
            raise RuntimeError('Runner already has Box installed')
        print(run('sudo', '-n', '/usr/sbin/installer', '-pkg', str(package), '-target', '/', timeout=120).stdout, flush=True)
        verify_code(binary)
        launch(binary, os.environ['BOX_INSTALLER_VERSION'])


if __name__ == '__main__':
    if os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted' or sys.platform != 'darwin':
        raise SystemExit('Requires a disposable GitHub-hosted Mac')
    mode = sys.argv[1]
    root = Path(os.environ['RUNNER_TEMP'])
    with offline():
        if mode in ('runtime-attached', 'runtime-absent', 'cli-unsigned'):
            check_fixture(mode, root)
        elif mode in ('installer-attached', 'installer-absent'):
            check_signed_installer(mode, root)
        else:
            raise ValueError('Unknown test mode')
