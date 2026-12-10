"""Compare a notarized installer with and without its attached ticket on separate hosted Macs."""
import concurrent.futures
import contextlib
import gzip
import hashlib
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import time
import uuid

EXPECTED = '0bc096a279cd7cbc57bf3a6c6570f3ca03b3ab684d1878a1425919e9b6b76317'
TRAILER = struct.Struct('<4sHHII')


def package_bytes(data, ticket, expected=EXPECTED):
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError('The fixture differs from the published SHA-256.')
    magic, version, kind, size, reserved = TRAILER.unpack_from(data, len(data) - TRAILER.size)
    start = len(data) - size - 2 * TRAILER.size
    if (magic, version, kind, reserved) != (b't8lr', 1, 2, 0) or size < 1 or start < 0:
        raise ValueError('Missing ticket trailer')
    if TRAILER.unpack_from(data, start) != (b't8lr', 1, 1, 0, 0):
        raise ValueError('Missing ticket boundary')
    if ticket not in ('absent', 'attached'):
        raise ValueError('Unknown ticket condition')
    print('Signed package prefix SHA-256:', hashlib.sha256(data[:start]).hexdigest(), flush=True)
    return data[:start] if ticket == 'absent' else data


def run(*args, check=True, timeout=30):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, timeout=timeout, check=False)
    if check and result.returncode:
        raise RuntimeError(f'{args[0]} failed ({result.returncode}): {result.stdout}')
    return result


def reachable(endpoint):
    family, address = endpoint
    try:
        with socket.socket(family, socket.SOCK_STREAM) as connection:
            connection.settimeout(2)
            connection.connect(address)
        return True
    except OSError:
        return False


def routes_work(endpoints):
    with concurrent.futures.ThreadPoolExecutor() as pool:
        return any(list(pool.map(reachable, endpoints)))


@contextlib.contextmanager
def offline():
    status = run('/usr/sbin/spctl', '--status').stdout.strip()
    print('Gatekeeper:', status, flush=True)
    if status != 'assessments enabled':
        raise RuntimeError('This image does not enforce Gatekeeper.')
    endpoints = {(fam, addr) for host in ('developer.apple.com', 'github.com')
                 for fam, _, _, _, addr in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
    if not routes_work(endpoints):
        raise RuntimeError('Online network control failed before isolation')
    interfaces = re.findall(r'^(en\d+): flags=\d+<[^>]*\bUP\b',
                            run('/sbin/ifconfig', '-a').stdout, re.M)
    if not interfaces:
        raise RuntimeError('No active Ethernet interface found')
    print('Disconnecting disposable VM interfaces:', interfaces, flush=True)
    disconnected = []
    try:
        for interface in interfaces:
            run('sudo', '-n', '/sbin/ifconfig', interface, 'down')
            disconnected.append(interface)
        if routes_work(endpoints):
            raise RuntimeError('The VM still has network access')
        yield
        if routes_work(endpoints):
            raise RuntimeError('External connectivity returned during the test')
    finally:
        for interface in disconnected:
            run('sudo', '-n', '/sbin/ifconfig', interface, 'up')
        for attempt in range(20):
            if routes_work(endpoints):
                break
            time.sleep(1)
        else:
            raise RuntimeError('VM did not reconnect')


def assess(ticket, package):
    with offline():
        path = Path(os.environ['RUNNER_TEMP']) / 'candidate.pkg'
        path.write_bytes(package)
        run('/usr/bin/xattr', '-w', 'com.apple.quarantine',
            f'0083;{int(time.time()):x};OfflineTest;{uuid.uuid4()}', str(path))
        signature = run('/usr/sbin/pkgutil', '--check-signature', str(path)).stdout
        print(signature, flush=True)
        if 'Developer ID Installer:' not in signature:
            raise RuntimeError('Missing Developer ID Installer signature')
        result = run('/usr/sbin/spctl', '--assess', '--type', 'install', '--verbose=4',
                     str(path), check=False, timeout=75)
        print('Offline Gatekeeper result:', result.returncode, result.stdout, flush=True)
        if result.returncode == 0:
            print(run('sudo', '-n', '/usr/sbin/installer', '-pkg', str(path), '-target', '/', timeout=90).stdout, flush=True)
            version = run('/usr/local/bin/node', '--version').stdout.strip()
            if version != 'v22.15.0':
                raise RuntimeError('The installed version does not match the fixture')
            print('Offline installed binary:', version, flush=True)
        elif ticket == 'attached' or 'rejected' not in result.stdout.lower():
            raise RuntimeError('Unexpected Gatekeeper assessment')


if __name__ == '__main__':
    if os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted' or sys.platform != 'darwin':
        raise SystemExit('Requires a disposable GitHub-hosted Mac')
    condition = sys.argv[1]
    with gzip.open(Path(os.environ['RUNNER_TEMP']) / 'fixture.gz', 'rb') as source:
        assess(condition, package_bytes(source.read(), condition))
