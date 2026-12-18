"""Assemble an offline IPK set; never connect to or install on a router."""
import argparse
import gzip
import hashlib
import io
import json
import re
import shutil
import subprocess
import tarfile
import time
import urllib.request
import zipfile
from collections import deque
from pathlib import Path

HERE = Path(__file__).resolve().parent
LOCK = json.loads(HERE.joinpath('lock.json').read_text())


def download(url, digest=None):
    for attempt in range(3):
        try:
            with urllib.request.urlopen(url, timeout=60) as response:
                data = response.read()
            if digest:
                assert hashlib.sha256(data).hexdigest() == digest, 'Checksum mismatch: ' + url
            return data
        except (OSError, TimeoutError):
            if attempt == 2:
                raise
            time.sleep(attempt + 1)


def fields(text):
    return dict(line.split(': ', 1) for line in text.splitlines()
                if ': ' in line and not line.startswith((' ', '\t')))


def member(blob, prefix):
    with tarfile.open(fileobj=io.BytesIO(blob)) as archive:
        return archive.extractfile(next(m for m in archive if m.name.lstrip('./').startswith(prefix))).read()


def package(blob, source):
    control = member(blob, 'control.tar')
    info = fields(member(control, 'control').decode())
    assert info['Architecture'] in ('all', 'x86_64'), info['Package']
    info.update(blob=blob, source=source, SHA256sum=hashlib.sha256(blob).hexdigest())
    return info


def provides(info, name):
    return info['Package'] == name or name in re.split(r'[,\s]+', info.get('Provides', ''))


def satisfies(info, requirement):
    match = re.fullmatch(r'([^\s(]+)(?:\s*\(([<>=]+)\s*([^\s)]+)\))?', requirement.strip())
    assert match, requirement
    name, operator, version = match.groups()
    if not provides(info, name):
        return False
    if operator:
        operator = {'>=': 'ge', '<=': 'le', '>>': 'gt', '<<': 'lt', '>': 'gt', '<': 'lt', '=': 'eq'}[operator]
        return subprocess.run(['dpkg', '--compare-versions', info['Version'], operator, version],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sdk', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--source-commit', required=True)
    args = parser.parse_args()
    pool = {}
    for path in args.sdk.joinpath('bin/packages').rglob('*.ipk'):
        info = package(path.read_bytes(), 'built with OpenWrt 22.03.7 SDK: ' + path.name)
        pool[info['Package']] = info

    core_zip = download(LOCK['core_url'], LOCK['core_sha256'])
    with zipfile.ZipFile(io.BytesIO(core_zip)) as archive:
        for name in archive.namelist():
            if name.endswith('.ipk'):
                info = package(archive.read(name), LOCK['core_url'] + '#' + name)
                if info['Package'] in LOCK['core_packages']:
                    pool[info['Package']] = info

    indexes = []
    for feed in ['base', 'luci', 'packages', 'routing']:
        url = 'https://downloads.openwrt.org/releases/22.03.7/packages/x86_64/' + feed + '/'
        text = gzip.decompress(download(url + 'Packages.gz')).decode()
        for paragraph in text.split('\n\n'):
            info = fields(paragraph)
            if 'Package' in info:
                info['url'] = url + info['Filename']
                indexes.append(info)

    roots = ['luci-app-passwall2', 'luci-i18n-passwall2-zh-cn', 'haproxy'] + LOCK['core_packages']
    assert pool['luci-app-passwall2']['Version'] == LOCK['release'], 'Wrong application revision'
    assert pool['luci-i18n-passwall2-zh-cn']['Version'] == LOCK['release'], 'Wrong language revision'
    assert pool['haproxy']['Version'].startswith(LOCK['haproxy_version'] + '-'), 'Wrong HAProxy release'
    queue = deque(roots)
    selected, prerequisites = {}, set()
    while queue:
        requirement = queue.popleft()
        alternatives = [item.strip() for item in requirement.split('|')]
        names = [re.split(r'[\s(]', item)[0] for item in alternatives]
        if any(name in LOCK['firmware_prerequisites'] for name in names):
            prerequisites.add(requirement)
            continue
        if any(satisfies(info, option) for info in selected.values() for option in alternatives):
            continue
        info = next((p for p in pool.values() if any(satisfies(p, option) for option in alternatives)), None)
        if info is None:
            candidate = next((p for p in indexes if any(satisfies(p, option) for option in alternatives)), None)
            assert candidate, 'Unresolved dependency: ' + requirement
            info = package(download(candidate['url'], candidate['SHA256sum']), candidate['url'])
            assert info['Package'] == candidate['Package'] and info['Version'] == candidate['Version']
        assert info['Package'] not in selected, 'Conflicting versions: ' + info['Package']
        selected[info['Package']] = info
        queue.extend(item.strip() for item in info.get('Depends', '').split(',') if item.strip())

    args.output.mkdir(parents=True, exist_ok=True)
    root = args.output / (f"passwall2-{LOCK['release']}-{LOCK['target']}-{args.source_commit[:8]}")
    packages = root / 'packages'
    packages.mkdir(parents=True)
    records = []
    for info in sorted(selected.values(), key=lambda item: item['Package']):
        filename = '{Package}_{Version}_{Architecture}.ipk'.format(**info)
        packages.joinpath(filename).write_bytes(info['blob'])
        records.append({key: info.get(key, '') for key in ['Package', 'Version', 'Architecture', 'Depends', 'SHA256sum', 'source']}
                       | {'file': 'packages/' + filename})

    # Check actual ELF loading and the supported HAProxy directive using the
    # target SDK's musl and libraries, without installing any of these packages.
    staging = args.sdk / 'staging_dir'
    targets = list(staging.glob('target-*')) + list(staging.glob('toolchain-*'))
    loaders = [path for target in targets for path in target.rglob('libc.so') if path.is_file()]
    assert loaders, 'Target musl loader missing'
    loader = loaders[0]
    library_dirs = [str(path) for target in targets for path in [target/'lib', target/'usr/lib'] if path.is_dir()]
    checks = root / 'checks'
    checks.mkdir()
    for name, executable, arguments in [
        ('xray-core', 'usr/bin/xray', ['version']),
        ('sing-box', 'usr/bin/sing-box', ['version']),
        ('shadowsocks-rust-sslocal', 'usr/bin/sslocal', ['--version']),
        ('haproxy', 'usr/sbin/haproxy', ['-vv']),
    ]:
        binary = member(member(selected[name]['blob'], 'data.tar'), executable)
        path = checks / executable.rsplit('/', 1)[-1]
        path.write_bytes(binary)
        path.chmod(0o755)
        command = [str(loader), '--library-path', ':'.join(library_dirs), str(path)]
        result = subprocess.run(command + arguments, capture_output=True, text=True, timeout=15)
        assert result.returncode == 0, name + ': ' + result.stderr[:500]
        checks.joinpath(name + '.txt').write_text(result.stdout + result.stderr)
        if name == 'haproxy':
            config = checks / 'haproxy.cfg'
            config.write_text('global\n  tune.max-checks-per-thread 5\ndefaults\n  mode tcp\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\nlisten test\n  bind 127.0.0.1:18080\n')
            subprocess.run(command + ['-c', '-f', str(config)], check=True, timeout=15)
        path.unlink()

    manifest = dict(target=LOCK['target'], source_commit=args.source_commit, upstream=LOCK,
                    firmware_prerequisites=sorted(prerequisites), packages=records)
    root.joinpath('manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    shutil.copyfile(HERE/'README.md', root/'README.md')
    sums = [hashlib.sha256(path.read_bytes()).hexdigest() + '  ' + str(path.relative_to(root))
            for path in sorted(root.rglob('*')) if path.is_file()]
    root.joinpath('SHA256SUMS').write_text('\n'.join(sums) + '\n')
    with tarfile.open(str(root) + '.tar.gz', 'w:gz') as archive:
        archive.add(root, arcname=root.name)
    print('Offline bundle:', root.name + '.tar.gz', 'packages:', len(records))


if __name__ == '__main__':
    main()
