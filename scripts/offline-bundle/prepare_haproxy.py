"""Build the current HAProxy release with the target SDK's library ABI."""
import json
import re
import sys
from pathlib import Path

lock = json.loads(Path(__file__).with_name('lock.json').read_text())
path = Path(sys.argv[1])
source = path.read_text()
assert re.search(r'^PKG_VERSION:=2\.4\.26$', source, re.M)
version = lock['haproxy_version']
for name, value in {
    'PKG_VERSION': version,
    'PKG_RELEASE': '1',
    'PKG_SOURCE_URL': 'https://www.haproxy.org/download/' + '.'.join(version.split('.')[:2]) + '/src',
    'PKG_HASH': lock['haproxy_sha256'],
}.items():
    source, count = re.subn(r'^' + name + r':=.*$', name + ':=' + value, source, flags=re.M)
    assert count == 1, name
path.write_text(source)
print('HAProxy', version, 'uses the OpenWrt 22.03 SDK recipe and ABI')
