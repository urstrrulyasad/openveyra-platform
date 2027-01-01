"""Unprivileged integration tests; never install packages or trust a host key."""
import gzip
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BUILDER = ROOT / 'packaging/linux/build-apt-preview.sh'


def run(*args, env=None, ok=True):
    result = subprocess.run(args, capture_output=True, text=True, env=env)
    if (result.returncode == 0) != ok:
        raise AssertionError(f'{args}: {result.returncode} {result.stdout} {result.stderr}')
    return result.stdout


@unittest.skipUnless(all(shutil.which(t) for t in ('dpkg-deb', 'dpkg-scanpackages', 'gpg', 'apt-get')),
                     'requires Debian tools and GnuPG')
class OfflineRepoTest(unittest.TestCase):
    def test_local_apt_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            home = base / 'gnupg'
            home.mkdir(mode=0o700)
            env = dict(os.environ, GNUPGHOME=str(home))
            run('gpg', '--batch', '--passphrase', '', '--quick-generate-key',
                'Local packaging test <fixture@example.invalid>', 'rsa2048', 'sign', '1d', env=env)
            keys = run('gpg', '--batch', '--with-colons', '--list-secret-keys', env=env)
            key = next(line.split(':')[9] for line in keys.splitlines() if line.startswith('fpr:'))
            ring = base / 'test.gpg'
            run('gpg', '--output', ring, '--export', key, env=env)
            packages = []
            for name in ('openveyra-8', 'openveyra-21', 'other'):
                src = base / name
                (src / 'DEBIAN').mkdir(parents=True)
                (src / 'DEBIAN/control').write_text(
                    f'Package: {name}\nVersion: 0.1.0\nArchitecture: amd64\n'
                    'Maintainer: Fixture <fixture@example.invalid>\nDescription: Test only\n')
                deb = base / (name + '.deb')
                run('dpkg-deb', '--root-owner-group', '--build', src, deb)
                packages.append(deb)
            out = base / 'repo'
            for signer, files in [(key, packages), (key, packages[:1] * 2), ('0' * 40, packages[:1])]:
                run('bash', BUILDER, out, signer, *files, env=env, ok=False)
                self.assertFalse(out.exists())
                self.assertFalse(list(base.glob('repo.tmp.*')))
            run('bash', BUILDER, out, key, *packages[:2], env=env)
            run('bash', BUILDER, out, key, packages[0], env=env, ok=False)
            index = (out / 'Packages').read_bytes()
            self.assertEqual(gzip.decompress((out / 'Packages.gz').read_bytes()), index)
            for package in packages[:2]:
                self.assertIn(hashlib.sha256(package.read_bytes()).hexdigest().encode(), index)
            # No host sources, caches, post-invoke scripts or trust-store edits.
            (base / 'lists/partial').mkdir(parents=True)
            (base / 'empty').mkdir()
            (base / 'sources.list').write_text(f'deb [signed-by={ring}] file:{out} ./\n')
            (base / 'apt.conf').write_text(
                f'Dir::Etc::parts "{base}/empty";\nDir::Etc::main "/dev/null";\n'
                f'Dir::Etc::sourcelist "{base}/sources.list";\nDir::Etc::sourceparts "{base}/empty";\n'
                f'Dir::State::lists "{base}/lists";\nDir::Cache "{base}";\n'
                'Dir::Cache::pkgcache "";\nDir::Cache::srcpkgcache "";\n'
                'APT::Update::Error-Mode "any";\n')
            env['APT_CONFIG'] = str(base / 'apt.conf')
            run('apt-get', 'update', env=env)
            self.assertIn('Version: 0.1.0', run('apt-cache', 'show', 'openveyra-21', env=env))
            signed = out / 'InRelease'
            signed.write_bytes(signed.read_bytes().replace(b'Origin: OpenVeyra', b'Origin: Modified'))
            run('apt-get', 'update', env=env, ok=False)


if __name__ == '__main__':
    unittest.main()
