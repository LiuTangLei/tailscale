#!/usr/bin/env python3
"""Build release assets using only the published dependency graph.

No local replace, source overlay, credentials, production state or server
access. Outputs must be outside this checkout. GitHub publication is separate.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import time

WG = 'github.com/LiuTangLei/wireguard-go'
WG_VERSION = 'v0.0.40'
QUIC = 'github.com/quic-go/quic-go'
QUIC_FORK = 'github.com/LiuTangLei/quic-go'
QUIC_VERSION = 'v0.66.0-quic.3'
UTLS = 'github.com/refraction-networking/utls'
UTLS_FORK = 'github.com/LiuTangLei/utls'
UTLS_VERSION = 'v1.8.3-quic.2'
PLATFORMS = ('linux/amd64', 'linux/arm64', 'linux/arm', 'darwin/amd64', 'darwin/arm64', 'windows/amd64', 'windows/arm64')


def command(argv: list[str], env: dict[str, str], timeout: int = 240) -> str:
    p = subprocess.run(argv, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    if p.returncode:
        raise RuntimeError(f'{argv[0]} failed ({p.returncode}): {p.stderr[-4000:]}')
    return p.stdout


def decode_many(text: str) -> list[dict]:
    result, decoder = [], json.JSONDecoder()
    while text.strip():
        obj, end = decoder.raw_decode(text.lstrip())
        result.append(obj)
        text = text.lstrip()[end:]
    return result


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', required=True, type=Path)
    p.add_argument('--tag', default='v1.106.4-r4')
    p.add_argument('--source-ref', help='local ref when the upstream version tag is already present')
    p.add_argument('--jobs', type=int, default=2)
    a = p.parse_args()
    if not 1 <= a.jobs <= 4:
        p.error('jobs must be 1..4')
    root = Path.cwd().resolve()
    out = a.output.resolve()
    if out == root or root in out.parents:
        p.error('output must be outside the checkout')
    env = os.environ.copy()
    env.update(GOWORK='off', GOFLAGS='', GOPROXY='https://proxy.golang.org', GOSUMDB='sum.golang.org', GONOPROXY='', GONOSUMDB='', GOPRIVATE='', CGO_ENABLED='0', GOMAXPROCS='2')
    for k in ('GOOS', 'GOARCH', 'GOARM', 'GO386', 'GOAMD64', 'GOMIPS', 'GOMIPS64', 'TAGS', 'TS_USE_TOOLCHAIN'):
        env.pop(k, None)
    if command(['git', 'status', '--porcelain'], env).strip():
        raise RuntimeError('release source must have a clean working tree')
    commit = command(['git', 'rev-parse', 'HEAD'], env).strip()
    if command(['git', 'rev-parse', (a.source_ref or a.tag) + '^{commit}'], env).strip() != commit:
        raise RuntimeError('release tag does not identify the current commit')
    version_vars = {}
    for line in command(['sh', './build_dist.sh', 'shellvars'], env).splitlines():
        if '=' in line:
            k, value = line.split('=', 1)
            parts = shlex.split(value)
            version_vars[k] = parts[0] if parts else ''
    long_version = version_vars.get('VERSION_LONG', '')
    if commit[:9] not in long_version or 'dirty' in long_version:
        raise RuntimeError('Tailscale linker version does not identify the clean source commit')
    # The upstream version omits this fork's maintenance revision.
    short_version = a.tag.removeprefix('v')
    if short_version.split('-')[0] != (root / 'VERSION.txt').read_text().strip():
        raise RuntimeError('release tag does not match VERSION.txt')
    long_version = f'{short_version}-t{commit[:9]}'
    stamps = (f'-X tailscale.com/version.longStamp={long_version} '
              f'-X tailscale.com/version.shortStamp={short_version} '
              f'-X tailscale.com/version.gitCommitStamp={commit}')
    modules = decode_many(command(['go', 'list', '-mod=readonly', '-m', '-json', WG, QUIC, UTLS], env))
    selected = {m['Path']: m for m in modules}
    if selected.get(WG, {}).get('Version') != WG_VERSION or selected[WG].get('Replace'):
        raise RuntimeError('WG version is not the published release')
    replacement = selected.get(QUIC, {}).get('Replace') or {}
    if replacement.get('Path') != QUIC_FORK or replacement.get('Version') != QUIC_VERSION or not replacement.get('Sum'):
        raise RuntimeError('QUIC is not the checksum-verified published fork')
    utls = selected.get(UTLS, {}).get('Replace') or {}
    if utls.get('Path') != UTLS_FORK or utls.get('Version') != UTLS_VERSION or not utls.get('Sum'):
        raise RuntimeError('uTLS is not the checksum-verified published fork')
    command(['go', 'mod', 'verify'], env)
    out.mkdir(parents=True, exist_ok=True)
    manifest = {
        'release_tag': a.tag, 'source_commit': commit, 'source_dirty': False, 'long_version': long_version,
        'go_version': command(['go', 'version'], env).strip(),
        'dependency_mode': 'published Go modules; no local paths or overlays',
        'dependencies': {
            WG: {'version': WG_VERSION, 'sum': selected[WG].get('Sum'), 'commit': 'f2495aa20a718a7c534cbca7bf2f13f2ae5b920c'},
            QUIC_FORK: {'version': QUIC_VERSION, 'sum': replacement['Sum'], 'commit': '7f7a8af480823b3c17efb214dcbfb05c1b31c53c'},
            UTLS_FORK: {'version': UTLS_VERSION, 'sum': utls['Sum'], 'commit': '48ed6d4495e0c53525c0608fd0a5806352f4050c'},
        },
        'assets': [],
        'runtime_scope': 'standalone CLI/daemon binaries; not signed application installers, APKs or IPAs',
    }

    def build(platform: str, name: str) -> dict:
        goos, arch = platform.split('/')
        artifact_arch = 'armv7' if arch == 'arm' else arch
        filename = f'{name}-{goos}-{artifact_arch}' + ('.exe' if goos == 'windows' else '')
        path = out / filename
        started = time.monotonic()
        build_env = {**env, 'GOOS': goos, 'GOARCH': arch,
                     'CGO_ENABLED': '1' if goos == 'darwin' else '0',
                     'TAGS': 'ts_apple_no_network_extension' if goos == 'darwin' else ''}
        if arch == 'arm':
            build_env['GOARM'] = '7'
        command(['sh', './build_dist.sh', '-p=1', '-buildvcs=true', '-ldflags', stamps, '-o', str(path), './cmd/' + name], build_env, timeout=900)
        info = '\n'.join(command(['go', 'version', '-m', str(path)], env).splitlines()[1:])
        # The CLI is an API client and need not link either crypto engine.
        # Every daemon must link both exact published modules.
        if name == 'tailscaled':
            for line in (f'\tdep\t{WG}\t{WG_VERSION}\t', f'\t=>\t{QUIC_FORK}\t{QUIC_VERSION}\t', f'\t=>\t{UTLS_FORK}\t{UTLS_VERSION}\t'):
                if line not in info:
                    raise RuntimeError(f'{filename}: missing expected build metadata {line!r}')
        # Tailscale uses explicit linker stamps; generic Go VCS fields are not
        # emitted by every toolchain/worktree combination. Validate them when
        # present, and always check the actual linked Tailscale version bytes.
        if f'vcs.revision={commit}' not in info or 'vcs.modified=true' in info:
            raise RuntimeError(f'{filename}: incorrect VCS build metadata')
        if long_version.encode() not in path.read_bytes():
            raise RuntimeError(f'{filename}: missing linked Tailscale source version')
        if 'ts_dev_wg_over_quic' in info or 'tailcat_perf' in info or '/Users/lei/' in info:
            raise RuntimeError('development-only code or local dependency leaked into release')
        if goos == 'darwin':
            # Standalone test binaries use an ad-hoc signature, not a Developer
            # ID / notarized application signature. Intel cross-builds may not
            # get an automatic linker signature, so sign both architectures.
            command(['/usr/bin/codesign', '--force', '--sign', '-', str(path)], env)
            command(['/usr/bin/codesign', '--verify', '--strict', str(path)], env)
        result = {'name': filename, 'bytes': path.stat().st_size, 'sha256': digest(path), 'platform': platform + ('/v7' if arch == 'arm' else ''), 'links_packet_engines': name == 'tailscaled', 'linked_long_version': long_version, 'seconds': round(time.monotonic() - started, 2)}
        print('BUILT', filename, result['sha256'], flush=True)
        return result

    with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as ex:
        futures = [ex.submit(build, platform, name) for platform in PLATFORMS for name in ('tailscale', 'tailscaled')]
        try:
            for f in concurrent.futures.as_completed(futures):
                manifest['assets'].append(f.result())
        except BaseException:
            for pending in futures:
                pending.cancel()
            raise
    manifest['assets'].sort(key=lambda x: x['name'])
    if command(['git', 'rev-parse', 'HEAD'], env).strip() != commit or command(['git', 'status', '--porcelain'], env).strip():
        raise RuntimeError('source changed during build; do not publish')
    (out / 'BUILD-MANIFEST.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n')
    checksums = [f"{x['sha256']}  {x['name']}" for x in manifest['assets']]
    checksums.append(f"{digest(out / 'BUILD-MANIFEST.json')}  BUILD-MANIFEST.json")
    (out / 'SHA256SUMS').write_text('\n'.join(checksums) + '\n')
    print(f'ALL {len(manifest["assets"])} RELEASE BINARIES VERIFIED', commit, flush=True)


if __name__ == '__main__':
    main()
