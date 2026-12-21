#!/usr/bin/env python3
"""Build, verify, and package one native Canter CLI release archive.

Invoked on a native GitHub-hosted runner as
``python scripts/package_release.py <os> <arch>`` from the checkout root.
The requested GOOS/GOARCH must equal the Go host: each archive is compiled,
provenance-checked, packed, and unpacked for the smoke test on the same kind
of machine that ships it. Python standard library only.

Outputs land under ``$RUNNER_TEMP``: ``canter-assets`` holds the final
archive, ``canter-smoke`` the unpacked installation the CI smoke test runs
from ``CANTER_SMOKE_BIN_DIR``. Everything fails closed: any provenance,
content, or mode mismatch stops the job before an artifact is uploaded.
"""

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

SDK_MODULE = 'github.com/canter0/canter-sdk-go'
SDK_PIN = 'v0.2.1-0.20261221201709-0a459b8f4056'
OPERATING_SYSTEMS = ('darwin', 'linux', 'windows')
ARCHITECTURES = ('amd64', 'arm64')
SEMVER = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+')
TAG = re.compile(r'v[0-9]+\.[0-9]+\.[0-9]+')
EXECUTABLE = stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH


def output(env, cwd, *args):
    return subprocess.check_output(args, env=env, cwd=cwd, text=True).strip()


def first_existing(*paths):
    for path in paths:
        if path.is_file():
            return path
    return None


def verify_build(env, root, target, os_name, arch):
    """Check go version -m metadata: target, CGO, revision, SDK pin."""
    info = json.loads(output(env, root, 'go', 'version', '-m', '-json', str(target)))
    settings = {entry['Key']: entry['Value'] for entry in info.get('Settings', [])}
    sdk = [dep for dep in info.get('Deps', []) if dep['Path'] == SDK_MODULE]
    if len(sdk) != 1 or sdk[0].get('Version') != SDK_PIN or sdk[0].get('Replace') is not None:
        raise SystemExit(f'binary must use {SDK_MODULE} {SDK_PIN} without replacement')
    expected = {'GOOS': os_name, 'GOARCH': arch, 'CGO_ENABLED': '0', 'vcs.modified': 'false'}
    for key, want in expected.items():
        got = settings.get(key)
        if got != want:
            raise SystemExit(f'build setting {key} is {got!r}, expected {want!r}')
    revision = output(env, root, 'git', 'rev-parse', 'HEAD')
    if settings.get('vcs.revision') != revision:
        raise SystemExit(f'vcs.revision {settings.get("vcs.revision")!r} != HEAD {revision}')


def stage_notices(env, root, stage):
    """Copy the CLI license plus Go and pinned-SDK notices into stage."""
    notices = [(root / 'LICENSE', 'LICENSE')]
    goroot = Path(output(env, root, 'go', 'env', 'GOROOT'))
    go_license = first_existing(goroot / 'LICENSE', goroot.parent / 'LICENSE')
    if go_license is None:
        raise SystemExit(f'cannot locate the Go toolchain LICENSE under {goroot}')
    notices.append((go_license, 'GO-LICENSE'))
    # Homebrew and toolchains keep PATENTS beside LICENSE; it is optional.
    go_patents = first_existing(goroot / 'PATENTS', goroot.parent / 'PATENTS')
    if go_patents is not None:
        notices.append((go_patents, 'GO-PATENTS'))
    sdk_dir = Path(output(env, root, 'go', 'list', '-m', '-f', '{{.Dir}}', SDK_MODULE))
    sdk_license = first_existing(*(sdk_dir / name for name in ('LICENSE', 'LICENSE.md', 'LICENSE.txt')))
    if sdk_license is None:
        raise SystemExit(f'cannot locate a LICENSE for {SDK_MODULE} {SDK_PIN} in {sdk_dir}')
    notices.append((sdk_license, 'SDK-LICENSE'))
    for source, name in notices:
        shutil.copyfile(source, stage / name)


def stage_members(stage):
    members = []
    for entry in stage.iterdir():
        if entry.is_symlink() or not entry.is_file():
            raise SystemExit(f'unexpected non-file staged entry {entry.name}')
        members.append(entry.name)
    return sorted(members)


def pack(archive, stage, members, os_name):
    if os_name == 'windows':
        with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED) as bundle:
            for name in members:
                bundle.write(stage / name, name)
    else:
        with tarfile.open(archive, 'w:gz') as bundle:
            for name in members:
                bundle.add(stage / name, arcname=name, recursive=False)


def verify_archive(archive, members, binary, os_name):
    """Reopen the archive: member names must equal the staged allowlist."""
    if os_name == 'windows':
        with zipfile.ZipFile(archive) as bundle:
            infos = bundle.infolist()
            if sorted(info.filename for info in infos) != members:
                raise SystemExit(f'{archive.name} members do not match the staged allowlist')
            for info in infos:
                kind = (info.external_attr >> 16) & 0o170000
                if info.is_dir() or kind not in (0, 0o100000):
                    raise SystemExit(f'{archive.name} entry {info.filename} is not a regular file')
        return
    with tarfile.open(archive) as bundle:
        entries = bundle.getmembers()
        if sorted(member.name for member in entries) != members:
            raise SystemExit(f'{archive.name} members do not match the staged allowlist')
        for member in entries:
            if not member.isreg():
                raise SystemExit(f'{archive.name} entry {member.name} is not a regular file')
            if member.name == binary and not member.mode & EXECUTABLE:
                raise SystemExit(f'{archive.name} lost the {binary} executable bit')


def extract(archive, members, smoke, os_name):
    """Install only the verified regular members into the smoke directory."""
    if os_name == 'windows':
        with zipfile.ZipFile(archive) as bundle:
            for info in bundle.infolist():
                if info.filename not in members:
                    raise SystemExit(f'archive member {info.filename} failed verification')
                (smoke / info.filename).write_bytes(bundle.read(info))
        return
    with tarfile.open(archive) as bundle:
        for member in bundle.getmembers():
            if member.name not in members or not member.isreg():
                raise SystemExit(f'archive member {member.name} failed verification')
            destination = smoke / member.name
            destination.write_bytes(bundle.extractfile(member).read())
            os.chmod(destination, member.mode & 0o777)


def main():
    os_name, arch = sys.argv[1:]
    if os_name not in OPERATING_SYSTEMS or arch not in ARCHITECTURES:
        raise SystemExit(f'unsupported release target {os_name} {arch}')

    root = Path.cwd().resolve()
    temp = Path(os.environ['RUNNER_TEMP']).resolve()
    assets, stage, smoke = (temp / name for name in ('canter-assets', 'canter-stage', 'canter-smoke'))

    env = {**os.environ,
           'GOFLAGS': '', 'GOWORK': 'off', 'GOTOOLCHAIN': 'local',
           'CGO_ENABLED': '0', 'GOOS': os_name, 'GOARCH': arch}
    if output(env, root, 'go', 'env', 'GOHOSTOS', 'GOHOSTARCH').splitlines() != [os_name, arch]:
        raise SystemExit('release target must match native Go host')

    for directory in (assets, stage, smoke):
        directory.mkdir()
    binary = 'canter.exe' if os_name == 'windows' else 'canter'
    target = stage / binary
    subprocess.run(['go', 'build', '-trimpath', '-buildvcs=true', '-ldflags=-s -w',
                    '-o', str(target), './cmd/canter'], env=env, cwd=root, check=True)

    verify_build(env, root, target, os_name, arch)
    if output(env, root, 'git', 'status', '--porcelain'):
        raise SystemExit('release build must leave the checkout clean')

    version = output(env, root, str(target), 'version')
    if not SEMVER.fullmatch(version):
        raise SystemExit(f'binary reported unexpected version {version!r}')
    if os.environ.get('GITHUB_REF_TYPE') == 'tag':
        tag = os.environ.get('GITHUB_REF_NAME', '')
        if not TAG.fullmatch(tag) or tag != 'v' + version:
            raise SystemExit(f'tag {tag!r} does not match binary version {version}')

    stage_notices(env, root, stage)
    members = stage_members(stage)
    if binary not in members:
        raise SystemExit(f'staged files do not include {binary}')
    extension = 'zip' if os_name == 'windows' else 'tar.gz'
    archive = assets / f'canter_{version}_{os_name}_{arch}.{extension}'
    pack(archive, stage, members, os_name)
    verify_archive(archive, members, binary, os_name)
    extract(archive, members, smoke, os_name)
    print(f'packaged {archive.name} ({len(members)} files); smoke install at {smoke}')


if __name__ == '__main__':
    main()
