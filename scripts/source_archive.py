"""Create an allowlisted, deterministic source archive, with no runtime state."""
import gzip
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
from build_identity import identity, ROOT

prefix = 'opslink-3.0.2'
out = ROOT / 'dist-release' / '3.0.2'
archive = out / (prefix + '-src.tar.gz')
image = out / (prefix + '-linux-arm64.tar.gz')

def source_files():
    for name in ('.dockerignore', '.gitignore','Cargo.toml','Cargo.lock','Dockerfile',
                 'docker-compose.yml','opslink.toml.example','web/package.json',
                 'web/package-lock.json','web/vite.config.ts','web/index.html','web/tsconfig.json',
                 'agent/Cargo.toml','agent/Cargo.lock','agent/Dockerfile','agent/.dockerignore',
                 'agent/docker-run.txt','agent/docker-compose.yml','deploy/compose.unattended.yml','deploy/compose.local.yml',
                 'scripts/Dockerfile.copilot-test'):
        yield ROOT / name
    yield from ROOT.glob('*.md')
    for directory, suffixes in {
        'agent/src':{'.rs'},
        'src':{'.rs','.py','.sh','.sql','.json'},
        'scripts':{'.py','.sh'},
        'tests':{'.rs','.py'},
        'web/src':{'.ts','.tsx','.css','.svg'},
        'web/tests':{'.ts'},
        'web/public':{'.svg'},
        'docs':{'.md','.png'},
    }.items():
        for path in (ROOT / directory).rglob('*'):
            if path.suffix in suffixes and path.is_file():
                yield path
    for name in ('openapi.json', 'workspaces.openapi.json'):
        yield ROOT / 'docs' / '3.0.2' / name
        yield ROOT / 'docs' / '3.0.1' / name
    yield ROOT / 'docs' / '3.0.0' / 'workspaces.openapi.json'
    for name in ('openapi.json','benchmarks.json'):
        yield ROOT / 'docs' / '3.0.0' / name
        yield ROOT / 'docs' / '2.9.0' / name

def main():
    out.mkdir(exist_ok=True, parents=True)
    expected=identity()
    sources = sorted(set(source_files()))
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        trial = Path(tmp) / 'source.gz'
        with trial.open('wb') as raw, gzip.GzipFile(filename='',mode='wb',mtime=0,fileobj=raw) as zipped, \
             tarfile.open(mode='w|',fileobj=zipped,format=tarfile.PAX_FORMAT) as bundle:
            for file in sources:
                if file.resolve()!=file or not file.is_file():
                    raise ValueError(file)
                data=file.read_bytes()
                info=tarfile.TarInfo(prefix+'/'+file.relative_to(ROOT).as_posix())
                info.mode=0o755 if file.stat().st_mode & 0o111 else 0o644
                info.size=len(data)
                bundle.addfile(info,io.BytesIO(data))
        with tarfile.open(trial) as bundle:
            for m in bundle:
                rel=Path(m.name).relative_to(prefix)
                if not m.isfile() or rel.is_absolute() or '..' in rel.parts:
                    raise ValueError(m.name)
                dst=Path(tmp)/prefix/rel
                dst.parent.mkdir(exist_ok=True,parents=True)
                dst.write_bytes(bundle.extractfile(m).read())
                if (ROOT/rel).read_bytes()!=dst.read_bytes():
                    raise ValueError(rel)
        if expected.startswith('tree-'):
            actual=subprocess.check_output([sys.executable,'-B','scripts/build_identity.py'],
                                           cwd=Path(tmp)/prefix,text=True).strip()
            if actual!=expected:
                raise ValueError('Build identity mismatch after extracting the archive')
        if image.exists():
            with tarfile.open(image) as container:
                manifest=json.load(container.extractfile('manifest.json'))[0]
                cfg=json.load(container.extractfile(manifest['Config']))
                labels=cfg['config']['Labels']
                if (cfg['architecture']!='arm64' or cfg['os']!='linux'
                        or labels.get('org.opencontainers.image.version')!='3.0.2'
                        or labels.get('org.opencontainers.image.revision')!=expected):
                    raise ValueError('Image does not match source identity')
        trial.replace(archive)
    with (out/'SHA256SUMS').open('w') as checks:
        for path in (archive,image):
            if path.is_file():
                digest=hashlib.sha256()
                with path.open('rb') as f:
                    for chunk in iter(lambda:f.read(1<<20),b''):
                        digest.update(chunk)
                print(digest.hexdigest(),path.name,sep='  ',file=checks)
    print(len(sources),'files verified.',expected)

if __name__=='__main__':
    main()
