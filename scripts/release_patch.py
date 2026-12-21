"""Build and roundtrip a binary-safe, version-to-version patch from two source archives."""
import hashlib
from pathlib import Path
import subprocess
import tarfile
import tempfile
import os

ROOT=Path(__file__).resolve().parents[1]/'dist-release'
OUT=ROOT/'3.0.1'
PATCH=OUT/'opslink-3.0.0-to-3.0.1.patch'

def unpack(archive,dest,prefix):
    with tarfile.open(archive) as tar:
        for member in tar:
            rel=Path(member.name).relative_to(prefix)
            if not member.isfile() or rel.is_absolute() or '..' in rel.parts:
                raise ValueError('Unexpected archive member')
            path=dest/rel
            path.parent.mkdir(parents=True,exist_ok=True)
            with path.open('xb') as f:
                f.write(tar.extractfile(member).read())
            path.chmod(0o755 if member.mode&0o111 else 0o644)

def inventory(root):
    return {str(p.relative_to(root)):(hashlib.sha256(p.read_bytes()).digest(),p.stat().st_mode&0o111)
            for p in root.rglob('*') if p.is_file()}

def main():
    with tempfile.TemporaryDirectory() as base:
        old=Path(base,'old')
        new=Path(base,'new')
        unpack(ROOT/'3.0.0'/'opslink-3.0.0-src.tar.gz',old,'opslink-3.0.0')
        unpack(OUT/'opslink-3.0.1-src.tar.gz',new,'opslink-3.0.1')
        original=inventory(old)
        result=inventory(new)
        if original.keys()-result.keys():
            raise ValueError('Review deleted files before generating an upgrade patch')
        env={k:v for k,v in os.environ.items() if not k.startswith('GIT_')}
        env.update(GIT_CEILING_DIRECTORIES=base,GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL=os.devnull)
        r=subprocess.run(['git','diff','--no-index','--no-prefix','--binary','--no-ext-diff','--no-renames',
                          '--no-textconv','--no-color','old','new'],cwd=base,env=env,stdout=subprocess.PIPE)
        if r.returncode!=1 or not r.stdout:
            raise ValueError('Cannot produce diff')
        for options in (['--check'],[]):
            subprocess.run(['git','apply','--whitespace=nowarn',*options,'-p1','-'],cwd=old,env=env,
                           input=r.stdout,check=True)
        if inventory(old)!=result:
            raise ValueError('Patch content differs from 3.0.1')
        PATCH.write_bytes(r.stdout)
        checks=OUT/'SHA256SUMS'
        rows=[line for line in checks.read_text().splitlines() if not line.endswith('  '+PATCH.name)]
        rows.append(hashlib.sha256(r.stdout).hexdigest()+'  '+PATCH.name)
        checks.write_text('\n'.join(rows)+'\n')
        print(len(result),'files verified,',len(result.keys()-original.keys()),'added,',
              sum(result[p]!=original[p] for p in original),'modified, 0 removed')

if __name__=='__main__':
    main()
