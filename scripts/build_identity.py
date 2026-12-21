"""Generate a reproducible input identity if the build has no clean Git commit."""
import hashlib
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
inputs = ['docs/3.0.2/workspaces.openapi.json', 'Cargo.toml', 'Cargo.lock', 'Dockerfile', '.dockerignore', 'src', 'agent/docker-compose.yml', 'agent/docker-run.txt',
          'web/package.json', 'web/package-lock.json', 'web/tsconfig.json',
          'web/index.html', 'web/src', 'web/public', 'web/vite.config.ts']

def identity(*, tree_only=False):
    def git(*args):
        return subprocess.check_output(['git', *args], cwd=ROOT, stderr=subprocess.DEVNULL, text=True).strip()
    try:
        head = git('rev-parse', '--verify', 'HEAD')
        if not tree_only and not git('status', '--porcelain', '--untracked-files=all', '--', *inputs):
            return head
    except (OSError, subprocess.CalledProcessError):
        pass
    checksum = hashlib.sha256()
    for name in sorted(inputs):
        item = ROOT / name
        for path in sorted(item.rglob('*')) if item.is_dir() else [item]:
            if '__pycache__' in path.parts or path.suffix == '.pyc' or path.name == '.DS_Store':
                continue
            if path.is_file():
                if path.is_symlink():
                    raise ValueError('Symlink in build inputs')
                checksum.update(path.relative_to(ROOT).as_posix().encode() + b'\0')
                checksum.update(hashlib.sha256(path.read_bytes()).digest())
    return 'tree-' + checksum.hexdigest()

if __name__ == '__main__':
    print(identity())
