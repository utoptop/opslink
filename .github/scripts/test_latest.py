"""Offline contract tests for update-latest.sh. Run with python3 .github/scripts/test_latest.py."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().with_name("update-latest.sh")
GHCR = "ghcr.io/utoptop/opslink"
HUB = "docker.io/utoptop/opslink"
SOURCE = "sha256:" + "a" * 64
OLD = "sha256:" + "b" * 64

# Keep the fake stateless except for a log of attempted writes and readbacks.
# Any unexpected command fails locally, including writes to immutable tags.
DOCKER = r"""#!/usr/bin/env bash
set -eu
[[ "$1 $2" == 'buildx imagetools' ]]
shift 2
if [[ $1 == create ]]; then
    printf '%s\n' "$*" >> writes
    [[ $# == 5 && $2 == --prefer-index=false && $3 == -t &&
        $4 == "$REPO:latest" && $5 == "$REPO@$SOURCE_DIGEST" ]]
    exit
fi
[[ $# == 4 && $1 == inspect && $2 == --format ]]
if [[ $3 == '{{json .Image}}' ]]; then
    [[ $4 == "$REPO@$OLD" ]]
    echo "$IMAGES"
    exit
fi
[[ $3 == '{{json .Manifest}}' ]]
case "$4" in
    "$REPO:$VERSION") digest=$VERSION_DIGEST ;;
    "$REPO:sha-$RELEASE_SHA") digest=$SHA_DIGEST ;;
    "$REPO:latest")
        if [[ -e writes ]]; then
            touch readback
            digest=$READBACK
        elif [[ -n $ERROR ]]; then
            echo "ERROR: $4: $ERROR" >&2
            exit 1
        else
            digest=$LATEST
        fi ;;
    *) exit 2 ;;
esac
printf '{"digest":"%s"}\n' "$digest"
"""


def images(amd64="3.7.12", arm64="3.7.12"):
    return json.dumps({
        f"linux/{arch}": {"config": {"Labels": {"org.opencontainers.image.version": version}}}
        for arch, version in (("amd64", amd64), ("arm64", arm64)) if version is not None
    })


class Latest(unittest.TestCase):
    def check(self, repo=GHCR, *, write=False, fail=False, **overrides):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            docker = work / "docker"
            docker.write_text(DOCKER)
            docker.chmod(0o700)
            env = {
                "PATH": folder + os.pathsep + os.defpath,
                "HOME": folder, "RUNNER_TEMP": folder, "REPO": repo,
                "DOCKER_HOST": f"unix://{folder}/no-socket",
                "VERSION": "3.8.0", "RELEASE_SHA": "c" * 40, "SOURCE_DIGEST": SOURCE,
                "OLD": OLD, "LATEST": OLD, "IMAGES": images(), "ERROR": "",
                "VERSION_DIGEST": SOURCE, "SHA_DIGEST": SOURCE, "READBACK": SOURCE,
                **overrides,
            }
            result = subprocess.run(
                ["bash", str(SCRIPT), repo], env=env, cwd=work, timeout=10,
                text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            )
            writes = work / "writes"
            expected = f"create --prefer-index=false -t {repo}:latest {repo}@{SOURCE}"
            self.assertEqual(writes.read_text().splitlines() if writes.exists() else [],
                             [expected] if write else [], result.stdout)
            self.assertEqual((work / "readback").exists(), write, result.stdout)
            if fail:
                self.assertGreater(result.returncode, 0, result.stdout)
            else:
                self.assertEqual(result.returncode, 0, result.stdout)

    def test_both_registries_publish_the_existing_index(self):
        for repo in (GHCR, HUB):
            with self.subTest(repo=repo):
                self.check(repo, write=True)
                self.check(repo, ERROR="not found", write=True)

    def test_no_downgrade_prerelease_or_duplicate_write(self):
        self.check(IMAGES=images("3.10.0", "3.10.0"))
        self.check(VERSION="3.9.0-rc.1")
        self.check(LATEST=SOURCE)

    def test_reject_conflicting_or_unverifiable_source(self):
        self.check("docker.io/other/opslink", fail=True)
        self.check(RELEASE_SHA="c" * 39, fail=True)
        self.check(SOURCE_DIGEST="not-a-digest", fail=True)
        self.check(VERSION_DIGEST=OLD, fail=True)
        self.check(SHA_DIGEST=OLD, fail=True)
        self.check(IMAGES=images("3.8.0", "3.8.0"), fail=True)

    def test_reject_inconsistent_or_incomplete_platform_versions(self):
        self.check(IMAGES=images("3.7.1", "3.7.2"), fail=True)
        self.check(IMAGES=images(arm64=None), fail=True)
        self.check(IMAGES=images(amd64=None), fail=True)
        self.check(IMAGES=images("unknown", "unknown"), fail=True)

    def test_registry_failure_does_not_count_as_missing(self):
        self.check(ERROR="unauthorized", fail=True)
        self.check(ERROR="i/o timeout", fail=True)
        self.check(LATEST="invalid digest", fail=True)

    def test_verify_the_tag_after_writing(self):
        self.check(READBACK=OLD, write=True, fail=True)


class SignatureGate(unittest.TestCase):
    def test_recovery_never_promotes_unverified_content(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            for name, content in {
                "sleep": "exit 0",
                "cosign": 'echo "$*" >> checks; exit 10',
                "docker": r'echo "$*" >> commands; echo "{\"digest\":\"$SOURCE_DIGEST\"}"',
            }.items():
                tool = work / name
                tool.write_text("#!/usr/bin/env bash\n" + content + "\n")
                tool.chmod(0o700)
            env = {
                "PATH": folder + os.pathsep + os.defpath, "HOME": folder, "RUNNER_TEMP": folder,
                "VERSION": "3.8.0", "RELEASE_SHA": "c" * 40, "SOURCE_DIGEST": SOURCE,
                "GITHUB_REPOSITORY": "utoptop/opslink", "GITHUB_EVENT_NAME": "workflow_dispatch",
                "GITHUB_REF": "refs/heads/main", "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_WORKFLOW_REF": "utoptop/opslink/.github/workflows/docker-publish.yml@refs/heads/main",
                "GHCR": GHCR, "HUB": HUB,
            }
            result = subprocess.run(
                ["bash", str(SCRIPT.with_name("publish-index.sh")), "recover"],
                cwd=work, env=env, timeout=10, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            )
            self.assertNotEqual(result.returncode, 0)
            expected = ("verify --certificate-identity https://github.com/utoptop/opslink/"
                        ".github/workflows/docker-publish.yml@refs/tags/v3.8.0 "
                        "--certificate-oidc-issuer https://token.actions.githubusercontent.com "
                        f"{GHCR}@{SOURCE}")
            self.assertEqual((work / "checks").read_text().splitlines(), [expected] * 5, result.stdout)
            self.assertNotIn("create", (work / "commands").read_text())


if __name__ == "__main__":
    unittest.main()
