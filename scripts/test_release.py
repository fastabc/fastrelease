"""Run the publication step against a local, stateful stand-in for gh."""
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/release.yml"
STEP = WORKFLOW.read_text().split("      - name: Create or complete GitHub Release ", 1)[1]
PUBLISH = textwrap.dedent(STEP.split("        run: |\n", 1)[1].split("\n      - ", 1)[0])
GH = r'''#!/bin/bash
set -eu
cd "$RUNNER_TEMP"
if [[ $1 == api ]]; then
  if [[ -e state ]]; then echo "$VERSION"; fi
  exit 0
fi
[[ $1 == release && $3 == "$VERSION" && $4 == --repo && $5 == example/tool ]]
op=$2
shift 5
case "$op" in
  view)
    [[ -e state && ! -e unreadable ]] || exit 1
    jq -n --rawfile body body --arg v "$VERSION" --argjson draft "$(cat state)" \
      '{name:$v,tagName:$v,body:$body,isDraft:$draft,isPrerelease:($v|contains("-")),
        assets:[inputs|{name:.}]}' -R < <(ls remote)
    ;;
  download)
    [[ $1 == --dir ]]
    dest=$2
    shift 2
    while (( $# )); do
      [[ $1 == --pattern ]]
      cp "remote/$2" "$dest/"
      shift 2
    done
    ;;
  create)
    echo create >> writes
    [[ ! -e state && " $* " == *" --draft "* && " $* " == *" --verify-tag "* ]]
    cp release-notes.md body
    echo true > state
    ;;
  upload)
    for f in "$@"; do
      echo "upload ${f##*/}" >> writes
      [[ ! -e remote/${f##*/} ]]
      cp "$f" remote/
    done
    ;;
  edit)
    echo edit >> writes
    [[ "$1" == --draft=false ]]
    echo false > state
    if [[ -e corrupt ]]; then echo changed > remote/a; fi
    ;;
  *) exit 1;;
esac
'''


class Release(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        (self.root / "gh").write_text(GH)
        (self.root / "gh").chmod(0o755)
        (self.root / "release-notes.md").write_text("notes\n")
        (self.root / "writes").touch()
        (self.root / "dist").mkdir()
        (self.root / "remote").mkdir()
        for name in ("a", "b"):
            (self.root / "dist" / name).write_text(name)

    def check(self, files, *, draft=False, ok=False, writes=(), version="v1.2.3"):
        if files is not None:
            (self.root / "state").write_text("true" if draft else "false")
            (self.root / "body").write_text("notes\n")
            for name, data in files.items():
                (self.root / "remote" / name).write_text(data)
        env = dict(PATH=f'{self.root}:{os.environ["PATH"]}', RUNNER_TEMP=str(self.root),
                   GITHUB_REPOSITORY="example/tool", VERSION=version)
        p = subprocess.run(["bash", "-c", PUBLISH], env=env, capture_output=True, text=True)
        self.assertEqual(p.returncode == 0, ok, p.stderr)
        self.assertEqual((self.root / "writes").read_text().splitlines(), list(writes))

    def test_new_prerelease(self):
        self.check(None, ok=True, version="v1.2.3-rc.1", writes=["create", "upload a", "upload b", "edit"])

    def test_partial_draft(self):
        self.check({"a": "a"}, draft=True, ok=True, writes=["upload b", "edit"])

    def test_published_retry_is_read_only(self):
        self.check({"a": "a", "b": "b"}, ok=True)

    def test_missing_published_asset(self):
        self.check({"a": "a"})

    def test_wrong_bytes_block_draft_completion(self):
        self.check({"a": "wrong"}, draft=True)

    def test_extra_asset(self):
        self.check({"a": "a", "b": "b", "c": "c"})

    def test_failed_read_does_not_recreate(self):
        (self.root / "unreadable").touch()
        self.check({}, draft=True)

    def test_post_publish_readback(self):
        (self.root / "corrupt").touch()
        self.check({"a": "a", "b": "b"}, draft=True, writes=["edit"])

    def test_wrong_notes(self):
        (self.root / "release-notes.md").write_text("different")
        self.check({"a": "a", "b": "b"}, draft=True)


if __name__ == "__main__":
    unittest.main()
