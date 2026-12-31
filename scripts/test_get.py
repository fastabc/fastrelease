"""Exercise the actual installer entry point with offline release fixtures."""
import hashlib
import io
import os
import shutil
from pathlib import Path
import stat
import subprocess
import tarfile
import tempfile
import textwrap
import unittest
import warnings
import zipfile

SCRIPT = Path(__file__).resolve().parents[1] / "get.sh"
VER = "v1.2.3"
PROG = b'#!/bin/sh\nprintf ran >> "$MARK"\n[ "$1" = version ] || exit 1\nprintf "%s\\n" "${TEST_VERSION:-v1.2.3}"\n'


class Installer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.dst = self.root / "bin with spaces"
        self.dst.mkdir()
        self.bin = self.root / "mocks"
        self.bin.mkdir()
        self.env = dict(os.environ, PATH=str(self.bin) + ":" + os.environ["PATH"],
                        MOCK=str(self.root), MARK=str(self.root / "ran"),
                        KERNEL="Linux", MACHINE="x86_64", TEST_VERSION=VER)
        self.mock("uname", '''case "$1" in -s) echo "$KERNEL";; -m) echo "$MACHINE";; *) exit 1;; esac''')
        self.mock("curl", '''set -eu
[ "$1" = -q ]
dest=''
while [ "$#" -gt 1 ]; do
  case "$1" in --output) dest=$2; shift 2;; *) shift;; esac
done
case "$1" in https://github.com/fastabc/fastrelease/releases/download/v1.2.3/*) ;; *) exit 4;; esac
cp "$MOCK/${1##*/}" "$dest"''')

    def mock(self, name, body):
        p = self.bin / name
        p.write_text("#!/bin/sh\n" + body + "\n")
        p.chmod(0o755)

    def artifact(self, osname="linux", arch="amd64", *, form="file"):
        ext = "zip" if osname == "windows" else "tar.gz"
        stem = f"fastrelease_{VER}_{osname}_{arch}"
        p = self.root / f"{stem}.{ext}"
        binary = stem + ("/fastrelease.exe" if osname == "windows" else "/fastrelease")
        name = binary if form != "missing" else stem + "/LICENSE"
        if form == "child":
            name = binary + "/child"
        ns = [name] * (2 if form == "duplicate" else 1)
        if ext == "zip":
            with warnings.catch_warnings(), zipfile.ZipFile(p, "w") as archive:
                warnings.simplefilter("ignore", UserWarning)
                for n in ns:
                    member = zipfile.ZipInfo(n)
                    member.create_system = 3
                    member.external_attr = ((stat.S_IFLNK if form == "link" else stat.S_IFREG) | 0o755) << 16
                    archive.writestr(member, PROG)
        else:
            with tarfile.open(p, "w:gz") as archive:
                for n in ns:
                    member = tarfile.TarInfo(n)
                    member.mode = 0o755
                    if form == "link":
                        member.type = tarfile.SYMTYPE
                        member.linkname = "LICENSE"
                        archive.addfile(member)
                    else:
                        member.size = len(PROG)
                        archive.addfile(member, io.BytesIO(PROG))
        self.pin = hashlib.sha256(p.read_bytes()).hexdigest()
        self.sums = self.root / "SHA256SUMS"
        self.line = f"{self.pin}  {p.name}\n"
        self.sums.write_text(self.line)
        return p

    def install(self, *args):
        return subprocess.run(["sh", str(SCRIPT), "--version", VER, "--sha256", self.pin,
                               "--bin-dir", str(self.dst), *args],
                              env=self.env, capture_output=True, text=True, timeout=10)

    def test_platform_matrix_and_path(self):
        for kernel, machine, osname, arch in [
                ("Linux","x86_64","linux","amd64"),("Linux","aarch64","linux","arm64"),
                ("Darwin","x86_64","darwin","amd64"),("Darwin","arm64","darwin","arm64"),
                ("MINGW64_NT","x86_64","windows","amd64"),("MSYS_NT","aarch64","windows","arm64")]:
            with self.subTest(kernel=kernel, machine=machine):
                self.env.update(KERNEL=kernel, MACHINE=machine)
                self.artifact(osname, arch)
                got = self.install()
                dest = self.dst / ("fastrelease.exe" if osname=="windows" else "fastrelease")
                self.assertEqual(got.returncode, 0, got.stderr)
                self.assertEqual(got.stdout, str(dest) + "\n")
                self.assertEqual(dest.read_bytes(), PROG)
                self.assertFalse(list(self.dst.glob(".fastrelease.*")))

    def test_fail_closed_before_execution(self):
        old = self.dst / "fastrelease"
        old.write_text("old")
        for case in ("duplicate-sum","wrong-sum","missing-sum","tamper","missing","duplicate","link","bad-args"):
            with self.subTest(case=case):
                p=self.artifact(form=case if case in ("missing","duplicate","link") else "file")
                if case=="duplicate-sum": self.sums.write_text(self.line*2)
                if case=="wrong-sum": self.sums.write_text(self.line.replace(self.pin, "0"*64))
                if case=="missing-sum": self.sums.unlink()
                if case=="tamper": p.write_bytes(p.read_bytes()+b"modified")
                got=self.install(*(["--version", "latest"] if case=="bad-args" else []))
                self.assertNotEqual(got.returncode, 0)
                self.assertFalse(got.stdout)
                self.assertFalse((self.root / "ran").exists())
                self.assertEqual(old.read_text(),"old")
                self.assertFalse(list(self.dst.glob(".fastrelease.*")))

    def test_zip_rejects_nonregular_or_duplicate_member(self):
        self.env.update(KERNEL="MSYS_NT", MACHINE="x86_64")
        for form in ("duplicate","link","missing"):
            with self.subTest(form=form):
                self.artifact("windows","amd64",form=form)
                self.assertNotEqual(self.install().returncode,0)
                self.assertFalse((self.root / "ran").exists())

    @unittest.skipUnless(shutil.which("bsdtar"), "native Windows CI covers libarchive when bsdtar is absent")
    def test_windows_system_tar_without_unzip(self):
        self.env.update(KERNEL="MINGW64_NT", MACHINE="x86_64")
        system = self.root / "Windows with spaces"
        (system / "System32").mkdir(parents=True)
        (system / "System32" / "tar.exe").symlink_to(shutil.which("bsdtar"))
        self.env["SYSTEMROOT"] = str(system)
        self.mock("cygpath", 'test "$1" = -u; printf "%s\\n" "$2"')
        self.mock("unzip", 'echo "unexpected unzip call" >&2; exit 127')
        self.artifact("windows", "amd64")
        got = self.install()
        dest = self.dst / "fastrelease.exe"
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertEqual(got.stdout, str(dest) + "\n")
        self.assertEqual(dest.read_bytes(), PROG)
        for form in ("missing", "duplicate", "link", "child"):
            with self.subTest(form=form):
                self.artifact("windows", "amd64", form=form)
                self.assertNotEqual(self.install().returncode, 0)
                self.assertEqual((self.root / "ran").read_text(), "ran")
                self.assertEqual(dest.read_bytes(), PROG)
                self.assertFalse(list(self.dst.glob(".fastrelease.*")))

    def test_version_check_preserves_previous_install(self):
        self.artifact()
        old=self.dst / "fastrelease"
        old.write_text("old")
        self.env["TEST_VERSION"]="v9.9.9"
        self.assertNotEqual(self.install().returncode,0)
        self.assertEqual(old.read_text(),"old")
        self.assertEqual((self.root/"ran").read_text(),"ran")

    def test_rejects_special_destination(self):
        self.artifact()
        (self.dst / "fastrelease").symlink_to(self.root / "missing-target")
        self.assertNotEqual(self.install().returncode,0)
        self.assertFalse((self.root/"missing-target").exists())
        (self.dst / "fastrelease").unlink()
        (self.dst / "fastrelease").mkdir()
        got=self.install()
        self.assertNotEqual(got.returncode,0)
        self.assertFalse(got.stdout)
        self.assertFalse((self.root/"ran").exists())

    def test_composite_entrypoint_exports_only_verified_path(self):
        # Execute the action's own Bash entrypoint; no GitHub token or network.
        metadata = (SCRIPT.parent / "action.yml").read_text()
        block = textwrap.dedent(metadata.split("      run: |\n", 1)[1])
        self.artifact()
        out, exports = self.root / "output", self.root / "env"
        env = dict(self.env, GITHUB_ACTION_PATH=str(SCRIPT.parent),
                   GITHUB_ENV=str(exports), GITHUB_OUTPUT=str(out), RUNNER_OS="Linux",
                   RUNNER_TEMP=str(self.root), INPUT_VERSION=VER, INPUT_SHA256=self.pin)
        def run():
            return subprocess.run(["bash", "-c", block], env=env,
                                  capture_output=True, text=True, timeout=10)
        got=run()
        self.assertEqual(got.returncode,0,got.stderr)
        path=self.root / "fastrelease-bin" / "fastrelease"
        self.assertEqual(exports.read_text(), f"FASTRELEASE={path}\n")
        self.assertEqual(out.read_text(), f"path={path}\n")
        saved=(out.read_bytes(), exports.read_bytes())
        self.sums.write_text(self.line*2)
        self.assertNotEqual(run().returncode,0)
        self.assertEqual((out.read_bytes(), exports.read_bytes()),saved)
        self.assertEqual((self.root/"ran").read_text(),"ran")


if __name__ == "__main__":
    unittest.main()
