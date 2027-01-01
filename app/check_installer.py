"""Check a macOS installer before people get it: python3 check_installer.py FILE.dmg"""
import pathlib
import plistlib
import re
import subprocess
import sys
import tempfile


def run(*command, code=0):
    done = subprocess.run(command, capture_output=True, text=True)
    if done.returncode != code:
        sys.exit(f"{' '.join(command)}: {done.returncode}\n{done.stdout}{done.stderr}")
    return done.stdout + done.stderr


def check(folder):
    manifest = (pathlib.Path(__file__).parent / "Cargo.toml").read_text()
    version = re.search(r'^version = "(.+)"$', manifest, re.M)[1]
    app = folder / "pasu.app"
    assert (folder / "Applications").readlink() == pathlib.Path("/Applications")
    info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    assert info["CFBundleShortVersionString"] == version, info
    assert info["CFBundleIdentifier"] == "io.pasu.app", info
    # A downloaded app whose signature does not cover its files counts as damaged.
    run("codesign", "--verify", "--deep", "--strict", str(app))
    program = str(app / "Contents/MacOS/pasu-app")
    assert set(run("lipo", "-archs", program).split()) == {"arm64", "x86_64"}
    # It starts, and refuses an argument that it does not know.
    for system in ("arm64", "x86_64"):
        assert "unknown argument" in run("arch", f"-{system}", program, "--none", code=2)
    print(f"pasu {version}, {info['LSMinimumSystemVersion']} or later")


with tempfile.TemporaryDirectory() as folder:
    run("hdiutil", "attach", sys.argv[1], "-nobrowse", "-readonly", "-mountpoint", folder)
    try:
        check(pathlib.Path(folder))
    finally:
        run("hdiutil", "detach", folder)
