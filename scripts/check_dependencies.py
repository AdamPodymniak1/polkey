import hashlib
import json
import os
import sys

VENDORED = ["lib/ML-DSA44", "lib/ML-DSA65", "lib/ML-DSA87", "lib/commons"]
IGNORED = {".piopm", ".git", ".github", "__pycache__", ".DS_Store"}


def directory_hash(root):
    digest = hashlib.sha256()
    names = []
    for current, folders, files in os.walk(root):
        folders[:] = [f for f in folders if f not in IGNORED]
        names += [os.path.join(current, f) for f in files if f not in IGNORED]
    for path in sorted(names, key=lambda p: os.path.relpath(p, root).replace(os.sep, "/")):
        with open(path, "rb") as handle:
            data = handle.read().replace(b"\r\n", b"\n")
        digest.update(os.path.relpath(path, root).replace(os.sep, "/").encode() + b"\0")
        digest.update(hashlib.sha256(data).digest())
    return digest.hexdigest()


def collect(project, libdeps):
    found = {name: directory_hash(os.path.join(project, name)) for name in VENDORED}
    if libdeps and os.path.isdir(libdeps):
        for entry in sorted(os.listdir(libdeps)):
            path = os.path.join(libdeps, entry)
            if os.path.isdir(path):
                found["libdeps/" + entry] = directory_hash(path)
    return found


def verify(project, libdeps, update):
    manifest = os.path.join(project, "scripts", "dependency_hashes.json")
    found = collect(project, libdeps)
    if update:
        with open(manifest, "w", newline="\n") as handle:
            json.dump(found, handle, indent=2, sort_keys=True)
            handle.write("\n")
        print(f"Recorded {len(found)} dependency hashes in {manifest}")
        return True
    with open(manifest) as handle:
        expected = json.load(handle)
    problems = [f"{name}: contents differ" for name in found if name in expected and found[name] != expected[name]]
    problems += [f"{name}: not recorded" for name in found if name not in expected]
    problems += [f"{name}: missing" for name in VENDORED if name not in found]
    for problem in problems:
        print("Dependency check failed -", problem)
    return not problems


try:
    Import("env")
except NameError:
    env = None

if env is not None:
    project_dir = env["PROJECT_DIR"]
    libdeps_dir = os.path.join(env["PROJECT_LIBDEPS_DIR"], env["PIOENV"])
    if not verify(project_dir, libdeps_dir, False):
        env.Exit(1)
    flags = " ".join(env.GetProjectOption("build_flags", []) if isinstance(env.GetProjectOption("build_flags", []), list)
                     else [env.GetProjectOption("build_flags", "")])
    if "POLKEY_NONRELEASE_BUILD" in flags:
        print("*** NON-RELEASE BUILD - never ship this firmware. Flags:", flags)
elif __name__ == "__main__":
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    deps = sys.argv[sys.argv.index("--libdeps") + 1] if "--libdeps" in sys.argv else os.path.join(here, ".pio", "libdeps", "pm-fp-oled")
    sys.exit(0 if verify(here, deps, "--update" in sys.argv) else 1)
