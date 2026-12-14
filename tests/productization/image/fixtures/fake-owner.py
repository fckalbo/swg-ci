#!/usr/bin/env python3
"""Fake file ownership for the stack-prepare tests (they run without root, so a real chown to
uid 10004 or 10005 is refused).

The owner of a path is kept in an extended attribute on the path itself, which gives the same
rules as a real owner: a rename keeps it, a file written new (a temporary file renamed over the
old one, `install`) starts again as its creator's. A path without the attribute belongs to
uid 0: the prepare step runs as root on an appliance.

Links are handled as GNU chown handles them (W2-PF3 round 3): a named symbolic link is followed
(the referent changes owner) unless -h; with -R nothing is followed (-P), not even a link named
on the command line; /proc/self/fd/N reaches the opened file.

FAKE_CHOWN_PLANT=TARGET=PATH stands in for a container that swaps PATH for a link to TARGET at
the worst moment: just before root's chown of PATH (or of an open file that is PATH) runs. Once.

    fake-owner.py chown [-R] [-h] UID[:GID] PATH...   what the `chown` stand-in on PATH runs
    fake-owner.py set UID[:GID] PATH...               a container process created these paths
    fake-owner.py get PATH                            prints the owner (UID:GID)
    fake-owner.py tree UID DIR [PRUNE...]             prints every path under DIR whose owner
                                                      uid is not UID, the PRUNE folders left out
"""
import os
import sys

ATTR = "user.amastan.test.owner"


def set_owner(path: str, uid: str) -> None:
    """Follows a link (as chown without -h); callers that must not follow check first."""
    try:
        os.setxattr(path, ATTR, uid.encode())
    except PermissionError:
        # A user attribute needs write permission (a 0400 key): open it for the moment only.
        mode = os.stat(path).st_mode & 0o7777
        os.chmod(path, mode | 0o200)
        try:
            os.setxattr(path, ATTR, uid.encode())
        finally:
            os.chmod(path, mode)


def get_owner(path: str) -> str:
    try:
        spec = os.getxattr(path, ATTR).decode()
    except OSError:
        return "0:0"
    return spec if ":" in spec else f"{spec}:{spec}"


def plant(arg: str) -> None:
    spec = os.environ.get("FAKE_CHOWN_PLANT", "")
    if "=" not in spec:
        return
    target, victim_path = spec.split("=", 1)
    done = victim_path + ".planted"
    if os.path.exists(done) or os.path.islink(victim_path) or not os.path.exists(victim_path):
        return
    if os.path.realpath(arg) != os.path.realpath(victim_path):
        return
    os.unlink(victim_path)
    os.symlink(target, victim_path)
    open(done, "w").close()


def walk(top: str, prune: tuple[str, ...] = ()):
    yield top
    for base, dirs, files in os.walk(top, followlinks=False):
        dirs[:] = [d for d in dirs if os.path.join(base, d) not in prune]
        for name in dirs + files:
            yield os.path.join(base, name)


def main() -> int:
    mode, args = sys.argv[1], sys.argv[2:]
    if mode == "chown":
        recursive = nofollow = False
        while args and args[0].startswith("-"):
            flag = args.pop(0)
            if flag.startswith("--"):
                print(f"fake chown: option {flag} is not supported by the test stand-in", file=sys.stderr)
                return 2
            recursive = recursive or "R" in flag
            nofollow = nofollow or "h" in flag
        if len(args) < 2:
            print("fake chown: missing operand", file=sys.stderr)
            return 1
        uid = args[0]  # UID or UID:GID (a bare UID keeps the uid as group, as the lib always names both)
        log = os.environ.get("FAKE_CHOWN_LOG")
        rc = 0
        for path in args[1:]:
            plant(path)
            if not os.path.lexists(path):
                print(f"chown: cannot access '{path}': No such file or directory", file=sys.stderr)
                rc = 1
                continue
            if os.environ.get("FAKE_CHOWN_REFUSE") and os.environ["FAKE_CHOWN_REFUSE"] in path:
                print(f"chown: changing ownership of '{path}': Read-only file system", file=sys.stderr)
                rc = 1
                continue
            if recursive or nofollow:
                # -R (physical) and -h never follow a link, the one named here included.
                if os.path.islink(path):
                    continue
                targets = walk(path) if recursive and os.path.isdir(path) else [path]
            else:
                if not os.path.exists(path):
                    print(f"chown: cannot dereference '{path}': No such file or directory", file=sys.stderr)
                    rc = 1
                    continue
                targets = [path]  # followed by set_owner, like chown without -h
            for p in targets:
                if (recursive or nofollow) and os.path.islink(p):
                    continue  # never followed under -R / -h; a named link without them is
                set_owner(p, uid)
                if log:
                    with open(log, "a", encoding="utf-8") as f:
                        f.write(f"{uid} {p}\n")
        return rc
    if mode == "set":
        for path in args[1:]:
            set_owner(path, args[0])
        return 0
    if mode == "get":
        print(get_owner(args[0]))
        return 0
    if mode == "tree":
        uid, top, prune = args[0], args[1], tuple(args[2:])
        for p in walk(top, prune):
            if os.path.islink(p):
                continue
            owner = get_owner(p)
            if owner.split(":")[0] != uid:
                print(f"{owner} {p}")
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
