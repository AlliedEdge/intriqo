"""Upgrade RC6 file ownership offline. Run only while all units are quiescent."""
import grp
import os
import pwd
import stat
from pathlib import Path

base = Path("/var/lib/intriqo-native")
prefix = "intriqo-native-"


def secure(path, owner, group, mode):
    if not stat.S_ISDIR(path.lstat().st_mode):
        raise SystemExit(f"Expected directory at {path}")
    os.chown(path, pwd.getpwnam(prefix + owner).pw_uid,
             grp.getgrnam(prefix + group).gr_gid, follow_symlinks=False)
    path.chmod(mode)


# The old sensor and both workers shared the jobs group. Retire the entire
# credential tree before enabling new, per-boot credentials.
legacy = base / "credentials"
if legacy.exists() or legacy.is_symlink():
    import shutil

    if legacy.is_symlink():
        raise SystemExit("Unexpected link at legacy credentials path")
    shutil.rmtree(legacy)

for folder, group, mode in (("spool", "spool", 0o700), ("capture", "capture", 0o2770)):
    path = base / folder
    path.mkdir(mode=0o700, exist_ok=True)
    secure(path, "spool", group, mode)
    for item in path.iterdir():
        meta = item.lstat()
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
            raise SystemExit(f"Unexpected handoff or queue entry at {item}")
        # Own legacy segments so that the spool can take Linux read leases.
        os.chown(item, pwd.getpwnam(prefix + "spool").pw_uid,
                 grp.getgrnam(prefix + group).gr_gid, follow_symlinks=False)
        item.chmod(0o600 if folder == "spool" else 0o660)

