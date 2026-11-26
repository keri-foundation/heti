"""A lockbox refuses a home on a network filesystem, because LMDB forbids one (@50ccwdj4).

No test here needs a real NFS mount. The kernel is reached through one seam, ``mounts._libc``,
and a stand-in libc writes the bytes ``statfs(2)`` would have written, so what is exercised is
heti's own reading of them. One test asks the real kernel about the suite's own temporary
directory, which is the check that the binding works at all on the platform the suite runs on.
"""

import ctypes
import os
import pathlib
import struct

import pytest

from heti.anchored import produce
from heti.anchored.produce import errors, lockbox, mounts

NFS, CIFS, NINE_P, FUSE, EXT4 = 0x6969, 0xFF534D42, 0x01021997, 0x65735546, 0xEF53


class _Linux:
    """A libc whose statfs reports ``magic`` for every path, or for those ``where`` accepts."""

    def __init__(self, magic, where=lambda path: True, local=EXT4):
        self.magic, self.where, self.local = magic, where, local
        self.asked: list[str] = []

    def statfs(self, path, buffer):
        self.asked.append(path.decode())
        chosen = self.magic if self.where(path.decode()) else self.local
        raw = struct.pack("=L", chosen)
        ctypes.memmove(buffer, raw, len(raw))
        return 0


class _Failing:
    def statfs(self, path, buffer):
        ctypes.set_errno(5)  # EIO
        return -1


def _darwin_struct(flags: int, name: bytes) -> bytes:
    """The 64-bit-inode ``struct statfs``, as far as heti reads it: f_flags and f_fstypename."""
    raw = bytearray(mounts._DARWIN_SIZE)
    struct.pack_into("=I", raw, mounts._DARWIN_FLAGS, flags)
    raw[mounts._DARWIN_NAME:mounts._DARWIN_NAME + len(name)] = name
    return bytes(raw)


class _Darwin:
    """A macOS libc. ``inode64`` decides whether it exports the x86-64 spelling of statfs."""

    def __init__(self, flags, name, *, inode64):
        self.raw = _darwin_struct(flags, name)
        if inode64:
            setattr(self, "statfs$INODE64", self._statfs)
        else:
            self.statfs = self._statfs

    def _statfs(self, path, buffer):
        ctypes.memmove(buffer, self.raw, len(self.raw))
        return 0


@pytest.fixture
def linux(monkeypatch):
    monkeypatch.setattr(mounts, "_platform", lambda: "linux")

    def install(libc):
        monkeypatch.setattr(mounts, "_libc", lambda: libc)
        return libc

    return install


# --- the real kernel, once ---

def test_the_suites_own_temporary_directory_is_a_local_disk(tmp_path):
    mounts.demand_local(path=str(tmp_path))


def test_the_real_binding_is_the_process_libc():
    assert hasattr(mounts._libc(), "statfs")


# --- Linux: the magic number statfs reports ---

@pytest.mark.parametrize("magic, kind", [
    (NFS, "NFS"), (CIFS, "CIFS"), (NINE_P, "9p"), (FUSE, "FUSE"),
])
def test_create_refuses_a_home_on_a_network_filesystem_and_makes_nothing(
        home, passcode, recovery, raises_code, linux, magic, kind):
    linux(_Linux(magic))
    with raises_code(errors.REMOTE_FILESYSTEM) as caught:
        produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    assert kind in str(caught.value)
    assert not pathlib.Path(home).exists(), "a refusal left directories behind"


def test_a_local_filesystem_is_let_through(tmp_path, linux):
    libc = linux(_Linux(EXT4))
    mounts.demand_local(path=str(tmp_path / "not" / "yet" / "made"))
    assert libc.asked == [str(tmp_path)], "the nearest directory that exists is the one asked"


def test_open_refuses_a_lockbox_that_is_now_on_a_network_filesystem(
        home, passcode, recovery, raises_code, linux):
    produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery).close()
    linux(_Linux(NFS))
    with raises_code(errors.REMOTE_FILESYSTEM):
        produce.Lockbox.open(path=home, passcode=passcode)


def test_a_network_mount_inside_the_home_is_seen(home, passcode, recovery, raises_code, linux):
    """A mount point is a directory that is already there, so the store's own path is asked."""
    produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery).close()
    events = str(pathlib.Path(home) / "keri" / "db" / lockbox.ENVIRONMENT)
    libc = linux(_Linux(NFS, where=lambda path: path == events))
    with raises_code(errors.REMOTE_FILESYSTEM):
        produce.Lockbox.open(path=home, passcode=passcode)
    assert events in libc.asked


def test_a_probe_that_fails_refuses_rather_than_assuming_local(home, passcode, recovery,
                                                               raises_code, linux):
    linux(_Failing())
    with raises_code(errors.UNVERIFIED_FILESYSTEM) as caught:
        produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    assert "Input/output error" in str(caught.value)


# --- macOS: the MNT_LOCAL bit ---

@pytest.mark.parametrize("inode64", [True, False])
def test_on_macos_a_local_mount_is_let_through(tmp_path, monkeypatch, inode64):
    monkeypatch.setattr(mounts, "_platform", lambda: "darwin")
    monkeypatch.setattr(mounts, "_libc",
                        lambda: _Darwin(mounts._MNT_LOCAL, b"apfs", inode64=inode64))
    mounts.demand_local(path=str(tmp_path))


def test_on_macos_a_mount_without_mnt_local_is_refused_by_its_own_name(tmp_path, monkeypatch,
                                                                     raises_code):
    monkeypatch.setattr(mounts, "_platform", lambda: "darwin")
    monkeypatch.setattr(mounts, "_libc", lambda: _Darwin(0, b"smbfs", inode64=True))
    with raises_code(errors.REMOTE_FILESYSTEM) as caught:
        mounts.demand_local(path=str(tmp_path))
    assert "smbfs" in str(caught.value)


def test_on_macos_a_failing_probe_refuses(tmp_path, monkeypatch, raises_code):
    monkeypatch.setattr(mounts, "_platform", lambda: "darwin")
    failing = _Failing()
    setattr(failing, "statfs$INODE64", failing.statfs)
    monkeypatch.setattr(mounts, "_libc", lambda: failing)
    with raises_code(errors.UNVERIFIED_FILESYSTEM):
        mounts.demand_local(path=str(tmp_path))


# --- anywhere else ---

def test_a_platform_heti_cannot_ask_is_refused(tmp_path, monkeypatch, raises_code):
    monkeypatch.setattr(mounts, "_platform", lambda: "freebsd14")
    with raises_code(errors.UNVERIFIED_FILESYSTEM) as caught:
        mounts.demand_local(path=str(tmp_path))
    assert "freebsd14" in str(caught.value)


def test_the_platform_probe_reads_the_running_interpreter():
    import sys
    assert mounts._platform() == sys.platform


# --- every LMDB environment a lockbox opens, and a metadata error on the way to one ---

def test_create_asks_about_the_registry_store_too(home, passcode, recovery, linux, monkeypatch):
    """A lockbox opens a third LMDB environment under keri/acdc/reg, so a network mount there is
    the same hazard as one under ks or db, and it has to be asked about too (hostile pass on #54).
    """
    linux(_Linux(EXT4))
    asked = []
    real = mounts.demand_local

    def recording(*, path):
        asked.append(path)
        return real(path=path)

    monkeypatch.setattr(lockbox.mounts, "demand_local", recording)
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery):
        pass
    assert [str(pathlib.Path(path).relative_to(home)) for path in asked] == [
        "keri/ks/lockbox", "keri/db/lockbox", "keri/acdc/reg/lockbox"]


def test_a_metadata_error_on_the_way_to_a_store_is_unverified_not_absent(
        tmp_path, raises_code, linux, monkeypatch):
    """Path.exists() reads EIO as absence, so the climb went past an existing remote mount and
    asked about its local parent instead (hostile pass on #54)."""
    linux(_Linux(EXT4))
    mount = tmp_path / "remote"
    mount.mkdir()
    real = mounts.os.stat

    def flaky(path, *args, **kwargs):
        if os.fspath(path) == str(mount):
            raise OSError(5, "Input/output error")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(mounts.os, "stat", flaky)
    with raises_code(errors.UNVERIFIED_FILESYSTEM):
        mounts.demand_local(path=str(mount / "keri" / "ks" / "lockbox"))


def test_a_restore_refuses_a_destination_on_a_network_filesystem_and_writes_nothing(
        home, passcode, recovery, tmp_path, raises_code, linux):
    """A restore writes all three stores, so it asks what create asks, before staging a byte;
    otherwise the key material lands on the mount and only a later open refuses (Copilot on #54).
    """
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery):
        pass
    archive = str(tmp_path / "backup.zip")
    produce.Lockbox.back_up(path=home, passcode=passcode, archive=archive)
    destination = tmp_path / "restored"

    linux(_Linux(NFS))
    with raises_code(errors.REMOTE_FILESYSTEM):
        produce.Lockbox.restore(archive=archive, path=str(destination), secret=passcode)
    assert not destination.exists()
    assert [path.name for path in tmp_path.iterdir() if path.name.startswith(".heti-restore-")] == []


def test_a_restore_refuses_when_its_staging_directory_would_be_on_a_network_filesystem(
        home, passcode, recovery, tmp_path, raises_code, linux):
    """A restore stages beside the destination, in its parent. A local destination under a network
    parent would put the unpacked lockbox on the mount before the move failed (codex's fix pass on
    #54), so the parent is asked about too."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery):
        pass
    archive = str(tmp_path / "backup.zip")
    produce.Lockbox.back_up(path=home, passcode=passcode, archive=archive)
    parent = tmp_path / "remote-parent"
    destination = parent / "local-mount"
    destination.mkdir(parents=True)

    linux(_Linux(NFS, where=lambda path: path == str(parent)))
    with raises_code(errors.REMOTE_FILESYSTEM):
        produce.Lockbox.restore(archive=archive, path=str(destination), secret=passcode)
    assert [path.name for path in parent.iterdir()] == ["local-mount"]
