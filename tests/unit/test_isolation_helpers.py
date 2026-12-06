import os

import pytest

from chroot_distro.helpers import isolation


# ── use_isolation_env_enabled / resolve_isolated ──────────────────────────────
@pytest.mark.parametrize(
    ("value", "expected"),
    [("1", True), ("true", True), ("YES", True), ("on", True), ("0", False), ("", False), ("nope", False)],
)
def test_use_isolation_env_enabled(monkeypatch, value, expected):
    monkeypatch.setenv("CD_USE_ISOLATION", value)
    assert isolation.use_isolation_env_enabled() is expected


def test_use_isolation_env_unset(monkeypatch):
    monkeypatch.delenv("CD_USE_ISOLATION", raising=False)
    assert isolation.use_isolation_env_enabled() is False


class _Args:
    def __init__(self, isolated):
        self.isolated = isolated


def test_resolve_isolated_flag(monkeypatch):
    monkeypatch.delenv("CD_USE_ISOLATION", raising=False)
    assert isolation.resolve_isolated(_Args(True)) is True
    assert isolation.resolve_isolated(_Args(False)) is False


def test_resolve_isolated_env_overrides_flag(monkeypatch):
    monkeypatch.setenv("CD_USE_ISOLATION", "1")
    assert isolation.resolve_isolated(_Args(False)) is True


def test_resolve_isolated_missing_attr(monkeypatch):
    monkeypatch.delenv("CD_USE_ISOLATION", raising=False)
    assert isolation.resolve_isolated(object()) is False


# ── safe_hostname ─────────────────────────────────────────────────────────────
@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("ubuntu", "ubuntu"),
        ("my-box.local", "my-box.local"),
        ("", "localhost"),
        ("has_underscore", "localhost"),  # underscore invalid in hostname
        ("bad space", "localhost"),
        ("a" * 64, "localhost"),  # label too long
        (".", "localhost"),  # empty label
    ],
)
def test_safe_hostname(name, expected):
    assert isolation.safe_hostname(name) == expected


# ── bind_is_recursive ─────────────────────────────────────────────────────────
def test_bind_is_recursive_run_root():
    run_root = "/rootfs/run"
    assert isolation.bind_is_recursive("/run", run_root, run_root) is True


def test_bind_is_recursive_under_run_root():
    run_root = "/rootfs/run"
    assert isolation.bind_is_recursive("/run/x", os.path.join(run_root, "x"), run_root) is True


def test_bind_is_recursive_wsl():
    assert isolation.bind_is_recursive("/usr/lib/wsl", "/rootfs/usr/lib/wsl", "/rootfs/run") is True


def test_bind_is_recursive_plain_is_false():
    assert isolation.bind_is_recursive("/etc/hosts", "/rootfs/etc/hosts", "/rootfs/run") is False


def test_bind_is_recursive_userns_pseudo():
    assert isolation.bind_is_recursive("/sys", "/rootfs/sys", "/rootfs/run", use_userns=True) is True
    assert isolation.bind_is_recursive("/dev", "/rootfs/dev", "/rootfs/run", use_userns=True) is True
    # Without userns, /sys is not forced recursive.
    assert isolation.bind_is_recursive("/sys", "/rootfs/sys", "/rootfs/run", use_userns=False) is False


@pytest.mark.parametrize("source", sorted(isolation._ANDROID_SYS_MOUNTS))
def test_android_partition_stops_outbound_propagation_before_next_bind(monkeypatch, tmp_path, source):
    manager = isolation.mount_manager
    events = []
    target = str(tmp_path / "partition")
    child = str(tmp_path / "partition/bin")
    monkeypatch.setattr(isolation, "IS_TERMUX", True)
    monkeypatch.setattr(manager, "safe_mount", lambda src, dst, **kw: events.append(("bind", dst, kw["recursive"])))
    monkeypatch.setattr(manager, "is_mounted", lambda *a, **kw: True)
    monkeypatch.setattr(manager, "set_propagation", lambda dst, flags: events.append(("propagation", dst, flags)))

    isolation.apply_bind_mounts(str(tmp_path), [(source, target), ("/other", child)])

    assert events == [
        ("bind", target, True),
        ("propagation", target, manager.MS_REC | manager.MS_SLAVE),
        ("bind", child, False),
    ]


def test_android_partition_propagation_failure_stops_setup_and_cleanup(monkeypatch, tmp_path):
    from chroot_distro.exceptions import MountError

    manager = isolation.mount_manager
    events = []
    target = str(tmp_path / "system")
    monkeypatch.setattr(isolation, "IS_TERMUX", True)
    monkeypatch.setattr(manager, "safe_mount", lambda src, dst, **kw: events.append(("bind", dst)))
    monkeypatch.setattr(manager, "make_rslave", lambda *a, **kw: False)
    monkeypatch.setattr(manager, "safe_unmount", lambda dst, **kw: events.append(("unmount", dst)))

    with pytest.raises(MountError, match="propagation"):
        isolation.apply_bind_mounts(
            str(tmp_path),
            [("/system", target), ("/other", str(tmp_path / "system/bin"))],
            best_effort_sources=frozenset({"/system"}),
        )
    monkeypatch.setattr(manager, "IS_TERMUX", True)
    mounts = [str(tmp_path / "system/bin"), target]
    monkeypatch.setattr(manager, "get_active_mounts", lambda *a, **kw: mounts)
    with pytest.raises(MountError, match="propagation"):
        manager.unmount_all(str(tmp_path))
    assert events == [("bind", target)]


def test_termux_cleanup_isolates_stale_mount_trees_before_unmounting(monkeypatch):
    manager = isolation.mount_manager
    mounts = ["/r/system/bin/sub", "/r/system/bin", "/r/system-other", "/r/system", "/r/apex/a", "/r/apex"]
    events = []
    monkeypatch.setattr(manager, "IS_TERMUX", True)
    monkeypatch.setattr(manager, "get_active_mounts", lambda *a, **kw: mounts)
    monkeypatch.setattr(manager, "make_rslave", lambda dst, **kw: events.append(("protect", dst)) or True)
    monkeypatch.setattr(manager, "safe_unmount", lambda dst, **kw: events.append(("unmount", dst)))

    manager.unmount_all("/r")

    assert events[:2] == [("protect", "/r/apex"), ("protect", "/r/system")]
    assert events[2:] == [("unmount", path) for path in mounts]
