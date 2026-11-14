"""T13: the approval key file is created restricted, checked before use, and refused when it is not restricted to the current user.

Real files in temporary folders and the real Windows security API; the identity comes from the process token, so a missing or spoofed
USERNAME changes nothing. The Windows tests check the result with `icacls` and `whoami`, not with the code under test.
"""

import ctypes
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from veilgate import approval_auth
from veilgate.approval_auth import ApprovalAuthError, load_approval_key
from veilgate.security import file_access

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows access lists")
BUILTIN_USERS = "*S-1-5-32-545"
EVERYONE = "*S-1-1-0"


def icacls(path: Path, *args: str) -> str:
    done = subprocess.run(["icacls", str(path), *args], capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stdout + done.stderr
    return done.stdout


def entries(path: Path) -> list[str]:
    """The access entries icacls reports for the file, e.g. 'NAME:(F)' ('(I)' marks an inherited one)."""
    return re.findall(r"\S+:\([^\n]*", icacls(path).replace(str(path), ""))


def our_sid() -> str:
    return subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True, check=True).stdout.split(",")[1].strip().strip('"')


@windows_only
def test_the_identity_is_the_sid_of_the_process_token() -> None:
    assert file_access.current_user_sid() == our_sid()


@windows_only
@pytest.mark.parametrize("username", [None, "", "Administrator", "SYSTEM", "Everyone", "no_such_account_zz"])
def test_a_missing_or_spoofed_username_changes_nothing(monkeypatch: pytest.MonkeyPatch, username: str | None) -> None:
    if username is None:
        monkeypatch.delenv("USERNAME", raising=False)
    else:
        monkeypatch.setenv("USERNAME", username)
    key = load_approval_key()
    path = approval_auth._key_file()
    listed = entries(path)
    assert path.read_text(encoding="ascii") == key.hex()
    assert len(listed) == 1 and listed[0].endswith("(F)") and "(I)" not in listed[0], listed  # one entry, full control, nothing inherited
    assert file_access.access_problem(path) is None


@windows_only
def test_the_key_is_written_only_after_the_file_is_restricted(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []
    real = file_access.access_problem

    def spy(path: Path) -> str | None:
        seen.append(path.read_text(encoding="ascii"))  # what the file holds at the moment it is checked
        return real(path)

    monkeypatch.setattr(file_access, "access_problem", spy)
    load_approval_key()
    assert seen == [""]


def test_a_failure_to_set_the_access_leaves_no_key_and_no_file(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(_path: Path) -> None:
        raise PermissionError("access denied")

    monkeypatch.setattr(file_access, "restrict_to_current_user", refuse)
    with pytest.raises(ApprovalAuthError, match="restricted to your account"):
        load_approval_key()
    assert not approval_auth._key_file().exists()


@windows_only
def test_a_restriction_that_reports_success_but_did_nothing_is_caught_by_the_check(monkeypatch: pytest.MonkeyPatch) -> None:
    held: list[str] = []
    real = file_access.access_problem

    def spy(path: Path) -> str | None:
        held.append(path.read_text(encoding="ascii"))
        return real(path)

    monkeypatch.setattr(file_access, "restrict_to_current_user", lambda _path: None)  # the old failure: nothing set, nothing noticed
    monkeypatch.setattr(file_access, "access_problem", spy)
    with pytest.raises(ApprovalAuthError, match="not restricted to your account"):
        load_approval_key()
    assert held == [""]  # the key was never written into the unrestricted file
    assert not approval_auth._key_file().exists()


@windows_only
@pytest.mark.parametrize(
    "loosen",
    [
        pytest.param(lambda p: icacls(p, "/grant", f"{BUILTIN_USERS}:R"), id="users-can-read"),
        pytest.param(lambda p: icacls(p, "/grant", f"{EVERYONE}:R"), id="everyone-can-read"),
        pytest.param(lambda p: icacls(p, "/inheritance:e"), id="inheritance-switched-back-on"),
    ],
)
def test_an_existing_key_file_that_was_loosened_is_refused_and_left_as_it_is(loosen) -> None:  # type: ignore[no-untyped-def]
    key = load_approval_key()
    path = approval_auth._key_file()
    loosen(path)
    before = (path.read_bytes(), entries(path))
    with pytest.raises(ApprovalAuthError, match="not restricted to your account"):
        load_approval_key()
    assert (path.read_bytes(), entries(path)) == before  # not used, not repaired in place, not deleted
    assert key.hex() == path.read_text(encoding="ascii")


@windows_only
def test_a_key_file_made_by_hand_with_the_folders_access_is_refused() -> None:
    path = approval_auth._key_file()
    path.parent.mkdir(parents=True)
    path.write_text("ab" * 32, encoding="ascii")  # a perfectly valid key in a file that inherited its access
    with pytest.raises(ApprovalAuthError, match="not restricted to your account"):
        load_approval_key()


@windows_only
def test_deleting_a_refused_file_gives_a_new_key_that_is_restricted() -> None:
    key = load_approval_key()
    path = approval_auth._key_file()
    icacls(path, "/grant", f"{BUILTIN_USERS}:R")
    with pytest.raises(ApprovalAuthError):
        load_approval_key()
    path.unlink()
    new_key = load_approval_key()
    assert new_key != key and file_access.access_problem(path) is None


@windows_only
def test_the_checker_names_what_is_wrong() -> None:
    load_approval_key()
    path = approval_auth._key_file()
    assert file_access.access_problem(path) is None
    icacls(path, "/grant", f"{BUILTIN_USERS}:R")
    assert "2 entries" in str(file_access.access_problem(path))
    icacls(path, "/inheritance:e")
    assert file_access.access_problem(path) is not None
    path.unlink()
    assert "cannot be read" in str(file_access.access_problem(path))


@windows_only
def test_win32_error_codes_come_back_as_oserror_with_the_code(tmp_path: Path) -> None:
    """GetNamedSecurityInfoW and SetNamedSecurityInfoW return the error code itself (Learn), not GetLastError: it must reach the caller."""
    missing = tmp_path / "nope.key"
    with pytest.raises(OSError) as raised:
        file_access.restrict_to_current_user(missing)
    assert raised.value.winerror == 2  # ERROR_FILE_NOT_FOUND
    problem = file_access.access_problem(missing)
    assert problem is not None and "cannot be read" in problem


@windows_only
def test_a_null_access_list_is_never_applied(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Learn: present=TRUE with a NULL DACL means everyone is allowed. A real list is expected, so the code must stop before setting it."""
    path = tmp_path / "f.key"
    path.write_text("x", encoding="ascii")
    before = file_access._read_sddl(path)

    def null_dacl(descriptor: object, present: Any, dacl: Any, defaulted: object) -> int:  # noqa: ARG001
        present._obj.value = 1  # present, but the pointer stays NULL
        return 1

    monkeypatch.setattr(file_access._advapi32, "GetSecurityDescriptorDacl", null_dacl)
    with pytest.raises(OSError, match="absent or NULL"):
        file_access.restrict_to_current_user(path)
    assert file_access._read_sddl(path) == before  # nothing was set


@windows_only
def test_a_size_query_that_does_not_fail_as_documented_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """Learn: with a NULL buffer GetTokenInformation reports the size; the code requires that answer (ERROR_INSUFFICIENT_BUFFER, a size) and nothing else."""
    monkeypatch.setattr(file_access._advapi32, "GetTokenInformation", lambda *_args: 1)
    with pytest.raises(OSError, match="unexpected answer"):
        file_access.current_user_sid()


class _Counters(ctypes.Structure):  # PROCESS_MEMORY_COUNTERS_EX, member order as on Microsoft Learn
    _fields_ = [
        ("cb", ctypes.c_uint32), ("PageFaultCount", ctypes.c_uint32), ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t), ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t), ("PrivateUsage", ctypes.c_size_t),
    ]


def process_usage() -> tuple[int, int]:
    """(private bytes, open handles) of this process, from the operating system (K32GetProcessMemoryInfo, GetProcessHandleCount)."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    me = kernel32.GetCurrentProcess
    me.restype = ctypes.c_void_p
    counters = _Counters()
    counters.cb = ctypes.sizeof(counters)
    kernel32.K32GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.POINTER(_Counters), ctypes.c_uint32]
    assert kernel32.K32GetProcessMemoryInfo(me(), ctypes.byref(counters), counters.cb)
    handles = ctypes.c_uint32()
    kernel32.GetProcessHandleCount.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
    assert kernel32.GetProcessHandleCount(me(), ctypes.byref(handles))
    return counters.PrivateUsage, handles.value


@windows_only
def test_the_windows_calls_free_everything_they_allocate(tmp_path: Path) -> None:
    """20000 rounds of every allocating path (token handle, SID string, security descriptor, SDDL string, DACL descriptor) must not grow the process."""
    path = tmp_path / "leak.key"
    path.write_text("x", encoding="ascii")
    file_access.restrict_to_current_user(path)

    def round_trip() -> None:
        file_access.current_user_sid()
        assert file_access.access_problem(path) is None
        file_access.restrict_to_current_user(path)

    for _ in range(300):  # warm up: allocator pools, caches
        round_trip()
    bytes_before, handles_before = process_usage()
    for _ in range(20000):
        round_trip()
    bytes_after, handles_after = process_usage()
    assert handles_after - handles_before < 20, (handles_before, handles_after)  # an unclosed token handle would add 20000
    assert bytes_after - bytes_before < 512 * 1024, (bytes_before, bytes_after)  # measured on correct code: at most ~70 KB; the smallest buffer left unfreed adds over 1 MB


def test_a_key_in_the_keyring_is_used_and_a_loose_file_beside_it_is_never_looked_at(monkeypatch: pytest.MonkeyPatch) -> None:
    class Holding:
        @staticmethod
        def get_password(service: str, username: str) -> str:  # noqa: ARG004
            return "cd" * 32

    path = approval_auth._key_file()
    path.parent.mkdir(parents=True)
    path.write_text("ab" * 32, encoding="ascii")  # an unrestricted file: would be refused if the file were consulted first
    monkeypatch.setattr(approval_auth, "keyring", Holding)
    assert load_approval_key() == bytes.fromhex("cd" * 32)


@windows_only
@pytest.mark.parametrize(
    ("sddl", "expected"),
    [
        ("O:{sid}D:P(A;;FA;;;{sid})", None),
        ("O:BAD:P(A;;FA;;;{sid})", None),  # an elevated process owns what it creates as the Administrators group
        ("O:{sid}D:(A;;FA;;;{sid})", "inherits access"),  # the same single entry, but not protected: it follows its folder
        ("O:{sid}D:AI(A;;FA;;;{sid})", "inherits access"),
        ("O:{sid}D:PAI(A;;FA;;;{sid})", None),  # protected and auto-inherited: still protected
        ("O:{sid}D:P(A;;FA;;;{sid})(A;;FR;;;BU)", "2 entries"),
        ("O:{sid}D:P(A;;FA;;;S-1-5-21-1-2-3-999)", "not full control for the current user"),
        ("O:{sid}D:P(A;;FR;;;{sid})", "not full control for the current user"),
        ("O:{sid}D:P(D;;FA;;;{sid})", "not full control for the current user"),
        ("O:{sid}D:P(A;OICI;FA;;;{sid})", "not full control for the current user"),
        ("O:{sid}D:P", "0 entries"),
        ("O:{sid}D:NO_ACCESS_CONTROL", "no usable access list"),
        ("O:S-1-5-21-1-2-3-999D:P(A;;FA;;;{sid})", "is owned by"),
        ("O:SYD:P(A;;FA;;;{sid})", "is owned by"),
        ("O:{sid}D:P(A;;FA;;;{sid};extra)", "not full control"),  # a seventh field: a resource attribute, not the plain entry we write
        ("O:{sid}D:P(XA;;FA;;;{sid};(Member_of {{SID(BA)}}))", "no usable access list"),  # a conditional ACE: nested parentheses, never guessed at
    ],
)
def test_the_checker_judges_exact_access_lists(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, sddl: str, expected: str | None) -> None:
    sid = file_access.current_user_sid()
    monkeypatch.setattr(file_access, "_read_sddl", lambda _path: sddl.format(sid=sid))
    problem = file_access.access_problem(tmp_path / "any")
    assert (problem is None) if expected is None else (problem is not None and expected in problem), problem


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
def test_posix_refuses_a_key_file_open_to_the_group() -> None:  # not run on the machine this was written on
    key = load_approval_key()
    path = approval_auth._key_file()
    assert path.stat().st_mode & 0o077 == 0
    path.chmod(0o640)
    with pytest.raises(ApprovalAuthError, match="not restricted to your account"):
        load_approval_key()
    assert key.hex() == path.read_text(encoding="ascii")


# SDDL prints well-known accounts as aliases. A CI runner runs as the built-in Administrator (RID 500), which comes back as `LA`: the file was
# restricted to the right account and the text comparison refused it, which failed 206 tests on the Windows runners.
@windows_only
@pytest.mark.parametrize(
    ("sddl", "expected"),
    [
        ("O:LAD:P(A;;FA;;;LA)", None),  # the built-in Administrator, owner and entry in alias form
        ("O:BAD:P(A;;FA;;;LA)", None),
        ("O:LAD:P(A;;FA;;;S-1-5-21-1-2-3-500)", "not full control for the current user"),  # another machine's Administrator is another account
        ("O:LAD:P(A;;FA;;;LG)", "not full control for the current user"),  # the Guest account (RID 501)
        ("O:LAD:P(A;;FR;;;LA)", "not full control for the current user"),  # right account, not full control
        ("O:LGD:P(A;;FA;;;LA)", "is owned by"),
        ("O:LAD:P(A;;FA;;;ZZ)", "not full control for the current user"),  # text the system cannot resolve never matches
    ],
)
def test_an_alias_for_the_current_account_is_recognised_and_no_other_alias_is(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, sddl: str, expected: str | None) -> None:
    administrator = file_access._canonical_sid("LA")
    assert re.fullmatch(r"S-1-5-21-\d+-\d+-\d+-500", administrator), administrator
    monkeypatch.setattr(file_access, "current_user_sid", lambda: administrator)  # as if the process ran as the built-in Administrator
    monkeypatch.setattr(file_access, "_read_sddl", lambda _path: sddl)
    problem = file_access.access_problem(tmp_path / "any")
    assert (problem is None) if expected is None else (problem is not None and expected in problem), problem


@windows_only
def test_an_ordinary_account_does_not_pass_as_the_alias_of_another(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    ours = file_access.current_user_sid()
    if ours == file_access._canonical_sid("LA"):
        pytest.skip("this test runs as the built-in Administrator, where LA is the current account")
    monkeypatch.setattr(file_access, "_read_sddl", lambda _path: f"O:{ours}D:P(A;;FA;;;LA)")
    problem = file_access.access_problem(tmp_path / "any")
    assert problem is not None and "not full control for the current user" in problem
