"""Owner-only files: set the access, and check it, from the process's own identity.

Windows: the identity is the user SID of the process token (never the USERNAME environment variable, which any parent can leave out or
set to anything); the access list is set and read back with the Win32 security API, so no external tool, no exit code to ignore.
POSIX: mode 0600 and the file owned by the current user.

`access_problem` is the check: it returns why a file is NOT restricted to the current user, or None when it is.

The Win32 declarations below follow the Microsoft Learn reference pages for each function (aclapi.h, sddl.h, securitybaseapi.h,
processthreadsapi.h, winbase.h, winnt.h). Where Learn gives a name but no number (the SECURITY_INFORMATION flags, TOKEN_QUERY, SDDL_REVISION_1),
the number is the one in the Windows headers; the tests prove each of them by behaviour (the token opens, the owner and the access list read back, the
list comes back protected).
"""

import os
import re
import stat
import sys
from pathlib import Path

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)  # use_last_error: ctypes.get_last_error() is then this call's GetLastError
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    _SE_FILE_OBJECT = 1  # SE_OBJECT_TYPE: SE_UNKNOWN_OBJECT_TYPE = 0, SE_FILE_OBJECT = 1 (Learn lists them in this order)
    _OWNER_INFO, _DACL_INFO, _PROTECTED_DACL = 0x1, 0x4, 0x80000000  # SECURITY_INFORMATION; PROTECTED = "the DACL cannot inherit ACEs"
    _SDDL_REVISION_1 = 1  # Learn: "currently this value must be SDDL_REVISION_1"
    _TOKEN_QUERY = 0x8  # Learn: "required to query an access token"
    _TOKEN_USER = 1  # TOKEN_INFORMATION_CLASS: "TokenUser, Value: 1", the buffer receives a TOKEN_USER (a SID_AND_ATTRIBUTES, its Sid pointer first)
    _ERROR_INSUFFICIENT_BUFFER = 122  # Learn: system error code 122 (0x7A)
    _OWNER_ADMINISTRATORS = ("BA", "S-1-5-32-544")  # a file made by an elevated process is owned by the group; administrators are outside the boundary anyway
    _FULL_CONTROL = ("FA", "0x1f01ff")  # SDDL "FA" = FILE_GENERIC_ALL per Learn's ACE-string table; the hex form of FILE_ALL_ACCESS is the same grant

    _kernel32.GetCurrentProcess.argtypes = []
    _kernel32.GetCurrentProcess.restype = wintypes.HANDLE  # a pseudo handle (-1): needs no CloseHandle, per Learn
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p  # NULL on success, the handle itself on failure (Learn)
    _advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    _advapi32.OpenProcessToken.restype = wintypes.BOOL
    _advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    _advapi32.GetTokenInformation.restype = wintypes.BOOL
    _advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    _advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    _advapi32.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
    _advapi32.ConvertStringSidToSidW.restype = wintypes.BOOL
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    _advapi32.GetSecurityDescriptorDacl.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL), ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL)]
    _advapi32.GetSecurityDescriptorDacl.restype = wintypes.BOOL
    _advapi32.SetNamedSecurityInfoW.argtypes = [wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    _advapi32.SetNamedSecurityInfoW.restype = wintypes.DWORD  # an error code (ERROR_SUCCESS = 0), not GetLastError
    _advapi32.GetNamedSecurityInfoW.argtypes = [wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    _advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD  # an error code, not GetLastError
    _advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR), ctypes.c_void_p]
    _advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL

    def _local_free(pointer: "ctypes.c_void_p | None") -> None:
        """Free a buffer the API allocated for us (Learn: free it with LocalFree). A failed free can only leak, so it is not raised."""
        _kernel32.LocalFree(pointer)

    def _local_free_string(text: "wintypes.LPWSTR") -> None:
        _local_free(ctypes.cast(text, ctypes.c_void_p))

    def current_user_sid() -> str:
        """The user SID of this process's token, as a string like S-1-5-21-..., from the operating system."""
        token = wintypes.HANDLE()
        if not _advapi32.OpenProcessToken(_kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            needed = wintypes.DWORD()
            answered = _advapi32.GetTokenInformation(token, _TOKEN_USER, None, 0, ctypes.byref(needed))  # the size query: must fail, naming the size
            error = ctypes.get_last_error()
            if answered or error != _ERROR_INSUFFICIENT_BUFFER or not needed.value:
                raise OSError(f"GetTokenInformation(TokenUser) gave an unexpected answer to the size query (result {answered}, error {error}, size {needed.value})")
            buffer = ctypes.create_string_buffer(needed.value)
            if not _advapi32.GetTokenInformation(token, _TOKEN_USER, buffer, needed, ctypes.byref(needed)):
                raise ctypes.WinError(ctypes.get_last_error())
            sid = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]  # TOKEN_USER starts with the SID pointer, which points into this buffer
            if not sid:
                raise OSError("the process token holds no user SID")
            text = wintypes.LPWSTR()
            if not _advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)):  # read while `buffer` is alive
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                return str(text.value)
            finally:
                _local_free_string(text)
        finally:
            _kernel32.CloseHandle(token)

    def _canonical_sid(account: str) -> str:
        """An account as the SDDL writer printed it (a SID string or an alias such as `LA`) in the form `current_user_sid` uses, S-1-5-21-...

        SDDL prints well-known accounts as aliases: the built-in Administrator (RID 500, what a CI runner runs as) comes back as `LA`, not as its
        SID, so comparing text refused a file that was correctly restricted. The operating system resolves the alias. Text it cannot resolve is
        returned unchanged, so it still never equals the user's SID (fails closed).
        """
        sid = ctypes.c_void_p()
        if not _advapi32.ConvertStringSidToSidW(account, ctypes.byref(sid)):
            return account
        try:
            text = wintypes.LPWSTR()
            if not _advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)):
                return account
            try:
                return str(text.value)
            finally:
                _local_free_string(text)
        finally:
            _local_free(sid)

    def _restrict_windows(path: Path) -> None:
        """Replace the file's access list with one protected entry: full control for the token's user, nothing inherited."""
        descriptor = ctypes.c_void_p()
        if not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(f"D:P(A;;FA;;;{current_user_sid()})", _SDDL_REVISION_1, ctypes.byref(descriptor), None):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            present, defaulted, dacl = wintypes.BOOL(), wintypes.BOOL(), ctypes.c_void_p()  # `dacl` points into `descriptor`: valid until it is freed below
            if not _advapi32.GetSecurityDescriptorDacl(descriptor, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)):
                raise ctypes.WinError(ctypes.get_last_error())
            if not present.value or not dacl.value:  # Learn: a NULL DACL allows everyone; an application expecting a real one must fail securely
                raise OSError("the access list built for the file is absent or NULL (a NULL list admits everyone)")
            name = ctypes.create_unicode_buffer(str(path))  # SetNamedSecurityInfoW takes a writable LPWSTR
            status = _advapi32.SetNamedSecurityInfoW(name, _SE_FILE_OBJECT, _DACL_INFO | _PROTECTED_DACL, None, None, dacl, None)
            if status:
                raise ctypes.WinError(status)
        finally:
            _local_free(descriptor)

    def _read_sddl(path: Path) -> str:
        """The file's owner and access list as an SDDL string, e.g. `O:S-1-5-21-..D:P(A;;FA;;;S-1-5-21-..)`."""
        security = ctypes.c_void_p()
        status = _advapi32.GetNamedSecurityInfoW(str(path), _SE_FILE_OBJECT, _OWNER_INFO | _DACL_INFO, None, None, None, None, ctypes.byref(security))
        if status:
            raise ctypes.WinError(status)
        try:
            text = wintypes.LPWSTR()
            if not _advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(security, _SDDL_REVISION_1, _OWNER_INFO | _DACL_INFO, ctypes.byref(text), None):
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                return str(text.value)
            finally:
                _local_free_string(text)
        finally:
            _local_free(security)

    def _windows_problem(path: Path) -> str | None:
        sid = current_user_sid()
        parts = re.fullmatch(r"O:(?P<owner>.+?)D:(?P<flags>[A-Z]*)(?P<aces>(?:\([^)]*\))*)", _read_sddl(path))
        if not parts:  # also what a conditional ACE (nested parentheses) or "NO_ACCESS_CONTROL" (a NULL list) looks like: refused, never guessed at
            return "it has no usable access list (an empty, absent or unfamiliar list)"
        entries = re.findall(r"\(([^)]*)\)", parts["aces"])
        if "P" not in parts["flags"]:
            return "it inherits access from its folder"
        if len(entries) != 1:
            return f"its access list has {len(entries)} entries instead of one"
        fields = entries[0].split(";")  # ace_type;ace_flags;rights;object_guid;inherit_object_guid;account_sid (a seventh field is a resource attribute)
        if len(fields) != 6 or (fields[0], fields[1], _canonical_sid(fields[5])) != ("A", "", sid) or fields[2] not in _FULL_CONTROL:
            return f"its only entry ({entries[0]}) is not full control for the current user ({sid})"
        if _canonical_sid(parts["owner"]) not in (sid, *_OWNER_ADMINISTRATORS):
            return f"it is owned by {parts['owner']}, who can change its access"
        return None


def _posix_problem(path: Path) -> str | None:
    status = path.stat()
    if status.st_uid != os.getuid():  # type: ignore[attr-defined,unused-ignore]  # POSIX only; the Windows type stubs have no getuid
        return "it is owned by another user"
    if stat.S_IMODE(status.st_mode) & 0o077:
        return f"its mode {oct(stat.S_IMODE(status.st_mode))} gives access to the group or others"
    return None


def restrict_to_current_user(path: Path) -> None:
    """Make an existing file accessible to the current user only. Raises OSError when it cannot be done."""
    if sys.platform == "win32":
        _restrict_windows(path)
    else:
        path.chmod(0o600)


def access_problem(path: Path) -> str | None:
    """Why the file is not restricted to the current user (None when it is). An access list that cannot be read counts as a problem."""
    try:
        return _windows_problem(path) if sys.platform == "win32" else _posix_problem(path)
    except (OSError, ValueError) as e:  # ValueError: a security descriptor of a shape not expected
        return f"its access cannot be read ({type(e).__name__}: {e})"
