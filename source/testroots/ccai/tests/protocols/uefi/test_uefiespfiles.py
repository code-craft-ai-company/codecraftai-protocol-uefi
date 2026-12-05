"""
    .. module:: test_uefiespfiles
    :platform: Darwin, Linux, Unix, Windows
    :synopsis: Unit tests for :class:`EspFileProvider` and its private
               transport-specific backends.  Uses an in-process ``_FakeAgent``
               that records ``run_cmd`` calls and returns canned
               ``(status, stdout, stderr)`` tuples so the backends never
               touch a real serial port, BMC, or SSH session.

    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>

"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


from ccai import testbase

import base64
import os
import shlex
import tempfile

from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from ccai.errors.exceptions import ConfigurationError

from ccai.protocols.uefi.uefiaspects import UefiCmdAspects
from ccai.protocols.uefi.uefiexceptions import UefiError

from ccai.protocols.uefi.uefiespfiles import (
    DEFAULT_CHUNK_SIZE,
    DEFAULT_ESP_MOUNT,
    DEFAULT_VOLUME_ALIAS,
    EspDirEntry,
    EspFileProvider,
    MAX_CHUNK_SIZE,
    MIN_CHUNK_SIZE,
    _from_shell_path,
    _HostOsEspBackend,
    _RedfishEspBackend,
    _ShellEspBackend,
    _to_shell_path,
)


# ---------------------------------------------------------------------------
# Fake UefiAgent
# ---------------------------------------------------------------------------


class _FakeAgent:
    """
        Minimal stand-in for :class:`UefiAgent`.  Records every ``run_cmd``
        invocation and returns canned ``(status, stdout, stderr)`` tuples
        supplied by the test.
    """

    def __init__(self, transport_kind: str,
                       responder: Optional[Callable[[str], Tuple[int, str, str]]] = None) -> None:
        """
            Capture the configured transport kind and optional responder.

            :param transport_kind: Transport kind selector string.
            :param responder: Callable mapping a command string to a
                              canned ``(status, stdout, stderr)`` tuple.
        """
        self.transport_kind: str = transport_kind
        self._responder: Optional[Callable[[str], Tuple[int, str, str]]] = responder
        self.calls: List[Dict[str, Any]] = []
        self._default_return: Tuple[int, str, str] = (0, "", "")
        return

    def set_default(self, value: Tuple[int, str, str]) -> None:
        """
            Replace the default ``run_cmd`` return tuple used when the
            responder returns ``None`` or is not supplied.

            :param value: The new default ``(status, stdout, stderr)``.
        """
        self._default_return = value
        return

    def run_cmd(self, command: str,
                      exp_status: Union[int, Tuple[int, ...]] = 0,
                      user: Optional[str] = None,
                      aspects: Optional[UefiCmdAspects] = None) -> Tuple[int, str, str]:
        """
            Record the call and return the canned response.

            :param command: The command string.
            :param exp_status: Acceptable status code (accepted for API compat).
            :param user: Optional user role (accepted for API compat).
            :param aspects: Optional aspects (accepted for API compat).

            :returns: A ``(status, stdout, stderr)`` three-tuple.
        """
        record = {
            "command": command,
            "exp_status": exp_status,
            "user": user,
            "aspects": aspects,
        }
        self.calls.append(record)

        if self._responder is not None:
            result = self._responder(command)
            if result is not None:
                rtnval = result
                return rtnval

        rtnval = self._default_return
        return rtnval


# ---------------------------------------------------------------------------
# Path helper tests
# ---------------------------------------------------------------------------


# ----------------------------------------------------------------------
# TestPathHelpers
# ----------------------------------------------------------------------

"""
    Exercises :func:`_to_shell_path` and :func:`_from_shell_path`.
"""

def test_to_shell_path_posix_input() -> None:
    """POSIX path with no alias gains the default alias and flipped separators."""
    result = _to_shell_path(posix_path="/EFI/BOOT/foo")
    testbase.assert_equal(result, "FS0:\\EFI\\BOOT\\foo")
    return

def test_to_shell_path_preserves_existing_alias() -> None:
    """FS#: / BLK#: prefixes are preserved verbatim."""
    result = _to_shell_path(posix_path="FS1:/EFI/BOOT")
    testbase.assert_equal(result, "FS1:\\EFI\\BOOT")

    result2 = _to_shell_path(posix_path="BLK2:\\bin")
    testbase.assert_equal(result2, "BLK2:\\bin")
    return

def test_to_shell_path_custom_alias() -> None:
    """Custom volume alias is applied when no alias is present in the input."""
    result = _to_shell_path(posix_path="/foo", volume_alias="FS3:")
    testbase.assert_equal(result, "FS3:\\foo")
    return

def test_to_shell_path_rejects_parent_traversal() -> None:
    """``..`` segments raise :class:`UefiError`."""
    with testbase.raises(UefiError):
        _to_shell_path(posix_path="/EFI/../secret")
    return

def test_to_shell_path_rejects_none() -> None:
    """``None`` input raises :class:`UefiError`."""
    with testbase.raises(UefiError):
        _to_shell_path(posix_path=None)  # type: ignore[arg-type]
    return

def test_from_shell_path_roundtrip() -> None:
    """Inverse of _to_shell_path drops the alias and flips separators."""
    result = _from_shell_path(shell_path="FS0:\\EFI\\BOOT\\foo")
    testbase.assert_equal(result, "/EFI/BOOT/foo")
    return

def test_from_shell_path_no_alias() -> None:
    """A path without an alias still flips separators and gains a leading /."""
    result = _from_shell_path(shell_path="\\EFI\\BOOT")
    testbase.assert_equal(result, "/EFI/BOOT")
    return

def test_from_shell_path_blk_alias() -> None:
    """BLK#: alias is stripped as well."""
    result = _from_shell_path(shell_path="BLK3:\\bin\\foo")
    testbase.assert_equal(result, "/bin/foo")
    return


# ---------------------------------------------------------------------------
# EspFileProvider construction / dispatch
# ---------------------------------------------------------------------------


# ----------------------------------------------------------------------
# TestProviderDispatch
# ----------------------------------------------------------------------

"""
    Assert the facade selects the correct backend per transport kind.
"""

def test_serial_dispatches_to_shell_backend() -> None:
    agent = _FakeAgent(transport_kind="serial")
    provider = EspFileProvider(agent=agent)
    testbase.assert_true(isinstance(provider._backend, _ShellEspBackend))
    return

def test_ipmi_sol_dispatches_to_shell_backend() -> None:
    agent = _FakeAgent(transport_kind="ipmi-sol")
    provider = EspFileProvider(agent=agent)
    testbase.assert_true(isinstance(provider._backend, _ShellEspBackend))
    return

def test_ssh_host_dispatches_to_host_os_backend() -> None:
    agent = _FakeAgent(transport_kind="ssh-host")
    provider = EspFileProvider(agent=agent)
    testbase.assert_true(isinstance(provider._backend, _HostOsEspBackend))
    return

def test_redfish_dispatches_to_redfish_backend() -> None:
    agent = _FakeAgent(transport_kind="redfish")
    provider = EspFileProvider(agent=agent)
    testbase.assert_true(isinstance(provider._backend, _RedfishEspBackend))
    return

def test_unknown_transport_kind_raises() -> None:
    agent = _FakeAgent(transport_kind="bogus")
    with testbase.raises(ConfigurationError):
        EspFileProvider(agent=agent)
    return

def test_none_agent_raises() -> None:
    with testbase.raises(ConfigurationError):
        EspFileProvider(agent=None)
    return

def test_missing_transport_kind_raises() -> None:
    """An agent without ``transport_kind`` or ``_transport_kind`` is rejected."""
    class _BrokenAgent:
        def run_cmd(self, command: str,
                          aspects: Optional[UefiCmdAspects] = None) -> Tuple[int, str, str]:
            rtnval: Tuple[int, str, str] = (0, "", "")
            return rtnval

    with testbase.raises(ConfigurationError):
        EspFileProvider(agent=_BrokenAgent())
    return

def test_invalid_chunk_size_too_small() -> None:
    agent = _FakeAgent(transport_kind="serial")
    with testbase.raises(ConfigurationError):
        EspFileProvider(agent=agent, chunk_size=MIN_CHUNK_SIZE - 1)
    return

def test_invalid_chunk_size_too_large() -> None:
    agent = _FakeAgent(transport_kind="serial")
    with testbase.raises(ConfigurationError):
        EspFileProvider(agent=agent, chunk_size=MAX_CHUNK_SIZE + 1)
    return

def test_default_chunk_size_accepted() -> None:
    agent = _FakeAgent(transport_kind="serial")
    provider = EspFileProvider(agent=agent, chunk_size=DEFAULT_CHUNK_SIZE)
    testbase.assert_equal(provider._chunk_size, DEFAULT_CHUNK_SIZE)
    return

def test_invalid_esp_mount_raises() -> None:
    agent = _FakeAgent(transport_kind="ssh-host")
    with testbase.raises(ConfigurationError):
        EspFileProvider(agent=agent, esp_mount="")
    return

def test_invalid_volume_alias_raises() -> None:
    agent = _FakeAgent(transport_kind="serial")
    with testbase.raises(ConfigurationError):
        EspFileProvider(agent=agent, volume_alias="")
    return

def test_invalid_depth_raises() -> None:
    agent = _FakeAgent(transport_kind="serial")
    provider = EspFileProvider(agent=agent)
    with testbase.raises(ConfigurationError):
        provider.directory_tree(path="/EFI", depth=-1)
    return


# ---------------------------------------------------------------------------
# Shell backend tests
# ---------------------------------------------------------------------------


_SHELL_LS_OUTPUT_ROOT = os.linesep.join([
    "Directory of: FS0:\\EFI",
    "",
    "10/01/2025  12:00     <DIR>            BOOT",
    "10/01/2025  12:00     <DIR>            fedora",
    "10/01/2025  12:00              512     grubx64.efi",
    "    1 File(s)          512 bytes",
    "    2 Dir(s)",
])

_SHELL_LS_OUTPUT_BOOT = os.linesep.join([
    "Directory of: FS0:\\EFI\\BOOT",
    "",
    "10/01/2025  12:00          1048576     BOOTX64.EFI",
    "    1 File(s)      1048576 bytes",
])


# ----------------------------------------------------------------------
# TestShellBackend
# ----------------------------------------------------------------------

"""
    Tests the UEFI Shell backend using ``_FakeAgent`` captured outputs.
"""

def _make_provider_test_shell_backend(responder: Callable[[str], Tuple[int, str, str]],
                         chunk_size: int = DEFAULT_CHUNK_SIZE) -> Tuple[EspFileProvider, _FakeAgent]:
    """
        Build a provider whose ``_ShellEspBackend`` is driven by
        ``responder``.

        :param responder: Callable from command string to
                          ``(status, stdout, stderr)`` tuple.
        :param chunk_size: Streaming chunk size.

        :returns: ``(provider, fake_agent)`` tuple.
    """
    agent = _FakeAgent(transport_kind="serial", responder=responder)
    provider = EspFileProvider(agent=agent, chunk_size=chunk_size)
    rtnval = (provider, agent)
    return rtnval

def test_directory_parses_ls_output() -> None:
    """``directory`` returns a mapping of names -> EspDirEntry."""

    def responder(command: str) -> Tuple[int, str, str]:
        rtnval: Tuple[int, str, str] = (0, _SHELL_LS_OUTPUT_ROOT, "")
        return rtnval

    provider, _agent = _make_provider_test_shell_backend(responder=responder)
    entries = provider.directory(path="/EFI")

    testbase.assert_true("BOOT" in entries)
    testbase.assert_true("fedora" in entries)
    testbase.assert_true("grubx64.efi" in entries)

    testbase.assert_true(entries["BOOT"].is_directory)
    testbase.assert_false(entries["grubx64.efi"].is_directory)
    testbase.assert_equal(entries["grubx64.efi"].size, 512)
    return

def test_directory_parses_edk2_rows_with_spaces_in_names() -> None:
    """
        MYT-582: EDK2 'ls' rows end with the full name; a name containing
        spaces must not be cut to its last word.
    """
    def row(is_dir: bool, size: int, name: str) -> str:
        rtnval = "{} {:>5} {:1} {:>11}  {}".format(
            "10/20/2026  02:21", "<DIR>" if is_dir else "", " ", "{:,}".format(size), name)
        return rtnval

    listing = "\r\n".join([
        "Directory of: FS0:\\EFI\\",
        row(True, 0, "."),
        row(True, 0, ".."),
        row(True, 0, "BOOT"),
        row(False, 1234567, "shellx64.efi"),
        row(False, 42, "My Notes.txt"),
        "          2 File(s)   1,234,609 bytes",
        "          3 Dir(s)",
    ])

    def responder(command: str) -> Tuple[int, str, str]:
        rtnval: Tuple[int, str, str] = (0, listing, "")
        return rtnval

    provider, _agent = _make_provider_test_shell_backend(responder=responder)
    entries = provider.directory(path="/EFI")

    testbase.assert_equal(sorted(entries), ["BOOT", "My Notes.txt", "shellx64.efi"])
    testbase.assert_true(entries["BOOT"].is_directory)
    testbase.assert_equal(entries["shellx64.efi"].size, 1234567)
    testbase.assert_true(provider.file_exists(path="/EFI/My Notes.txt"))
    return

def test_directory_nonzero_status_raises() -> None:

    def responder(command: str) -> Tuple[int, str, str]:
        rtnval: Tuple[int, str, str] = (1, "", "path not found")
        return rtnval

    provider, _agent = _make_provider_test_shell_backend(responder=responder)
    with testbase.raises(UefiError):
        provider.directory(path="/nope")
    return

def test_directory_access_denied_raises() -> None:

    def responder(command: str) -> Tuple[int, str, str]:
        rtnval: Tuple[int, str, str] = (0, "Access Denied", "")
        return rtnval

    provider, _agent = _make_provider_test_shell_backend(responder=responder)
    with testbase.raises(UefiError):
        provider.directory(path="/EFI")
    return

def test_file_exists_true() -> None:

    def responder(command: str) -> Tuple[int, str, str]:
        rtnval: Tuple[int, str, str] = (0, _SHELL_LS_OUTPUT_ROOT, "")
        return rtnval

    provider, _agent = _make_provider_test_shell_backend(responder=responder)
    testbase.assert_true(provider.file_exists(path="/EFI/grubx64.efi"))
    return

def test_file_exists_false_for_directory() -> None:

    def responder(command: str) -> Tuple[int, str, str]:
        rtnval: Tuple[int, str, str] = (0, _SHELL_LS_OUTPUT_ROOT, "")
        return rtnval

    provider, _agent = _make_provider_test_shell_backend(responder=responder)
    testbase.assert_false(provider.file_exists(path="/EFI/BOOT"))
    return

def test_file_exists_missing() -> None:

    def responder(command: str) -> Tuple[int, str, str]:
        rtnval: Tuple[int, str, str] = (0, _SHELL_LS_OUTPUT_ROOT, "")
        return rtnval

    provider, _agent = _make_provider_test_shell_backend(responder=responder)
    testbase.assert_false(provider.file_exists(path="/EFI/nothing.efi"))
    return

def test_directory_exists_true() -> None:

    def responder(command: str) -> Tuple[int, str, str]:
        rtnval: Tuple[int, str, str] = (0, _SHELL_LS_OUTPUT_ROOT, "")
        return rtnval

    provider, _agent = _make_provider_test_shell_backend(responder=responder)
    testbase.assert_true(provider.directory_exists(path="/EFI/BOOT"))
    testbase.assert_false(provider.directory_exists(path="/EFI/grubx64.efi"))
    return

def test_directory_exists_failed_listing_returns_false() -> None:

    def responder(command: str) -> Tuple[int, str, str]:
        rtnval: Tuple[int, str, str] = (1, "", "not found")
        return rtnval

    provider, _agent = _make_provider_test_shell_backend(responder=responder)
    testbase.assert_false(provider.directory_exists(path="/nope/missing"))
    return

def test_file_push_refuses_binary_transfer_over_the_shell() -> None:
    """
        MYT-154 (D20): the UEFI Shell has no byte-exact file write command
        ('espwrite' does not exist), so the shell backend refuses the push
        with a UefiError naming ssh-host / Redfish instead of deleting the
        destination and reporting success.
    """
    issued: List[str] = []

    def responder(command: str) -> Tuple[int, str, str]:
        issued.append(command)
        rtnval: Tuple[int, str, str] = (0, "", "")
        return rtnval

    provider, _agent = _make_provider_test_shell_backend(responder=responder)

    with tempfile.NamedTemporaryFile(delete=False) as tmp:
        tmp.write(b"MZ" + b"\x00" * 62)
        tmp_path = tmp.name
    try:
        with testbase.raises(UefiError) as cm:
            provider.file_push(local=tmp_path, remote="/EFI/BOOT/BOOTX64.EFI")
    finally:
        os.unlink(tmp_path)

    testbase.assert_true("ssh-host" in str(cm.exception))
    testbase.assert_true("Redfish" in str(cm.exception))
    # Nothing was sent to the target: in particular the old 'rm' is gone.
    testbase.assert_equal(issued, [])
    return

def test_file_push_missing_local_raises() -> None:
    provider, _agent = _make_provider_test_shell_backend(responder=lambda c: (0, "", ""))
    with testbase.raises(UefiError):
        provider.file_push(local="/tmp/does-not-exist-xyz", remote="/EFI/x")
    return

def test_file_pull_refuses_binary_transfer_over_the_shell() -> None:
    """
        MYT-154 (D20): ``type`` renders text and cannot reproduce a file's
        bytes; the shell backend refuses the pull.
    """
    issued: List[str] = []

    def responder(command: str) -> Tuple[int, str, str]:
        issued.append(command)
        rtnval: Tuple[int, str, str] = (0, "The UEFI shell payload.\n", "")
        return rtnval

    provider, _agent = _make_provider_test_shell_backend(responder=responder)

    with testbase.raises(UefiError) as cm:
        provider.file_pull(remote="/EFI/BOOT/hello.txt", local="/nonexistent/never-written")
    testbase.assert_true("ssh-host" in str(cm.exception))
    testbase.assert_equal(issued, [])
    return

def test_shell_file_delete_issues_rm_and_checks_status() -> None:
    """
        MYT-386: the provider exposes ``file_delete``; the shell backend
        issues ``rm -q`` and reports a failed removal.
    """
    issued: List[str] = []

    def responder(command: str) -> Tuple[int, str, str]:
        issued.append(command)
        if "missing" in command:
            rtnval: Tuple[int, str, str] = (0x0E, "rm: File not found - 'FS0:\\EFI\\missing.efi'", "")
            return rtnval
        rtnval = (0, "", "")
        return rtnval

    provider, _agent = _make_provider_test_shell_backend(responder=responder)
    provider.file_delete(path="/EFI/old.efi")
    testbase.assert_equal(issued, ["rm -q FS0:\\EFI\\old.efi"])

    with testbase.raises(UefiError):
        provider.file_delete(path="/EFI/missing.efi")
    return

def test_directory_tree_recurses() -> None:
    """directory_tree descends into subdirectories up to ``depth``."""

    def responder(command: str) -> Tuple[int, str, str]:
        tokens = command.split()
        if len(tokens) < 2:
            rtnval: Tuple[int, str, str] = (0, "", "")
            return rtnval
        target = tokens[-1]
        if target.endswith("EFI"):
            rtnval = (0, _SHELL_LS_OUTPUT_ROOT, "")
            return rtnval
        if target.endswith("BOOT"):
            rtnval = (0, _SHELL_LS_OUTPUT_BOOT, "")
            return rtnval
        rtnval = (0, "", "")
        return rtnval

    provider, _agent = _make_provider_test_shell_backend(responder=responder)
    tree = provider.directory_tree(path="/EFI", depth=1)

    testbase.assert_equal(tree["path"], "/EFI")
    testbase.assert_true("BOOT" in tree["entries"])
    testbase.assert_true("BOOT" in tree["children"])
    testbase.assert_true("BOOTX64.EFI" in tree["children"]["BOOT"]["entries"])
    return


# ---------------------------------------------------------------------------
# Host OS (ssh-host) backend tests
# ---------------------------------------------------------------------------


_POSIX_LS_OUTPUT = os.linesep.join([
    "total 8",
    "drwxr-xr-x 2 root root     4096 2025-10-01 12:00 BOOT",
    "-rw-r--r-- 1 root root     1024 2025-10-01 12:00 grubx64.efi",
])


# ----------------------------------------------------------------------
# TestHostOsBackend
# ----------------------------------------------------------------------

"""
    Tests the ssh-host backend using ``_FakeAgent`` canned responses.
"""

def _make_provider_test_host_os_backend(responder: Callable[[str], Tuple[int, str, str]],
                         chunk_size: int = DEFAULT_CHUNK_SIZE) -> Tuple[EspFileProvider, _FakeAgent]:
    agent = _FakeAgent(transport_kind="ssh-host", responder=responder)
    provider = EspFileProvider(agent=agent, chunk_size=chunk_size)
    rtnval = (provider, agent)
    return rtnval

def test_directory_parses_posix_ls() -> None:

    def responder(command: str) -> Tuple[int, str, str]:
        rtnval: Tuple[int, str, str] = (0, _POSIX_LS_OUTPUT, "")
        return rtnval

    provider, _agent = _make_provider_test_host_os_backend(responder=responder)
    entries = provider.directory(path="/EFI")

    testbase.assert_true("BOOT" in entries)
    testbase.assert_true(entries["BOOT"].is_directory)
    testbase.assert_true("grubx64.efi" in entries)
    testbase.assert_false(entries["grubx64.efi"].is_directory)
    testbase.assert_equal(entries["grubx64.efi"].size, 1024)
    return

def test_file_exists_probes_test_f() -> None:
    issued: List[str] = []

    def responder(command: str) -> Tuple[int, str, str]:
        issued.append(command)
        if command.startswith("test -f "):
            rtnval: Tuple[int, str, str] = (0, "", "")
            return rtnval
        rtnval = (1, "", "")
        return rtnval

    provider, _agent = _make_provider_test_host_os_backend(responder=responder)
    testbase.assert_true(provider.file_exists(path="/EFI/grubx64.efi"))
    testbase.assert_true(any("/boot/efi/EFI/grubx64.efi" in c for c in issued))
    return

def test_directory_exists_probes_test_d() -> None:

    def responder(command: str) -> Tuple[int, str, str]:
        if command.startswith("test -d "):
            rtnval: Tuple[int, str, str] = (0, "", "")
            return rtnval
        rtnval = (1, "", "")
        return rtnval

    provider, _agent = _make_provider_test_host_os_backend(responder=responder)
    testbase.assert_true(provider.directory_exists(path="/EFI"))
    return

def test_file_exists_nonexistent_returns_false() -> None:

    def responder(command: str) -> Tuple[int, str, str]:
        rtnval: Tuple[int, str, str] = (1, "", "")
        return rtnval

    provider, _agent = _make_provider_test_host_os_backend(responder=responder)
    testbase.assert_false(provider.file_exists(path="/EFI/nope"))
    return

def test_file_push_chunks_and_seeks() -> None:
    """file_push splits payload into ``chunk_size`` blocks with seek offsets."""
    issued: List[str] = []

    chunk_size = 4096
    payload = b"X" * (chunk_size * 3 + 10)

    def responder(command: str) -> Tuple[int, str, str]:
        issued.append(command)
        if command.startswith("wc -c "):
            # MYT-389: the push now confirms the remote size.
            rtnval: Tuple[int, str, str] = (0, "{}\n".format(len(payload)), "")
            return rtnval
        rtnval = (0, "", "")
        return rtnval

    provider, _agent = _make_provider_test_host_os_backend(
        responder=responder,
        chunk_size=chunk_size,
    )

    with tempfile.NamedTemporaryFile(delete=False) as tmp:
        tmp.write(payload)
        tmp_path = tmp.name
    try:
        provider.file_push(local=tmp_path, remote="/EFI/big.bin")
    finally:
        os.unlink(tmp_path)

    dd_cmds = [c for c in issued if "dd of=" in c]
    testbase.assert_equal(len(dd_cmds), 4)

    # Each dd command carries an explicit seek offset; offsets grow.
    offsets: List[int] = []
    for cmd in dd_cmds:
        marker = "seek="
        idx = cmd.find(marker)
        remainder = cmd[idx + len(marker):]
        seek_token = remainder.split(" ", 1)[0]
        offsets.append(int(seek_token))
    testbase.assert_equal(offsets, [0, chunk_size, chunk_size * 2, chunk_size * 3])
    return

def test_file_pull_decodes_base64() -> None:
    """file_pull decodes the remote base64 output back to bytes."""
    payload = b"binary-esp-content\x00\x01\x02"
    encoded = base64.b64encode(payload).decode("ascii")

    def responder(command: str) -> Tuple[int, str, str]:
        rtnval: Tuple[int, str, str] = (0, encoded, "")
        return rtnval

    provider, _agent = _make_provider_test_host_os_backend(responder=responder)

    local_handle = tempfile.NamedTemporaryFile(delete=False)
    local_handle.close()
    try:
        provider.file_pull(remote="/EFI/bin", local=local_handle.name)
        with open(local_handle.name, "rb") as stream:
            observed = stream.read()
        testbase.assert_equal(observed, payload)
    finally:
        os.unlink(local_handle.name)
    return

def test_file_pull_status_nonzero_raises() -> None:

    def responder(command: str) -> Tuple[int, str, str]:
        rtnval: Tuple[int, str, str] = (1, "", "cat: No such file")
        return rtnval

    provider, _agent = _make_provider_test_host_os_backend(responder=responder)
    local_handle = tempfile.NamedTemporaryFile(delete=False)
    local_handle.close()
    try:
        with testbase.raises(UefiError):
            provider.file_pull(remote="/EFI/missing", local=local_handle.name)
    finally:
        os.unlink(local_handle.name)
    return

def test_eacces_translation() -> None:

    def responder(command: str) -> Tuple[int, str, str]:
        rtnval: Tuple[int, str, str] = (1, "", "Permission denied")
        return rtnval

    provider, _agent = _make_provider_test_host_os_backend(responder=responder)
    with testbase.raises(UefiError):
        provider.directory(path="/EFI")
    return


def _host_temp_source(payload: bytes) -> str:
    handle, path = tempfile.mkstemp(prefix="uefi-esp-test-")
    with os.fdopen(handle, "wb") as stream:
        stream.write(payload)
    return path

def test_host_directory_tree_quotes_directory_names() -> None:
    """
        MYT-222: a directory name read back from the ESP stays a single
        shell word in the next command (no injection through names).
    """
    evil = "x'; touch /tmp/uefi-pwned; echo '"
    listing_root = (
        "total 4\n"
        "drwxr-xr-x 2 root root 4096 2026-12-01 10:00 {}\n".format(evil)
    )
    issued: List[str] = []

    def responder(command: str) -> Tuple[int, str, str]:
        issued.append(command)
        if command.startswith("ls ") and "uefi-pwned" not in command:
            rtnval: Tuple[int, str, str] = (0, listing_root, "")
            return rtnval
        rtnval = (0, "total 0\n", "")
        return rtnval

    provider, _agent = _make_provider_test_host_os_backend(responder=responder)
    provider.directory_tree(path="/EFI", depth=1)

    child_commands = [c for c in issued if "uefi-pwned" in c]
    testbase.assert_equal(len(child_commands), 1)
    tokens = shlex.split(child_commands[0])
    testbase.assert_equal(tokens[-1], "/boot/efi/EFI/" + evil)
    return

def test_host_commands_quote_paths_with_spaces_and_quotes() -> None:
    """
        MYT-222: every host command quotes its path as one shell word.
    """
    issued: List[str] = []

    def responder(command: str) -> Tuple[int, str, str]:
        issued.append(command)
        rtnval: Tuple[int, str, str] = (0, "", "")
        return rtnval

    provider, _agent = _make_provider_test_host_os_backend(responder=responder)
    odd = "/EFI/it's a dir/f.efi"
    provider.file_exists(path=odd)
    provider.directory_exists(path=odd)
    provider.file_delete(path=odd)

    for command in issued:
        tokens = shlex.split(command)
        testbase.assert_equal(tokens[-1], "/boot/efi/EFI/it's a dir/f.efi")
    return

def test_host_file_push_fails_when_chunk_write_fails() -> None:
    """
        MYT-389: a non-zero dd status ('No space left on device') fails
        the push instead of being counted as sent.
    """
    def responder(command: str) -> Tuple[int, str, str]:
        if " dd of=" in command:
            rtnval: Tuple[int, str, str] = (
                1, "", "dd: error writing '/boot/efi/EFI/x.efi': No space left on device")
            return rtnval
        rtnval = (0, "128\n", "")
        return rtnval

    provider, _agent = _make_provider_test_host_os_backend(responder=responder)
    source = _host_temp_source(payload=b"\x01" * 128)
    try:
        with testbase.raises(UefiError) as cm:
            provider.file_push(local=source, remote="/EFI/x.efi")
    finally:
        os.unlink(source)
    testbase.assert_true("No space left" in str(cm.exception))
    return

def test_host_file_push_fails_when_remote_size_differs() -> None:
    """
        MYT-389: the push confirms the remote byte count; a short file
        (for example a failed base64 decode in the pipeline) is reported.
    """
    def responder(command: str) -> Tuple[int, str, str]:
        if command.startswith("wc -c "):
            rtnval: Tuple[int, str, str] = (0, "64\n", "")
            return rtnval
        rtnval = (0, "", "")
        return rtnval

    provider, _agent = _make_provider_test_host_os_backend(responder=responder)
    source = _host_temp_source(payload=b"\x01" * 128)
    try:
        with testbase.raises(UefiError) as cm:
            provider.file_push(local=source, remote="/EFI/x.efi")
    finally:
        os.unlink(source)
    testbase.assert_true("byte-count mismatch" in str(cm.exception))
    return

def test_host_file_push_fails_when_truncate_fails() -> None:
    """
        MYT-389: the truncate step's status is checked.
    """
    def responder(command: str) -> Tuple[int, str, str]:
        if command.startswith(": > "):
            rtnval: Tuple[int, str, str] = (1, "", "sh: 1: cannot create: Read-only file system")
            return rtnval
        rtnval = (0, "", "")
        return rtnval

    provider, _agent = _make_provider_test_host_os_backend(responder=responder)
    source = _host_temp_source(payload=b"\x01" * 16)
    try:
        with testbase.raises(UefiError):
            provider.file_push(local=source, remote="/EFI/x.efi")
    finally:
        os.unlink(source)
    return

def test_host_file_delete_reports_failure() -> None:
    """
        MYT-386: ``file_delete`` on ssh-host runs ``rm -f --`` and checks
        the exit status.
    """
    def responder(command: str) -> Tuple[int, str, str]:
        rtnval: Tuple[int, str, str] = (1, "", "rm: cannot remove: Read-only file system")
        return rtnval

    provider, _agent = _make_provider_test_host_os_backend(responder=responder)
    with testbase.raises(UefiError):
        provider.file_delete(path="/EFI/x.efi")
    return


# ---------------------------------------------------------------------------
# Redfish backend tests
# ---------------------------------------------------------------------------


# ----------------------------------------------------------------------
# TestRedfishBackend
# ----------------------------------------------------------------------

"""
    Verifies every Redfish backend operation raises a clear
    unsupported-error message.
"""

def _make_provider_test_redfish_backend() -> EspFileProvider:
    agent = _FakeAgent(transport_kind="redfish")
    rtnval = EspFileProvider(agent=agent)
    return rtnval

def test_file_push_raises() -> None:
    provider = _make_provider_test_redfish_backend()
    with testbase.raises(UefiError) as cm:
        # provider.file_push validates local existence first, so feed a
        # real file to reach the backend dispatch.
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(b"x")
            tmp_path = tmp.name
        try:
            provider.file_push(local=tmp_path, remote="/EFI/x")
        finally:
            os.unlink(tmp_path)

    testbase.assert_true("Redfish ESP file operations not supported" in str(cm.exception))
    return

def test_file_pull_raises() -> None:
    provider = _make_provider_test_redfish_backend()
    with testbase.raises(UefiError) as cm:
        provider.file_pull(remote="/EFI/x", local="/tmp/out")
    testbase.assert_true("Redfish ESP file operations not supported" in str(cm.exception))
    return

def test_file_exists_raises() -> None:
    provider = _make_provider_test_redfish_backend()
    with testbase.raises(UefiError):
        provider.file_exists(path="/EFI/x")
    return

def test_directory_exists_raises() -> None:
    provider = _make_provider_test_redfish_backend()
    with testbase.raises(UefiError):
        provider.directory_exists(path="/EFI")
    return

def test_directory_raises() -> None:
    provider = _make_provider_test_redfish_backend()
    with testbase.raises(UefiError):
        provider.directory(path="/EFI")
    return

def test_directory_tree_raises() -> None:
    provider = _make_provider_test_redfish_backend()
    with testbase.raises(UefiError):
        provider.directory_tree(path="/EFI", depth=1)
    return


# ---------------------------------------------------------------------------
# Aspects passthrough tests
# ---------------------------------------------------------------------------


# ----------------------------------------------------------------------
# TestAspectsPassthrough
# ----------------------------------------------------------------------

"""
    Assert ``aspects=None`` substitutes the instance default.
"""

def test_aspects_none_uses_instance_default() -> None:
    captured: List[Optional[UefiCmdAspects]] = []

    def responder(command: str) -> Tuple[int, str, str]:
        rtnval: Tuple[int, str, str] = (0, "", "")
        return rtnval

    agent = _FakeAgent(transport_kind="ssh-host", responder=responder)

    # Wrap run_cmd to capture the effective aspects.
    original_run_cmd = agent.run_cmd

    def _wrapper(command: str,
                 exp_status: Union[int, Tuple[int, ...]] = 0,
                 user: Optional[str] = None,
                 aspects: Optional[UefiCmdAspects] = None) -> Tuple[int, str, str]:
        captured.append(aspects)
        rtnval = original_run_cmd(
            command=command,
            exp_status=exp_status,
            user=user,
            aspects=aspects,
        )
        return rtnval

    agent.run_cmd = _wrapper  # type: ignore[assignment]

    custom_aspects = UefiCmdAspects()
    provider = EspFileProvider(agent=agent, aspects=custom_aspects)

    # file_exists uses a single run_cmd.
    provider.file_exists(path="/EFI/x")

    testbase.assert_equal(len(captured), 1)
    testbase.assert_true(captured[0] is custom_aspects)
    return


# ---------------------------------------------------------------------------
# Defaults / constants sanity
# ---------------------------------------------------------------------------


# ----------------------------------------------------------------------
# TestDefaults
# ----------------------------------------------------------------------

"""
    Sanity-check the module-level defaults.
"""

def test_defaults() -> None:
    testbase.assert_equal(DEFAULT_ESP_MOUNT, "/boot/efi")
    testbase.assert_equal(DEFAULT_VOLUME_ALIAS, "FS0:")
    testbase.assert_equal(DEFAULT_CHUNK_SIZE, 65536)
    testbase.assert_equal(MIN_CHUNK_SIZE, 512)
    testbase.assert_equal(MAX_CHUNK_SIZE, 16 * 1024 * 1024)
    return

def test_esp_dir_entry_is_frozen() -> None:
    """`EspDirEntry` is a frozen dataclass."""
    entry = EspDirEntry(name="a", size=1, is_directory=False, modified=None)
    with testbase.raises(Exception):
        entry.name = "b"  # type: ignore[misc]
    return
