"""
    .. module:: test_uefisession_integration
    :platform: Darwin, Linux, Unix, Windows
    :synopsis: Integration tests that drive :class:`UefiSession` through the
               REAL :class:`UefiBase` engine, the real
               ``default_client_factory`` and the real
               :class:`UefiShellClient`.  Only the layer-2 transport is an
               in-memory fake (no serial device, no BMC, no network).

               ``test_uefisession.py`` re-parents :class:`UefiSession` onto
               a stub base and replaces ``_build_transport`` on the class
               for the whole process.  :func:`_real_session_engine` puts the
               production pieces back for the duration of each test.

               :mod:`ccai.protocols.uefi.uefisession` is imported lazily
               (:func:`_session_module`): ``test_uefisession.py`` must be
               the first importer so that its stub base is the one the
               class is created with, whatever order modules are
               collected in.

    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>

"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


import contextlib
import types

from ccai import testbase

from typing import Any, Iterator, List
from unittest.mock import patch

from ccai.protocols.uefi import uefibase
from ccai.protocols.uefi.uefiaspects import ActionPattern, UefiCmdAspects
from ccai.protocols.uefi.uefibase import UefiBase
from ccai.protocols.uefi.uefiipmicredential import UefiIpmiCredential
from ccai.protocols.uefi.uefiipmisoltransport import UefiIpmiSolTransport
from ccai.protocols.uefi.uefiredfishcredential import UefiRedfishCredential
from ccai.protocols.uefi.uefiredfishtransport import UefiRedfishTransport
from ccai.protocols.uefi.uefiserialcredential import UefiSerialCredential
from ccai.protocols.uefi.uefiserialtransport import UefiSerialTransport

from ccai.tests.protocols.uefi.test_uefiagent_integration import (
    _FakeClock,
    _FakeConsoleTransport,
    _FakeShellTarget,
)


def _session_module() -> types.ModuleType:
    """
        Import :mod:`ccai.protocols.uefi.uefisession` at call time (see the
        module docstring).
    """
    from ccai.protocols.uefi import uefisession
    rtnval = uefisession
    return rtnval


@contextlib.contextmanager
def _real_session_engine(target: _FakeShellTarget) -> Iterator[List[_FakeConsoleTransport]]:
    """
        Run :class:`UefiSession` on the real :class:`UefiBase` and the real
        client factory; every transport the session builds is a
        :class:`_FakeConsoleTransport` bound to ``target``.

        :returns: The list the built transports are appended to.
    """
    uefisession = _session_module()
    UefiSession = uefisession.UefiSession
    built: List[_FakeConsoleTransport] = []

    def _build_fake_transport(self: Any, credential: Any, aspects: Any) -> _FakeConsoleTransport:
        transport = _FakeConsoleTransport(target=target)
        built.append(transport)
        return transport

    saved_bases = UefiSession.__bases__
    saved_base_name = uefisession.UefiBase
    saved_factory = uefisession.default_client_factory
    UefiSession.__bases__ = (UefiBase,)
    uefisession.UefiBase = UefiBase
    uefisession.default_client_factory = uefibase.default_client_factory
    try:
        with patch.object(UefiSession, "_build_transport", _build_fake_transport):
            yield built
    finally:
        UefiSession.__bases__ = saved_bases
        uefisession.UefiBase = saved_base_name
        uefisession.default_client_factory = saved_factory
    return


def _serial_session(aspects: UefiCmdAspects) -> Any:
    cred = UefiSerialCredential(device="socket://console.invalid:7001")
    rtnval = _session_module().UefiSession("target", cred, "serial", aspects=aspects)
    return rtnval


# ---------------------------------------------------------------------------
# MYT-069: transports are built with the arguments their constructors take
# ---------------------------------------------------------------------------

def test_session_builds_serial_transport() -> None:
    """
        MYT-069: the session passed ``host=`` to transports whose
        constructors take ``(credential, aspects)``.
    """
    cred = UefiSerialCredential(device="socket://console.invalid:7001")
    transport = _session_module().build_session_transport(transport_kind="serial", credential=cred, ssh_agent=None,
                                        aspects=UefiCmdAspects())
    testbase.assert_true(isinstance(transport, UefiSerialTransport))
    testbase.assert_false(transport.connected)
    return


def test_session_builds_redfish_transport() -> None:
    """
        MYT-069: redfish transport construction (no I/O happens here).
    """
    cred = UefiRedfishCredential(base_url="https://bmc.invalid/redfish/v1", username="u", password="p")
    transport = _session_module().build_session_transport(transport_kind="redfish", credential=cred, ssh_agent=None,
                                        aspects=UefiCmdAspects())
    testbase.assert_true(isinstance(transport, UefiRedfishTransport))
    return


def test_session_builds_ipmi_sol_transport() -> None:
    """
        MYT-069: IPMI-SOL transport construction (no process is started).
    """
    cred = UefiIpmiCredential(host="bmc.invalid", username="admin", password="pw")
    transport = _session_module().build_session_transport(transport_kind="ipmi-sol", credential=cred, ssh_agent=None,
                                        aspects=UefiCmdAspects())
    testbase.assert_true(isinstance(transport, UefiIpmiSolTransport))
    return


# ---------------------------------------------------------------------------
# MYT-070: run_cmd / reboot run on a real engine
# ---------------------------------------------------------------------------

def test_session_run_cmd_single_connected_call_dispatches() -> None:
    """
        MYT-070: ``run_cmd`` called ``self._run_cmd``, which did not exist.
    """
    target = _FakeShellTarget()
    aspects = UefiCmdAspects(action_pattern=ActionPattern.SINGLE_CONNECTED_CALL)
    with _real_session_engine(target=target) as built:
        with _serial_session(aspects=aspects) as session:
            status1, stdout1, _ = session.run_cmd(command="ver")
            status2, stdout2, _ = session.run_cmd(command="echo Hello")

    testbase.assert_equal((status1, status2), (0, 0))
    testbase.assert_true("UEFI Interactive Shell" in stdout1)
    testbase.assert_true("Hello" in stdout2)
    # One persistent transport carried both commands.
    testbase.assert_equal(len(built), 1)
    return


class _DroppingConsoleTransport(_FakeConsoleTransport):
    """
        Console that drops the connection on the Nth command line sent.
    """

    def __init__(self, target: _FakeShellTarget, drop_on_line: int) -> None:
        _FakeConsoleTransport.__init__(self, target=target)
        self._drop_on_line = drop_on_line
        self._line_count = 0
        return

    def send(self, data: bytes) -> int:
        self._line_count += 1
        if self._line_count >= self._drop_on_line:
            self._connected = False
            raise ConnectionError("console dropped")
        rtnval = _FakeConsoleTransport.send(self, data)
        return rtnval


def test_session_do_until_connection_failure_loops_until_the_drop() -> None:
    """
        MYT-070: DO_UNTIL_CONNECTION_FAILURE repeats the command on the
        persistent client and hands the connection failure to the caller.
    """
    target = _FakeShellTarget()
    aspects = UefiCmdAspects(action_pattern=ActionPattern.DO_UNTIL_CONNECTION_FAILURE,
                             completion_timeout=30, completion_interval=0.01)
    # Each command is two lines (command + status probe); drop on line 5,
    # i.e. during the third iteration.
    dropping = _DroppingConsoleTransport(target=target, drop_on_line=5)

    def _build_dropping(self: Any, credential: Any, aspects: Any) -> _FakeConsoleTransport:
        return dropping

    with _real_session_engine(target=target):
        with patch.object(_session_module().UefiSession, "_build_transport", _build_dropping):
            with _serial_session(aspects=aspects) as session:
                with testbase.raises(ConnectionError):
                    session.run_cmd(command="echo Hello")

    testbase.assert_equal(target.lines.count("echo Hello"), 2)
    return


def test_session_reboot_resets_reconnects_and_replays() -> None:
    """
        MYT-070: ``reboot`` dispatched the reset through the missing
        ``_run_cmd`` and swallowed the AttributeError; it now issues the
        reset on the persistent client, reconnects and replays actions.
    """
    clock = _FakeClock()
    target = _FakeShellTarget(clock=clock)
    aspects = UefiCmdAspects(action_pattern=ActionPattern.SINGLE_CONNECTED_CALL)
    replayed: List[str] = []
    fake_time = types.SimpleNamespace(time=clock.time, sleep=clock.sleep)

    uefisession = _session_module()
    with _real_session_engine(target=target) as built:
        with patch.object(uefisession, "time", fake_time):
            with _serial_session(aspects=aspects) as session:
                session.record_action(action=lambda: replayed.append("map -r"))
                session.reboot()
                status, stdout, _ = session.run_cmd(command="echo Hello")

    testbase.assert_true("reset -c" in target.lines)
    reset_waits = [t for (line, t) in target.wait_timeouts if line == "reset -c"]
    testbase.assert_equal(reset_waits, [uefisession.DEFAULT_REBOOT_DISPATCH_TIMEOUT])
    testbase.assert_equal(replayed, ["map -r"])
    testbase.assert_equal(len(built), 2)
    testbase.assert_equal(status, 0)
    testbase.assert_true("Hello" in stdout)
    return


def test_session_reboot_does_not_swallow_programming_errors() -> None:
    """
        MYT-070: an AttributeError / TypeError raised while dispatching the
        reset is a defect, not a reboot side effect.
    """
    target = _FakeShellTarget()
    aspects = UefiCmdAspects(action_pattern=ActionPattern.SINGLE_CONNECTED_CALL)

    def _broken_run_cmd(self: Any, **kwargs: Any) -> Any:
        raise AttributeError("broken dispatch")

    with _real_session_engine(target=target):
        with _serial_session(aspects=aspects) as session:
            with patch.object(UefiBase, "_run_cmd", _broken_run_cmd):
                with testbase.raises(AttributeError):
                    session.reboot()
    return
