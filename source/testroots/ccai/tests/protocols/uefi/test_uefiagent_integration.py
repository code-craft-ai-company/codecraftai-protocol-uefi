"""
    .. module:: test_uefiagent_integration
    :platform: Darwin, Linux, Unix, Windows
    :synopsis: Integration tests that drive :class:`UefiAgent` through the
               REAL :class:`UefiBase` action-pattern engine and the real
               :class:`UefiClient` subclasses.  Only the layer-2 transports
               are replaced by in-memory fakes (no serial device, no BMC,
               no network), and time is a fake clock.

               ``test_uefiagent.py`` re-parents :class:`UefiAgent` onto a
               stub base for the whole process when it is imported.  The
               :func:`_real_uefibase` context manager used here puts the
               real base back for the duration of each test, so these tests
               exercise the production call path whatever the import order.

    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>

"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


import contextlib
import json
import types
import uuid

from ccai import testbase

from typing import Any, Dict, Iterator, List, Optional, Tuple
from unittest.mock import patch

from ccai.errors.exceptions import SemanticError
from ccai.protocols.uefi import uefiagent
from ccai.protocols.uefi import uefibase
from ccai.protocols.uefi.uefiagent import (
    DEFAULT_REBOOT_DISPATCH_TIMEOUT,
    UefiAgent,
)
from ccai.protocols.uefi.uefiaspects import DEFAULT_CMD_ASPECTS
from ccai.protocols.uefi.uefibase import UefiBase
from ccai.protocols.uefi.uefiredfishcredential import UefiRedfishCredential
from ccai.protocols.uefi.uefiserialcredential import UefiSerialCredential
from ccai.protocols.uefi.uefiserialtransport import _find_match_end


# ---------------------------------------------------------------------------
# Test plumbing
# ---------------------------------------------------------------------------

@contextlib.contextmanager
def _real_uefibase() -> Iterator[None]:
    """
        Make sure :class:`UefiAgent` runs on the real :class:`UefiBase` for
        the duration of the block, then restore whatever was there before.
    """
    saved_bases = UefiAgent.__bases__
    saved_name = uefiagent.UefiBase
    UefiAgent.__bases__ = (UefiBase,)
    uefiagent.UefiBase = UefiBase
    try:
        yield
    finally:
        UefiAgent.__bases__ = saved_bases
        uefiagent.UefiBase = saved_name
    return


class _FakeClock:
    """
        Deterministic clock: ``sleep`` advances ``now`` instead of blocking.
    """

    def __init__(self) -> None:
        self.now = 1_000_000.0
        return

    def time(self) -> float:
        rtnval = self.now
        return rtnval

    def sleep(self, seconds: float) -> None:
        self.now += float(seconds)
        return


class _FakeShellTarget:
    """
        State shared by every console transport opened to one fake UEFI
        Shell target: the prompt it shows, whether it is resetting, and a
        log of the command lines and prompt-wait timeouts it observed.
    """

    def __init__(self, prompt: bytes = b"Shell> ", clock: Optional[_FakeClock] = None) -> None:
        self.prompt = prompt
        self.clock = clock
        self.lines: List[str] = []
        self.wait_timeouts: List[Tuple[str, float]] = []
        self.reset_requested = False
        return

    def reply_for(self, line: str) -> Optional[bytes]:
        """
            :returns: The console output for ``line`` (echo + output +
                      prompt), or ``None`` when the target goes silent.
        """
        self.lines.append(line)
        if line == "reset" or line.startswith("reset "):
            self.reset_requested = True
            return None

        if line.startswith("echo EXIT_STATUS"):
            output = b"EXIT_STATUS:0x0\r\n"
        elif line == "echo Hello":
            output = b"Hello\r\n"
        elif line == "ver":
            output = b"UEFI Interactive Shell v2.2\r\nEDK II\r\nUEFI v2.70 (EDK II, 0x00010000)\r\n"
        else:
            output = b"'" + line.encode("ascii") + b"' is not recognized as an internal or external command\r\n"

        rtnval = line.encode("ascii") + b"\r\n" + output + self.prompt
        return rtnval


class _FakeConsoleTransport:
    """
        Serial / IPMI-SOL console stand-in.  ``recv_until`` matches with the
        real serial transport matcher, so a pattern is honoured exactly the
        way :class:`UefiSerialTransport` honours it.  When the pattern never
        matches, the fake clock is advanced by the requested timeout and
        :class:`TimeoutError` is raised, as the real transport would.
    """

    def __init__(self, target: _FakeShellTarget) -> None:
        self._target = target
        self._buffer = bytearray()
        self._connected = False
        self._current_line = ""
        return

    @property
    def connected(self) -> bool:
        rtnval = self._connected
        return rtnval

    def connect(self, aspects: Any = None) -> None:
        self._connected = True
        return

    def disconnect(self) -> None:
        self._connected = False
        return

    def send(self, data: bytes) -> int:
        line = bytes(data).decode("ascii").rstrip("\r\n")
        self._current_line = line
        reply = self._target.reply_for(line)
        if reply is not None:
            self._buffer.extend(reply)
        rtnval = len(data)
        return rtnval

    def recv_until(self, pattern: Any, timeout: float) -> bytes:
        self._target.wait_timeouts.append((self._current_line, float(timeout)))
        end = _find_match_end(buffer=self._buffer, needle=pattern)
        if end is None:
            if self._target.clock is not None:
                self._target.clock.sleep(timeout)
            raise TimeoutError("prompt {!r} not observed within {}s".format(pattern, timeout))
        rtnval = bytes(self._buffer[:end])
        del self._buffer[:end]
        return rtnval


class _FakeRedfishService:
    """
        Redfish service stand-in shared by every transport opened to it.
    """

    def __init__(self) -> None:
        self.requests: List[Tuple[str, str, Optional[Dict[str, Any]]]] = []
        self.uploads: List[Tuple[str, bytes, Optional[Dict[str, Any]]]] = []
        return

    def handle(self, method: str, path: str,
                     body: Optional[Dict[str, Any]]) -> Tuple[int, Dict[str, Any]]:
        self.requests.append((method, path, body))
        if method == "GET" and path == "/redfish/v1/":
            rtnval = (200, {"@odata.id": "/redfish/v1/", "RedfishVersion": "1.15.0"})
        elif method == "GET" and path == "/redfish/v1/Systems":
            rtnval = (200, {"Members": [{"@odata.id": "/redfish/v1/Systems/1"}]})
        elif method == "POST" and path == "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset":
            rtnval = (204, {})
        elif method == "GET" and path == "/redfish/v1/UpdateService":
            rtnval = (200, {"@odata.id": "/redfish/v1/UpdateService",
                            "MultipartHttpPushUri": "/redfish/v1/UpdateService/upload"})
        else:
            rtnval = (404, {"error": {"code": "Base.1.0.ResourceMissingAtURI"}})
        return rtnval


class _FakeRedfishTransport:
    """
        No-I/O stand-in for :class:`UefiRedfishTransport`.
    """

    def __init__(self, service: _FakeRedfishService) -> None:
        self._service = service
        self._connected = False
        return

    @property
    def connected(self) -> bool:
        rtnval = self._connected
        return rtnval

    def connect(self, aspects: Any = None) -> None:
        self._connected = True
        return

    def disconnect(self) -> None:
        self._connected = False
        return

    def request(self, method: str, path: str, body: Optional[Dict[str, Any]] = None,
                      aspects: Any = None) -> Tuple[int, Dict[str, Any]]:
        rtnval = self._service.handle(method=method, path=path, body=body)
        return rtnval

    def upload(self, path: str, file_obj: Any, aspects: Any = None,
                     update_parameters: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        self._service.uploads.append((path, file_obj.read(), update_parameters))
        rtnval: Dict[str, Any] = {}
        return rtnval


def _serial_agent() -> UefiAgent:
    rtnval = UefiAgent("target", UefiSerialCredential(device="socket://console.invalid:7001"), "serial")
    return rtnval


def _redfish_agent() -> UefiAgent:
    cred = UefiRedfishCredential(base_url="https://bmc.invalid/redfish/v1", username="u", password="p")
    rtnval = UefiAgent("bmc.invalid", cred, "redfish")
    return rtnval


def _serial_factory(target: _FakeShellTarget) -> Any:
    def factory(credential: Any, aspects: Any) -> _FakeConsoleTransport:
        rtnval = _FakeConsoleTransport(target=target)
        return rtnval
    return factory


def _redfish_factory(service: _FakeRedfishService) -> Any:
    def factory(credential: Any, aspects: Any) -> _FakeRedfishTransport:
        rtnval = _FakeRedfishTransport(service=service)
        return rtnval
    return factory


# ---------------------------------------------------------------------------
# MYT-885: UefiAgent.run_cmd reaches the UefiBase engine
# ---------------------------------------------------------------------------

def test_agent_run_cmd_runs_through_real_uefibase_engine() -> None:
    """
        MYT-885: ``UefiAgent.run_cmd`` called ``UefiBase._run(client=...)``
        while the parameter is ``runner``; every run_cmd raised TypeError.
    """
    target = _FakeShellTarget()
    with _real_uefibase(), \
         patch.object(uefiagent, "UefiSerialTransport", _serial_factory(target)):
        agent = _serial_agent()
        status, stdout, stderr = agent.run_cmd(command="ver")

    testbase.assert_equal(status, 0)
    testbase.assert_true("UEFI Interactive Shell" in stdout)
    testbase.assert_equal(stderr, "")
    testbase.assert_equal(target.lines, ["ver", "echo EXIT_STATUS:%lasterror%"])
    return


def test_agent_verify_connectivity_runs_through_real_uefibase_engine() -> None:
    """
        MYT-885: ``verify_connectivity`` dispatches through ``run_cmd`` and
        therefore failed with the same TypeError.
    """
    target = _FakeShellTarget()
    with _real_uefibase(), \
         patch.object(uefiagent, "UefiSerialTransport", _serial_factory(target)):
        agent = _serial_agent()
        connected = agent.verify_connectivity()

    testbase.assert_true(connected)
    return


# ---------------------------------------------------------------------------
# MYT-067: the default prompt pattern is a regex and matches real prompts
# ---------------------------------------------------------------------------

def test_agent_default_prompt_matches_shell_prompt() -> None:
    """
        MYT-067: the default ``prompt_pattern`` is a regular expression; it
        was passed to the transports as a literal and never matched.
    """
    target = _FakeShellTarget(prompt=b"Shell> ")
    with _real_uefibase(), \
         patch.object(uefiagent, "UefiSerialTransport", _serial_factory(target)):
        status, stdout, _ = _serial_agent().run_cmd(command="ver")

    testbase.assert_equal(status, 0)
    testbase.assert_false("Shell>" in stdout)
    return


def test_agent_default_prompt_matches_mapped_file_system_prompt() -> None:
    """
        MYT-067: after ``fs0:`` the shell prompt is ``FS0:\\> ``; the default
        pattern covers mapped file-system prompts too.
    """
    target = _FakeShellTarget(prompt=b"FS0:\\EFI\\BOOT\\> ")
    with _real_uefibase(), \
         patch.object(uefiagent, "UefiSerialTransport", _serial_factory(target)):
        status, stdout, _ = _serial_agent().run_cmd(command="ver")

    testbase.assert_equal(status, 0)
    testbase.assert_true("EDK II" in stdout)
    testbase.assert_false("FS0:" in stdout)
    return


# ---------------------------------------------------------------------------
# MYT-068: Redfish verb lines through UefiAgent
# ---------------------------------------------------------------------------

def test_redfish_agent_verify_connectivity_succeeds() -> None:
    """
        MYT-068: ``verify_connectivity`` on the redfish transport ended in
        ``UefiRedfishClient.execute``, which always raised SemanticError.
    """
    service = _FakeRedfishService()
    with _real_uefibase(), \
         patch.object(uefiagent, "UefiRedfishTransport", _redfish_factory(service)):
        connected = _redfish_agent().verify_connectivity()

    testbase.assert_true(connected)
    testbase.assert_equal(service.requests, [("GET", "/redfish/v1/", None)])
    return


def test_redfish_agent_run_cmd_returns_http_status_and_json_body() -> None:
    """
        MYT-068: a verb line returns the HTTP status and the JSON body.
    """
    service = _FakeRedfishService()
    with _real_uefibase(), \
         patch.object(uefiagent, "UefiRedfishTransport", _redfish_factory(service)):
        status, stdout, _ = _redfish_agent().run_cmd(command="GET /redfish/v1/Systems", exp_status=200)

    testbase.assert_equal(status, 200)
    testbase.assert_equal(json.loads(stdout)["Members"][0]["@odata.id"], "/redfish/v1/Systems/1")
    return


def test_redfish_agent_reboot_posts_reset_to_the_resolved_system() -> None:
    """
        MYT-068: ``reboot`` on redfish posts ComputerSystem.Reset to the
        system listed in ``/redfish/v1/Systems`` (not ``Systems/Self``) and
        then polls the service root.
    """
    service = _FakeRedfishService()
    clock = _FakeClock()
    fake_time = types.SimpleNamespace(time=clock.time, sleep=clock.sleep)
    with _real_uefibase(), \
         patch.object(uefiagent, "time", fake_time), \
         patch.object(uefiagent, "UefiRedfishTransport", _redfish_factory(service)):
        _redfish_agent().reboot()

    reset_calls = [r for r in service.requests if r[0] == "POST"]
    testbase.assert_equal(
        reset_calls,
        [("POST", "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset", {"ResetType": "ForceRestart"})],
    )
    testbase.assert_equal(service.requests[-1], ("GET", "/redfish/v1/", None))
    return


# ---------------------------------------------------------------------------
# MYT-577: serial reboot polls connectivity after the reset dispatch
# ---------------------------------------------------------------------------

def test_serial_reboot_bounds_reset_prompt_wait_and_polls_connectivity() -> None:
    """
        MYT-577: the shell never returns to a prompt after ``reset``.  The
        reset dispatch used to wait the full inactivity_timeout (600 s)
        and the reboot budget (300 s) was already spent before the first
        connectivity probe.
    """
    clock = _FakeClock()
    target = _FakeShellTarget(clock=clock)
    fake_time = types.SimpleNamespace(time=clock.time, sleep=clock.sleep)
    with _real_uefibase(), \
         patch.object(uefiagent, "time", fake_time), \
         patch.object(uefiagent, "UefiSerialTransport", _serial_factory(target)):
        _serial_agent().reboot()

    testbase.assert_true(target.reset_requested)
    reset_waits = [t for (line, t) in target.wait_timeouts if line == "reset"]
    testbase.assert_equal(reset_waits, [DEFAULT_REBOOT_DISPATCH_TIMEOUT])
    testbase.assert_true("echo Hello" in target.lines, "reboot() never probed connectivity")
    return


def test_reboot_probes_connectivity_even_when_reset_dispatch_outlasts_budget() -> None:
    """
        MYT-577 (verifier repro): a reset dispatch that takes longer than
        the whole reboot budget must still be followed by a probe.
    """
    clock = _FakeClock()
    probes: List[float] = []

    def run_cmd(self: Any, command: str, exp_status: Any = 0, user: Any = None,
                      aspects: Any = None) -> Tuple[int, str, str]:
        clock.sleep(DEFAULT_CMD_ASPECTS.inactivity_timeout)
        raise TimeoutError("prompt not observed")

    def verify_connectivity(self: Any) -> bool:
        probes.append(clock.now)
        return True

    fake_time = types.SimpleNamespace(time=clock.time, sleep=clock.sleep)
    with _real_uefibase(), \
         patch.object(uefiagent, "time", fake_time), \
         patch.object(UefiAgent, "run_cmd", run_cmd), \
         patch.object(UefiAgent, "verify_connectivity", verify_connectivity):
        _serial_agent().reboot()

    testbase.assert_equal(len(probes), 1)
    return


# ---------------------------------------------------------------------------
# MYT-762: the real MonitoredScope is used by the engine
# ---------------------------------------------------------------------------

def test_uefibase_selects_upstream_monitored_scope() -> None:
    """
        MYT-762: the probe required a ``ScopeMonitor`` attribute that the
        upstream module does not export, so the no-op scope was always used.
    """
    from ccai.xmodules.xlogging.monitoredscope import MonitoredScope
    testbase.assert_true(uefibase._MonitoredScope is MonitoredScope)
    return


# ---------------------------------------------------------------------------
# MYT-576 / D32: Redfish capsule delivery through the real agent
# ---------------------------------------------------------------------------

def test_redfish_capsule_delivery_uses_multipart_push_through_real_agent() -> None:
    """
        MYT-576 / D32: CapsuleDelivery on a real redfish UefiAgent reads
        MultipartHttpPushUri from /redfish/v1/UpdateService (DSP0266) and
        pushes the capsule as UpdateFile via UefiAgent.redfish_upload ->
        UefiRedfishClient.upload -> transport.upload.
    """
    from ccai.protocols.uefi.uefacapsule import CapsuleBuilder, CapsuleDelivery

    service = _FakeRedfishService()
    capsule = CapsuleBuilder(capsule_guid=uuid.UUID("11111111-2222-3333-4444-555555555555")).with_raw_body(
        body=b"BODY").build()
    with _real_uefibase(), \
         patch.object(uefiagent, "UefiRedfishTransport", _redfish_factory(service)):
        agent = _redfish_agent()
        CapsuleDelivery(agent=agent, variable_store=_UnusedVariableStore()).deliver(capsule=capsule)  # type: ignore[arg-type]

    testbase.assert_equal(service.requests, [("GET", "/redfish/v1/UpdateService", None)])
    testbase.assert_equal(service.uploads, [("/redfish/v1/UpdateService/upload", capsule.to_bytes(), {})])
    return


def test_redfish_upload_is_refused_on_a_shell_agent() -> None:
    """
        MYT-576 / D32: redfish_upload exists only on a redfish agent.
    """
    with testbase.raises(SemanticError):
        _serial_agent().redfish_upload(path="/redfish/v1/UpdateService/upload", file_obj=None)
    return


class _UnusedVariableStore:
    """
        Placeholder: delivery does not read variables.
    """
