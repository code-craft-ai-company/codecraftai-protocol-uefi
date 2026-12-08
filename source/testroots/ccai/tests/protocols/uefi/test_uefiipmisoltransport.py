"""
    .. module:: test_uefiipmisoltransport
    :platform: Darwin, Linux, Unix, Windows
    :synopsis: Unit tests for
               :mod:`ccai.protocols.uefi.uefiipmisoltransport`.
               The tests mock :class:`subprocess.Popen` and
               :func:`subprocess.run` so the suite runs without an
               ``ipmitool`` binary or a real BMC.  The activation-evidence
               tests (MYT-579, D78) start a scripted fake ``ipmitool``
               through ``sys.executable -c`` instead.

    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>

"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


from types import SimpleNamespace

from ccai import testbase

import io
import re
import subprocess

from typing import List, Optional
from unittest import mock

from ccai.protocols.uefi.uefiexceptions import UefiTransportError
from ccai.protocols.uefi.uefiinterfaces import IUefiTransport
from ccai.protocols.uefi.uefiipmicredential import UefiIpmiCredential
from ccai.protocols.uefi.uefiipmisoltransport import (
    DEACTIVATION_FAILED_SENTINEL,
    SOL_ALREADY_ACTIVE_SENTINEL,
    SOL_ESCAPE_SEQUENCE,
    UefiIpmiSolTransport,
)


# ---------------------------------------------------------------------------
# Fake Popen
# ---------------------------------------------------------------------------

class _NonClosingBytesIO(io.BytesIO):
    """
        ``io.BytesIO`` subclass that ignores :meth:`close` so tests can
        inspect the recorded contents after the transport has closed its
        end of the pipe.
    """

    def close(self) -> None:
        """
            No-op close; keeps the underlying buffer readable.
        """
        return


class _FakePopen:
    """
        Test fake for :class:`subprocess.Popen`.  Simulates an
        ``ipmitool sol activate`` process: provides a stdin pipe that
        records what was written, a stdout pipe that replays a scripted
        sequence of byte chunks, a stderr pipe, and a configurable exit
        code.  The ``_FakePopen`` class registers all constructed
        instances on a class-level list so tests may inspect them after
        the transport has been torn down.
    """

    instances: "List[_FakePopen]" = []

    def __init__(self, argv: List[str], stdin: Optional[int] = None,
                       stdout: Optional[int] = None,
                       stderr: Optional[int] = None) -> None:
        """
            Capture the subprocess constructor arguments and initialize
            the fake streams.
        """
        self.argv = list(argv)
        self.stdin = _NonClosingBytesIO()
        self.stdout = _NonClosingBytesIO()
        self.stderr = _NonClosingBytesIO()
        self._exit_code: Optional[int] = None
        self._termination_calls: List[str] = []
        self._early_exit_after: Optional[float] = None
        self._early_exit_output: bytes = b""
        self._early_exit_stderr: bytes = b""
        _FakePopen.instances.append(self)
        return

    def configure_early_exit(self, exit_code: int, stdout_text: bytes = b"",
                                   stderr_text: bytes = b"") -> None:
        """
            Program the fake to behave as if ``ipmitool`` exited before
            SOL activation completed.

            :param exit_code: The exit code to report.
            :param stdout_text: Bytes to surface on the stdout pipe.
            :param stderr_text: Bytes to surface on the stderr pipe.
        """
        self._exit_code = exit_code
        self._early_exit_output = stdout_text
        self._early_exit_stderr = stderr_text
        # Pre-load stdout/stderr pipes with the scripted text.
        self.stdout = _NonClosingBytesIO(stdout_text)
        self.stderr = _NonClosingBytesIO(stderr_text)
        return

    def poll(self) -> Optional[int]:
        """
            Report the current exit code, or ``None`` when still
            running.
        """
        rtnval = self._exit_code
        return rtnval

    def communicate(self, timeout: Optional[float] = None):
        """
            Return the scripted stdout / stderr bytes.
        """
        out = self._early_exit_output
        err = self._early_exit_stderr
        return (out, err)

    def send_signal(self, sig: int) -> None:
        """
            Record a raw ``send_signal`` call.  The product code must
            not use this entry point because signal numbers such as
            ``SIGKILL`` are not portable to Windows; the call is
            recorded so tests can assert it never happens.
        """
        self._termination_calls.append("send_signal:{}".format(int(sig)))
        return

    def kill(self) -> None:
        """
            Record a portable ``kill()`` call and treat it as an
            immediate exit.
        """
        self._termination_calls.append("kill")
        self._exit_code = -9
        return

    def terminate(self) -> None:
        """
            Record a portable ``terminate()`` call and treat it as an
            immediate exit.
        """
        self._termination_calls.append("terminate")
        self._exit_code = -15
        return

    def wait(self, timeout: Optional[float] = None) -> int:
        """
            Return the exit code, defaulting to zero when none set.
        """
        if self._exit_code is None:
            self._exit_code = 0
        rtnval = self._exit_code
        return rtnval


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _build_credential() -> UefiIpmiCredential:
    """
        Build a simple credential suitable for test use.

        :returns: A :class:`UefiIpmiCredential`.
    """
    cred = UefiIpmiCredential(
        host="10.0.0.5",
        username="admin",
        password="secret",
        interface="lanplus",
        port=623,
    )
    return cred


def _make_completed(stdout_bytes: bytes = b"", stderr_bytes: bytes = b"",
                    returncode: int = 0) -> subprocess.CompletedProcess:
    """
        Build a :class:`subprocess.CompletedProcess` for mocking
        :func:`subprocess.run`.

        :param stdout_bytes: Bytes to report as stdout.
        :param stderr_bytes: Bytes to report as stderr.
        :param returncode: Exit status to report.

        :returns: The :class:`subprocess.CompletedProcess` instance.
    """
    rtnval = subprocess.CompletedProcess(
        args=["ipmitool"],
        returncode=returncode,
        stdout=stdout_bytes,
        stderr=stderr_bytes,
    )
    return rtnval


# ---------------------------------------------------------------------------
# IUefiTransport compliance
# ---------------------------------------------------------------------------

# ----------------------------------------------------------------------
# ProtocolComplianceTestCase
# ----------------------------------------------------------------------

"""
    Tests that :class:`UefiIpmiSolTransport` satisfies the
    :class:`IUefiTransport` structural contract.
"""

def test_satisfies_iuefitransport() -> None:
    """
        A constructed transport is an instance of
        :class:`IUefiTransport` via runtime protocol check.
    """
    cred = _build_credential()
    transport = UefiIpmiSolTransport(credential=cred)
    result = isinstance(transport, IUefiTransport)
    testbase.assert_true(result)
    return

def test_transport_kind_is_ipmi_sol() -> None:
    """
        The ``transport_kind`` property is the documented literal.
    """
    cred = _build_credential()
    transport = UefiIpmiSolTransport(credential=cred)
    observed = transport.transport_kind
    testbase.assert_equal(observed, "ipmi-sol")
    return


# ---------------------------------------------------------------------------
# Activation behavior
# ---------------------------------------------------------------------------

# ----------------------------------------------------------------------
# ActivationTestCase
# ----------------------------------------------------------------------

"""
    Tests around the ``connect()`` code path.
"""

def _setup_activation(ctx) -> None:
    """
        Reset the fake Popen registry before each test.
    """
    _FakePopen.instances = []
    return

def test_sol_already_active_raises_without_evict() -> None:
    """
        ``evict_existing=False`` + "SOL already active" surfaces a
        :class:`UefiTransportError` naming the condition.
    """
    ctx = SimpleNamespace()
    _setup_activation(ctx)
    cred = _build_credential()
    transport = UefiIpmiSolTransport(
        credential=cred,
        evict_existing=False,
    )

    def _popen_factory(argv, stdin=None, stdout=None, stderr=None, env=None):
        fake = _FakePopen(argv=argv, stdin=stdin, stdout=stdout, stderr=stderr)
        fake.configure_early_exit(
            exit_code=1,
            stdout_text=b"",
            stderr_text=b"Info: SOL already active on another session\n",
        )
        return fake

    with mock.patch("subprocess.Popen", side_effect=_popen_factory):
        # Keep retries bounded by using short connection parameters.
        from ccai.protocols.uefi.uefiaspects import UefiCmdAspects
        short_aspects = UefiCmdAspects(
            connection_timeout=2,
            connection_interval=1,
        )
        raised = False
        try:
            transport.connect(aspects=short_aspects)
        except UefiTransportError as xcpt:
            raised = True
            message = str(xcpt)
            testbase.assert_true(SOL_ALREADY_ACTIVE_SENTINEL in message)

        testbase.assert_true(raised)
        testbase.assert_false(transport.connected)
    return

def test_evict_existing_runs_deactivate_first() -> None:
    """
        ``evict_existing=True`` triggers a ``sol deactivate`` call
        ahead of the ``sol activate`` subprocess.
    """
    ctx = SimpleNamespace()
    _setup_activation(ctx)
    cred = _build_credential()
    transport = UefiIpmiSolTransport(
        credential=cred,
        evict_existing=True,
    )

    run_calls: List[List[str]] = []

    def _run_factory(argv, **kwargs):
        run_calls.append(list(argv))
        completed = _make_completed(
            stdout_bytes=b"Info: SOL payload deactivated\n",
            stderr_bytes=b"",
            returncode=0,
        )
        return completed

    def _popen_factory(argv, stdin=None, stdout=None, stderr=None, env=None):
        fake = _FakePopen(argv=argv, stdin=stdin, stdout=stdout, stderr=stderr)
        # Leave _exit_code = None so Popen remains "running"; the
        # activation line on stderr is the connect evidence (MYT-579, D78).
        fake.stderr = _NonClosingBytesIO(b"[SOL Session operational.  Use ~? for help]\n")
        return fake

    with mock.patch("subprocess.run", side_effect=_run_factory):
        with mock.patch("subprocess.Popen", side_effect=_popen_factory):
            transport.connect()

    testbase.assert_equal(len(run_calls), 1)
    deactivate_argv = run_calls[0]
    testbase.assert_true("sol" in deactivate_argv)
    testbase.assert_true("deactivate" in deactivate_argv)
    testbase.assert_true(transport.connected)
    # Cleanup -- avoid leaving fake subprocess "running".
    transport.disconnect()
    return

def test_deactivate_failed_raises_with_raw_output_in_details() -> None:
    """
        A ``sol deactivate`` returning the "Deactivation failed"
        sentinel surfaces :class:`UefiTransportError` whose
        ``details`` carry the raw tool output.
    """
    ctx = SimpleNamespace()
    _setup_activation(ctx)
    cred = _build_credential()
    transport = UefiIpmiSolTransport(
        credential=cred,
        evict_existing=True,
    )

    raw_stdout = b"Error: Unable to deactivate SOL payload\n"
    raw_stderr = b"Deactivation failed: session not found\n"

    def _run_factory(argv, **kwargs):
        completed = _make_completed(
            stdout_bytes=raw_stdout,
            stderr_bytes=raw_stderr,
            returncode=1,
        )
        return completed

    def _popen_factory(argv, stdin=None, stdout=None, stderr=None, env=None):
        fake = _FakePopen(argv=argv, stdin=stdin, stdout=stdout, stderr=stderr)
        return fake

    raised = False
    with mock.patch("subprocess.run", side_effect=_run_factory):
        with mock.patch("subprocess.Popen", side_effect=_popen_factory):
            try:
                transport.connect()
            except UefiTransportError as xcpt:
                raised = True
                joined_details = "\n".join(xcpt.details)
                testbase.assert_true(DEACTIVATION_FAILED_SENTINEL in str(xcpt))
                testbase.assert_true(raw_stderr.decode() in joined_details)

    testbase.assert_true(raised)
    testbase.assert_false(transport.connected)
    return


# ---------------------------------------------------------------------------
# recv_until behavior
# ---------------------------------------------------------------------------

# ----------------------------------------------------------------------
# RecvUntilTestCase
# ----------------------------------------------------------------------

"""
    Tests around the :meth:`recv_until` code path.
"""

def _setup_recv_until(ctx) -> None:
    """
        Reset the fake Popen registry before each test.
    """
    _FakePopen.instances = []
    return

def _make_connected_transport() -> UefiIpmiSolTransport:
    """
        Build a transport whose ``connected`` property is ``True``
        and whose internal subprocess is a fresh :class:`_FakePopen`.

        :returns: A connected :class:`UefiIpmiSolTransport`.
    """
    cred = _build_credential()
    transport = UefiIpmiSolTransport(credential=cred)

    fake = _FakePopen(argv=["ipmitool"], stdin=subprocess.PIPE,
                      stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    transport._process = fake  # type: ignore[attr-defined]
    transport._connected = True  # type: ignore[attr-defined]
    return transport

def test_recv_until_matches_bytes_pattern() -> None:
    """
        A plain bytes pattern is matched via literal substring.
    """
    ctx = SimpleNamespace()
    _setup_recv_until(ctx)
    transport = _make_connected_transport()
    # Pre-seed the transport's read buffer so _recv_ipmitool is not
    # needed to satisfy the match.
    transport._read_buffer.extend(b"hello world Shell> extra")  # type: ignore[attr-defined]

    observed = transport.recv_until(pattern=b"Shell>", timeout=1.0)
    testbase.assert_true(observed.endswith(b"Shell>"))
    testbase.assert_true(b"hello world" in observed)
    # Leftover bytes should be recoverable via recv().
    leftover_bytes = transport._read_buffer  # type: ignore[attr-defined]
    testbase.assert_true(b"extra" in bytes(leftover_bytes))
    transport.disconnect()
    return

def test_recv_until_matches_compiled_regex() -> None:
    """
        A compiled :class:`re.Pattern` of bytes is matched via
        :meth:`re.Pattern.search`.
    """
    ctx = SimpleNamespace()
    _setup_recv_until(ctx)
    transport = _make_connected_transport()
    transport._read_buffer.extend(b"boot banner\nFS0:\\> done")  # type: ignore[attr-defined]

    pattern = re.compile(rb"FS\d+:\\>")
    observed = transport.recv_until(pattern=pattern, timeout=1.0)
    testbase.assert_true(observed.endswith(b"FS0:\\>"))
    transport.disconnect()
    return

def test_recv_until_raises_timeout_with_partial() -> None:
    """
        When the pattern does not arrive before ``timeout``,
        :class:`TimeoutError` is raised with ``partial`` bytes
        attached.
    """
    ctx = SimpleNamespace()
    _setup_recv_until(ctx)
    transport = _make_connected_transport()
    # Patch the backend reader to always return no bytes, so the
    # loop exhausts its deadline.
    with mock.patch.object(transport, "_recv_ipmitool", return_value=b""):
        transport._read_buffer.extend(b"prefix-without-match")  # type: ignore[attr-defined]

        raised = False
        try:
            transport.recv_until(pattern=b"NEVER-ARRIVES", timeout=0.15)
        except TimeoutError as terr:
            raised = True
            testbase.assert_true(hasattr(terr, "partial"))
            partial_bytes = getattr(terr, "partial")
            testbase.assert_true(isinstance(partial_bytes, bytes))
            testbase.assert_true(b"prefix-without-match" in partial_bytes)

        testbase.assert_true(raised)
    transport.disconnect()
    return


# ---------------------------------------------------------------------------
# disconnect() behavior
# ---------------------------------------------------------------------------

# ----------------------------------------------------------------------
# DisconnectTestCase
# ----------------------------------------------------------------------

"""
    Tests around the :meth:`disconnect` code path.
"""

def _setup_disconnect(ctx) -> None:
    """
        Reset the fake Popen registry before each test.
    """
    _FakePopen.instances = []
    return

def test_disconnect_sends_escape_and_terminates() -> None:
    """
        :meth:`disconnect` writes the ``~.`` escape to the
        subprocess stdin and then calls the portable
        ``Popen.terminate`` when the process has not yet exited.  The
        raw ``send_signal`` entry point must not be used because it is
        not portable to Windows.
    """
    ctx = SimpleNamespace()
    _setup_disconnect(ctx)
    cred = _build_credential()
    transport = UefiIpmiSolTransport(credential=cred)

    fake = _FakePopen(argv=["ipmitool"], stdin=subprocess.PIPE,
                      stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    transport._process = fake  # type: ignore[attr-defined]
    transport._connected = True  # type: ignore[attr-defined]

    transport.disconnect()

    # The escape sequence should have been written to stdin.
    written_bytes = fake.stdin.getvalue()
    testbase.assert_equal(written_bytes, SOL_ESCAPE_SEQUENCE)
    # The subprocess was not exiting on escape; the portable
    # terminate() should have been applied, and nothing else.
    testbase.assert_equal(fake._termination_calls, ["terminate"])
    # Transport should be disconnected now.
    testbase.assert_false(transport.connected)
    return

def test_disconnect_is_noop_when_not_connected() -> None:
    """
        Calling :meth:`disconnect` on a fresh transport does not
        raise.
    """
    ctx = SimpleNamespace()
    _setup_disconnect(ctx)
    cred = _build_credential()
    transport = UefiIpmiSolTransport(credential=cred)
    # No exception should escape.
    transport.disconnect()
    testbase.assert_false(transport.connected)
    return



# ---------------------------------------------------------------------------
# MYT-390 / MYT-579 / MYT-666
# ---------------------------------------------------------------------------

def test_use_pyghmi_raises_configuration_error() -> None:
    """
        MYT-390 (D20): the pyghmi backend never worked and was removed;
        asking for it is a configuration error.
    """
    from ccai.errors.exceptions import ConfigurationError

    with testbase.raises(ConfigurationError):
        UefiIpmiSolTransport(credential=_build_credential(), use_pyghmi=True)
    return

def test_password_is_passed_through_the_environment() -> None:
    """
        MYT-666: the BMC password is not on the ipmitool command line
        (readable via /proc/<pid>/cmdline); ``-E`` reads IPMI_PASSWORD.
    """
    _FakePopen.instances = []
    transport = UefiIpmiSolTransport(credential=_build_credential())
    captured_env: List[dict] = []

    def _popen_factory(argv, stdin=None, stdout=None, stderr=None, env=None):
        captured_env.append(dict(env) if env is not None else {})
        fake = _FakePopen(argv=argv, stdin=stdin, stdout=stdout, stderr=stderr)
        # The activation line on stderr is the connect evidence (MYT-579, D78).
        fake.stderr = _NonClosingBytesIO(b"[SOL Session operational.  Use ~? for help]\n")
        return fake

    with mock.patch("subprocess.Popen", side_effect=_popen_factory):
        transport.connect()

    argv = _FakePopen.instances[0].argv
    testbase.assert_true("secret" not in argv)
    testbase.assert_true("-P" not in argv)
    testbase.assert_true("-E" in argv)
    testbase.assert_equal(captured_env[0].get("IPMI_PASSWORD"), "secret")
    transport.disconnect()
    return

def test_recv_raises_connection_error_when_ipmitool_exits() -> None:
    """
        MYT-579: a readable stdout that yields no bytes is end of file;
        the session is gone, so recv_until raises ConnectionError
        instead of spinning until its timeout.
    """
    _FakePopen.instances = []
    transport = _make_connected_transport()
    fake = transport._process  # type: ignore[attr-defined]
    fake._exit_code = 1  # type: ignore[union-attr]
    fake._early_exit_stderr = b"Error: Unable to establish IPMI v2 / RMCP+ session"  # type: ignore[union-attr]
    fake.stderr = _NonClosingBytesIO(b"Error: Unable to establish IPMI v2 / RMCP+ session")  # type: ignore[union-attr]

    def _always_ready(rlist, wlist, xlist, timeout=None):
        rtnval = (list(rlist), [], [])
        return rtnval

    with mock.patch("ccai.protocols.uefi.uefiipmisoltransport.select.select", side_effect=_always_ready):
        with testbase.raises(ConnectionError) as cm:
            transport.recv_until(pattern=b"Shell>", timeout=5.0)

    testbase.assert_true("RMCP+" in str(cm.exception))
    testbase.assert_false(transport.connected)
    return


# ---------------------------------------------------------------------------
# MYT-579 (D78): connect waits for SOL activation evidence; stderr drain
# ---------------------------------------------------------------------------

# The real Popen, captured before any test patches ``subprocess.Popen``.
_REAL_POPEN = subprocess.Popen

# A scripted stand-in for ``ipmitool sol activate``, run with
# ``sys.executable -c`` so no file and no real ipmitool / BMC is needed and
# the same code runs on Linux, macOS and Windows.  The behavior is picked by
# the FAKE_IPMITOOL_MODE environment variable.
_FAKE_IPMITOOL_CODE = r'''
import os
import sys
import time

mode = os.environ.get("FAKE_IPMITOOL_MODE", "")
err = sys.stderr.buffer

def wait_for_escape():
    # Like ipmitool: run until "~." arrives on stdin or stdin closes.
    seen = b""
    while True:
        chunk = sys.stdin.buffer.read1(64)
        if not chunk:
            return
        seen = (seen + chunk)[-8:]
        if b"~." in seen:
            return

if mode == "activate_after_delay":
    err.write(b"Info: connecting to the BMC\n")
    err.flush()
    time.sleep(float(os.environ.get("FAKE_IPMITOOL_DELAY", "0.3")))
    err.write(b"[SOL Session operational.  Use ~? for help]\n")
    err.flush()
    wait_for_escape()
    sys.exit(0)
elif mode == "exit_error":
    message = "Error: Unable to establish IPMI v2 / RMCP+ session (password={})\n"
    err.write(message.format(os.environ.get("IPMI_PASSWORD", "")).encode("utf-8"))
    err.flush()
    sys.exit(3)
elif mode == "silent":
    # Never prints the activation line and ignores stdin, so it has to be
    # terminated.
    while True:
        time.sleep(0.05)
elif mode == "flood":
    noise_line = b"x" * 1023 + b"\n"
    for _ in range(1024):
        err.write(noise_line)
    err.write(b"[sol session   OPERATIONAL. Use ~? for help]\n")
    err.flush()
    wait_for_escape()
    sys.exit(0)
else:
    sys.exit(97)
'''


def _scripted_ipmitool(mode: str, started: List[subprocess.Popen]):
    """
        Build a ``subprocess.Popen`` replacement that starts the scripted
        fake ipmitool in ``mode`` (same pipes and environment the transport
        asked for) and records the started processes.

        :param mode: The FAKE_IPMITOOL_MODE value.
        :param started: Receives every started process.

        :returns: The Popen replacement.
    """
    import os
    import sys

    def _popen_factory(argv, stdin=None, stdout=None, stderr=None, env=None):
        child_env = dict(env if env is not None else os.environ)
        child_env["FAKE_IPMITOOL_MODE"] = mode
        fake_argv = [sys.executable, "-B", "-c", _FAKE_IPMITOOL_CODE] + list(argv[1:])
        process = _REAL_POPEN(fake_argv, stdin=stdin, stdout=stdout, stderr=stderr, env=child_env)
        started.append(process)
        return process

    return _popen_factory


def _drain_threads_alive() -> List[str]:
    """
        :returns: The names of live transport drain threads.
    """
    import threading

    rtnval = [thd.name for thd in threading.enumerate()
              if thd.name.startswith("ipmitool-sol-") and thd.is_alive()]
    return rtnval


def _sub_second_aspects(connection_timeout: float, connection_interval: float):
    """
        :returns: :class:`UefiCmdAspects` with the given connection timing.
    """
    from ccai.protocols.uefi.uefiaspects import UefiCmdAspects

    rtnval = UefiCmdAspects(
        connection_timeout=connection_timeout,
        connection_interval=connection_interval,
    )
    return rtnval


def test_sol_operational_pattern_tolerates_variations() -> None:
    """
        MYT-579 (D78): the activation line is matched on its stable
        prefix, tolerant of whitespace and case.
    """
    from ccai.protocols.uefi.uefiipmisoltransport import SOL_SESSION_OPERATIONAL_PATTERN

    for line in (b"[SOL Session operational.  Use ~? for help]",
                 b"[SOL Session operational. Use ~? for help]",
                 b"[ sol   session OPERATIONAL ]",
                 b"Info: x\r\n[SOL Session operational.  Use ~? for help]\r\n"):
        testbase.assert_true(SOL_SESSION_OPERATIONAL_PATTERN.search(line) is not None)
    for line in (b"SOL Session operational", b"[SOL payload active]", b""):
        testbase.assert_true(SOL_SESSION_OPERATIONAL_PATTERN.search(line) is None)
    return


def test_pipe_drain_matches_line_split_across_reads_and_bounds_tail() -> None:
    """
        MYT-579 (D78): the drain sees an activation line split across two
        reads, keeps only a bounded tail and ends at end of file.
    """
    from ccai.protocols.uefi.uefiipmisoltransport import STDERR_TAIL_MAX_BYTES, _PipeDrain

    class _ChunkStream:
        def __init__(self, chunks: List[bytes]) -> None:
            self._chunks = list(chunks)

        def read1(self, size: int) -> bytes:
            rtnval = self._chunks.pop(0) if self._chunks else b""
            return rtnval

    noise = [b"n" * 4096] * ((STDERR_TAIL_MAX_BYTES // 4096) + 8)
    drain = _PipeDrain(stream=_ChunkStream(noise + [b"[SOL Sess", b"ion operational.  Use ~? for help]\n"]),
                       name="ipmitool-sol-test-drain")
    testbase.assert_true(drain.join(5.0))
    testbase.assert_true(drain.activated.is_set())
    testbase.assert_true(len(drain._tail) <= STDERR_TAIL_MAX_BYTES)  # type: ignore[attr-defined]
    excerpt = drain.tail_text()
    testbase.assert_true(excerpt.startswith("...(earlier output omitted)"))
    testbase.assert_true("operational" in excerpt)
    return


def test_connect_waits_for_activation_line_then_succeeds() -> None:
    """
        MYT-579 (D78): connect() does not trust a live process; it waits
        for the "[SOL Session operational" line, then succeeds.  The
        stderr drain runs for the life of the process and disconnect()
        joins it and reaps ipmitool.
    """
    import time

    started: List[subprocess.Popen] = []
    transport = UefiIpmiSolTransport(credential=_build_credential())

    with mock.patch("subprocess.Popen", side_effect=_scripted_ipmitool("activate_after_delay", started)):
        begin = time.monotonic()
        transport.connect(aspects=_sub_second_aspects(connection_timeout=20, connection_interval=1))
        elapsed = time.monotonic() - begin

    testbase.assert_true(transport.connected)
    # The fake prints the line 0.3 s after it starts.
    testbase.assert_true(elapsed >= 0.3)
    drain = transport._stderr_drain  # type: ignore[attr-defined]
    testbase.assert_true(drain is not None and drain.is_alive())

    transport.disconnect()

    testbase.assert_false(transport.connected)
    testbase.assert_false(drain.is_alive())
    testbase.assert_true(transport._stderr_drain is None)  # type: ignore[attr-defined]
    testbase.assert_equal(len(started), 1)
    testbase.assert_true(started[0].poll() is not None)
    testbase.assert_equal(_drain_threads_alive(), [])
    return


def test_connect_fails_when_ipmitool_exits_before_activation() -> None:
    """
        MYT-579 (D78): ipmitool exiting before the activation line fails
        connect() with ConnectionError carrying the exit code and the
        drained stderr; the password never appears.
    """
    started: List[subprocess.Popen] = []
    transport = UefiIpmiSolTransport(credential=_build_credential())

    with mock.patch("subprocess.Popen", side_effect=_scripted_ipmitool("exit_error", started)):
        with testbase.raises(ConnectionError) as cm:
            transport.connect(aspects=_sub_second_aspects(connection_timeout=0.6, connection_interval=0.2))

    message = str(cm.exception)
    testbase.assert_true("EXIT_CODE: 3" in message)
    testbase.assert_true("RMCP+" in message)
    testbase.assert_true("secret" not in message)
    testbase.assert_true("secret" not in str(cm.exception.__cause__))
    testbase.assert_false(transport.connected)
    testbase.assert_true(len(started) >= 1)
    for process in started:
        testbase.assert_true(process.poll() is not None)
    testbase.assert_equal(_drain_threads_alive(), [])
    return


def test_connect_times_out_without_activation_line() -> None:
    """
        MYT-579 (D78): no activation line within the connection timeout
        fails connect() at about the timeout; ipmitool is stopped and
        reaped and no drain thread is left behind.
    """
    import time

    started: List[subprocess.Popen] = []
    transport = UefiIpmiSolTransport(credential=_build_credential())

    with mock.patch("subprocess.Popen", side_effect=_scripted_ipmitool("silent", started)):
        begin = time.monotonic()
        with testbase.raises(ConnectionError) as cm:
            transport.connect(aspects=_sub_second_aspects(connection_timeout=0.5, connection_interval=0.5))
        elapsed = time.monotonic() - begin

    testbase.assert_true("connection timeout" in str(cm.exception))
    # About the timeout plus the bounded "~." / terminate teardown.
    testbase.assert_true(elapsed >= 0.5)
    testbase.assert_true(elapsed < 4.0)
    testbase.assert_false(transport.connected)
    testbase.assert_true(transport._process is None)  # type: ignore[attr-defined]
    testbase.assert_equal(len(started), 1)
    testbase.assert_true(started[0].poll() is not None)
    testbase.assert_equal(_drain_threads_alive(), [])
    return


def test_connect_drains_large_stderr_without_blocking() -> None:
    """
        MYT-579 (D78): 1 MiB of stderr before the activation line (far
        more than a pipe buffer) does not block ipmitool; the drain keeps
        a bounded tail.
    """
    from ccai.protocols.uefi.uefiipmisoltransport import STDERR_TAIL_MAX_BYTES

    started: List[subprocess.Popen] = []
    transport = UefiIpmiSolTransport(credential=_build_credential())

    with mock.patch("subprocess.Popen", side_effect=_scripted_ipmitool("flood", started)):
        transport.connect(aspects=_sub_second_aspects(connection_timeout=20, connection_interval=1))

    testbase.assert_true(transport.connected)
    drain = transport._stderr_drain  # type: ignore[attr-defined]
    testbase.assert_true(len(drain._tail) <= STDERR_TAIL_MAX_BYTES)  # type: ignore[union-attr]
    transport.disconnect()
    testbase.assert_true(started[0].poll() is not None)
    testbase.assert_equal(_drain_threads_alive(), [])
    return


def test_connect_without_evidence_fails_by_default_and_legacy_option_accepts() -> None:
    """
        MYT-579 (D78): a process that stays alive but never prints the
        activation line fails connect() by default; with
        ``require_activation_evidence=False`` the legacy rule accepts it
        once it is still alive after ``connection_interval``.
    """
    from ccai.errors.exceptions import ConfigurationError

    def _popen_factory(argv, stdin=None, stdout=None, stderr=None, env=None):
        fake = _FakePopen(argv=argv, stdin=stdin, stdout=stdout, stderr=stderr)
        return fake

    aspects = _sub_second_aspects(connection_timeout=0.4, connection_interval=0.1)

    strict = UefiIpmiSolTransport(credential=_build_credential())
    with mock.patch("subprocess.Popen", side_effect=_popen_factory):
        with testbase.raises(ConnectionError):
            strict.connect(aspects=aspects)
    testbase.assert_false(strict.connected)

    legacy = UefiIpmiSolTransport(credential=_build_credential(), require_activation_evidence=False)
    with mock.patch("subprocess.Popen", side_effect=_popen_factory):
        legacy.connect(aspects=aspects)
    testbase.assert_true(legacy.connected)
    legacy.disconnect()

    with testbase.raises(ConfigurationError):
        UefiIpmiSolTransport(credential=_build_credential(), require_activation_evidence="no")  # type: ignore[arg-type]
    return


def test_recv_eof_reports_drained_stderr_without_password() -> None:
    """
        MYT-579: when the session ends, recv's ConnectionError reports the
        stderr the drain thread collected (password redacted).
    """
    from ccai.protocols.uefi.uefiipmisoltransport import _PipeDrain

    transport = _make_connected_transport()
    fake = transport._process  # type: ignore[attr-defined]
    fake._exit_code = 1  # type: ignore[union-attr]
    fake.stderr = _NonClosingBytesIO(b"Error: SOL payload deactivated by BMC (password=secret)")  # type: ignore[union-attr]
    transport._stderr_drain = _PipeDrain(stream=fake.stderr, name="ipmitool-sol-test-recv")  # type: ignore[attr-defined]

    def _always_ready(rlist, wlist, xlist, timeout=None):
        rtnval = (list(rlist), [], [])
        return rtnval

    with mock.patch("ccai.protocols.uefi.uefiipmisoltransport.select.select", side_effect=_always_ready):
        with testbase.raises(ConnectionError) as cm:
            transport.recv_until(pattern=b"Shell>", timeout=5.0)

    message = str(cm.exception)
    testbase.assert_true("deactivated by BMC" in message)
    testbase.assert_true("secret" not in message)
    testbase.assert_false(transport.connected)
    testbase.assert_equal(_drain_threads_alive(), [])
    return
