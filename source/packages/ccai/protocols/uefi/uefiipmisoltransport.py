"""
    .. module:: uefiipmisoltransport
    :platform: Darwin, Linux, Unix, Windows
    :synopsis: Module containing the :class:`UefiIpmiSolTransport` class, a
               layer-2 byte-level transport that reaches a UEFI target's
               console over IPMI Serial-Over-LAN through an ``ipmitool``
               subprocess (``ipmitool sol activate`` / ``ipmitool sol
               deactivate``).  The transport satisfies
               :class:`ccai.protocols.uefi.uefiinterfaces.IUefiTransport`.

    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>

"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


import os
import re
import select
import subprocess
import threading
import time

from typing import Any, Dict, List, Optional, Union

from ccai.errors.exceptions import ConfigurationError

from ccai.protocols.uefi.uefiaspects import (
    DEFAULT_CMD_ASPECTS,
    UefiCmdAspects,
)
from ccai.protocols.uefi.uefiexceptions import UefiTransportError
from ccai.protocols.uefi.uefiipmicredential import UefiIpmiCredential


# ---------------------------------------------------------------------------
# Module constants
# ---------------------------------------------------------------------------

SOL_ALREADY_ACTIVE_SENTINEL = "SOL already active"
DEACTIVATION_FAILED_SENTINEL = "Deactivation failed"

SOL_ESCAPE_SEQUENCE = b"~."

TERMINATE_TO_KILL_GRACE_SECONDS = 5.0

DEFAULT_RECV_CHUNK = 4096

# ``ipmitool sol activate`` prints ``[SOL Session operational.  Use ~? for
# help]`` on stderr once the SOL payload is up.  Only the stable prefix is
# matched, tolerant of whitespace and case variations between versions
# (MYT-579, D78).
SOL_SESSION_OPERATIONAL_PATTERN = re.compile(rb"\[\s*SOL\s+Session\s+operational", re.IGNORECASE)

# The stderr drain keeps only the most recent output so error messages can
# show what ipmitool said without unbounded memory growth.
STDERR_TAIL_MAX_BYTES = 64 * 1024

# Error messages carry at most this many characters of the drained output.
STDERR_EXCERPT_MAX_CHARS = 2048

# Bytes of the previous chunk kept so an activation line split across two
# reads is still matched.
_ACTIVATION_SCAN_CARRY_BYTES = 256

# Poll granularity (not a timeout) of the activation wait; the wait itself
# is bounded by ``aspects.connection_timeout``.
_ACTIVATION_POLL_SECONDS = 0.05

PASSWORD_REDACTION = "***REDACTED***"


# ---------------------------------------------------------------------------
# _PipeDrain
# ---------------------------------------------------------------------------

class _PipeDrain:
    """
        Reads a subprocess pipe on a daemon thread until the pipe reaches
        end of file, keeping a bounded tail of the output.  Used for the
        ``ipmitool`` stderr pipe for the whole life of the process, so the
        pipe never fills (which would block ``ipmitool``) and its contents
        remain available for error messages.  While reading it watches for
        the SOL activation line and sets :attr:`activated` when seen.
    """

    def __init__(self, stream: Any, name: str,
                       tail_max_bytes: int = STDERR_TAIL_MAX_BYTES) -> None:
        """
            Construct the drain and start its daemon reader thread.

            :param stream: The readable binary pipe to drain.
            :param name: The reader thread name (for debugging).
            :param tail_max_bytes: How many of the most recent bytes to keep.
        """
        self._stream = stream
        self._tail_max_bytes = tail_max_bytes
        self._lock = threading.Lock()
        self._tail = bytearray()
        self._total_bytes = 0
        self._carry = b""
        self._read_error: Optional[BaseException] = None
        self.activated = threading.Event()
        self._thread = threading.Thread(target=self._run, name=name, daemon=True)
        self._thread.start()
        return

    @property
    def thread(self) -> threading.Thread:
        """
            :returns: The daemon reader thread.
        """
        rtnval = self._thread
        return rtnval

    def is_alive(self) -> bool:
        """
            :returns: ``True`` while the reader thread is still running
                      (the pipe has not reached end of file).
        """
        rtnval = self._thread.is_alive()
        return rtnval

    def join(self, timeout: float) -> bool:
        """
            Wait for the reader thread to end.

            :param timeout: Seconds to wait at most.

            :returns: ``True`` when the reader thread has ended.
        """
        self._thread.join(timeout)
        rtnval = not self._thread.is_alive()
        return rtnval

    def tail_text(self, redact: Optional[str] = None,
                        max_chars: int = STDERR_EXCERPT_MAX_CHARS) -> str:
        """
            Return a bounded, decoded excerpt of the most recent output.

            :param redact: A secret to replace with
                           :data:`PASSWORD_REDACTION` before the excerpt
                           is cut, so no fragment of it can leak.
            :param max_chars: The excerpt length bound.

            :returns: The excerpt; prefixed with an omission marker when
                      earlier output was dropped.
        """
        with self._lock:
            tail_bytes = bytes(self._tail)
            total_bytes = self._total_bytes

        rtnval = _bounded_excerpt(text=tail_bytes.decode("utf-8", errors="replace"),
                                  redact=redact, max_chars=max_chars,
                                  dropped_bytes=total_bytes - len(tail_bytes))
        return rtnval

    def _run(self) -> None:
        """
            Reader thread body: read until end of file or a read error.
        """
        stream = self._stream
        reader = getattr(stream, "read1", None)
        if reader is None:
            reader = stream.read

        while True:
            try:
                chunk = reader(DEFAULT_RECV_CHUNK)
            except (OSError, ValueError) as rderr:
                # The pipe was closed under us or broke; either way there is
                # nothing more to drain.  Kept for debugging.
                self._read_error = rderr
                break

            if not chunk:
                break

            chunk = bytes(chunk)
            with self._lock:
                self._tail.extend(chunk)
                self._total_bytes += len(chunk)
                overflow = len(self._tail) - self._tail_max_bytes
                if overflow > 0:
                    del self._tail[:overflow]

            if not self.activated.is_set():
                window = self._carry + chunk
                if SOL_SESSION_OPERATIONAL_PATTERN.search(window) is not None:
                    self.activated.set()
                self._carry = window[-_ACTIVATION_SCAN_CARRY_BYTES:]
        return


def _bounded_excerpt(text: str, redact: Optional[str], max_chars: int,
                     dropped_bytes: int = 0) -> str:
    """
        Redact ``redact`` from ``text`` and keep at most the last
        ``max_chars`` characters.

        :param text: The decoded output.
        :param redact: A secret to remove, or ``None``.
        :param max_chars: The excerpt length bound.
        :param dropped_bytes: Bytes of earlier output already dropped.

        :returns: The excerpt.
    """
    if redact:
        text = text.replace(redact, PASSWORD_REDACTION)
    text = text.strip()
    truncated = dropped_bytes > 0
    if len(text) > max_chars:
        text = text[-max_chars:]
        truncated = True
    if truncated:
        text = "...(earlier output omitted) " + text
    return text


class _ActivationExitError(UefiTransportError):
    """
        One activation attempt failed because ``ipmitool`` exited before
        printing the SOL activation line.  ``connect()`` retries it until
        ``aspects.connection_timeout`` and then raises
        :class:`ConnectionError` chained from the last one.
    """

    def __init__(self, message: str, details: List[str], exit_code: Optional[int],
                       stderr_excerpt: str) -> None:
        """
            :param message: The error message.
            :param details: The detail lines (stdout / stderr excerpts).
            :param exit_code: The ``ipmitool`` exit code.
            :param stderr_excerpt: Bounded, password-redacted stderr.
        """
        UefiTransportError.__init__(self, message, details=details)
        self.exit_code = exit_code
        self.stderr_excerpt = stderr_excerpt
        return


# ---------------------------------------------------------------------------
# UefiIpmiSolTransport
# ---------------------------------------------------------------------------

class UefiIpmiSolTransport:
    """
        :class:`UefiIpmiSolTransport` provides an IPMI Serial-Over-LAN
        transport to a UEFI target.  The transport speaks the same byte-
        level protocol as a serial transport but carries bytes over the
        BMC's IPMI SOL payload rather than a direct UART.

        The transport spawns ``ipmitool sol activate`` and pumps its
        stdio.  The BMC password reaches ``ipmitool`` through the
        ``IPMI_PASSWORD`` environment variable (``-E``), never through
        the command line.  The former ``pyghmi`` backend never worked
        (pyghmi's console has no ``write`` and its receive path is only
        pumped by ``wait_for_rsp``) and has been removed;
        ``use_pyghmi=True`` raises :class:`ConfigurationError`.

        The caller may request eviction of an existing SOL session with
        ``evict_existing=True``; when ``False`` (the default) an
        "SOL already active" condition raises
        :class:`ccai.protocols.uefi.uefiexceptions.UefiTransportError`.

        ``connect()`` treats the session as established only when
        ``ipmitool`` prints its activation line (``[SOL Session
        operational.  Use ~? for help]``) on stderr, bounded by
        ``aspects.connection_timeout`` (MYT-579, D78).  ``ipmitool``
        stderr is drained on a daemon thread for the life of the process;
        the last :data:`STDERR_TAIL_MAX_BYTES` are kept for error
        messages (with the password redacted).  For an ``ipmitool`` build
        that never prints the activation line, pass
        ``require_activation_evidence=False`` to accept the session once
        the process is still running ``aspects.connection_interval``
        seconds after it was started (the legacy rule).
    """

    def __init__(self, credential: UefiIpmiCredential,
                       aspects: UefiCmdAspects = DEFAULT_CMD_ASPECTS,
                       evict_existing: bool = False,
                       use_pyghmi: bool = False,
                       require_activation_evidence: bool = True) -> None:
        """
            Construct a new :class:`UefiIpmiSolTransport`.  All instance
            variables are initialized here; nothing is lazily introduced
            in later methods.

            :param credential: The :class:`UefiIpmiCredential` describing
                               the BMC connection.
            :param aspects: The measured-interop behavior package used
                            when the caller does not pass an explicit
                            ``aspects`` to a public method.
            :param evict_existing: When ``True``, an active SOL session
                                   on the target is first deactivated;
                                   when ``False`` (the default) an
                                   active session causes ``connect()``
                                   to raise.
            :param use_pyghmi: Must be ``False``; the ``pyghmi`` backend
                               was removed.
            :param require_activation_evidence: When ``True`` (the
                               default) ``connect()`` succeeds only once
                               ``ipmitool`` prints ``[SOL Session
                               operational`` on stderr.  When ``False``
                               (compatibility with ``ipmitool`` builds
                               that do not print that line) the session
                               is also accepted when ``ipmitool`` is
                               still running ``aspects.connection_interval``
                               seconds after it was started.

            :raises: ConfigurationError
        """
        if not isinstance(require_activation_evidence, bool):
            err_msg_lines = [
                "UefiIpmiSolTransport: 'require_activation_evidence' must be a bool.",
                "GOT: value={!r} type={}".format(require_activation_evidence,
                                                 type(require_activation_evidence).__name__),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise ConfigurationError(err_msg) from None

        if use_pyghmi is not False:
            err_msg_lines = [
                "UefiIpmiSolTransport: the 'pyghmi' backend has been removed; 'use_pyghmi' must be False.",
                "GOT: use_pyghmi={!r}".format(use_pyghmi),
                "REASON: the backend never worked (pyghmi's Console has no 'write', and its receive",
                "        path only runs inside Console.wait_for_rsp).",
                "HINT: use the default 'ipmitool' subprocess backend.",
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise ConfigurationError(err_msg) from None

        self._credential = credential
        self._aspects = aspects
        self._evict_existing = evict_existing
        self._require_activation_evidence = require_activation_evidence

        self._process: Optional[subprocess.Popen] = None
        self._stderr_drain: Optional[_PipeDrain] = None
        self._stdout_drain: Optional[_PipeDrain] = None

        self._read_buffer: bytearray = bytearray()
        self._connected: bool = False
        self._session_start_ts: Optional[float] = None
        return

    # -----------------------------------------------------------------
    # Properties
    # -----------------------------------------------------------------

    @property
    def connected(self) -> bool:
        """
            Report the connection state.

            :returns: ``True`` when the transport has an open SOL
                      session; ``False`` otherwise.
        """
        rtnval = self._connected
        return rtnval

    @property
    def transport_kind(self) -> str:
        """
            :returns: The transport-kind string ``"ipmi-sol"``.
        """
        rtnval = "ipmi-sol"
        return rtnval

    # -----------------------------------------------------------------
    # Connect / disconnect
    # -----------------------------------------------------------------

    def connect(self, aspects: Optional[UefiCmdAspects] = None) -> None:
        """
            Activate the SOL session.  Each attempt starts ``ipmitool sol
            activate`` and waits for its activation line (``[SOL Session
            operational``) on stderr; the whole connect, including that
            wait, is bounded by ``aspects.connection_timeout``.  When
            ``ipmitool`` exits before activating, the attempt is retried
            every ``aspects.connection_interval`` until the deadline.

            :param aspects: Optional per-call overrides.  When ``None``
                            the instance default supplied at
                            construction is used.

            :raises: UefiTransportError for "SOL already active" (without
                     eviction) and "Deactivation failed";
                     ConnectionError when no attempt activated the
                     session before ``aspects.connection_timeout``
                     (the message carries the last exit code and a
                     bounded, password-redacted excerpt of the
                     ``ipmitool`` stderr).
        """
        if aspects is not None:
            effective_aspects = aspects
        else:
            effective_aspects = self._aspects

        deadline = time.monotonic() + float(effective_aspects.connection_timeout)
        interval = float(effective_aspects.connection_interval)
        attempt_count = 0
        last_exc: Optional[BaseException] = None

        while True:
            attempt_count += 1
            try:
                self._connect_ipmitool(deadline=deadline, aspects=effective_aspects)

                self._session_start_ts = time.monotonic()
                self._connected = True
                return
            except UefiTransportError as xcpt:
                last_exc = xcpt
                message_text = str(xcpt)
                if DEACTIVATION_FAILED_SENTINEL in message_text:
                    # "Deactivation failed" is not retryable; surface immediately.
                    raise
                if SOL_ALREADY_ACTIVE_SENTINEL in message_text and not self._evict_existing:
                    # Caller opted out of eviction; surface immediately.
                    raise

            remaining = deadline - time.monotonic()
            if remaining > 0:
                time.sleep(min(interval, remaining))

            if time.monotonic() >= deadline:
                err_msg_lines = [
                    "Timed out activating SOL session.",
                    "HOST: {}".format(self._credential.host),
                    "BACKEND: ipmitool",
                    "ATTEMPTS: {}".format(attempt_count),
                    "CONNECTION_TIMEOUT: {}".format(effective_aspects.connection_timeout),
                ]
                if isinstance(last_exc, _ActivationExitError):
                    err_msg_lines.append("EXIT_CODE: {}".format(last_exc.exit_code))
                    err_msg_lines.append("STDERR: {}".format(last_exc.stderr_excerpt))
                else:
                    err_msg_lines.append("LAST_ERROR: {}".format(last_exc))
                err_msg = os.linesep.join(err_msg_lines)
                raise ConnectionError(err_msg) from last_exc
        return

    def disconnect(self) -> None:
        """
            Tear down the SOL session.  Never raises; double-disconnect
            is a no-op.  For the subprocess backend the ``~.`` escape is
            sent to request an orderly ``ipmitool`` exit before
            ``Popen.terminate`` / ``Popen.kill`` are applied.
        """
        if not self._connected:
            return

        self._disconnect_ipmitool()

        self._connected = False
        self._session_start_ts = None
        return

    # -----------------------------------------------------------------
    # send / recv
    # -----------------------------------------------------------------

    def send(self, data: bytes) -> int:
        """
            Send bytes toward the target over the active SOL session.

            :param data: Bytes to send; outbound bytes are literal and
                         are NOT subject to line-ending normalization.

            :returns: The number of bytes accepted by the underlying
                      backend.
            :raises: UefiTransportError
        """
        if not self._connected:
            err_msg_lines = [
                "Cannot send on a transport that is not connected.",
                "HOST: {}".format(self._credential.host),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiTransportError(err_msg, details=list(err_msg_lines[1:])) from None

        bytes_written = self._send_ipmitool(data=data)

        return bytes_written

    def recv(self, max_bytes: int, timeout: float) -> bytes:
        """
            Receive up to ``max_bytes`` from the target.  Returns early
            with whatever is already buffered; a ``timeout`` of ``0``
            performs a non-blocking poll.

            :param max_bytes: Upper bound on the number of returned
                              bytes.
            :param timeout: Seconds to wait; ``0`` means non-blocking.

            :returns: The bytes observed; may be shorter than
                      ``max_bytes``.
            :raises: UefiTransportError
        """
        if not self._connected:
            err_msg_lines = [
                "Cannot recv on a transport that is not connected.",
                "HOST: {}".format(self._credential.host),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiTransportError(err_msg, details=list(err_msg_lines[1:])) from None

        # Drain the read buffer first; only hit the backend if we still
        # need more bytes to satisfy the caller's max_bytes cap.
        if len(self._read_buffer) >= max_bytes:
            head = bytes(self._read_buffer[:max_bytes])
            del self._read_buffer[:max_bytes]
            return head

        fresh_bytes = self._recv_ipmitool(max_bytes=max_bytes, timeout=timeout)

        if len(fresh_bytes) > 0:
            self._read_buffer.extend(fresh_bytes)

        available = min(len(self._read_buffer), max_bytes)
        rtnval = bytes(self._read_buffer[:available])
        del self._read_buffer[:available]
        return rtnval

    def recv_until(self, pattern: Union[bytes, "re.Pattern[bytes]"], timeout: float) -> bytes:
        """
            Read bytes from the target until ``pattern`` is observed or
            ``timeout`` elapses.  Partial bytes observed are attached to
            the raised :class:`TimeoutError` as ``partial``.

            :param pattern: The pattern to search for.  A ``bytes``
                            value is matched as a literal substring.  A
                            compiled :class:`re.Pattern` of ``bytes``
                            is matched with :meth:`re.Pattern.search`.
            :param timeout: Seconds to wait.

            :returns: All bytes observed up to and including the match.
            :raises: TimeoutError, UefiTransportError
        """
        if isinstance(pattern, (bytes, bytearray)):
            literal_pattern: Optional[bytes] = bytes(pattern)
            regex_pattern: Optional[re.Pattern] = None
        elif isinstance(pattern, re.Pattern):
            literal_pattern = None
            regex_pattern = pattern
        else:
            err_msg_lines = [
                "'pattern' must be bytes or a compiled re.Pattern of bytes.",
                "GOT: value={!r} type={}".format(pattern, type(pattern).__name__),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiTransportError(err_msg, details=list(err_msg_lines[1:])) from None

        deadline = time.monotonic() + float(timeout)
        accumulated = bytearray()

        # First, consume anything already buffered.
        if len(self._read_buffer) > 0:
            accumulated.extend(self._read_buffer)
            self._read_buffer.clear()

            match_index = self._find_match(accumulated, literal_pattern, regex_pattern)
            if match_index is not None:
                matched_bytes = bytes(accumulated[:match_index])
                # Push back bytes after the match so the next recv sees them.
                leftover = accumulated[match_index:]
                if len(leftover) > 0:
                    self._read_buffer.extend(leftover)
                return matched_bytes

        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                partial_bytes = bytes(accumulated)
                err_msg_lines = [
                    "recv_until did not observe the expected pattern before timeout.",
                    "PATTERN: {!r}".format(pattern),
                    "TIMEOUT: {}".format(timeout),
                    "PARTIAL_LEN: {}".format(len(partial_bytes)),
                ]
                err_msg = os.linesep.join(err_msg_lines)
                timeout_exc = TimeoutError(err_msg)
                setattr(timeout_exc, "partial", partial_bytes)
                # Push partial bytes back so the caller can drain them.
                if len(partial_bytes) > 0:
                    self._read_buffer.extend(partial_bytes)
                raise timeout_exc

            # Cap the per-call timeout so we poll for the overall deadline.
            per_call_timeout = min(remaining, 0.5)

            chunk = self._recv_ipmitool(max_bytes=DEFAULT_RECV_CHUNK, timeout=per_call_timeout)

            if len(chunk) > 0:
                accumulated.extend(chunk)
                match_index = self._find_match(accumulated, literal_pattern, regex_pattern)
                if match_index is not None:
                    matched_bytes = bytes(accumulated[:match_index])
                    leftover = accumulated[match_index:]
                    if len(leftover) > 0:
                        self._read_buffer.extend(leftover)
                    return matched_bytes

        return b""

    # -----------------------------------------------------------------
    # Internal: match helper
    # -----------------------------------------------------------------

    def _find_match(self, haystack: bytearray,
                          literal_pattern: Optional[bytes],
                          regex_pattern: Optional["re.Pattern[bytes]"]) -> Optional[int]:
        """
            Locate the end index (exclusive) of the first match of
            ``literal_pattern`` or ``regex_pattern`` in ``haystack``.

            :param haystack: The accumulated byte buffer.
            :param literal_pattern: Optional literal bytes to search
                                    for; mutually exclusive with
                                    ``regex_pattern``.
            :param regex_pattern: Optional compiled pattern to search
                                  for; mutually exclusive with
                                  ``literal_pattern``.

            :returns: The end index of the match, or ``None`` when no
                      match is found.
        """
        if literal_pattern is not None:
            position = haystack.find(literal_pattern)
            if position < 0:
                rtnval: Optional[int] = None
            else:
                rtnval = position + len(literal_pattern)
            return rtnval

        if regex_pattern is not None:
            match_obj = regex_pattern.search(bytes(haystack))
            if match_obj is None:
                rtnval = None
            else:
                rtnval = match_obj.end()
            return rtnval

        rtnval = None
        return rtnval

    # -----------------------------------------------------------------
    # Internal: ipmitool backend
    # -----------------------------------------------------------------

    def _build_ipmitool_argv(self, subcommand_tokens: List[str]) -> List[str]:
        """
            Build an ``ipmitool`` argv with the shared interface / host /
            user flags plus the caller-supplied subcommand tokens.  The
            password is not on the command line (where other local users
            can read it): ``-E`` makes ``ipmitool`` read ``IPMI_PASSWORD``
            from the environment built by :meth:`_build_ipmitool_env`.

            :param subcommand_tokens: For example ``["sol", "activate"]``.

            :returns: The fully assembled argv list.
        """
        argv = [
            "ipmitool",
            "-I", self._credential.interface,
            "-H", self._credential.host,
            "-U", self._credential.username,
            "-E",
        ]
        argv.extend(subcommand_tokens)
        return argv

    def _build_ipmitool_env(self) -> Dict[str, str]:
        """
            Build the child environment for ``ipmitool``: the current
            environment plus ``IPMI_PASSWORD``.

            :returns: The environment mapping.
        """
        rtnval = dict(os.environ)
        rtnval["IPMI_PASSWORD"] = self._credential.password
        return rtnval

    def _run_ipmitool_oneshot(self, subcommand_tokens: List[str],
                                    timeout_seconds: float) -> "subprocess.CompletedProcess":
        """
            Run a short-lived ``ipmitool`` invocation (for example
            ``sol deactivate``) and capture both streams.

            :param subcommand_tokens: Subcommand to append after the
                                      shared flags.
            :param timeout_seconds: Hard cap on the invocation.

            :returns: The :class:`subprocess.CompletedProcess`.
            :raises: UefiTransportError
        """
        argv = self._build_ipmitool_argv(subcommand_tokens=subcommand_tokens)
        try:
            completed = subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout_seconds,
                check=False,
                env=self._build_ipmitool_env(),
            )
        except FileNotFoundError as fnferr:
            err_msg_lines = [
                "The 'ipmitool' binary was not found on PATH.",
                "PATH: {}".format(os.environ.get("PATH", "")),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiTransportError(err_msg, details=list(err_msg_lines[1:])) from fnferr
        except subprocess.TimeoutExpired as texp:
            err_msg_lines = [
                "The 'ipmitool' invocation timed out.",
                "SUBCOMMAND: {}".format(" ".join(subcommand_tokens)),
                "TIMEOUT: {}".format(timeout_seconds),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiTransportError(err_msg, details=list(err_msg_lines[1:])) from texp

        return completed

    def _connect_ipmitool(self, deadline: float, aspects: UefiCmdAspects) -> None:
        """
            Activate a SOL session using the ``ipmitool`` subprocess
            backend.  Handles optional eviction of an existing session,
            starts the stderr drain, waits for the activation evidence
            (bounded by ``deadline``), detects ``SOL already active``, and
            translates an exit before activation into
            :class:`UefiTransportError`.  On any failure the process is
            stopped and reaped and the drain thread joined.

            :param deadline: The ``time.monotonic()`` value derived from
                             ``aspects.connection_timeout``.
            :param aspects: The effective aspects.

            :raises: UefiTransportError, ConnectionError
        """
        if self._evict_existing:
            deactivate_completed = self._run_ipmitool_oneshot(
                subcommand_tokens=["sol", "deactivate"],
                timeout_seconds=30.0,
            )
            deact_stdout = (deactivate_completed.stdout or b"").decode("utf-8", errors="replace")
            deact_stderr = (deactivate_completed.stderr or b"").decode("utf-8", errors="replace")
            combined_output = deact_stdout + deact_stderr
            if DEACTIVATION_FAILED_SENTINEL in combined_output:
                err_msg_lines = [
                    "Failed to deactivate an existing SOL session.",
                    "HOST: {}".format(self._credential.host),
                    "SENTINEL: {}".format(DEACTIVATION_FAILED_SENTINEL),
                ]
                err_msg = os.linesep.join(err_msg_lines)
                details_lines = [
                    "STDOUT:",
                    deact_stdout,
                    "STDERR:",
                    deact_stderr,
                ]
                raise UefiTransportError(err_msg, details=details_lines) from None

        activate_argv = self._build_ipmitool_argv(subcommand_tokens=["sol", "activate"])

        try:
            process = subprocess.Popen(
                activate_argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=self._build_ipmitool_env(),
            )
        except FileNotFoundError as fnferr:
            err_msg_lines = [
                "The 'ipmitool' binary was not found on PATH.",
                "PATH: {}".format(os.environ.get("PATH", "")),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiTransportError(err_msg, details=list(err_msg_lines[1:])) from fnferr

        self._process = process
        # Drain stderr for the whole life of the process (MYT-579): an
        # undrained pipe can fill and block ipmitool, and its contents are
        # the evidence of activation or failure.
        if process.stderr is not None:
            self._stderr_drain = _PipeDrain(
                stream=process.stderr,
                name="ipmitool-sol-stderr-{}".format(getattr(process, "pid", "?")),
            )

        activated = False
        try:
            self._wait_for_activation(process=process, deadline=deadline, aspects=aspects)
            activated = True
        finally:
            if not activated and self._process is process:
                # Any failure (including an interrupt) must not leave ipmitool
                # or the drain thread behind.  Never raises.
                self._disconnect_ipmitool()
        return

    def _wait_for_activation(self, process: Any, deadline: float,
                                   aspects: UefiCmdAspects) -> None:
        """
            Wait for evidence that ``ipmitool`` activated the SOL session:
            the ``[SOL Session operational`` line on stderr.  With
            ``require_activation_evidence=False`` the legacy rule also
            accepts a process still running ``aspects.connection_interval``
            seconds after it was started.

            :param process: The ``ipmitool sol activate`` process.
            :param deadline: The ``time.monotonic()`` value derived from
                             ``aspects.connection_timeout`` that bounds
                             the wait.
            :param aspects: The effective aspects.

            :raises: UefiTransportError (``ipmitool`` exited first),
                     ConnectionError (no evidence before the deadline)
        """
        drain = self._stderr_drain
        if self._require_activation_evidence:
            alive_accept_at: Optional[float] = None
        else:
            alive_accept_at = min(deadline, time.monotonic() + float(aspects.connection_interval))

        while True:
            exit_code = process.poll()
            if exit_code is not None:
                self._raise_activation_exit(process=process, exit_code=exit_code)

            if drain is not None and drain.activated.is_set():
                return

            now = time.monotonic()
            if alive_accept_at is not None and now >= alive_accept_at:
                # Legacy rule (require_activation_evidence=False): still
                # running after the connection interval.
                return

            if now >= deadline:
                self._raise_activation_timeout(process=process, aspects=aspects)

            wait_seconds = min(_ACTIVATION_POLL_SECONDS, deadline - now)
            if drain is not None:
                drain.activated.wait(wait_seconds)
            else:
                time.sleep(wait_seconds)
        return

    def _raise_activation_exit(self, process: Any, exit_code: int) -> None:
        """
            ``ipmitool`` exited before activating the SOL session: reap it,
            collect its output and raise.

            :param process: The exited ``ipmitool`` process.
            :param exit_code: Its exit code.

            :raises: UefiTransportError
        """
        stderr_drain = self._stderr_drain

        # The process has exited, so its pipes reach end of file; read
        # stdout on a drain too so a stuck pipe can never block connect().
        stdout_drain: Optional[_PipeDrain] = None
        if process.stdout is not None:
            stdout_drain = _PipeDrain(
                stream=process.stdout,
                name="ipmitool-sol-stdout-{}".format(getattr(process, "pid", "?")),
            )
            self._stdout_drain = stdout_drain

        # Reaps the process, joins both drains and releases the handles.
        self._disconnect_ipmitool()

        password = self._credential.password
        stdout_text = stdout_drain.tail_text(redact=password) if stdout_drain is not None else ""
        stderr_text = stderr_drain.tail_text(redact=password) if stderr_drain is not None else ""
        combined_output = stdout_text + stderr_text

        details_lines = [
            "STDOUT:",
            stdout_text,
            "STDERR:",
            stderr_text,
        ]

        if SOL_ALREADY_ACTIVE_SENTINEL in combined_output:
            err_msg_lines = [
                "A SOL session is already active on the target.",
                "HOST: {}".format(self._credential.host),
                "CONDITION: {}".format(SOL_ALREADY_ACTIVE_SENTINEL),
                "EXIT_CODE: {}".format(exit_code),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiTransportError(err_msg, details=details_lines) from None

        err_msg_lines = [
            "ipmitool exited before SOL activation completed.",
            "HOST: {}".format(self._credential.host),
            "EXIT_CODE: {}".format(exit_code),
        ]
        err_msg = os.linesep.join(err_msg_lines)
        raise _ActivationExitError(err_msg, details=details_lines, exit_code=exit_code,
                                   stderr_excerpt=stderr_text) from None

    def _raise_activation_timeout(self, process: Any, aspects: UefiCmdAspects) -> None:
        """
            No activation evidence arrived before the connection deadline:
            stop and reap ``ipmitool``, join the drain, and raise.

            :param process: The still-running ``ipmitool`` process.
            :param aspects: The effective aspects.

            :raises: ConnectionError
        """
        stderr_drain = self._stderr_drain

        # Sends "~.", then terminate / kill, reaps, and joins the drain.
        self._disconnect_ipmitool()

        exit_code = process.poll()
        if stderr_drain is not None:
            stderr_text = stderr_drain.tail_text(redact=self._credential.password)
        else:
            stderr_text = ""

        err_msg_lines = [
            "ipmitool did not report an operational SOL session before the connection timeout.",
            "HOST: {}".format(self._credential.host),
            "CONNECTION_TIMEOUT: {}".format(aspects.connection_timeout),
            "EXPECTED: '[SOL Session operational' on ipmitool stderr",
            "EXIT_CODE: {} (after ipmitool was stopped)".format(exit_code),
            "STDERR: {}".format(stderr_text),
            "HINT: for an ipmitool build that does not print the activation line, construct the",
            "      transport with require_activation_evidence=False.",
        ]
        err_msg = os.linesep.join(err_msg_lines)
        raise ConnectionError(err_msg)

    def _disconnect_ipmitool(self) -> None:
        """
            Send the ``~.`` escape sequence to request an orderly
            ``ipmitool`` exit, then apply ``Popen.terminate`` with a
            grace period and finally ``Popen.kill``.  Never raises.

            Only the portable :class:`subprocess.Popen` termination
            methods are used so the same code path runs on POSIX and
            Windows.  On POSIX ``terminate`` sends ``SIGTERM`` and
            ``kill`` sends ``SIGKILL``; on Windows both call
            ``TerminateProcess``.
        """
        process = self._process
        if process is None:
            return

        try:
            if process.stdin is not None:
                try:
                    process.stdin.write(SOL_ESCAPE_SEQUENCE)
                    process.stdin.flush()
                except (BrokenPipeError, OSError, ValueError):
                    # Best-effort orderly exit request; the process may already have
                    # exited, and terminate/kill below still stop it.
                    pass
                try:
                    process.stdin.close()
                except (BrokenPipeError, OSError, ValueError):
                    # Best-effort cleanup; the pipe may already be broken or closed.
                    pass
        finally:
            # Give the tool a brief window to exit on the escape.
            exit_deadline = time.monotonic() + 0.5
            while time.monotonic() < exit_deadline:
                if process.poll() is not None:
                    break
                time.sleep(0.05)

            if process.poll() is None:
                try:
                    process.terminate()
                except (OSError, ValueError):
                    # The process may have exited since the poll; kill below is the
                    # fallback when it is still running.
                    pass

                term_deadline = time.monotonic() + TERMINATE_TO_KILL_GRACE_SECONDS
                while time.monotonic() < term_deadline:
                    if process.poll() is not None:
                        break
                    time.sleep(0.05)

                if process.poll() is None:
                    try:
                        process.kill()
                    except (OSError, ValueError):
                        # The process may have exited since the poll; disconnect
                        # never raises, so there is nothing further to do.
                        pass
                    try:
                        process.wait(timeout=1.0)
                    except (subprocess.TimeoutExpired, OSError, ValueError):
                        # Best-effort reap; disconnect never raises and the process
                        # has already been sent a kill.
                        pass

            # The process is gone, so its pipes reach end of file and the
            # drain threads end; join them before closing their handles.
            # A handle whose drain is still reading (a pipe kept open by
            # some other holder) is left open: closing a buffered pipe
            # while another thread reads it can block.
            busy_handles = []
            for drain, handle in ((self._stdout_drain, process.stdout),
                                  (self._stderr_drain, process.stderr)):
                if drain is not None and not drain.join(TERMINATE_TO_KILL_GRACE_SECONDS):
                    busy_handles.append(handle)

            # Close stdout/stderr handles so file descriptors close.
            for handle in (process.stdout, process.stderr):
                if handle is not None and handle not in busy_handles:
                    try:
                        handle.close()
                    except (OSError, ValueError):
                        # Best-effort cleanup; a handle that fails to close must not
                        # stop the remaining handle from being closed.
                        pass

        self._process = None
        self._stdout_drain = None
        self._stderr_drain = None
        return

    def _send_ipmitool(self, data: bytes) -> int:
        """
            Write ``data`` to the ``ipmitool`` subprocess stdin.
            Protects against ``BrokenPipeError`` when the subprocess has
            died.

            :param data: Bytes to write.

            :returns: The number of bytes written.
            :raises: UefiTransportError
        """
        process = self._process
        if process is None or process.stdin is None:
            err_msg_lines = [
                "The 'ipmitool' subprocess is not available for send.",
                "HOST: {}".format(self._credential.host),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiTransportError(err_msg, details=list(err_msg_lines[1:])) from None

        try:
            process.stdin.write(data)
            process.stdin.flush()
        except BrokenPipeError as bperr:
            err_msg_lines = [
                "The 'ipmitool' subprocess closed stdin before send completed.",
                "HOST: {}".format(self._credential.host),
                "BYTES_ATTEMPTED: {}".format(len(data)),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiTransportError(err_msg, details=list(err_msg_lines[1:])) from bperr
        except (OSError, ValueError) as oserr:
            err_msg_lines = [
                "Writing to the 'ipmitool' subprocess stdin failed.",
                "HOST: {}".format(self._credential.host),
                "BYTES_ATTEMPTED: {}".format(len(data)),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiTransportError(err_msg, details=list(err_msg_lines[1:])) from oserr

        rtnval = len(data)
        return rtnval

    def _recv_ipmitool(self, max_bytes: int, timeout: float) -> bytes:
        """
            Non-blocking read from the ``ipmitool`` subprocess stdout
            using :func:`select.select`.  Returns whatever is available
            up to ``max_bytes``.

            :param max_bytes: Upper bound on the returned bytes.
            :param timeout: Seconds to wait on :func:`select.select`.

            :returns: The bytes read; may be empty.
            :raises: UefiTransportError
        """
        process = self._process
        if process is None or process.stdout is None:
            err_msg_lines = [
                "The 'ipmitool' subprocess is not available for recv.",
                "HOST: {}".format(self._credential.host),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiTransportError(err_msg, details=list(err_msg_lines[1:])) from None

        try:
            ready_list, _, _ = select.select([process.stdout], [], [], float(timeout))
        except (OSError, ValueError) as selerr:
            err_msg_lines = [
                "select() on the 'ipmitool' subprocess stdout failed.",
                "HOST: {}".format(self._credential.host),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiTransportError(err_msg, details=list(err_msg_lines[1:])) from selerr

        if len(ready_list) == 0:
            if process.poll() is not None:
                self._raise_session_ended(process=process)
            rtnval = b""
            return rtnval

        try:
            chunk = process.stdout.read1(max_bytes)
        except AttributeError:
            # Some mocks expose .read but not .read1; fall back.
            chunk = process.stdout.read(max_bytes)
        except (OSError, ValueError) as rderr:
            err_msg_lines = [
                "Reading from the 'ipmitool' subprocess stdout failed.",
                "HOST: {}".format(self._credential.host),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiTransportError(err_msg, details=list(err_msg_lines[1:])) from rderr

        if chunk is None:
            rtnval = b""
        elif len(chunk) == 0:
            # select() reported the pipe readable and the read returned
            # nothing: end of file, ipmitool has gone away (MYT-579).
            self._raise_session_ended(process=process)
            rtnval = b""
        else:
            rtnval = bytes(chunk)
        return rtnval

    def _raise_session_ended(self, process: Any) -> None:
        """
            Mark the transport disconnected and raise
            :class:`ConnectionError` because the ``ipmitool`` session ended
            (its stdout reached end of file or the process exited).

            :param process: The ``ipmitool`` process.

            :raises: ConnectionError
        """
        exit_code: Optional[int] = None
        stderr_text = ""
        password = self._credential.password
        stderr_drain = self._stderr_drain
        try:
            exit_code = process.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            # The pipe closed but the process has not been reaped yet; the
            # session is gone either way.
            exit_code = None
        if stderr_drain is None and exit_code is not None and process.stderr is not None:
            # No drain thread owns stderr (the process was attached without
            # connect()); read what is left directly.
            try:
                raw_text = process.stderr.read().decode("utf-8", errors="replace")
                stderr_text = _bounded_excerpt(text=raw_text, redact=password,
                                               max_chars=STDERR_EXCERPT_MAX_CHARS)
            except (OSError, ValueError):
                # The stderr text only enriches the message below.
                stderr_text = ""

        # Release the process handles and join the stderr drain (never
        # raises), then report what the drain collected.
        self._disconnect_ipmitool()
        self._connected = False
        self._session_start_ts = None

        if stderr_drain is not None:
            stderr_text = stderr_drain.tail_text(redact=password)

        err_msg_lines = [
            "The 'ipmitool' SOL session ended (stdout reached end of file).",
            "HOST: {}".format(self._credential.host),
            "EXIT_CODE: {}".format(exit_code),
            "STDERR: {}".format(stderr_text),
        ]
        err_msg = os.linesep.join(err_msg_lines)
        raise ConnectionError(err_msg)


__all__ = [
    "UefiIpmiSolTransport",
    "SOL_ALREADY_ACTIVE_SENTINEL",
    "DEACTIVATION_FAILED_SENTINEL",
    "SOL_ESCAPE_SEQUENCE",
    "SOL_SESSION_OPERATIONAL_PATTERN",
    "STDERR_TAIL_MAX_BYTES",
]
