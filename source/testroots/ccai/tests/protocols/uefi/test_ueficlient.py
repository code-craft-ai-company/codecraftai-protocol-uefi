"""
    .. module:: test_ueficlient
    :platform: Darwin, Linux, Unix, Windows
    :synopsis: Unit tests for the :class:`UefiClient` abstract base and the
               three concrete subclasses (:class:`UefiShellClient`,
               :class:`UefiRedfishClient`, :class:`UefiHostOsClient`).

               Because the peer :mod:`ccai.protocols.uefi.uefichannel`
               module may not yet be present when these tests are executed
               in isolation, the test module installs hand-rolled stub
               :class:`UefiChannel` subclasses into ``sys.modules`` before
               importing :mod:`ueficlient`.  The stubs record their inputs
               and return canned data so the client's framing behavior can
               be observed deterministically.

    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>

"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


from ccai import testbase

import functools
import json
import re
from unittest.mock import patch

from typing import Any, Dict, List, Optional, Tuple, Union

from ccai.errors.exceptions import AbstractMethodError, SemanticError

from ccai.protocols.uefi.uefiaspects import (
    ActionPattern,
    DEFAULT_CMD_ASPECTS,
    UefiCmdAspects,
)


# ---------------------------------------------------------------------------
# Install a stub uefichannel module into sys.modules so that the production
# ueficlient module imports cleanly even when the peer channel feature has
# not yet been authored.  The stub defines four channel classes that record
# their construction arguments and the sequence of send / recv_until calls.
# ---------------------------------------------------------------------------


class _RecordedChannel:
    """
        Base stub :class:`UefiChannel` used by the ueficlient tests.

        Records every ``send``, ``recv_until``, and ``close`` invocation
        so tests can assert exactly what the client dispatched.  Tests
        prime ``recv_until_responses`` with the bytes each successive
        ``recv_until`` call should return.  When the queue is exhausted
        the stub returns an empty :class:`bytes` object.
    """

    def __init__(self, transport: object, aspects: UefiCmdAspects) -> None:
        """
            Initialize the recorded stub channel.

            :param transport: The transport passed in by the client.
            :param aspects: The effective :class:`UefiCmdAspects`.
        """
        self.transport = transport
        self.aspects = aspects
        self.sent_payloads: List[bytes] = []
        self.recv_until_calls: List[Tuple[bytes, Optional[float]]] = []
        self.recv_until_responses: List[bytes] = []
        self.recv_until_exceptions: List[Optional[BaseException]] = []
        self.closed_count = 0
        return

    def send(self, data: bytes) -> int:
        """
            Record the sent payload.

            :param data: The bytes to record.

            :returns: The number of bytes recorded.
        """
        self.sent_payloads.append(bytes(data))
        rtnval = len(data)
        return rtnval

    def recv_until(self, pattern: "Union[bytes, re.Pattern[bytes]]", timeout: Optional[float] = None) -> bytes:
        """
            Record the call and return the next primed response (or raise
            the next primed exception).

            :param pattern: The prompt pattern passed by the client (the
                            compiled prompt regex for the shell client;
                            its source bytes are recorded).
            :param timeout: The timeout passed by the client.

            :returns: The next primed response bytes.
            :raises: Any exception primed via
                     ``recv_until_exceptions``.
        """
        if isinstance(pattern, re.Pattern):
            recorded_pattern = pattern.pattern
        else:
            recorded_pattern = bytes(pattern)
        self.recv_until_calls.append((recorded_pattern, timeout))

        if len(self.recv_until_exceptions) > 0:
            next_exc = self.recv_until_exceptions.pop(0)
            if next_exc is not None:
                raise next_exc

        if len(self.recv_until_responses) > 0:
            rtnval = self.recv_until_responses.pop(0)
        else:
            rtnval = b""

        return rtnval

    def close(self) -> None:
        """
            Record the close call.
        """
        self.closed_count += 1
        return


class _StubUefiChannel(_RecordedChannel):
    """
        Stand-in for :class:`UefiChannel`.
    """


class _StubUefiShellChannel(_RecordedChannel):
    """
        Stand-in for :class:`UefiShellChannel`.
    """


class _StubUefiRedfishChannel(_RecordedChannel):
    """
        Stand-in for :class:`UefiRedfishChannel`.
    """


class _StubUefiHostOsChannel(_RecordedChannel):
    """
        Stand-in for :class:`UefiHostOsChannel`.
    """


from ccai.protocols.uefi import ueficlient  # noqa: E402


def _with_stub_channels(test):
    """
        Binds the recorded stub channels onto ``ueficlient`` for the duration of one test only. Installing
        them at module scope, or into ``sys.modules``, replaced the real channel classes for every test module
        that ran after this one in the same process.
    """
    @functools.wraps(test)
    def wrapper(*args, **kwargs):
        with patch.object(ueficlient, "UefiChannel", _StubUefiChannel), \
             patch.object(ueficlient, "UefiShellChannel", _StubUefiShellChannel), \
             patch.object(ueficlient, "UefiRedfishChannel", _StubUefiRedfishChannel), \
             patch.object(ueficlient, "UefiHostOsChannel", _StubUefiHostOsChannel):
            return test(*args, **kwargs)
    return wrapper


from ccai.protocols.uefi.uefiserialtransport import _find_match_end
from ccai.protocols.uefi.ueficlient import (
    SHELL_LINE_TERMINATOR,
    SHELL_STATUS_PROBE,
    UefiClient,
    UefiHostOsClient,
    UefiRedfishClient,
    UefiShellClient,
)


# ---------------------------------------------------------------------------
# Transport stubs
# ---------------------------------------------------------------------------


class _StubShellTransport:
    """
        Hand-rolled :class:`IUefiTransport`-shaped stub for
        :class:`UefiShellClient` tests.  Records ``disconnect`` calls and
        reports ``connected`` via a toggleable flag.
    """

    def __init__(self) -> None:
        """
            Initialize the stub shell transport.
        """
        self.connected_flag = True
        self.disconnect_count = 0
        self.disconnect_exception: Optional[BaseException] = None
        return

    @property
    def connected(self) -> bool:
        rtnval = self.connected_flag
        return rtnval

    def connect(self, aspects: UefiCmdAspects) -> None:
        self.connected_flag = True
        return

    def disconnect(self) -> None:
        self.disconnect_count += 1
        if self.disconnect_exception is not None:
            raise self.disconnect_exception
        self.connected_flag = False
        return

    def send(self, data: bytes) -> int:
        rtnval = len(data)
        return rtnval

    def recv(self, max_bytes: int, timeout: float) -> bytes:
        rtnval = b""
        return rtnval


class _StubRedfishTransport:
    """
        Hand-rolled :class:`IUefiTransport`-shaped stub for
        :class:`UefiRedfishClient` tests.
    """

    def __init__(self) -> None:
        """
            Initialize the stub redfish transport.
        """
        self.connected_flag = True
        self.disconnect_count = 0
        self.requests: List[Tuple[str, str, Optional[Dict[str, Any]]]] = []
        self.responses: Dict[Tuple[str, str], Tuple[int, Dict[str, Any]]] = {}
        return

    @property
    def connected(self) -> bool:
        rtnval = self.connected_flag
        return rtnval

    def connect(self, aspects: UefiCmdAspects) -> None:
        self.connected_flag = True
        return

    def disconnect(self) -> None:
        self.disconnect_count += 1
        self.connected_flag = False
        return

    def send(self, data: bytes) -> int:
        rtnval = len(data)
        return rtnval

    def recv(self, max_bytes: int, timeout: float) -> bytes:
        rtnval = b""
        return rtnval

    def request(self, method: str, path: str, body: Optional[Dict[str, Any]] = None,
                      aspects: Optional[UefiCmdAspects] = None) -> Tuple[int, Dict[str, Any]]:
        """
            Record the request and return the primed ``(status, body)`` for
            ``(method, path)``, or ``(404, {})``.
        """
        self.requests.append((method, path, body))
        rtnval = self.responses.get((method, path), (404, {}))
        return rtnval


class _StubHostOsTransport:
    """
        Hand-rolled :class:`IUefiTransport`-shaped stub for
        :class:`UefiHostOsClient` tests.  Records ``run_cmd`` calls and
        returns a canned three-tuple or raises a configured exception.
    """

    def __init__(self) -> None:
        """
            Initialize the stub ssh-host transport.
        """
        self.connected_flag = True
        self.disconnect_count = 0
        self.run_cmd_calls: List[Tuple[str, UefiCmdAspects]] = []
        self.run_cmd_response: Tuple[int, str, str] = (0, "ok", "")
        self.run_cmd_exception: Optional[BaseException] = None
        return

    @property
    def connected(self) -> bool:
        rtnval = self.connected_flag
        return rtnval

    def connect(self, aspects: UefiCmdAspects) -> None:
        self.connected_flag = True
        return

    def disconnect(self) -> None:
        self.disconnect_count += 1
        self.connected_flag = False
        return

    def send(self, data: bytes) -> int:
        rtnval = len(data)
        return rtnval

    def recv(self, max_bytes: int, timeout: float) -> bytes:
        rtnval = b""
        return rtnval

    def run_cmd(self, command: str,
                      aspects: Optional[UefiCmdAspects] = None) -> Tuple[int, str, str]:
        self.run_cmd_calls.append((command, aspects))
        if self.run_cmd_exception is not None:
            raise self.run_cmd_exception
        rtnval = self.run_cmd_response
        return rtnval


# ---------------------------------------------------------------------------
# A deliberately-misconfigured concrete UefiClient whose
# ``supported_action_patterns`` excludes a known member.  Used to exercise
# ``_validate_action_pattern``'s SemanticError branch.
# ---------------------------------------------------------------------------


class _NarrowActionPatternClient(UefiClient):
    """
        Minimal concrete :class:`UefiClient` that supports only a single
        action pattern.  Used to assert the protected
        :meth:`UefiClient._validate_action_pattern` helper raises on
        unsupported patterns.
    """

    supported_action_patterns: Tuple[ActionPattern, ...] = (
        ActionPattern.SINGLE_CALL,
    )

    def open_channel(self, aspects: Optional[UefiCmdAspects] = None):
        """
            Return a recording stub channel so the tests can inspect it.
        """
        effective = self._resolve_aspects(aspects=aspects)
        channel = _StubUefiChannel(transport=self._transport, aspects=effective)
        return channel

    def execute(self, command: str,
                      aspects: Optional[UefiCmdAspects] = None) -> Tuple[int, str, str]:
        """
            Validate the action pattern and return a canned three-tuple.
        """
        effective = self._resolve_aspects(aspects=aspects)
        self._validate_action_pattern(aspects=effective)
        rtnval = (0, "", "")
        return rtnval


# ---------------------------------------------------------------------------
# UefiClient — abstract base tests
# ---------------------------------------------------------------------------


# ----------------------------------------------------------------------
# UefiClientAbstractTestCase
# ----------------------------------------------------------------------

"""
    Verify that the abstract :class:`UefiClient` methods raise
    :class:`AbstractMethodError` when invoked directly on the base
    class.
"""

@_with_stub_channels
def test_open_channel_raises_abstract() -> None:
    """
        :meth:`UefiClient.open_channel` must raise
        :class:`AbstractMethodError` with the subclass name included.
    """
    transport = _StubShellTransport()
    client = UefiClient(transport=transport, aspects=DEFAULT_CMD_ASPECTS)

    with testbase.raises(AbstractMethodError) as ctx:
        client.open_channel()

    rendered = str(ctx.exception)
    testbase.assert_true("UefiClient" in rendered)

    return

@_with_stub_channels
def test_execute_raises_abstract() -> None:
    """
        :meth:`UefiClient.execute` must raise
        :class:`AbstractMethodError`.
    """
    transport = _StubShellTransport()
    client = UefiClient(transport=transport, aspects=DEFAULT_CMD_ASPECTS)

    with testbase.raises(AbstractMethodError) as ctx:
        client.execute(command="ver")

    rendered = str(ctx.exception)
    testbase.assert_true("UefiClient" in rendered)

    return

@_with_stub_channels
def test_connected_property_delegates_to_transport() -> None:
    """
        The ``connected`` property MUST delegate to the transport.
    """
    transport = _StubShellTransport()
    client = UefiClient(transport=transport, aspects=DEFAULT_CMD_ASPECTS)

    transport.connected_flag = True
    testbase.assert_true(client.connected)

    transport.connected_flag = False
    testbase.assert_false(client.connected)

    return

@_with_stub_channels
def test_close_is_idempotent_and_never_raises() -> None:
    """
        :meth:`UefiClient.close` must be idempotent and must NEVER
        raise, even when the transport's disconnect raises.
    """
    transport = _StubShellTransport()
    transport.disconnect_exception = RuntimeError("disconnect boom")

    client = UefiClient(transport=transport, aspects=DEFAULT_CMD_ASPECTS)

    # First close: must not raise despite transport failure.
    client.close()
    testbase.assert_true(client.closed)
    testbase.assert_equal(transport.disconnect_count, 1)

    # Second close: must be a no-op; disconnect count does not increase.
    client.close()
    testbase.assert_equal(transport.disconnect_count, 1)

    return


# ---------------------------------------------------------------------------
# UefiClient — _validate_action_pattern tests
# ---------------------------------------------------------------------------


# ----------------------------------------------------------------------
# UefiClientValidateActionPatternTestCase
# ----------------------------------------------------------------------

"""
    Exercise the protected
    :meth:`UefiClient._validate_action_pattern` helper via a
    narrowly-configured concrete subclass.
"""

@_with_stub_channels
def test_supported_pattern_is_accepted() -> None:
    """
        A pattern present in ``supported_action_patterns`` must NOT
        raise.
    """
    transport = _StubShellTransport()
    client = _NarrowActionPatternClient(transport=transport)

    aspects = UefiCmdAspects(action_pattern=ActionPattern.SINGLE_CALL)

    # Should not raise.
    client._validate_action_pattern(aspects=aspects)

    return

@_with_stub_channels
def test_unsupported_pattern_raises_semantic_error() -> None:
    """
        A pattern NOT in ``supported_action_patterns`` must raise
        :class:`SemanticError` with the subclass, pattern, and
        supported-list all present in the message.
    """
    transport = _StubShellTransport()
    client = _NarrowActionPatternClient(transport=transport)

    unsupported_patterns = [
        ActionPattern.SINGLE_CONNECTED_CALL,
        ActionPattern.DO_UNTIL_SUCCESS,
        ActionPattern.DO_WHILE_SUCCESS,
        ActionPattern.DO_UNTIL_CONNECTION_FAILURE,
    ]

    for pattern in unsupported_patterns:
        aspects = UefiCmdAspects(action_pattern=pattern)

        with testbase.raises(SemanticError) as ctx:
            client._validate_action_pattern(aspects=aspects)

        rendered = str(ctx.exception)
        testbase.assert_true("_NarrowActionPatternClient" in rendered)
        testbase.assert_true(pattern.name in rendered)
        testbase.assert_true("SINGLE_CALL" in rendered)

    return

@_with_stub_channels
def test_execute_validates_action_pattern_before_dispatch() -> None:
    """
        :meth:`UefiClient.execute` implementations MUST validate the
        action pattern BEFORE dispatching any work.
    """
    transport = _StubShellTransport()
    client = _NarrowActionPatternClient(transport=transport)

    bad_aspects = UefiCmdAspects(action_pattern=ActionPattern.DO_UNTIL_SUCCESS)

    with testbase.raises(SemanticError):
        client.execute(command="ver", aspects=bad_aspects)

    return


# ---------------------------------------------------------------------------
# UefiShellClient tests
# ---------------------------------------------------------------------------


# ----------------------------------------------------------------------
# UefiShellClientTestCase
# ----------------------------------------------------------------------

"""
    Tests for the :class:`UefiShellClient` concrete subclass.
"""

@_with_stub_channels
def test_uefi_shell_client_supported_action_patterns_match_spec() -> None:
    """
        :class:`UefiShellClient` must declare exactly the four
        patterns required by the task specification.
    """
    expected = (
        ActionPattern.SINGLE_CALL,
        ActionPattern.SINGLE_CONNECTED_CALL,
        ActionPattern.DO_UNTIL_SUCCESS,
        ActionPattern.DO_WHILE_SUCCESS,
    )

    testbase.assert_equal(UefiShellClient.supported_action_patterns, expected)

    return

@_with_stub_channels
def test_uefi_shell_client_open_channel_returns_shell_channel() -> None:
    """
        :meth:`UefiShellClient.open_channel` must return a
        :class:`UefiShellChannel` stand-in bound to the wrapped
        transport.
    """
    transport = _StubShellTransport()
    client = UefiShellClient(transport=transport, aspects=DEFAULT_CMD_ASPECTS)

    channel = client.open_channel()

    testbase.assert_true(isinstance(channel, _StubUefiShellChannel))
    testbase.assert_true(channel.transport is transport)

    return

@_with_stub_channels
def test_uefi_shell_client_execute_dispatches_command_reads_until_prompt_and_parses_status() -> None:
    """
        :meth:`UefiShellClient.execute` must:
        1. open a :class:`UefiShellChannel`,
        2. send ``command + \\r\\n``,
        3. read until the configured prompt,
        4. issue the ``EXIT_STATUS`` probe,
        5. read until the prompt again,
        6. parse the integer exit status,
        7. close the channel,
        8. return the ``(status, stdout, stderr)`` three-tuple.
    """
    transport = _StubShellTransport()

    # Track the channels handed out by the stub module.
    created_channels: List[_StubUefiShellChannel] = []

    original_cls = ueficlient.UefiShellChannel

    def factory(transport, aspects):
        ch = original_cls(transport=transport, aspects=aspects)
        created_channels.append(ch)

        # Prime the channel with a plausible captured capture.
        ch.recv_until_responses = [
            b"ver\r\nUEFI Shell version 2.2\r\nFS0:\\> ",
            b"echo EXIT_STATUS:%lasterror%\r\nEXIT_STATUS:0x0\r\nFS0:\\> ",
        ]
        return ch

    # Monkey-patch the module-level UefiShellChannel used by the
    # production client so we can observe the channel.
    ueficlient.UefiShellChannel = factory
    ueficlient.UefiShellChannel = factory
    try:
        client = UefiShellClient(transport=transport, aspects=DEFAULT_CMD_ASPECTS)
        status, stdout, stderr = client.execute(command="ver")
    finally:
        ueficlient.UefiShellChannel = original_cls
        ueficlient.UefiShellChannel = original_cls

    testbase.assert_equal(len(created_channels), 1)
    channel = created_channels[0]

    # Command + probe were each sent.
    testbase.assert_equal(len(channel.sent_payloads), 2)

    expected_command_bytes = ("ver" + SHELL_LINE_TERMINATOR).encode(
        DEFAULT_CMD_ASPECTS.response_encoding
    )
    testbase.assert_equal(channel.sent_payloads[0], expected_command_bytes)

    expected_probe_bytes = (SHELL_STATUS_PROBE + SHELL_LINE_TERMINATOR).encode(
        DEFAULT_CMD_ASPECTS.response_encoding
    )
    testbase.assert_equal(channel.sent_payloads[1], expected_probe_bytes)

    # recv_until was called twice.
    testbase.assert_equal(len(channel.recv_until_calls), 2)

    # Channel was closed afterward.
    testbase.assert_equal(channel.closed_count, 1)

    # Status parsed correctly.
    testbase.assert_equal(status, 0)
    testbase.assert_equal(stderr, "")
    # Stdout contains the shell version echo.
    testbase.assert_true("UEFI Shell" in stdout)

    return

@_with_stub_channels
def test_uefi_shell_client_execute_parses_nonzero_hex_exit_status() -> None:
    """
        A non-zero hex ``%lasterror%`` must be parsed into the
        corresponding integer.
    """
    transport = _StubShellTransport()

    original_cls = ueficlient.UefiShellChannel
    captured: List[_StubUefiShellChannel] = []

    def factory(transport, aspects):
        ch = original_cls(transport=transport, aspects=aspects)
        ch.recv_until_responses = [
            b"fs0:\\> bogus\r\n'bogus' is not recognized\r\nFS0:\\> ",
            b"echo EXIT_STATUS:%lasterror%\r\nEXIT_STATUS:0xF\r\nFS0:\\> ",
        ]
        captured.append(ch)
        return ch

    ueficlient.UefiShellChannel = factory
    ueficlient.UefiShellChannel = factory
    try:
        client = UefiShellClient(transport=transport, aspects=DEFAULT_CMD_ASPECTS)
        status, _, _ = client.execute(command="bogus")
    finally:
        ueficlient.UefiShellChannel = original_cls
        ueficlient.UefiShellChannel = original_cls

    testbase.assert_equal(status, 15)

    return

@_with_stub_channels
def test_uefi_shell_client_execute_raises_connection_error_on_mid_read_loss() -> None:
    """
        A :class:`ConnectionError` raised from the transport during
        ``recv_until`` must propagate out of :meth:`execute`; the
        channel must still be closed.
    """
    transport = _StubShellTransport()

    original_cls = ueficlient.UefiShellChannel
    captured: List[_StubUefiShellChannel] = []

    def factory(transport, aspects):
        ch = original_cls(transport=transport, aspects=aspects)
        ch.recv_until_exceptions = [ConnectionError("transport dropped")]
        captured.append(ch)
        return ch

    ueficlient.UefiShellChannel = factory
    ueficlient.UefiShellChannel = factory
    try:
        client = UefiShellClient(transport=transport, aspects=DEFAULT_CMD_ASPECTS)
        with testbase.raises(ConnectionError):
            client.execute(command="ver")
    finally:
        ueficlient.UefiShellChannel = original_cls
        ueficlient.UefiShellChannel = original_cls

    testbase.assert_equal(len(captured), 1)
    testbase.assert_equal(captured[0].closed_count, 1)

    return

@_with_stub_channels
def test_uefi_shell_client_execute_rejects_unsupported_action_pattern() -> None:
    """
        Only the four declared action patterns are accepted; any
        other member raises :class:`SemanticError`.
    """
    transport = _StubShellTransport()
    client = UefiShellClient(transport=transport, aspects=DEFAULT_CMD_ASPECTS)

    bad_aspects = UefiCmdAspects(
        action_pattern=ActionPattern.DO_UNTIL_CONNECTION_FAILURE,
    )

    with testbase.raises(SemanticError):
        client.execute(command="ver", aspects=bad_aspects)

    return


# ---------------------------------------------------------------------------
# UefiRedfishClient tests
# ---------------------------------------------------------------------------


# ----------------------------------------------------------------------
# UefiRedfishClientTestCase
# ----------------------------------------------------------------------

"""
    Tests for the :class:`UefiRedfishClient` concrete subclass.
"""

@_with_stub_channels
def test_uefi_redfish_client_supported_action_patterns_match_spec() -> None:
    """
        :class:`UefiRedfishClient` must declare exactly the two
        patterns required by the task specification.
    """
    expected = (
        ActionPattern.SINGLE_CALL,
        ActionPattern.DO_UNTIL_SUCCESS,
    )

    testbase.assert_equal(UefiRedfishClient.supported_action_patterns, expected)

    return

@_with_stub_channels
def test_uefi_redfish_client_open_channel_returns_redfish_channel() -> None:
    """
        :meth:`UefiRedfishClient.open_channel` must return a
        :class:`UefiRedfishChannel` stand-in bound to the wrapped
        transport.
    """
    transport = _StubRedfishTransport()
    client = UefiRedfishClient(transport=transport, aspects=DEFAULT_CMD_ASPECTS)

    channel = client.open_channel()

    testbase.assert_true(isinstance(channel, _StubUefiRedfishChannel))
    testbase.assert_true(channel.transport is transport)

    return

@_with_stub_channels
def test_uefi_redfish_client_execute_dispatches_verb_line() -> None:
    """
        MYT-068 (D20): :meth:`UefiRedfishClient.execute` dispatches a
        ``VERB path [json-body]`` line and returns the HTTP status and the
        JSON body.
    """
    transport = _StubRedfishTransport()
    transport.responses[("PATCH", "/redfish/v1/Systems/1")] = (200, {"Id": "1"})
    client = UefiRedfishClient(transport=transport, aspects=DEFAULT_CMD_ASPECTS)

    status, stdout, stderr = client.execute(
        command='PATCH /redfish/v1/Systems/1 {"Boot": {"BootSourceOverrideTarget": "BiosSetup"}}',
    )

    testbase.assert_equal(status, 200)
    testbase.assert_equal(json.loads(stdout), {"Id": "1"})
    testbase.assert_equal(stderr, "")
    testbase.assert_equal(
        transport.requests,
        [("PATCH", "/redfish/v1/Systems/1", {"Boot": {"BootSourceOverrideTarget": "BiosSetup"}})],
    )

    return

@_with_stub_channels
def test_uefi_redfish_client_execute_reports_http_error_status() -> None:
    """
        A final non-success HTTP status is the command status, so the
        action-pattern engine can compare it with ``exp_status``.
    """
    transport = _StubRedfishTransport()
    client = UefiRedfishClient(transport=transport, aspects=DEFAULT_CMD_ASPECTS)

    status, _, _ = client.execute(command="GET /redfish/v1/Nope")

    testbase.assert_equal(status, 404)

    return

@_with_stub_channels
def test_uefi_redfish_client_execute_resolves_system_id_token() -> None:
    """
        ``{system_id}`` resolves to the single member of the Systems
        collection.
    """
    transport = _StubRedfishTransport()
    transport.responses[("GET", "/redfish/v1/Systems")] = (
        200, {"Members": [{"@odata.id": "/redfish/v1/Systems/System.Embedded.1"}]},
    )
    transport.responses[("POST", "/redfish/v1/Systems/System.Embedded.1/Actions/ComputerSystem.Reset")] = (204, {})
    client = UefiRedfishClient(transport=transport, aspects=DEFAULT_CMD_ASPECTS)

    status, _, _ = client.execute(
        command='POST /redfish/v1/Systems/{system_id}/Actions/ComputerSystem.Reset {"ResetType": "ForceRestart"}',
    )

    testbase.assert_equal(status, 204)
    testbase.assert_equal(transport.requests[-1][1], "/redfish/v1/Systems/System.Embedded.1/Actions/ComputerSystem.Reset")

    return

@_with_stub_channels
def test_uefi_redfish_client_execute_rejects_a_non_verb_line() -> None:
    """
        A command that is not a Redfish verb line is API misuse and raises
        :class:`SemanticError` before any request is issued.
    """
    transport = _StubRedfishTransport()
    client = UefiRedfishClient(transport=transport, aspects=DEFAULT_CMD_ASPECTS)

    with testbase.raises(SemanticError) as ctx:
        client.execute(command="echo Hello")

    rendered = str(ctx.exception)
    testbase.assert_true("UefiRedfishClient" in rendered)
    testbase.assert_equal(transport.requests, [])

    return


# ---------------------------------------------------------------------------
# UefiHostOsClient tests
# ---------------------------------------------------------------------------


# ----------------------------------------------------------------------
# UefiHostOsClientTestCase
# ----------------------------------------------------------------------

"""
    Tests for the :class:`UefiHostOsClient` concrete subclass.
"""

@_with_stub_channels
def test_uefi_host_os_client_supported_action_patterns_match_spec() -> None:
    """
        :class:`UefiHostOsClient` must declare exactly the three
        patterns required by the task specification.
    """
    expected = (
        ActionPattern.SINGLE_CALL,
        ActionPattern.DO_UNTIL_SUCCESS,
        ActionPattern.DO_WHILE_SUCCESS,
    )

    testbase.assert_equal(UefiHostOsClient.supported_action_patterns, expected)

    return

@_with_stub_channels
def test_uefi_host_os_client_open_channel_returns_host_os_channel() -> None:
    """
        :meth:`UefiHostOsClient.open_channel` must return a
        :class:`UefiHostOsChannel` stand-in bound to the wrapped
        transport.
    """
    transport = _StubHostOsTransport()
    client = UefiHostOsClient(transport=transport, aspects=DEFAULT_CMD_ASPECTS)

    channel = client.open_channel()

    testbase.assert_true(isinstance(channel, _StubUefiHostOsChannel))
    testbase.assert_true(channel.transport is transport)

    return

@_with_stub_channels
def test_uefi_host_os_client_execute_forwards_to_transport_run_cmd() -> None:
    """
        :meth:`UefiHostOsClient.execute` must forward the command and
        effective aspects to :meth:`transport.run_cmd` and return
        the resulting three-tuple unchanged.
    """
    transport = _StubHostOsTransport()
    transport.run_cmd_response = (0, "ok", "")

    client = UefiHostOsClient(transport=transport, aspects=DEFAULT_CMD_ASPECTS)
    status, stdout, stderr = client.execute(command="uname -a")

    testbase.assert_equal(status, 0)
    testbase.assert_equal(stdout, "ok")
    testbase.assert_equal(stderr, "")

    testbase.assert_equal(len(transport.run_cmd_calls), 1)
    forwarded_command, forwarded_aspects = transport.run_cmd_calls[0]
    testbase.assert_equal(forwarded_command, "uname -a")
    testbase.assert_true(forwarded_aspects is DEFAULT_CMD_ASPECTS)

    return

@_with_stub_channels
def test_uefi_host_os_client_execute_forwards_per_call_aspects() -> None:
    """
        A non-None per-call aspects MUST be forwarded to
        :meth:`transport.run_cmd` rather than the instance default.
    """
    transport = _StubHostOsTransport()
    instance_default = DEFAULT_CMD_ASPECTS

    client = UefiHostOsClient(transport=transport, aspects=instance_default)

    per_call = UefiCmdAspects(action_pattern=ActionPattern.DO_UNTIL_SUCCESS)
    client.execute(command="true", aspects=per_call)

    testbase.assert_equal(len(transport.run_cmd_calls), 1)
    _, forwarded_aspects = transport.run_cmd_calls[0]
    testbase.assert_true(forwarded_aspects is per_call)

    return

@_with_stub_channels
def test_uefi_host_os_client_execute_rejects_unsupported_action_pattern() -> None:
    """
        Patterns outside the declared three must raise
        :class:`SemanticError`.
    """
    transport = _StubHostOsTransport()
    client = UefiHostOsClient(transport=transport, aspects=DEFAULT_CMD_ASPECTS)

    bad_aspects = UefiCmdAspects(
        action_pattern=ActionPattern.SINGLE_CONNECTED_CALL,
    )

    with testbase.raises(SemanticError):
        client.execute(command="true", aspects=bad_aspects)

    return


# ---------------------------------------------------------------------------
# Shared-surface tests (aspects passthrough, close delegation)
# ---------------------------------------------------------------------------


# ----------------------------------------------------------------------
# UefiClientSharedSurfaceTestCase
# ----------------------------------------------------------------------

"""
    Tests for shared surface behavior across every concrete subclass.
"""

@_with_stub_channels
def test_close_delegates_to_transport_disconnect() -> None:
    """
        :meth:`close` must call :meth:`transport.disconnect` exactly
        once, on the first invocation.
    """
    transport = _StubHostOsTransport()
    client = UefiHostOsClient(transport=transport, aspects=DEFAULT_CMD_ASPECTS)

    testbase.assert_equal(transport.disconnect_count, 0)

    client.close()
    testbase.assert_equal(transport.disconnect_count, 1)
    testbase.assert_true(client.closed)

    # Idempotent.
    client.close()
    testbase.assert_equal(transport.disconnect_count, 1)

    return


# ----------------------------------------------------------------------
# Prompt matching against the real serial matcher (MYT-067)
# ----------------------------------------------------------------------

class _LiteralMatchingTransport:
    """
        Serial-like transport stand-in: every ``send`` queues a canned
        shell response; ``recv_until`` searches the buffer with the real
        serial transport matcher (a bytes pattern is a literal there).
    """

    def __init__(self, prompt: bytes) -> None:
        self.connected = True
        self._prompt = prompt
        self._buffer = bytearray()
        return

    def send(self, data: bytes) -> int:
        line = bytes(data).rstrip(b"\r\n")
        if line.startswith(b"echo EXIT_STATUS"):
            self._buffer.extend(line + b"\r\nEXIT_STATUS:0x0\r\n" + self._prompt)
        else:
            self._buffer.extend(line + b"\r\nUEFI Interactive Shell v2.2\r\n" + self._prompt)
        rtnval = len(data)
        return rtnval

    def recv_until(self, pattern: Any, timeout: float) -> bytes:
        end = _find_match_end(buffer=self._buffer, needle=pattern)
        if end is None:
            raise TimeoutError("prompt {!r} never matched".format(pattern))
        rtnval = bytes(self._buffer[:end])
        del self._buffer[:end]
        return rtnval


def test_default_prompt_pattern_matches_real_shell_prompt() -> None:
    """
        MYT-067: the default regex prompt pattern used to be handed to the
        transport as a literal and never matched ``Shell> ``.
    """
    client = UefiShellClient(transport=_LiteralMatchingTransport(prompt=b"Shell> "))
    status, stdout, _ = client.execute(command="ver")
    testbase.assert_equal(status, 0)
    testbase.assert_true("UEFI Interactive Shell" in stdout)
    testbase.assert_false("Shell>" in stdout.replace("UEFI Interactive Shell", ""))
    return


def test_default_prompt_pattern_matches_mapped_file_system_prompt() -> None:
    """
        MYT-067: the default prompt pattern also matches ``FS0:\\> ``.
    """
    client = UefiShellClient(transport=_LiteralMatchingTransport(prompt=b"FS0:\\> "))
    status, stdout, _ = client.execute(command="ver")
    testbase.assert_equal(status, 0)
    testbase.assert_false("FS0:" in stdout)
    return
