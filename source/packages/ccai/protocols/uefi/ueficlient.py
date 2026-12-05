"""
    .. module:: ueficlient
    :platform: Darwin, Linux, Unix, Windows
    :synopsis: Module containing the abstract :class:`UefiClient` base and the
               three concrete per-transport subclasses
               (:class:`UefiShellClient`, :class:`UefiRedfishClient`,
               :class:`UefiHostOsClient`) that turn a layer-2
               :class:`IUefiTransport` into a uniform command-dispatch
               surface for consumption by layer-4 ``UefiBase`` style
               orchestrators.  The client layer is responsible for protocol
               framing and per-issuance dispatch; it explicitly does NOT
               implement retry, looping, or must-connect semantics.  Those
               live at layer-4 and are communicated to this layer via the
               :class:`UefiCmdAspects` ``action_pattern`` field, which each
               subclass validates against its declared
               :data:`supported_action_patterns` tuple before any bytes are
               sent.

    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>

"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


import json
import logging
import os
import re

from typing import Any, Dict, Optional, Tuple

from ccai.errors.exceptions import AbstractMethodError, SemanticError

from ccai.protocols.uefi.uefiaspects import (
    ActionPattern,
    DEFAULT_CMD_ASPECTS,
    UefiCmdAspects,
    compile_prompt_pattern,
    resolve_aspects,
)
from ccai.protocols.uefi.uefiexceptions import UefiTransportError
from ccai.protocols.uefi.uefiinterfaces import IUefiTransport
from ccai.protocols.uefi.uefilogging import (
    UEFI_TRANSPORT_CHANNEL,
    get_uefi_logger,
)

from ccai.protocols.uefi.uefichannel import (
    UefiChannel,
    UefiShellChannel,
    UefiRedfishChannel,
    UefiHostOsChannel,
)


# ---------------------------------------------------------------------------
# UEFI Shell status-probe command.  The UEFI Shell exposes the last command's
# exit status via the ``%lasterror%`` shell variable; echoing it produces a
# deterministic ``EXIT_STATUS:<hex>`` marker that the client parses.
# ---------------------------------------------------------------------------

SHELL_STATUS_PROBE: str = "echo EXIT_STATUS:%lasterror%"
SHELL_STATUS_MARKER: str = "EXIT_STATUS:"
SHELL_LINE_TERMINATOR: str = "\r\n"


# ---------------------------------------------------------------------------
# UefiClient (abstract base)
# ---------------------------------------------------------------------------

class UefiClient:
    """
        Abstract per-transport protocol client.

        Each concrete subclass pairs a single :class:`IUefiTransport` kind
        with the protocol-framing logic required to dispatch a single
        command issuance on that transport.  Subclasses declare exactly
        which :class:`ActionPattern` values they support; unsupported
        patterns raise :class:`SemanticError` before any bytes are sent.

        Retry, looping, must-connect, and allowed-exception semantics are
        NOT implemented here — they are layer-4 concerns.  The client
        fails fast on connection loss so layer-4 retry remains the single
        source of truth.

        :param transport: The layer-2 transport to dispatch through.
        :param aspects: Instance default :class:`UefiCmdAspects`; callers
                        may pass per-call overrides to
                        :meth:`open_channel` and :meth:`execute`.
    """

    supported_action_patterns: Tuple[ActionPattern, ...] = ()

    def __init__(self, transport: IUefiTransport,
                       aspects: UefiCmdAspects = DEFAULT_CMD_ASPECTS) -> None:
        """
            Initialize the client.  Every instance variable consumed
            anywhere in the class body is declared here so the attribute
            surface is knowable by inspection.

            :param transport: The layer-2 transport to dispatch through.
            :param aspects: Instance default :class:`UefiCmdAspects`.
        """
        self._transport = transport
        self._aspects = aspects
        self._logger: logging.Logger = get_uefi_logger(UEFI_TRANSPORT_CHANNEL)
        self._closed = False
        return

    # -----------------------------------------------------------------------
    # Public read-only properties
    # -----------------------------------------------------------------------

    @property
    def transport(self) -> IUefiTransport:
        """
            :returns: The wrapped transport instance.
        """
        rtnval = self._transport
        return rtnval

    @property
    def aspects(self) -> UefiCmdAspects:
        """
            :returns: The instance default :class:`UefiCmdAspects`.
        """
        rtnval = self._aspects
        return rtnval

    @property
    def connected(self) -> bool:
        """
            :returns: ``True`` when the wrapped transport reports that it
                      is connected.  Delegates to
                      :attr:`IUefiTransport.connected`.
        """
        rtnval = self._transport.connected
        return rtnval

    @property
    def closed(self) -> bool:
        """
            :returns: ``True`` after :meth:`close` has been called at
                      least once.
        """
        rtnval = self._closed
        return rtnval

    # -----------------------------------------------------------------------
    # Abstract operations
    # -----------------------------------------------------------------------

    def open_channel(self, aspects: Optional[UefiCmdAspects] = None) -> UefiChannel:
        """
            Open a fresh :class:`UefiChannel` on the wrapped transport.

            Subclasses MUST override this method.  The base implementation
            raises :class:`AbstractMethodError`.

            :param aspects: Optional per-call :class:`UefiCmdAspects`;
                            when ``None`` the instance default is used
                            via :func:`resolve_aspects`.

            :returns: A concrete :class:`UefiChannel` subclass instance.
            :raises: AbstractMethodError
        """
        err_msg_lines = [
            "UefiClient.open_channel must be overloaded by the concrete subclass.",
            "SUBCLASS: {}".format(type(self).__name__),
        ]
        err_msg = os.linesep.join(err_msg_lines)
        raise AbstractMethodError(err_msg) from None

    def execute(self, command: str,
                      aspects: Optional[UefiCmdAspects] = None) -> Tuple[int, str, str]:
        """
            Dispatch a single command issuance over the wrapped transport.

            Subclasses MUST override this method.  The base implementation
            raises :class:`AbstractMethodError`.

            :param command: The command string to dispatch.  Semantics are
                            subclass-specific.
            :param aspects: Optional per-call :class:`UefiCmdAspects`;
                            when ``None`` the instance default is used
                            via :func:`resolve_aspects`.

            :returns: A ``(status, stdout, stderr)`` three-tuple.
            :raises: AbstractMethodError
        """
        err_msg_lines = [
            "UefiClient.execute must be overloaded by the concrete subclass.",
            "SUBCLASS: {}".format(type(self).__name__),
        ]
        err_msg = os.linesep.join(err_msg_lines)
        raise AbstractMethodError(err_msg) from None

    # -----------------------------------------------------------------------
    # Lifecycle
    # -----------------------------------------------------------------------

    def close(self) -> None:
        """
            Close the wrapped transport.  Idempotent — safe to call
            multiple times.  This method never raises; any exception
            produced by :meth:`IUefiTransport.disconnect` is captured and
            logged at WARNING on the ``uefi.transport`` channel so a
            ``finally`` block cleanup does not mask the original exception.

            :returns: ``None``
        """
        if self._closed:
            return

        self._closed = True

        try:
            self._transport.disconnect()
        except Exception as derr:
            self._logger.warning(
                "UefiClient.close: transport disconnect raised; suppressed. "
                "CLIENT={} EXCEPTION={!r}".format(type(self).__name__, derr)
            )

        return

    # -----------------------------------------------------------------------
    # Protected helpers
    # -----------------------------------------------------------------------

    def _validate_action_pattern(self, aspects: UefiCmdAspects) -> None:
        """
            Validate that ``aspects.action_pattern`` is contained in this
            subclass's :data:`supported_action_patterns` tuple.  Raises
            :class:`SemanticError` otherwise.  :class:`SemanticError` is
            intentionally NOT caught anywhere in this library per the
            ``/Users/myron/repos/CLAUDE.md`` guidance.

            :param aspects: The effective :class:`UefiCmdAspects` whose
                            ``action_pattern`` field is being validated.

            :raises: SemanticError
        """
        actual_pattern = aspects.action_pattern
        supported = self.supported_action_patterns

        if actual_pattern not in supported:
            supported_names = [p.name for p in supported]

            err_msg_lines = [
                "Unsupported ActionPattern for this client.",
                "CLIENT: {}".format(type(self).__name__),
                "PATTERN: {}".format(actual_pattern.name),
                "SUPPORTED: [{}]".format(", ".join(supported_names)),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise SemanticError(err_msg) from None

        return

    def _resolve_aspects(self, aspects: Optional[UefiCmdAspects]) -> UefiCmdAspects:
        """
            Resolve the effective :class:`UefiCmdAspects` for a call.

            :param aspects: Optional per-call aspects.

            :returns: The effective aspects instance.
            :raises: ConfigurationError
        """
        resolved = resolve_aspects(passed=aspects, instance_default=self._aspects)
        return resolved


# ---------------------------------------------------------------------------
# UefiShellClient
# ---------------------------------------------------------------------------

class UefiShellClient(UefiClient):
    """
        Concrete :class:`UefiClient` for the UEFI Shell transports
        (serial and IPMI-SOL).  Dispatches a command by opening a
        :class:`UefiShellChannel`, writing the command followed by
        ``\\r\\n``, reading until the configured prompt pattern is
        observed, and then issuing a deterministic
        ``echo EXIT_STATUS:%lasterror%`` status probe to recover the
        shell's last-error integer.

        On any mid-execute :class:`ConnectionError` the client re-raises
        immediately without retry; retry is layer-4's responsibility.
    """

    supported_action_patterns: Tuple[ActionPattern, ...] = (
        ActionPattern.SINGLE_CALL,
        ActionPattern.SINGLE_CONNECTED_CALL,
        ActionPattern.DO_UNTIL_SUCCESS,
        ActionPattern.DO_WHILE_SUCCESS,
    )

    def open_channel(self, aspects: Optional[UefiCmdAspects] = None) -> UefiChannel:
        """
            Open a fresh :class:`UefiShellChannel` bound to the wrapped
            serial / IPMI-SOL transport.

            :param aspects: Optional per-call :class:`UefiCmdAspects`;
                            when ``None`` the instance default is used.

            :returns: A :class:`UefiShellChannel` instance.
            :raises: ConfigurationError
        """
        effective = self._resolve_aspects(aspects=aspects)
        channel = UefiShellChannel(transport=self._transport, aspects=effective)
        return channel

    def execute(self, command: str,
                      aspects: Optional[UefiCmdAspects] = None) -> Tuple[int, str, str]:
        """
            Dispatch a single UEFI Shell command.

            The command is written to the channel as
            ``command + "\\r\\n"`` (the UEFI Shell idiom), followed by
            reading until the configured ``prompt_pattern``.  A second
            ``echo EXIT_STATUS:%lasterror%`` probe is then issued so the
            integer exit status can be recovered deterministically.

            :param command: The UEFI Shell command line to dispatch.
            :param aspects: Optional per-call :class:`UefiCmdAspects`.

            :returns: ``(status, stdout, stderr)`` — ``stderr`` is empty
                      because the UEFI Shell does not separate streams.
            :raises: ConnectionError, TimeoutError, SemanticError,
                     ConfigurationError
        """
        effective = self._resolve_aspects(aspects=aspects)
        self._validate_action_pattern(aspects=effective)

        encoding = effective.response_encoding
        # The prompt pattern is a regular expression (see
        # UefiCmdAspects.prompt_pattern).  The transports treat a bytes
        # pattern as a literal, so compile it once here and hand the compiled
        # pattern to every read of this issuance.
        prompt = compile_prompt_pattern(pattern=effective.prompt_pattern)
        timeout = effective.inactivity_timeout

        channel = UefiShellChannel(transport=self._transport, aspects=effective)

        try:
            command_line = command + SHELL_LINE_TERMINATOR
            command_bytes = command_line.encode(encoding)
            channel.send(data=command_bytes)

            try:
                raw_response = channel.recv_until(pattern=prompt, timeout=timeout)
            except ConnectionError:
                raise
            except TimeoutError:
                raise

            decoded_response = raw_response.decode(encoding, errors="replace")
            stdout_text = self._strip_echo_and_prompt(
                response=decoded_response,
                command=command,
                prompt_pattern=prompt,
            )

            probe_line = SHELL_STATUS_PROBE + SHELL_LINE_TERMINATOR
            probe_bytes = probe_line.encode(encoding)
            channel.send(data=probe_bytes)

            try:
                raw_probe = channel.recv_until(pattern=prompt, timeout=timeout)
            except ConnectionError:
                raise
            except TimeoutError:
                raise

            decoded_probe = raw_probe.decode(encoding, errors="replace")
            status = self._parse_exit_status(probe_response=decoded_probe)

            rtnval = (status, stdout_text, "")
        finally:
            try:
                channel.close()
            except Exception as cerr:
                self._logger.warning(
                    "UefiShellClient.execute: channel close raised; suppressed. "
                    "EXCEPTION={!r}".format(cerr)
                )

        return rtnval

    def _strip_echo_and_prompt(self, response: str, command: str,
                                     prompt_pattern: "re.Pattern[bytes]") -> str:
        """
            Best-effort normalization of a captured shell response.
            Removes the leading command echo (if present) and the trailing
            prompt so the caller sees only the command's own output.

            :param response: Decoded response including any command echo
                             and the trailing shell prompt.
            :param command: The command string that was dispatched.
            :param prompt_pattern: The compiled prompt pattern; the trailing
                                   line is dropped when it matches it.

            :returns: The trimmed stdout text.
        """
        working = response

        if len(working) > 0 and working.startswith(command):
            working = working[len(command):]
            if working.startswith("\r\n"):
                working = working[2:]
            elif working.startswith("\n"):
                working = working[1:]

        if len(working) > 0:
            last_newline = working.rfind("\n")
            if last_newline >= 0:
                tail = working[last_newline + 1:]
                tail_bytes = tail.encode("utf-8", errors="replace")
                if len(tail) > 0 and prompt_pattern.search(tail_bytes) is not None:
                    working = working[:last_newline + 1]

        rtnval = working
        return rtnval

    def _parse_exit_status(self, probe_response: str) -> int:
        """
            Parse the integer exit status from the response to the
            :data:`SHELL_STATUS_PROBE` command.

            The UEFI Shell's ``%lasterror%`` is rendered as a hex value
            (for example ``0x0`` on success, ``0x8000000000000002`` on
            ``Invalid Parameter``).  An all-digit token is also accepted
            in case the target echoes a decimal form.  A value that fails
            to parse yields ``-1`` so callers can still observe the
            anomaly without crashing the dispatch pipeline.

            :param probe_response: The captured response to the status
                                   probe command, including the echoed
                                   probe line and the trailing prompt.

            :returns: The integer status, or ``-1`` when parsing fails.
        """
        marker_index = probe_response.rfind(SHELL_STATUS_MARKER)
        if marker_index < 0:
            rtnval = -1
            return rtnval

        after_marker = probe_response[marker_index + len(SHELL_STATUS_MARKER):]

        token_chars = []
        for ch in after_marker:
            if ch.isspace():
                break
            token_chars.append(ch)

        token = "".join(token_chars)

        if len(token) == 0:
            rtnval = -1
            return rtnval

        try:
            if token.lower().startswith("0x"):
                rtnval = int(token, 16)
            else:
                rtnval = int(token, 10)
        except ValueError:
            rtnval = -1

        return rtnval


# ---------------------------------------------------------------------------
# UefiRedfishClient
# ---------------------------------------------------------------------------

class UefiRedfishClient(UefiClient):
    """
        Concrete :class:`UefiClient` for the Redfish HTTP transport.

        Redfish is not a shell, so :meth:`execute` accepts a Redfish
        *verb line* instead of a shell command::

            VERB path [json-body]

        ``VERB`` is one of ``GET``, ``POST``, ``PATCH`` or ``DELETE``,
        ``path`` is a server-relative resource path (or a full URL) and the
        optional ``json-body`` is a JSON object.  The literal token
        ``{system_id}`` in ``path`` is replaced by the id of the single
        member of ``/redfish/v1/Systems``.  The returned status is the HTTP
        status code of the final response and stdout is the JSON response
        body.

        Callers that need the full HTTP surface can still obtain a
        :class:`UefiRedfishChannel` via :meth:`open_channel`.
    """

    supported_action_patterns: Tuple[ActionPattern, ...] = (
        ActionPattern.SINGLE_CALL,
        ActionPattern.DO_UNTIL_SUCCESS,
    )

    def open_channel(self, aspects: Optional[UefiCmdAspects] = None) -> UefiChannel:
        """
            Open a fresh :class:`UefiRedfishChannel` bound to the wrapped
            Redfish transport.

            :param aspects: Optional per-call :class:`UefiCmdAspects`.

            :returns: A :class:`UefiRedfishChannel` instance.
            :raises: ConfigurationError
        """
        effective = self._resolve_aspects(aspects=aspects)
        channel = UefiRedfishChannel(transport=self._transport, aspects=effective)
        return channel

    def execute(self, command: str,
                      aspects: Optional[UefiCmdAspects] = None) -> Tuple[int, str, str]:
        """
            Dispatch one Redfish verb line (``VERB path [json-body]``).

            :param command: The verb line.
            :param aspects: Optional per-call :class:`UefiCmdAspects`.

            :returns: ``(http_status, json_body_text, "")``.
            :raises: SemanticError, ConnectionError, TimeoutError,
                     UefiTransportError
        """
        effective = self._resolve_aspects(aspects=aspects)
        self._validate_action_pattern(aspects=effective)

        verb, path, body = parse_redfish_verb_line(command=command)

        if REDFISH_SYSTEM_ID_TOKEN in path:
            system_id = self._resolve_system_id(aspects=effective)
            path = path.replace(REDFISH_SYSTEM_ID_TOKEN, system_id)

        status, response_body = self._transport.request(
            method=verb, path=path, body=body, aspects=effective,
        )

        stdout_text = json.dumps(response_body, sort_keys=True)

        rtnval = (status, stdout_text, "")
        return rtnval

    def upload(self, path: str, file_obj: Any,
                     update_parameters: Optional[Dict[str, Any]] = None,
                     aspects: Optional[UefiCmdAspects] = None) -> Dict[str, Any]:
        """
            Multipart HTTP push (``UpdateParameters`` + ``UpdateFile``)
            through :meth:`UefiRedfishTransport.upload`.

            :param path: The UpdateService ``MultipartHttpPushUri``.
            :param file_obj: Binary file-like object holding the image.
            :param update_parameters: The ``UpdateParameters`` JSON object.
            :param aspects: Optional per-call :class:`UefiCmdAspects`.

            :returns: The JSON response body.
            :raises: SemanticError, ConnectionError, TimeoutError,
                     UefiTransportError
        """
        effective = self._resolve_aspects(aspects=aspects)
        rtnval = self._transport.upload(path=path, file_obj=file_obj, aspects=effective,
                                        update_parameters=update_parameters)
        return rtnval

    def _resolve_system_id(self, aspects: UefiCmdAspects) -> str:
        """
            Resolve the ``{system_id}`` token from the members of the
            ``/redfish/v1/Systems`` collection.  Exactly one member is
            required; a BMC managing several systems cannot be resolved
            without the caller naming the system in the path.

            :param aspects: The effective :class:`UefiCmdAspects`.

            :returns: The system id (last segment of the member's
                      ``@odata.id``).
            :raises: UefiTransportError
        """
        status, collection = self._transport.request(
            method="GET", path=REDFISH_SYSTEMS_COLLECTION_PATH, body=None, aspects=aspects,
        )

        members = collection.get("Members", []) if isinstance(collection, dict) else []
        member_ids = []
        for member in members:
            if isinstance(member, dict) and isinstance(member.get("@odata.id"), str):
                member_ids.append(member["@odata.id"])

        if status < 200 or status >= 300 or len(member_ids) != 1:
            err_msg_lines = [
                "UefiRedfishClient: cannot resolve '{}' from the Systems collection.".format(
                    REDFISH_SYSTEM_ID_TOKEN),
                "PATH: {}".format(REDFISH_SYSTEMS_COLLECTION_PATH),
                "STATUS: {}".format(status),
                "MEMBERS: {!r}".format(member_ids),
                "HINT: exactly one system is required; otherwise name the system in the path.",
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiTransportError(err_msg) from None

        rtnval = member_ids[0].rstrip("/").rsplit("/", 1)[-1]
        return rtnval


REDFISH_VERBS: Tuple[str, ...] = ("GET", "POST", "PATCH", "DELETE")
REDFISH_SYSTEM_ID_TOKEN: str = "{system_id}"
REDFISH_SYSTEMS_COLLECTION_PATH: str = "/redfish/v1/Systems"


def parse_redfish_verb_line(command: str) -> Tuple[str, str, Optional[Dict[str, Any]]]:
    """
        Parse a Redfish verb line ``VERB path [json-body]``.

        :param command: The verb line.

        :returns: ``(verb, path, body)``; ``body`` is ``None`` when absent.
        :raises: SemanticError
    """
    parts = command.strip().split(None, 2) if isinstance(command, str) else []

    verb = parts[0].upper() if len(parts) > 0 else ""
    path = parts[1] if len(parts) > 1 else ""
    valid_path = path.startswith("/") or path.startswith("http://") or path.startswith("https://")

    if verb not in REDFISH_VERBS or not valid_path:
        err_msg_lines = [
            "UefiRedfishClient: the command is not a Redfish verb line.",
            "EXPECTED: VERB path [json-body] with VERB in {}".format(", ".join(REDFISH_VERBS)),
            "COMMAND: {!r}".format(command),
        ]
        err_msg = os.linesep.join(err_msg_lines)
        raise SemanticError(err_msg) from None

    body: Optional[Dict[str, Any]] = None
    if len(parts) > 2:
        try:
            body = json.loads(parts[2])
        except ValueError as verr:
            err_msg_lines = [
                "UefiRedfishClient: the verb-line body is not valid JSON.",
                "COMMAND: {!r}".format(command),
                "ERROR: {}".format(verr),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise SemanticError(err_msg) from verr

        if not isinstance(body, dict):
            err_msg_lines = [
                "UefiRedfishClient: the verb-line body must be a JSON object.",
                "COMMAND: {!r}".format(command),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise SemanticError(err_msg) from None

    rtnval = (verb, path, body)
    return rtnval


# ---------------------------------------------------------------------------
# UefiHostOsClient
# ---------------------------------------------------------------------------

class UefiHostOsClient(UefiClient):
    """
        Concrete :class:`UefiClient` for the SSH-to-host transport.

        Forwards :meth:`execute` to the wrapped transport's ``run_cmd``
        method, which is the canonical three-tuple-returning exec
        surface on :class:`UefiSshHostTransport`.  Channel opening
        produces a :class:`UefiHostOsChannel` that wraps an SSH channel
        for byte-level streaming; most consumers use :meth:`execute`
        rather than the channel.
    """

    supported_action_patterns: Tuple[ActionPattern, ...] = (
        ActionPattern.SINGLE_CALL,
        ActionPattern.DO_UNTIL_SUCCESS,
        ActionPattern.DO_WHILE_SUCCESS,
    )

    def open_channel(self, aspects: Optional[UefiCmdAspects] = None) -> UefiChannel:
        """
            Open a fresh :class:`UefiHostOsChannel` bound to the wrapped
            SSH-to-host transport.

            :param aspects: Optional per-call :class:`UefiCmdAspects`.

            :returns: A :class:`UefiHostOsChannel` instance.
            :raises: ConfigurationError
        """
        effective = self._resolve_aspects(aspects=aspects)
        channel = UefiHostOsChannel(transport=self._transport, aspects=effective)
        return channel

    def execute(self, command: str,
                      aspects: Optional[UefiCmdAspects] = None) -> Tuple[int, str, str]:
        """
            Forward a command to the wrapped transport's ``run_cmd``
            method and return the resulting ``(status, stdout, stderr)``
            three-tuple unchanged.

            :param command: The shell command to run on the host.
            :param aspects: Optional per-call :class:`UefiCmdAspects`.

            :returns: ``(status, stdout, stderr)`` as returned by the
                      transport's ``run_cmd``.
            :raises: ConnectionError, TimeoutError, SemanticError,
                     ConfigurationError
        """
        effective = self._resolve_aspects(aspects=aspects)
        self._validate_action_pattern(aspects=effective)

        try:
            status, stdout, stderr = self._transport.run_cmd(
                command=command, aspects=effective,
            )
        except ConnectionError:
            raise
        except TimeoutError:
            raise

        rtnval = (status, stdout, stderr)
        return rtnval


__all__ = [
    "REDFISH_SYSTEM_ID_TOKEN",
    "REDFISH_VERBS",
    "SHELL_LINE_TERMINATOR",
    "SHELL_STATUS_MARKER",
    "SHELL_STATUS_PROBE",
    "UefiClient",
    "UefiHostOsClient",
    "UefiRedfishClient",
    "UefiShellClient",
    "parse_redfish_verb_line",
]
