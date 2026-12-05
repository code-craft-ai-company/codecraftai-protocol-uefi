"""
    .. module:: test_uefacapsule
    :platform: Darwin, Linux, Unix, Windows
    :synopsis: Unit tests for the :mod:`ccai.protocols.uefi.uefacapsule`
               module.  Covers the :class:`CapsuleHeader` binary round
               trip, the :class:`CapsuleBuilder` raw-body and FMP-payload
               assembly paths, the :class:`CapsuleDelivery` backend
               dispatch across the three supported transport kinds, and
               the :class:`CapsuleReport` variable-parsing path.

               The tests never touch real transports or filesystems; a
               pair of fake collaborators stand in for
               :class:`UefiAgent` and :class:`VariableStore`.

    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>

"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


from ccai import testbase

import base64
import datetime
import hashlib
import json
import re
import shlex
import struct
import uuid

from typing import Any, Callable, Iterator, List, Optional, Tuple

from ccai.errors.exceptions import ConfigurationError
from ccai.protocols.uefi.uefiaspects import UefiCmdAspects
from ccai.protocols.uefi.ueficonst import guid_to_bytes
from ccai.protocols.uefi.uefiexceptions import UefiCapsuleError
from ccai.protocols.uefi.uefiguids import EFI_CAPSULE_REPORT_GUID
from ccai.protocols.uefi.uefihelpers import (
    pack_u32_le,
    pack_u64_le,
)
from ccai.protocols.uefi.uefivariables import (
    UefiVariable,
    UefiVariableAttributes,
)
from ccai.protocols.uefi.uefacapsule import (
    CAPSULE_FLAGS_INITIATE_RESET,
    CAPSULE_FLAGS_PERSIST_ACROSS_RESET,
    CAPSULE_HEADER_SIZE,
    EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID,
    FMP_CAPSULE_HEADER_FIXED_SIZE,
    FMP_CAPSULE_IMAGE_HEADER_SIZE,
    FMP_PAYLOAD_HEADER_SIZE,
    FMP_PAYLOAD_SIGNATURE,
    Capsule,
    CapsuleBuilder,
    CapsuleDelivery,
    CapsuleHeader,
    CapsuleReport,
    FmpCapsuleHeader,
    FmpCapsuleImageHeader,
    FmpPayloadHeader,
)


# ---------------------------------------------------------------------------
# Well-known capsule GUIDs used throughout the tests
# ---------------------------------------------------------------------------

SAMPLE_CAPSULE_GUID: uuid.UUID = uuid.UUID("11111111-2222-3333-4444-555555555555")
OTHER_CAPSULE_GUID: uuid.UUID = uuid.UUID("99998888-7777-6666-5555-444444444444")
SAMPLE_IMAGE_TYPE_ID: uuid.UUID = uuid.UUID("aaaabbbb-cccc-dddd-eeee-ffff00001111")


# ---------------------------------------------------------------------------
# Fake collaborators
# ---------------------------------------------------------------------------

class _FakeUefiAgent:
    """
        Minimal agent stand-in.  Records each ``run_cmd`` invocation and
        returns a canned ``(status, stdout, stderr)`` tuple via a
        caller-supplied responder.
    """

    def __init__(self, transport_kind: str,
                       responder: Optional[Callable[[str, Optional[UefiCmdAspects]], Tuple[int, str, str]]] = None) -> None:
        """
            Construct the fake agent.

            :param transport_kind: The transport-kind selector.
            :param responder: Optional canned-response producer.
        """
        self.transport_kind: str = transport_kind
        self.calls: List[Tuple[str, Optional[UefiCmdAspects]]] = []

        if responder is None:
            default_responder: Callable[[str, Optional[UefiCmdAspects]], Tuple[int, str, str]] = (
                lambda command, aspects: (0, "", "")
            )
            self._responder = default_responder
        else:
            self._responder = responder
        return

    def run_cmd(self, command: str,
                      exp_status: Any = 0,
                      user: Optional[str] = None,
                      aspects: Optional[UefiCmdAspects] = None) -> Tuple[int, str, str]:
        """
            Record the call and delegate to the canned responder.
        """
        self.calls.append((command, aspects))
        rtnval = self._responder(command, aspects)
        return rtnval


class _FakeVariableStore:
    """
        Minimal :class:`VariableStore` stand-in providing
        :meth:`enumerate_variables` and :meth:`get_variable`.
    """

    def __init__(self, variables: List[UefiVariable]) -> None:
        """
            Initialize the store with a list of canned variables.

            :param variables: The variable records that
                              :meth:`enumerate_variables` yields.
        """
        self._variables: List[UefiVariable] = list(variables)
        return

    def enumerate_variables(self, aspects: Optional[UefiCmdAspects] = None,
                                  name_filter: Optional[str] = None) -> Iterator[Tuple[str, uuid.UUID]]:
        """
            Stream the canned ``(name, vendor_guid)`` tuples.
        """
        for variable in self._variables:
            yield (variable.name, variable.vendor_guid)
        return

    def get_variable(self, name: str,
                           vendor_guid: uuid.UUID,
                           aspects: Optional[UefiCmdAspects] = None) -> UefiVariable:
        """
            Return the canned variable whose ``(name, guid)`` match.
        """
        for variable in self._variables:
            if variable.name == name and variable.vendor_guid == vendor_guid:
                rtnval = variable
                return rtnval

        err_msg = "Variable not found: name={!r} guid={!r}".format(name, vendor_guid)
        raise AssertionError(err_msg)


def _efi_time_bytes(when: Optional[datetime.datetime]) -> bytes:
    """
        Pack an EFI_TIME (UEFI 2.10 sec. 8.3.1) in UTC (TimeZone 0); a
        ``None`` ``when`` yields the zeroed "not processed" field.
    """
    if when is None:
        rtnval = b"\x00" * 16
        return rtnval
    utc = when.astimezone(datetime.timezone.utc)
    rtnval = struct.pack("<HBBBBBBIhBB", utc.year, utc.month, utc.day, utc.hour, utc.minute,
                         utc.second, 0, utc.microsecond * 1000, 0, 0, 0)
    return rtnval


def _build_report_payload(capsule_guid: uuid.UUID,
                          processed_time: Optional[datetime.datetime],
                          capsule_status: int,
                          fmp_image_type_id: Optional[uuid.UUID] = None) -> bytes:
    """
        Build a ``Capsule####`` record per UEFI 2.10 sec. 8.5.6.1:
        EFI_CAPSULE_RESULT_VARIABLE_HEADER (VariableTotalSize, Reserved,
        CapsuleGuid, EFI_TIME CapsuleProcessed at 0x18, 64-bit EFI_STATUS
        CapsuleStatus at 0x28) optionally followed by
        EFI_CAPSULE_RESULT_VARIABLE_FMP.

        :param capsule_guid: CapsuleGuid.
        :param processed_time: CapsuleProcessed, ``None`` for zeroed.
        :param capsule_status: CapsuleStatus (EFI_STATUS, UINT64).
        :param fmp_image_type_id: When given, append an FMP record with
                                  PayloadIndex 0, UpdateImageIndex 1 and
                                  empty CapsuleFileName / CapsuleTarget.

        :returns: The record bytes.
    """
    tail = b""
    if fmp_image_type_id is not None:
        tail = (struct.pack("<HBB", 1, 0, 1) + guid_to_bytes(fmp_image_type_id)
                + b"\x00\x00" + b"\x00\x00")
    total = 0x30 + len(tail)
    rtnval = (pack_u32_le(value=total) + pack_u32_le(value=0) + guid_to_bytes(capsule_guid)
              + _efi_time_bytes(when=processed_time) + pack_u64_le(value=capsule_status) + tail)
    return rtnval


# ---------------------------------------------------------------------------
# CapsuleHeader
# ---------------------------------------------------------------------------

# ----------------------------------------------------------------------
# CapsuleHeaderTestCase
# ----------------------------------------------------------------------

"""
    Exercise the on-wire round trip of :class:`CapsuleHeader`.
"""

def test_header_round_trip_through_to_bytes_and_from_bytes() -> None:
    """
        Verify that ``to_bytes -> from_bytes`` is the identity.
    """
    header = CapsuleHeader(
        capsule_guid=SAMPLE_CAPSULE_GUID,
        header_size=CAPSULE_HEADER_SIZE,
        flags=CAPSULE_FLAGS_PERSIST_ACROSS_RESET,
        capsule_image_size=CAPSULE_HEADER_SIZE + 64,
    )

    serialized = header.to_bytes()
    testbase.assert_equal(len(serialized), CAPSULE_HEADER_SIZE)

    decoded = CapsuleHeader.from_bytes(data=serialized)

    testbase.assert_equal(decoded.capsule_guid, SAMPLE_CAPSULE_GUID)
    testbase.assert_equal(decoded.header_size, CAPSULE_HEADER_SIZE)
    testbase.assert_equal(decoded.flags, CAPSULE_FLAGS_PERSIST_ACROSS_RESET)
    testbase.assert_equal(decoded.capsule_image_size, CAPSULE_HEADER_SIZE + 64)
    return

def test_header_layout_places_guid_at_offset_zero() -> None:
    """
        The GUID slice must occupy bytes 0..15 of the header buffer.
    """
    header = CapsuleHeader(
        capsule_guid=SAMPLE_CAPSULE_GUID,
        header_size=CAPSULE_HEADER_SIZE,
        flags=0,
        capsule_image_size=CAPSULE_HEADER_SIZE,
    )

    serialized = header.to_bytes()
    expected_guid_bytes = guid_to_bytes(SAMPLE_CAPSULE_GUID)

    testbase.assert_equal(serialized[0:16], expected_guid_bytes)
    return

def test_header_rejects_undersized_buffer() -> None:
    """
        ``from_bytes`` raises :class:`UefiCapsuleError` when the
        buffer is shorter than 32 bytes.
    """
    with testbase.raises(UefiCapsuleError):
        CapsuleHeader.from_bytes(data=b"\x00" * 10)
    return


# ---------------------------------------------------------------------------
# CapsuleBuilder
# ---------------------------------------------------------------------------

# ----------------------------------------------------------------------
# CapsuleBuilderTestCase
# ----------------------------------------------------------------------

"""
    Exercise :class:`CapsuleBuilder` assembly, size accounting, and
    round-trip through :class:`Capsule.from_bytes`.
"""

def test_build_empty_capsule_has_header_size_total() -> None:
    """
        A builder with no body attached produces a capsule whose
        total size equals the fixed header size.
    """
    builder = CapsuleBuilder(capsule_guid=SAMPLE_CAPSULE_GUID, flags=0)
    capsule = builder.build()

    testbase.assert_equal(capsule.header.capsule_image_size, CAPSULE_HEADER_SIZE)
    testbase.assert_equal(len(capsule.to_bytes()), CAPSULE_HEADER_SIZE)
    return

def test_build_round_trips_through_from_bytes() -> None:
    """
        ``CapsuleBuilder.build().to_bytes()`` -> ``Capsule.from_bytes``
        is lossless for the header fields.
    """
    flags = CAPSULE_FLAGS_PERSIST_ACROSS_RESET | CAPSULE_FLAGS_INITIATE_RESET
    builder = CapsuleBuilder(capsule_guid=SAMPLE_CAPSULE_GUID, flags=flags)
    builder = builder.with_raw_body(body=b"ABCD" * 4)

    capsule = builder.build()
    serialized = capsule.to_bytes()

    parsed = Capsule.from_bytes(data=serialized)

    testbase.assert_equal(parsed.header.capsule_guid, SAMPLE_CAPSULE_GUID)
    testbase.assert_equal(parsed.header.flags, flags)
    testbase.assert_equal(parsed.header.header_size, CAPSULE_HEADER_SIZE)
    testbase.assert_equal(parsed.header.capsule_image_size, len(serialized))
    testbase.assert_equal(parsed.body, b"ABCD" * 4)
    return

def test_build_with_fmp_payload_embeds_signature_and_versions() -> None:
    """
        A capsule built with an FMP payload body contains the FMP
        capsule header, a payload-header ``MSS1`` signature, and the
        caller's version fields in little-endian layout.
    """
    fw_version = 0x12345678
    lowest_supported = 0x01020304
    payload = b"PAYLOAD"

    builder = CapsuleBuilder(capsule_guid=EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID, flags=0)
    builder = builder.with_fmp_payload(
        fw_version=fw_version,
        lowest_supported=lowest_supported,
        payload=payload,
        update_image_type_id=SAMPLE_IMAGE_TYPE_ID,
    )

    capsule = builder.build()
    full_bytes = capsule.to_bytes()

    # Decode the FMP capsule header (one UINT64 item offset).
    fmp_capsule_header_bytes = capsule.body[0:FMP_CAPSULE_HEADER_FIXED_SIZE + 8]
    fmp_capsule_header = FmpCapsuleHeader.from_bytes(data=fmp_capsule_header_bytes)

    testbase.assert_equal(fmp_capsule_header.version, 1)
    testbase.assert_equal(fmp_capsule_header.embedded_driver_count, 0)
    testbase.assert_equal(fmp_capsule_header.payload_item_count, 1)
    testbase.assert_equal(len(fmp_capsule_header.item_offsets), 1)

    # The item starts with the image header; the payload header follows.
    image_header_start = fmp_capsule_header.item_offsets[0]
    image_header = FmpCapsuleImageHeader.from_bytes(
        data=capsule.body[image_header_start:image_header_start + FMP_CAPSULE_IMAGE_HEADER_SIZE])
    testbase.assert_equal(image_header.update_image_type_id, SAMPLE_IMAGE_TYPE_ID)
    testbase.assert_equal(image_header.update_image_size, FMP_PAYLOAD_HEADER_SIZE + len(payload))

    # Decode the FMP payload header.
    payload_header_start = image_header_start + FMP_CAPSULE_IMAGE_HEADER_SIZE
    payload_header_end = payload_header_start + FMP_PAYLOAD_HEADER_SIZE
    payload_header_bytes = capsule.body[payload_header_start:payload_header_end]
    payload_header = FmpPayloadHeader.from_bytes(data=payload_header_bytes)

    testbase.assert_equal(payload_header.signature, FMP_PAYLOAD_SIGNATURE)
    testbase.assert_equal(payload_header.fw_version, fw_version)
    testbase.assert_equal(payload_header.lowest_supported_version, lowest_supported)

    # Trailing bytes are the verbatim payload.
    testbase.assert_equal(capsule.body[payload_header_end:], payload)

    # The full capsule is also valid under Capsule.from_bytes.
    reparsed = Capsule.from_bytes(data=full_bytes)
    testbase.assert_equal(reparsed.header.capsule_guid, EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID)
    return

def test_with_fmp_payload_and_with_raw_body_are_mutually_exclusive() -> None:
    """
        Combining raw-body and FMP wrapping on the same builder is
        refused with a :class:`UefiCapsuleError`.
    """
    builder = CapsuleBuilder(capsule_guid=EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID, flags=0)
    builder = builder.with_raw_body(body=b"X")

    with testbase.raises(UefiCapsuleError):
        builder.with_fmp_payload(fw_version=1, lowest_supported=1, payload=b"Y",
                                 update_image_type_id=SAMPLE_IMAGE_TYPE_ID)
    return

def test_sha256_matches_emitted_bytes() -> None:
    """
        The capsule's ``sha256`` property matches a SHA-256 of its
        serialized bytes.
    """
    import hashlib

    builder = CapsuleBuilder(capsule_guid=SAMPLE_CAPSULE_GUID, flags=0)
    builder = builder.with_raw_body(body=b"BINARY-IMAGE")
    capsule = builder.build()

    expected_digest = hashlib.sha256(capsule.to_bytes()).hexdigest()
    testbase.assert_equal(capsule.sha256, expected_digest)
    return


# ---------------------------------------------------------------------------
# CapsuleDelivery: ssh-host backend
# ---------------------------------------------------------------------------

# ----------------------------------------------------------------------
# CapsuleDeliverySshHostTestCase
# ----------------------------------------------------------------------

"""
    Exercise the ssh-host backend which stages the capsule to a
    temp path and then writes it to ``/dev/efi_capsule_loader`` or
    falls back to ``fwupdmgr``.
"""

def _build_capsule() -> Capsule:
    """
        Build a small capsule usable by every test in the class.
    """
    builder = CapsuleBuilder(capsule_guid=SAMPLE_CAPSULE_GUID, flags=0)
    builder = builder.with_raw_body(body=b"RAW-BODY")
    capsule = builder.build()
    return capsule

class _SshHostCapsuleTarget:
    """
        In-memory ssh-host target for capsule delivery: models
        ``test -c``, ``mktemp``, base64 appends, ``sha256sum``, ``dd`` to the
        capsule loader and ``rm``.  Nothing touches the local machine.
    """

    _STAGE = re.compile(r"^printf '%s' '(?P<enc>[A-Za-z0-9+/=]*)' \| base64 -d >> (?P<path>.+)$")

    def __init__(self, has_loader: bool = True, fail_dd: bool = False,
                       corrupt_stage: bool = False) -> None:
        self.has_loader = has_loader
        self.fail_dd = fail_dd
        self.corrupt_stage = corrupt_stage
        self.files: dict = {}
        self.loader: Optional[bytes] = None
        self.removed: List[str] = []
        self.commands: List[str] = []
        return

    def __call__(self, command: str, aspects: Optional[UefiCmdAspects]) -> Tuple[int, str, str]:
        self.commands.append(command)
        if command == "test -c /dev/efi_capsule_loader":
            rtnval = (0 if self.has_loader else 1, "", "")
            return rtnval
        if command == "umask 077 && mktemp /tmp/codecraftai-capsule.XXXXXXXXXX":
            path = "/tmp/codecraftai-capsule.Ab3dE6gH9j"
            self.files[path] = b""
            rtnval = (0, path + "\n", "")
            return rtnval
        stage = self._STAGE.match(command)
        if stage is not None:
            path = shlex.split(stage.group("path"))[0]
            chunk = base64.b64decode(stage.group("enc"))
            if self.corrupt_stage:
                chunk = chunk[:-1]
            self.files[path] = self.files[path] + chunk
            rtnval = (0, "", "")
            return rtnval
        if command.startswith("sha256sum < "):
            path = shlex.split(command[len("sha256sum < "):])[0]
            rtnval = (0, hashlib.sha256(self.files[path]).hexdigest() + "  -\n", "")
            return rtnval
        if command.startswith("dd if="):
            if self.fail_dd:
                rtnval = (1, "", "dd: error writing '/dev/efi_capsule_loader': Invalid argument")
                return rtnval
            path = shlex.split(command)[1][len("if="):]
            self.loader = self.files[path]
            rtnval = (0, "", "")
            return rtnval
        if command.startswith("rm -f -- "):
            path = shlex.split(command)[3]
            self.removed.append(path)
            self.files.pop(path, None)
            rtnval = (0, "", "")
            return rtnval
        rtnval = (127, "", "unexpected command")
        return rtnval


def test_ssh_host_delivery_writes_to_capsule_loader_when_device_present() -> None:
    """
        When the probe succeeds, the capsule is staged in a mktemp file,
        verified, written to ``/dev/efi_capsule_loader`` with ``dd`` and
        the staging file is removed.
    """
    target = _SshHostCapsuleTarget()
    agent = _FakeUefiAgent(transport_kind="ssh-host", responder=target)
    variables = _FakeVariableStore(variables=[])

    delivery = CapsuleDelivery(agent=agent, variable_store=variables)
    capsule = _build_capsule()

    delivery.deliver(capsule=capsule)

    commands = target.commands
    testbase.assert_equal(commands[0], "test -c /dev/efi_capsule_loader")
    testbase.assert_true(commands[1].startswith("umask 077 && mktemp "))
    testbase.assert_true("base64 -d" in commands[2])
    testbase.assert_true(commands[-2].startswith("dd "))
    testbase.assert_true("of=/dev/efi_capsule_loader" in commands[-2])
    testbase.assert_equal(target.loader, capsule.to_bytes())
    testbase.assert_equal(target.removed, ["/tmp/codecraftai-capsule.Ab3dE6gH9j"])
    return

def test_ssh_host_delivery_without_capsule_loader_is_unsupported() -> None:
    """
        MYT-576 / D20: without ``/dev/efi_capsule_loader`` delivery raises
        (the former ``fwupdmgr apply`` fallback is not an fwupdmgr verb)
        and nothing is staged.
    """
    target = _SshHostCapsuleTarget(has_loader=False)
    agent = _FakeUefiAgent(transport_kind="ssh-host", responder=target)
    variables = _FakeVariableStore(variables=[])

    delivery = CapsuleDelivery(agent=agent, variable_store=variables)

    with testbase.raises(UefiCapsuleError) as cm:
        delivery.deliver(capsule=_build_capsule())

    testbase.assert_true("unsupported" in str(cm.exception))
    testbase.assert_equal(target.commands, ["test -c /dev/efi_capsule_loader"])
    testbase.assert_false(any("fwupdmgr" in command for command in target.commands))
    return

def test_ssh_host_delivery_raises_when_apply_fails() -> None:
    """
        A non-zero status from the apply command surfaces as
        :class:`UefiCapsuleError`; the staging file is still removed.
    """
    target = _SshHostCapsuleTarget(fail_dd=True)
    agent = _FakeUefiAgent(transport_kind="ssh-host", responder=target)
    variables = _FakeVariableStore(variables=[])

    delivery = CapsuleDelivery(agent=agent, variable_store=variables)
    capsule = _build_capsule()

    with testbase.raises(UefiCapsuleError):
        delivery.deliver(capsule=capsule)
    testbase.assert_equal(target.removed, ["/tmp/codecraftai-capsule.Ab3dE6gH9j"])
    return

def test_ssh_host_delivery_stages_base64_payload_that_decodes_to_capsule_bytes() -> None:
    """
        The base64 chunks appended to the staging file decode back to
        the capsule's on-wire bytes.
    """
    target = _SshHostCapsuleTarget()
    agent = _FakeUefiAgent(transport_kind="ssh-host", responder=target)
    variables = _FakeVariableStore(variables=[])

    delivery = CapsuleDelivery(agent=agent, variable_store=variables)
    capsule = _build_capsule()

    delivery.deliver(capsule=capsule)

    staged = b""
    for command in target.commands:
        stage = _SshHostCapsuleTarget._STAGE.match(command)
        if stage is not None:
            staged = staged + base64.b64decode(stage.group("enc"))
    testbase.assert_equal(staged, capsule.to_bytes())
    return

def test_ssh_host_delivery_chunks_fit_one_execve_argument() -> None:
    """
        MYT-576: a 512 KiB capsule was staged with one ~700 KB command;
        Linux limits one argument (the ``sh -c`` string) to 128 KiB.
    """
    target = _SshHostCapsuleTarget()
    agent = _FakeUefiAgent(transport_kind="ssh-host", responder=target)
    variables = _FakeVariableStore(variables=[])

    builder = CapsuleBuilder(capsule_guid=SAMPLE_CAPSULE_GUID, flags=0)
    capsule = builder.with_raw_body(body=bytes(range(256)) * 2048).build()

    CapsuleDelivery(agent=agent, variable_store=variables).deliver(capsule=capsule)

    testbase.assert_true(max(len(command) for command in target.commands) < 128 * 1024)
    testbase.assert_true(sum(1 for c in target.commands if "base64 -d" in c) > 1)
    testbase.assert_equal(target.loader, capsule.to_bytes())
    return

def test_ssh_host_delivery_rejects_a_corrupted_staging_file() -> None:
    """
        MYT-576: the staged file is checked against the capsule SHA-256
        before it reaches the capsule loader.
    """
    target = _SshHostCapsuleTarget(corrupt_stage=True)
    agent = _FakeUefiAgent(transport_kind="ssh-host", responder=target)
    variables = _FakeVariableStore(variables=[])

    with testbase.raises(UefiCapsuleError):
        CapsuleDelivery(agent=agent, variable_store=variables).deliver(capsule=_build_capsule())

    testbase.assert_equal(target.loader, None)
    testbase.assert_false(any(command.startswith("dd ") for command in target.commands))
    testbase.assert_equal(target.removed, ["/tmp/codecraftai-capsule.Ab3dE6gH9j"])
    return


# ---------------------------------------------------------------------------
# CapsuleDelivery: redfish backend
# ---------------------------------------------------------------------------

# ----------------------------------------------------------------------
# CapsuleDeliveryRedfishTestCase
# ----------------------------------------------------------------------

"""
    Exercise the Redfish backend: MultipartHttpPushUri discovery and the
    multipart ``UpdateFile`` upload (DMTF DSP0266 multipart HTTP push).
"""

class _FakeRedfishUploadAgent(_FakeUefiAgent):
    """
        Redfish agent fake: ``run_cmd`` answers the UpdateService GET and
        ``redfish_upload`` records the multipart push.
    """

    def __init__(self, update_service: Optional[dict], get_status: int = 200) -> None:
        def _responder(command: str, aspects: Optional[UefiCmdAspects]) -> Tuple[int, str, str]:
            body = "" if update_service is None else json.dumps(update_service)
            rtnval = (get_status, body, "")
            return rtnval

        _FakeUefiAgent.__init__(self, transport_kind="redfish", responder=_responder)
        self.uploads: List[Tuple[str, bytes, Any]] = []
        return

    def redfish_upload(self, path: str, file_obj: Any, update_parameters: Any = None,
                             user: Optional[str] = None, aspects: Optional[UefiCmdAspects] = None) -> dict:
        self.uploads.append((path, file_obj.read(), update_parameters))
        rtnval: dict = {}
        return rtnval


def test_redfish_delivery_uploads_update_file_to_multipart_push_uri() -> None:
    """
        MYT-576 / D32: DSP0266 multipart HTTP push - the capsule bytes go
        as the ``UpdateFile`` part to the UpdateService
        ``MultipartHttpPushUri`` (the former 'POST ... capsule_b64=' verb
        line is not a Redfish request).
    """
    agent = _FakeRedfishUploadAgent(
        update_service={"MultipartHttpPushUri": "/redfish/v1/UpdateService/upload"})
    delivery = CapsuleDelivery(agent=agent, variable_store=_FakeVariableStore(variables=[]))
    capsule = CapsuleBuilder(capsule_guid=SAMPLE_CAPSULE_GUID, flags=0).with_raw_body(body=b"RFSH").build()

    delivery.deliver(capsule=capsule)

    testbase.assert_equal([command for command, _ in agent.calls], ["GET /redfish/v1/UpdateService"])
    testbase.assert_equal(agent.uploads, [("/redfish/v1/UpdateService/upload", capsule.to_bytes(), {})])
    return

def test_redfish_delivery_without_multipart_push_uri_is_unsupported() -> None:
    """
        MYT-576 / D32: a service that does not advertise
        MultipartHttpPushUri (or answers the GET with an error) cannot take
        a capsule; nothing is uploaded.
    """
    for agent in (_FakeRedfishUploadAgent(update_service={"HttpPushUri": "/x"}),
                  _FakeRedfishUploadAgent(update_service=None, get_status=500)):
        delivery = CapsuleDelivery(agent=agent, variable_store=_FakeVariableStore(variables=[]))
        with testbase.raises(UefiCapsuleError) as cm:
            delivery.deliver(capsule=CapsuleBuilder(capsule_guid=SAMPLE_CAPSULE_GUID, flags=0).build())
        testbase.assert_true("not supported" in str(cm.exception))
        testbase.assert_equal(agent.uploads, [])
    return


# ---------------------------------------------------------------------------
# CapsuleDelivery: serial backend (refused)
# ---------------------------------------------------------------------------

# ----------------------------------------------------------------------
# CapsuleDeliverySerialRefusalTestCase
# ----------------------------------------------------------------------

"""
    The serial / ipmi-sol transports refuse capsule delivery with a
    :class:`UefiCapsuleError`.
"""

def test_serial_transport_raises() -> None:
    """
        ``transport_kind='serial'`` raises :class:`UefiCapsuleError`.
    """
    agent = _FakeUefiAgent(transport_kind="serial")
    variables = _FakeVariableStore(variables=[])

    delivery = CapsuleDelivery(agent=agent, variable_store=variables)

    builder = CapsuleBuilder(capsule_guid=SAMPLE_CAPSULE_GUID, flags=0)
    capsule = builder.build()

    with testbase.raises(UefiCapsuleError):
        delivery.deliver(capsule=capsule)

    testbase.assert_equal(len(agent.calls), 0)
    return

def test_ipmi_sol_transport_raises() -> None:
    """
        ``transport_kind='ipmi-sol'`` also refuses delivery.
    """
    agent = _FakeUefiAgent(transport_kind="ipmi-sol")
    variables = _FakeVariableStore(variables=[])

    delivery = CapsuleDelivery(agent=agent, variable_store=variables)

    builder = CapsuleBuilder(capsule_guid=SAMPLE_CAPSULE_GUID, flags=0)
    capsule = builder.build()

    with testbase.raises(UefiCapsuleError):
        delivery.deliver(capsule=capsule)
    return


# ---------------------------------------------------------------------------
# CapsuleReport
# ---------------------------------------------------------------------------

# ----------------------------------------------------------------------
# CapsuleReportTestCase
# ----------------------------------------------------------------------

"""
    Exercise :class:`CapsuleReport.list_reports` enumeration and
    the :class:`CapsuleDelivery.wait_for_report` filter path.
"""

def test_list_reports_parses_capsule_variables() -> None:
    """
        Variables under :data:`EFI_CAPSULE_REPORT_GUID` whose name
        begins with ``Capsule`` are decoded into
        :class:`CapsuleReportEntry` records.
    """
    payload_zero = _build_report_payload(
        capsule_guid=SAMPLE_CAPSULE_GUID,
        processed_time=datetime.datetime(2026, 1, 1, 0, 0, 0, tzinfo=datetime.timezone.utc),
        capsule_status=0,
    )
    payload_one = _build_report_payload(
        capsule_guid=OTHER_CAPSULE_GUID,
        processed_time=None,
        capsule_status=0x8000000000000020,
    )

    variables = [
        UefiVariable(
            name="Capsule0001",
            vendor_guid=EFI_CAPSULE_REPORT_GUID,
            attributes=UefiVariableAttributes.NON_VOLATILE,
            data=payload_one,
        ),
        UefiVariable(
            name="Capsule0000",
            vendor_guid=EFI_CAPSULE_REPORT_GUID,
            attributes=UefiVariableAttributes.NON_VOLATILE,
            data=payload_zero,
        ),
        # Unrelated variable — must be ignored.
        UefiVariable(
            name="OsIndicationsSupported",
            vendor_guid=uuid.UUID("8be4df61-93ca-11d2-aa0d-00e098032b8c"),
            attributes=UefiVariableAttributes.NON_VOLATILE,
            data=b"\x00\x00\x00\x00",
        ),
    ]

    store = _FakeVariableStore(variables=variables)
    report = CapsuleReport(variable_store=store)

    records = report.list_reports()

    testbase.assert_equal(len(records), 2)
    # Sorted by name: Capsule0000, Capsule0001.
    testbase.assert_equal(records[0].capsule_guid, SAMPLE_CAPSULE_GUID)
    testbase.assert_true(records[0].capsule_processed)
    testbase.assert_equal(records[0].processed_time,
                          datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc))
    testbase.assert_equal(records[0].capsule_status, 0)
    testbase.assert_true(records[0].is_success)

    testbase.assert_equal(records[1].capsule_guid, OTHER_CAPSULE_GUID)
    testbase.assert_false(records[1].capsule_processed)
    # UEFI 2.10 sec. 8.5.6.1: CapsuleStatus is a full 64-bit EFI_STATUS
    # (the error bit is kept).
    testbase.assert_equal(records[1].capsule_status, 0x8000000000000020)
    testbase.assert_false(records[1].is_success)
    return

def test_list_reports_rejects_short_payload() -> None:
    """
        A payload that is shorter than the documented header layout
        raises :class:`UefiCapsuleError`.
    """
    short_payload = b"\x00" * 16  # Well below 0x30 bytes.

    variables = [
        UefiVariable(
            name="Capsule0000",
            vendor_guid=EFI_CAPSULE_REPORT_GUID,
            attributes=UefiVariableAttributes.NON_VOLATILE,
            data=short_payload,
        ),
    ]

    store = _FakeVariableStore(variables=variables)
    report = CapsuleReport(variable_store=store)

    with testbase.raises(UefiCapsuleError):
        report.list_reports()
    return

def test_wait_for_report_returns_latest_matching_entry() -> None:
    """
        :meth:`CapsuleDelivery.wait_for_report` returns the entry
        with the numerically largest variable name that matches the
        capsule's GUID.
    """
    payload_a = _build_report_payload(
        capsule_guid=SAMPLE_CAPSULE_GUID,
        processed_time=datetime.datetime(2026, 1, 1, 0, 0, 0, tzinfo=datetime.timezone.utc),
        capsule_status=0,
    )
    payload_b = _build_report_payload(
        capsule_guid=SAMPLE_CAPSULE_GUID,
        processed_time=datetime.datetime(2026, 1, 2, 0, 0, 0, tzinfo=datetime.timezone.utc),
        capsule_status=0,
    )

    variables = [
        UefiVariable(
            name="Capsule0000",
            vendor_guid=EFI_CAPSULE_REPORT_GUID,
            attributes=UefiVariableAttributes.NON_VOLATILE,
            data=payload_a,
        ),
        UefiVariable(
            name="Capsule0005",
            vendor_guid=EFI_CAPSULE_REPORT_GUID,
            attributes=UefiVariableAttributes.NON_VOLATILE,
            data=payload_b,
        ),
    ]

    agent = _FakeUefiAgent(transport_kind="ssh-host")
    store = _FakeVariableStore(variables=variables)

    delivery = CapsuleDelivery(agent=agent, variable_store=store)

    builder = CapsuleBuilder(capsule_guid=SAMPLE_CAPSULE_GUID, flags=0)
    capsule = builder.build()

    entry = delivery.wait_for_report(capsule=capsule)

    testbase.assert_equal(entry.capsule_guid, SAMPLE_CAPSULE_GUID)
    testbase.assert_equal(entry.processed_time,
                          datetime.datetime(2026, 1, 2, tzinfo=datetime.timezone.utc))
    return

def test_wait_for_report_raises_when_no_match() -> None:
    """
        No matching variable results in :class:`UefiCapsuleError`.
    """
    payload = _build_report_payload(
        capsule_guid=OTHER_CAPSULE_GUID,
        processed_time=datetime.datetime(2026, 1, 1, 0, 0, 0, tzinfo=datetime.timezone.utc),
        capsule_status=0,
    )

    variables = [
        UefiVariable(
            name="Capsule0000",
            vendor_guid=EFI_CAPSULE_REPORT_GUID,
            attributes=UefiVariableAttributes.NON_VOLATILE,
            data=payload,
        ),
    ]

    agent = _FakeUefiAgent(transport_kind="ssh-host")
    store = _FakeVariableStore(variables=variables)

    delivery = CapsuleDelivery(agent=agent, variable_store=store)

    builder = CapsuleBuilder(capsule_guid=SAMPLE_CAPSULE_GUID, flags=0)
    capsule = builder.build()

    with testbase.raises(UefiCapsuleError):
        delivery.wait_for_report(capsule=capsule)
    return


# ---------------------------------------------------------------------------
# FmpCapsuleHeader / FmpPayloadHeader round trip
# ---------------------------------------------------------------------------

# ----------------------------------------------------------------------
# FmpStructRoundTripTestCase
# ----------------------------------------------------------------------

"""
    Exercise the FMP header round-trip and consistency checks.
"""

def test_fmp_capsule_header_round_trip() -> None:
    """
        ``to_bytes -> from_bytes`` preserves every field.
    """
    header = FmpCapsuleHeader(
        version=1,
        embedded_driver_count=1,
        payload_item_count=2,
        item_offsets=(0x10, 0x20, 0x40),
    )

    serialized = header.to_bytes()
    decoded = FmpCapsuleHeader.from_bytes(data=serialized)

    testbase.assert_equal(decoded.version, 1)
    testbase.assert_equal(decoded.embedded_driver_count, 1)
    testbase.assert_equal(decoded.payload_item_count, 2)
    testbase.assert_equal(decoded.item_offsets, (0x10, 0x20, 0x40))
    return

def test_fmp_capsule_header_rejects_count_mismatch() -> None:
    """
        A mismatch between declared counts and offset array length
        raises :class:`UefiCapsuleError`.
    """
    header = FmpCapsuleHeader(
        version=1,
        embedded_driver_count=0,
        payload_item_count=2,
        item_offsets=(0x10,),  # only one offset for a declared two
    )

    with testbase.raises(UefiCapsuleError):
        header.to_bytes()
    return

def test_fmp_payload_header_round_trip() -> None:
    """
        Payload header serializes and parses back to the same
        dataclass.
    """
    header = FmpPayloadHeader(
        signature=FMP_PAYLOAD_SIGNATURE,
        header_size=FMP_PAYLOAD_HEADER_SIZE,
        fw_version=0xCAFEBABE,
        lowest_supported_version=0x0000000A,
    )

    serialized = header.to_bytes()
    decoded = FmpPayloadHeader.from_bytes(data=serialized)

    testbase.assert_equal(decoded.signature, FMP_PAYLOAD_SIGNATURE)
    testbase.assert_equal(decoded.header_size, FMP_PAYLOAD_HEADER_SIZE)
    testbase.assert_equal(decoded.fw_version, 0xCAFEBABE)
    testbase.assert_equal(decoded.lowest_supported_version, 0x0000000A)
    return


# ---------------------------------------------------------------------------
# MYT-387: 28-byte EFI_CAPSULE_HEADER with a preserved extended header
# ---------------------------------------------------------------------------

def test_capsule_header_is_28_bytes() -> None:
    """
        MYT-387: EFI_CAPSULE_HEADER is 28 bytes (UEFI 2.10 sec. 8.5.3); a
        capsule with HeaderSize 28 round-trips.
    """
    testbase.assert_equal(CAPSULE_HEADER_SIZE, 28)
    capsule = CapsuleBuilder(capsule_guid=SAMPLE_CAPSULE_GUID, flags=0).with_raw_body(body=b"BODY").build()
    wire = capsule.to_bytes()
    testbase.assert_equal(len(wire), 28 + 4)
    testbase.assert_equal(wire[16:20], pack_u32_le(value=28))
    testbase.assert_equal(Capsule.from_bytes(data=wire).to_bytes(), wire)
    return

def test_capsule_round_trip_preserves_extended_header() -> None:
    """
        MYT-387: bytes between 28 and HeaderSize were replaced by zeros
        on re-serialisation.
    """
    extended = bytes(range(1, 37))
    body = b"PAYLOAD!"
    header_size = 28 + len(extended)
    wire = (guid_to_bytes(SAMPLE_CAPSULE_GUID) + pack_u32_le(value=header_size)
            + pack_u32_le(value=0) + pack_u32_le(value=header_size + len(body)) + extended + body)

    parsed = Capsule.from_bytes(data=wire)

    testbase.assert_equal(parsed.header.extended_header, extended)
    testbase.assert_equal(parsed.body, body)
    testbase.assert_equal(parsed.to_bytes(), wire)
    return

def test_capsule_rejects_header_size_beyond_buffer() -> None:
    """
        MYT-387: a HeaderSize past the end of the buffer is malformed.
    """
    wire = (guid_to_bytes(SAMPLE_CAPSULE_GUID) + pack_u32_le(value=64)
            + pack_u32_le(value=0) + pack_u32_le(value=32) + b"\x00" * 4)
    with testbase.raises(UefiCapsuleError):
        Capsule.from_bytes(data=wire)
    return


# ---------------------------------------------------------------------------
# MYT-574: FMP capsule layout (D20: new builder signature)
# ---------------------------------------------------------------------------

def test_fmp_capsule_body_uses_uint64_item_offsets_and_image_header() -> None:
    """
        MYT-574: ItemOffsetList is UINT64[] and each payload item starts
        with an EFI_FIRMWARE_MANAGEMENT_CAPSULE_IMAGE_HEADER (v3).
    """
    builder = CapsuleBuilder(capsule_guid=EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID, flags=0)
    builder = builder.with_fmp_payload(fw_version=5, lowest_supported=1, payload=b"IMAGE",
                                       update_image_type_id=SAMPLE_IMAGE_TYPE_ID,
                                       update_image_index=2, update_hardware_instance=7)
    body = builder.build().body

    testbase.assert_equal(body[0:4], pack_u32_le(value=1))
    testbase.assert_equal(body[8:16], pack_u64_le(value=16))

    image = body[16:16 + FMP_CAPSULE_IMAGE_HEADER_SIZE]
    testbase.assert_equal(image[0:4], pack_u32_le(value=3))
    testbase.assert_equal(image[4:20], guid_to_bytes(SAMPLE_IMAGE_TYPE_ID))
    testbase.assert_equal(image[20], 2)
    testbase.assert_equal(image[24:28], pack_u32_le(value=FMP_PAYLOAD_HEADER_SIZE + 5))
    testbase.assert_equal(image[28:32], pack_u32_le(value=0))
    testbase.assert_equal(image[32:40], pack_u64_le(value=7))
    testbase.assert_equal(body[16 + FMP_CAPSULE_IMAGE_HEADER_SIZE:16 + FMP_CAPSULE_IMAGE_HEADER_SIZE + 4],
                          FMP_PAYLOAD_SIGNATURE)
    testbase.assert_true(body.endswith(b"IMAGE"))
    return

def test_fmp_payload_old_form_raises_configuration_error() -> None:
    """
        MYT-574 / D20: the old call without ``update_image_type_id`` raises
        a clear ConfigurationError.
    """
    builder = CapsuleBuilder(capsule_guid=EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID, flags=0)
    with testbase.raises(ConfigurationError) as cm:
        builder.with_fmp_payload(fw_version=1, lowest_supported=1, payload=b"Y")
    testbase.assert_true("update_image_type_id" in str(cm.exception))
    return

def test_fmp_payload_requires_the_fmp_capsule_guid() -> None:
    """
        MYT-574 / D20: firmware dispatches FMP capsules by the FMP capsule
        GUID; any other builder GUID is refused.
    """
    builder = CapsuleBuilder(capsule_guid=SAMPLE_CAPSULE_GUID, flags=0)
    with testbase.raises(UefiCapsuleError):
        builder.with_fmp_payload(fw_version=1, lowest_supported=1, payload=b"Y",
                                 update_image_type_id=SAMPLE_IMAGE_TYPE_ID)
    return


# ---------------------------------------------------------------------------
# MYT-575: report enumeration (name filter, untranslated errors)
# ---------------------------------------------------------------------------

def test_capsule_report_skips_capsule_max_and_last() -> None:
    """
        MYT-575: CapsuleMax / CapsuleLast hold 'CapsuleNNNN' names, not
        records; they were decoded and failed as short records.
    """
    payload = _build_report_payload(capsule_guid=SAMPLE_CAPSULE_GUID,
                                    processed_time=datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc),
                                    capsule_status=0)
    name_value = "Capsule0000".encode("utf-16-le")
    variables = [
        UefiVariable(name="CapsuleMax", vendor_guid=EFI_CAPSULE_REPORT_GUID,
                     attributes=UefiVariableAttributes.NON_VOLATILE, data="CapsuleFFFF".encode("utf-16-le")),
        UefiVariable(name="CapsuleLast", vendor_guid=EFI_CAPSULE_REPORT_GUID,
                     attributes=UefiVariableAttributes.NON_VOLATILE, data=name_value),
        UefiVariable(name="Capsule0000", vendor_guid=EFI_CAPSULE_REPORT_GUID,
                     attributes=UefiVariableAttributes.NON_VOLATILE, data=payload),
    ]
    records = CapsuleReport(variable_store=_FakeVariableStore(variables=variables)).list_reports()
    testbase.assert_equal(len(records), 1)
    testbase.assert_equal(records[0].capsule_guid, SAMPLE_CAPSULE_GUID)
    return

def test_capsule_report_does_not_translate_configuration_error() -> None:
    """
        MYT-575: ``except BaseException`` wrapped ConfigurationError into
        UefiCapsuleError.
    """
    class _MisconfiguredStore:
        def enumerate_variables(self, aspects: Any = None) -> Any:
            raise ConfigurationError("store is misconfigured")

    report = CapsuleReport(variable_store=_MisconfiguredStore())  # type: ignore[arg-type]
    with testbase.raises(ConfigurationError):
        report.list_reports()
    return


# ---------------------------------------------------------------------------
# MYT-575 / D32: Capsule#### record layout (UEFI 2.10 sec. 8.5.6.1)
# ---------------------------------------------------------------------------

def test_capsule_report_record_follows_the_spec_layout() -> None:
    """
        MYT-575 / D32: UEFI 2.10 sec. 8.5.6.1 - EFI_TIME CapsuleProcessed at
        0x18, 64-bit EFI_STATUS CapsuleStatus at 0x28, then
        EFI_CAPSULE_RESULT_VARIABLE_FMP (Version, PayloadIndex,
        UpdateImageIndex, UpdateImageTypeId, CapsuleFileName,
        CapsuleTarget).
    """
    processed = datetime.datetime(2026, 3, 4, 5, 6, 7, tzinfo=datetime.timezone.utc)
    payload = _build_report_payload(capsule_guid=EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID,
                                    processed_time=processed, capsule_status=0x8000000000000015,
                                    fmp_image_type_id=SAMPLE_IMAGE_TYPE_ID)
    testbase.assert_equal(payload[0x18:0x1A], struct.pack("<H", 2026))
    testbase.assert_equal(payload[0x28:0x30], pack_u64_le(value=0x8000000000000015))

    variables = [UefiVariable(name="Capsule0003", vendor_guid=EFI_CAPSULE_REPORT_GUID,
                              attributes=UefiVariableAttributes.NON_VOLATILE, data=payload)]
    records = CapsuleReport(variable_store=_FakeVariableStore(variables=variables)).list_reports()

    entry = records[0]
    testbase.assert_equal(entry.capsule_guid, EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID)
    testbase.assert_equal(entry.processed_time, processed)
    testbase.assert_equal(entry.capsule_status, 0x8000000000000015)
    testbase.assert_false(entry.is_success)
    testbase.assert_equal(entry.fmp.version, 1)
    testbase.assert_equal(entry.fmp.update_image_index, 1)
    testbase.assert_equal(entry.fmp.update_image_type_id, SAMPLE_IMAGE_TYPE_ID)
    testbase.assert_equal(entry.fmp.capsule_file_name, "")
    return

def test_capsule_report_rejects_total_size_beyond_payload() -> None:
    """
        MYT-575 / D32: VariableTotalSize (UEFI 2.10 sec. 8.5.6.1) larger
        than the variable data is malformed.
    """
    payload = bytearray(_build_report_payload(capsule_guid=SAMPLE_CAPSULE_GUID,
                                              processed_time=None, capsule_status=0))
    payload[0:4] = pack_u32_le(value=0x40)
    variables = [UefiVariable(name="Capsule0000", vendor_guid=EFI_CAPSULE_REPORT_GUID,
                              attributes=UefiVariableAttributes.NON_VOLATILE, data=bytes(payload))]
    with testbase.raises(UefiCapsuleError):
        CapsuleReport(variable_store=_FakeVariableStore(variables=variables)).list_reports()
    return
