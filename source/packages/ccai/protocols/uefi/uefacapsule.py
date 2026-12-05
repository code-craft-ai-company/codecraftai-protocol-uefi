"""
    .. module:: uefacapsule
    :platform: Darwin, Linux, Unix, Windows
    :synopsis: Module implementing the UEFI firmware capsule build,
               delivery, and post-boot report feature per the
               ``5-firmware-capsules`` specification.  Provides the
               :class:`CapsuleHeader`, :class:`FmpCapsuleHeader`,
               :class:`FmpPayloadHeader`, and :class:`Capsule` binary
               data structures that conform to UEFI §8.5.3 and §23.3;
               the :class:`CapsuleBuilder` assembler; the
               :class:`CapsuleDelivery` transport-dispatching facade that
               routes delivery to the caller-configured
               :class:`UefiAgent` (``ssh-host`` via
               ``/dev/efi_capsule_loader`` (unsupported without it),
               ``redfish`` via the UpdateService ``MultipartHttpPushUri``
               multipart endpoint, and ``serial`` / ``ipmi-sol`` refused
               with a :class:`UefiCapsuleError`); and the
               :class:`CapsuleReport` reader that enumerates
               :data:`EFI_CAPSULE_REPORT_GUID`-scoped variables per
               UEFI §8.5.6 through the :class:`VariableStore` facade.

               Signing is strictly caller-supplied: no private-key
               material is loaded from disk and no external signer tool
               is invoked.  The feature surface is deliberately narrow
               so that higher layers (the 6-capsule-update workflow) can
               compose build + deliver + report without dragging
               transport, ESP, or key material into builder-only tests.

    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>

"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


import datetime
import hashlib
import io
import json
import os
import re
import shlex
import struct
import uuid

from dataclasses import dataclass
from typing import Any, List, Optional, Tuple

from ccai.errors.exceptions import ConfigurationError
from ccai.protocols.uefi.uefiaspects import (
    DEFAULT_CMD_ASPECTS,
    UefiCmdAspects,
    resolve_aspects,
)
from ccai.protocols.uefi.ueficonst import guid_from_bytes, guid_to_bytes
from ccai.protocols.uefi.uefiexceptions import UefiCapsuleError
from ccai.protocols.uefi.uefiguids import EFI_CAPSULE_REPORT_GUID
from ccai.protocols.uefi.uefihelpers import (
    pack_u16_le,
    pack_u32_le,
    pack_u64_le,
    unpack_u16_le,
    unpack_u32_le,
    unpack_u64_le,
)
from ccai.protocols.uefi.uefivariables import VariableStore


__all__ = [
    "Capsule",
    "CapsuleBuilder",
    "CapsuleDelivery",
    "CapsuleHeader",
    "CapsuleReport",
    "CapsuleReportEntry",
    "CapsuleResultFmp",
    "EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID",
    "FMP_CAPSULE_HEADER_VERSION",
    "FMP_CAPSULE_IMAGE_HEADER_SIZE",
    "FMP_CAPSULE_IMAGE_HEADER_VERSION",
    "FMP_PAYLOAD_SIGNATURE",
    "FMP_PAYLOAD_VERSION",
    "FmpCapsuleHeader",
    "FmpCapsuleImageHeader",
    "FmpPayloadHeader",
    "CAPSULE_FLAGS_INITIATE_RESET",
    "CAPSULE_FLAGS_PERSIST_ACROSS_RESET",
    "CAPSULE_FLAGS_POPULATE_SYSTEM_TABLE",
    "CAPSULE_HEADER_SIZE",
    "FMP_CAPSULE_HEADER_FIXED_SIZE",
    "FMP_PAYLOAD_HEADER_SIZE",
]


# ---------------------------------------------------------------------------
# Capsule header flag constants per UEFI §8.5.3.2
# ---------------------------------------------------------------------------

CAPSULE_FLAGS_PERSIST_ACROSS_RESET: int = 0x00010000
CAPSULE_FLAGS_POPULATE_SYSTEM_TABLE: int = 0x00020000
CAPSULE_FLAGS_INITIATE_RESET: int = 0x00040000


# ---------------------------------------------------------------------------
# Fixed on-wire sizes per UEFI §8.5.3.2 and §23.3
# ---------------------------------------------------------------------------

# EFI_CAPSULE_HEADER is 28 bytes (UEFI 2.10 sec. 8.5.3); a larger
# HeaderSize carries an extended header that is preserved verbatim.
CAPSULE_HEADER_SIZE: int = 28
FMP_CAPSULE_HEADER_FIXED_SIZE: int = 8
FMP_CAPSULE_HEADER_VERSION: int = 1
FMP_CAPSULE_IMAGE_HEADER_SIZE: int = 48
FMP_CAPSULE_IMAGE_HEADER_VERSION: int = 3
FMP_PAYLOAD_HEADER_SIZE: int = 16

# EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID (UEFI 2.10 sec. 23.3.1): the
# CapsuleGuid of every FMP-format capsule.
EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID: uuid.UUID = uuid.UUID("6dcbd5ed-e82d-4c44-bda1-7194199ad92a")

FMP_PAYLOAD_SIGNATURE: bytes = b"MSS1"
FMP_PAYLOAD_VERSION: int = 0x00000001

# UEFI 2.10 sec. 8.5.6.1 record sizes.
_CAPSULE_RESULT_HEADER_SIZE: int = 0x30
_CAPSULE_RESULT_FMP_FIXED_SIZE: int = 20

_MAX_U64: int = 0xFFFFFFFFFFFFFFFF
_MAX_U32: int = 0xFFFFFFFF
_MAX_U16: int = 0xFFFF
_MAX_U8: int = 0xFF

# Report variables are 'Capsule0000'..'CapsuleFFFF'; 'CapsuleMax' and
# 'CapsuleLast' (UEFI 2.10 sec. 8.5.6) hold names, not records.
_CAPSULE_REPORT_NAME_REGEX = re.compile(r"^Capsule[0-9A-Fa-f]{4}$")

# Raw bytes per staging command on ssh-host; base64 grows this by 4/3,
# which stays well under Linux MAX_ARG_STRLEN (128 KiB) for 'sh -c'.
_SSH_HOST_STAGE_CHUNK_SIZE: int = 48 * 1024

# DSP0266 UpdateService; MultipartHttpPushUri is read from it.
_REDFISH_UPDATE_SERVICE_PATH: str = "/redfish/v1/UpdateService"


# ---------------------------------------------------------------------------
# CapsuleHeader
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CapsuleHeader:
    """
        EFI_CAPSULE_HEADER per UEFI Specification §8.5.3.2.

        Layout (28 bytes, UEFI 2.10 sec. 8.5.3):

        ============  ====  ===============
         Offset        Size Field
        ============  ====  ===============
         0x00          16   CapsuleGuid (EFI_GUID, mixed-endian)
         0x10           4   HeaderSize  (UINT32, little-endian)
         0x14           4   Flags       (UINT32, little-endian)
         0x18           4   CapsuleImageSize (UINT32, little-endian)
        ============  ====  ===============

        Bytes ``0x1C .. HeaderSize`` are an extended header; they are
        kept in :attr:`extended_header` and re-emitted verbatim.

        :ivar capsule_guid: The capsule identifier GUID placed at
                            offset 0.
        :ivar header_size: On-wire header size in bytes.
        :ivar flags: UEFI capsule-flags bitfield; see the
                     ``CAPSULE_FLAGS_*`` module-level constants.
        :ivar capsule_image_size: Total size of the capsule image,
                                  including the header itself.
        :ivar extended_header: Bytes between the 28-byte header and
                               ``header_size``; zero-filled on output
                               when shorter than that gap.
    """

    capsule_guid: uuid.UUID
    header_size: int
    flags: int
    capsule_image_size: int
    extended_header: bytes = b""

    CAPSULE_FLAGS_PERSIST_ACROSS_RESET = CAPSULE_FLAGS_PERSIST_ACROSS_RESET
    CAPSULE_FLAGS_POPULATE_SYSTEM_TABLE = CAPSULE_FLAGS_POPULATE_SYSTEM_TABLE
    CAPSULE_FLAGS_INITIATE_RESET = CAPSULE_FLAGS_INITIATE_RESET

    def to_bytes(self) -> bytes:
        """
            Serialize the capsule header: the 28 fixed bytes followed by
            :attr:`extended_header`.

            :returns: The header bytes.
            :raises: UefiCapsuleError
        """
        if not isinstance(self.capsule_guid, uuid.UUID):
            err_msg_lines = [
                "CapsuleHeader.to_bytes: 'capsule_guid' must be a uuid.UUID.",
                "GOT: value={!r} type={}".format(self.capsule_guid, type(self.capsule_guid).__name__),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        if self.header_size < CAPSULE_HEADER_SIZE or self.header_size > _MAX_U32:
            err_msg_lines = [
                "CapsuleHeader.to_bytes: 'header_size' is out of range for UINT32.",
                "EXPECTED: {} <= value <= 0x{:08X}".format(CAPSULE_HEADER_SIZE, _MAX_U32),
                "OBSERVED: {}".format(self.header_size),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        if self.flags < 0 or self.flags > _MAX_U32:
            err_msg_lines = [
                "CapsuleHeader.to_bytes: 'flags' is out of range for UINT32.",
                "EXPECTED: 0 <= value <= 0x{:08X}".format(_MAX_U32),
                "OBSERVED: 0x{:X}".format(self.flags),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        if self.capsule_image_size < 0 or self.capsule_image_size > _MAX_U32:
            err_msg_lines = [
                "CapsuleHeader.to_bytes: 'capsule_image_size' is out of range for UINT32.",
                "EXPECTED: 0 <= value <= 0x{:08X}".format(_MAX_U32),
                "OBSERVED: {}".format(self.capsule_image_size),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        guid_bytes = guid_to_bytes(self.capsule_guid)
        header_size_bytes = pack_u32_le(value=self.header_size)
        flags_bytes = pack_u32_le(value=self.flags)
        image_size_bytes = pack_u32_le(value=self.capsule_image_size)

        extended_bytes = bytes(self.extended_header)
        if CAPSULE_HEADER_SIZE + len(extended_bytes) > self.header_size:
            err_msg_lines = [
                "CapsuleHeader.to_bytes: 'extended_header' does not fit inside 'header_size'.",
                "HEADER_SIZE: {}".format(self.header_size),
                "EXTENDED_HEADER_LENGTH: {}".format(len(extended_bytes)),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        rtnval = guid_bytes + header_size_bytes + flags_bytes + image_size_bytes + extended_bytes
        return rtnval

    @classmethod
    def from_bytes(cls, data: bytes) -> "CapsuleHeader":
        """
            Decode a UEFI on-wire capsule header into a
            :class:`CapsuleHeader`.  When ``data`` reaches ``HeaderSize``
            the extended header bytes are kept.

            :param data: A :class:`bytes`-like buffer whose length is at
                         least :data:`CAPSULE_HEADER_SIZE`.

            :returns: The decoded :class:`CapsuleHeader`.
            :raises: UefiCapsuleError
        """
        if not isinstance(data, (bytes, bytearray, memoryview)):
            err_msg_lines = [
                "CapsuleHeader.from_bytes: 'data' must be a bytes-like object.",
                "GOT: value={!r} type={}".format(data, type(data).__name__),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        buffer = bytes(data)
        observed_length = len(buffer)
        if observed_length < CAPSULE_HEADER_SIZE:
            err_msg_lines = [
                "CapsuleHeader.from_bytes: buffer is shorter than a capsule header.",
                "EXPECTED: length >= {}".format(CAPSULE_HEADER_SIZE),
                "OBSERVED: length={}".format(observed_length),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        guid_slice = buffer[0:16]
        header_size_slice = buffer[16:20]
        flags_slice = buffer[20:24]
        image_size_slice = buffer[24:28]

        try:
            capsule_guid = guid_from_bytes(b=guid_slice)
        except (TypeError, ValueError) as gerr:
            err_msg_lines = [
                "CapsuleHeader.from_bytes: GUID slice is not a valid UEFI GUID buffer.",
                "ERROR: {!r}".format(gerr),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from gerr

        header_size = unpack_u32_le(buf=header_size_slice)
        flags = unpack_u32_le(buf=flags_slice)
        capsule_image_size = unpack_u32_le(buf=image_size_slice)

        extended_header = b""
        if header_size > CAPSULE_HEADER_SIZE and observed_length >= header_size:
            extended_header = buffer[CAPSULE_HEADER_SIZE:header_size]

        rtnval = cls(
            capsule_guid=capsule_guid,
            header_size=header_size,
            flags=flags,
            capsule_image_size=capsule_image_size,
            extended_header=extended_header,
        )
        return rtnval


# ---------------------------------------------------------------------------
# FmpCapsuleHeader
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FmpCapsuleHeader:
    """
        EFI_FIRMWARE_MANAGEMENT_CAPSULE_HEADER per UEFI §23.3.

        Layout:

        ============  ====  =================================
         Offset        Size Field
        ============  ====  =================================
         0x00           4   Version (UINT32, little-endian)
         0x04           2   EmbeddedDriverCount (UINT16)
         0x06           2   PayloadItemCount (UINT16)
         0x08           8*N ItemOffsetList[N] (UINT64[] LE)
        ============  ====  =================================

        ``N`` is ``embedded_driver_count + payload_item_count``.  The
        offsets are measured from the start of this header.

        :ivar version: FMP capsule header version; must be 1 to match
                       §23.3.
        :ivar embedded_driver_count: Number of embedded driver entries.
        :ivar payload_item_count: Number of payload item entries.
        :ivar item_offsets: Offsets for each item in the on-wire order
                            ``(drivers..., payloads...)``.
    """

    version: int
    embedded_driver_count: int
    payload_item_count: int
    item_offsets: Tuple[int, ...]

    def to_bytes(self) -> bytes:
        """
            Serialize the FMP capsule header and its offset array.

            :returns: The serialized bytes.
            :raises: UefiCapsuleError
        """
        if self.version < 0 or self.version > _MAX_U32:
            err_msg_lines = [
                "FmpCapsuleHeader.to_bytes: 'version' is out of range for UINT32.",
                "OBSERVED: {}".format(self.version),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        if self.embedded_driver_count < 0 or self.embedded_driver_count > _MAX_U16:
            err_msg_lines = [
                "FmpCapsuleHeader.to_bytes: 'embedded_driver_count' is out of range for UINT16.",
                "OBSERVED: {}".format(self.embedded_driver_count),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        if self.payload_item_count < 0 or self.payload_item_count > _MAX_U16:
            err_msg_lines = [
                "FmpCapsuleHeader.to_bytes: 'payload_item_count' is out of range for UINT16.",
                "OBSERVED: {}".format(self.payload_item_count),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        declared_total = self.embedded_driver_count + self.payload_item_count
        observed_total = len(self.item_offsets)
        if declared_total != observed_total:
            err_msg_lines = [
                "FmpCapsuleHeader.to_bytes: len(item_offsets) disagrees with declared counts.",
                "EMBEDDED_DRIVER_COUNT: {}".format(self.embedded_driver_count),
                "PAYLOAD_ITEM_COUNT: {}".format(self.payload_item_count),
                "DECLARED_TOTAL: {}".format(declared_total),
                "OBSERVED_TOTAL: {}".format(observed_total),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        for index, offset in enumerate(self.item_offsets):
            if offset < 0 or offset > _MAX_U64:
                err_msg_lines = [
                    "FmpCapsuleHeader.to_bytes: item offset is out of range for UINT64.",
                    "INDEX: {}".format(index),
                    "OBSERVED: {}".format(offset),
                ]
                err_msg = os.linesep.join(err_msg_lines)
                raise UefiCapsuleError(err_msg) from None

        version_bytes = pack_u32_le(value=self.version)
        edc_bytes = pack_u16_le(value=self.embedded_driver_count)
        pic_bytes = pack_u16_le(value=self.payload_item_count)

        offsets_bytes = b""
        for offset in self.item_offsets:
            offsets_bytes = offsets_bytes + pack_u64_le(value=offset)

        rtnval = version_bytes + edc_bytes + pic_bytes + offsets_bytes
        return rtnval

    @classmethod
    def from_bytes(cls, data: bytes) -> "FmpCapsuleHeader":
        """
            Decode an FMP capsule header (and its trailing offset array)
            from a byte buffer.

            :param data: A bytes-like buffer.

            :returns: The decoded :class:`FmpCapsuleHeader`.
            :raises: UefiCapsuleError
        """
        if not isinstance(data, (bytes, bytearray, memoryview)):
            err_msg_lines = [
                "FmpCapsuleHeader.from_bytes: 'data' must be a bytes-like object.",
                "GOT: value={!r} type={}".format(data, type(data).__name__),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        buffer = bytes(data)
        if len(buffer) < FMP_CAPSULE_HEADER_FIXED_SIZE:
            err_msg_lines = [
                "FmpCapsuleHeader.from_bytes: buffer is shorter than the fixed FMP header.",
                "EXPECTED: length >= {}".format(FMP_CAPSULE_HEADER_FIXED_SIZE),
                "OBSERVED: length={}".format(len(buffer)),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        version = unpack_u32_le(buf=buffer[0:4])
        embedded_driver_count = unpack_u16_le(buf=buffer[4:6])
        payload_item_count = unpack_u16_le(buf=buffer[6:8])

        total_items = embedded_driver_count + payload_item_count
        array_bytes_needed = total_items * 8
        if len(buffer) < FMP_CAPSULE_HEADER_FIXED_SIZE + array_bytes_needed:
            err_msg_lines = [
                "FmpCapsuleHeader.from_bytes: buffer is shorter than the declared offset array.",
                "EXPECTED: length >= {}".format(FMP_CAPSULE_HEADER_FIXED_SIZE + array_bytes_needed),
                "OBSERVED: length={}".format(len(buffer)),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        offsets_list: List[int] = []
        for index in range(total_items):
            start = FMP_CAPSULE_HEADER_FIXED_SIZE + (index * 8)
            end = start + 8
            entry = unpack_u64_le(buf=buffer[start:end])
            offsets_list.append(entry)

        rtnval = cls(
            version=version,
            embedded_driver_count=embedded_driver_count,
            payload_item_count=payload_item_count,
            item_offsets=tuple(offsets_list),
        )
        return rtnval


# ---------------------------------------------------------------------------
# FmpCapsuleImageHeader
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FmpCapsuleImageHeader:
    """
        EFI_FIRMWARE_MANAGEMENT_CAPSULE_IMAGE_HEADER (version 3) per UEFI
        2.10 sec. 23.3.2; it precedes every FMP payload item.

        ============  ====  =================================
         Offset        Size Field
        ============  ====  =================================
         0x00           4   Version (UINT32) = 3
         0x04          16   UpdateImageTypeId (EFI_GUID)
         0x14           1   UpdateImageIndex (UINT8)
         0x15           3   reserved_bytes
         0x18           4   UpdateImageSize (UINT32)
         0x1C           4   UpdateVendorCodeSize (UINT32)
         0x20           8   UpdateHardwareInstance (UINT64)
         0x28           8   ImageCapsuleSupport (UINT64)
        ============  ====  =================================

        :ivar update_image_type_id: The FMP ImageTypeId the payload targets.
        :ivar update_image_index: The FMP image index (1-based).
        :ivar update_image_size: Size of the image that follows the header
                                 (here the ``MSS1`` header plus payload).
        :ivar update_vendor_code_size: Size of vendor code after the image.
        :ivar update_hardware_instance: Hardware instance; 0 matches any.
        :ivar image_capsule_support: ImageCapsuleSupport bits.
        :ivar version: Header version.
    """

    update_image_type_id: uuid.UUID
    update_image_index: int
    update_image_size: int
    update_vendor_code_size: int = 0
    update_hardware_instance: int = 0
    image_capsule_support: int = 0
    version: int = FMP_CAPSULE_IMAGE_HEADER_VERSION

    def to_bytes(self) -> bytes:
        """
            Serialize the image header.

            :returns: The 48 header bytes.
            :raises: UefiCapsuleError
        """
        limits = [
            ("version", self.version, _MAX_U32),
            ("update_image_index", self.update_image_index, _MAX_U8),
            ("update_image_size", self.update_image_size, _MAX_U32),
            ("update_vendor_code_size", self.update_vendor_code_size, _MAX_U32),
            ("update_hardware_instance", self.update_hardware_instance, _MAX_U64),
            ("image_capsule_support", self.image_capsule_support, _MAX_U64),
        ]
        for field_name, value, maximum in limits:
            if not isinstance(value, int) or isinstance(value, bool) or value < 0 or value > maximum:
                err_msg_lines = [
                    "FmpCapsuleImageHeader.to_bytes: '{}' is out of range.".format(field_name),
                    "EXPECTED: 0 <= value <= 0x{:X}".format(maximum),
                    "OBSERVED: {!r}".format(value),
                ]
                err_msg = os.linesep.join(err_msg_lines)
                raise UefiCapsuleError(err_msg) from None

        if not isinstance(self.update_image_type_id, uuid.UUID):
            err_msg_lines = [
                "FmpCapsuleImageHeader.to_bytes: 'update_image_type_id' must be a uuid.UUID.",
                "GOT: value={!r}".format(self.update_image_type_id),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        rtnval = (
            pack_u32_le(value=self.version)
            + guid_to_bytes(self.update_image_type_id)
            + bytes([self.update_image_index, 0, 0, 0])
            + pack_u32_le(value=self.update_image_size)
            + pack_u32_le(value=self.update_vendor_code_size)
            + pack_u64_le(value=self.update_hardware_instance)
            + pack_u64_le(value=self.image_capsule_support)
        )
        return rtnval

    @classmethod
    def from_bytes(cls, data: bytes) -> "FmpCapsuleImageHeader":
        """
            Decode a version 3 image header.

            :param data: A bytes-like buffer of at least
                         :data:`FMP_CAPSULE_IMAGE_HEADER_SIZE` bytes.

            :returns: The decoded header.
            :raises: UefiCapsuleError
        """
        buffer = bytes(data)
        if len(buffer) < FMP_CAPSULE_IMAGE_HEADER_SIZE:
            err_msg_lines = [
                "FmpCapsuleImageHeader.from_bytes: buffer is shorter than a version 3 image header.",
                "EXPECTED: length >= {}".format(FMP_CAPSULE_IMAGE_HEADER_SIZE),
                "OBSERVED: length={}".format(len(buffer)),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        rtnval = cls(
            version=unpack_u32_le(buf=buffer[0:4]),
            update_image_type_id=guid_from_bytes(b=buffer[4:20]),
            update_image_index=buffer[20],
            update_image_size=unpack_u32_le(buf=buffer[24:28]),
            update_vendor_code_size=unpack_u32_le(buf=buffer[28:32]),
            update_hardware_instance=unpack_u64_le(buf=buffer[32:40]),
            image_capsule_support=unpack_u64_le(buf=buffer[40:48]),
        )
        return rtnval


# ---------------------------------------------------------------------------
# FmpPayloadHeader
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FmpPayloadHeader:
    """
        FMP payload header that precedes each vendor payload image.
        The on-wire layout is:

        ============  ====  =================================
         Offset        Size Field
        ============  ====  =================================
         0x00           4   Signature (ASCII "MSS1")
         0x04           4   HeaderSize (UINT32 LE)
         0x08           4   FwVersion (UINT32 LE)
         0x0C           4   LowestSupportedVersion (UINT32 LE)
        ============  ====  =================================

        :ivar signature: Four-byte ASCII signature; must equal ``MSS1``.
        :ivar header_size: Header size in bytes.
        :ivar fw_version: Firmware version the payload represents.
        :ivar lowest_supported_version: Minimum firmware version that
                                        may be overwritten by this
                                        payload.
    """

    signature: bytes
    header_size: int
    fw_version: int
    lowest_supported_version: int

    def to_bytes(self) -> bytes:
        """
            Serialize the FMP payload header into its 16-byte on-wire form.

            :returns: The serialized bytes.
            :raises: UefiCapsuleError
        """
        if not isinstance(self.signature, (bytes, bytearray, memoryview)):
            err_msg_lines = [
                "FmpPayloadHeader.to_bytes: 'signature' must be a bytes-like object.",
                "GOT: value={!r} type={}".format(self.signature, type(self.signature).__name__),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        signature_bytes = bytes(self.signature)
        if len(signature_bytes) != 4:
            err_msg_lines = [
                "FmpPayloadHeader.to_bytes: 'signature' must be exactly 4 bytes.",
                "OBSERVED: length={}".format(len(signature_bytes)),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        if self.header_size < FMP_PAYLOAD_HEADER_SIZE or self.header_size > _MAX_U32:
            err_msg_lines = [
                "FmpPayloadHeader.to_bytes: 'header_size' is out of range.",
                "EXPECTED: {} <= value <= 0x{:08X}".format(FMP_PAYLOAD_HEADER_SIZE, _MAX_U32),
                "OBSERVED: {}".format(self.header_size),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        if self.fw_version < 0 or self.fw_version > _MAX_U32:
            err_msg_lines = [
                "FmpPayloadHeader.to_bytes: 'fw_version' is out of range for UINT32.",
                "OBSERVED: {}".format(self.fw_version),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        if self.lowest_supported_version < 0 or self.lowest_supported_version > _MAX_U32:
            err_msg_lines = [
                "FmpPayloadHeader.to_bytes: 'lowest_supported_version' is out of range for UINT32.",
                "OBSERVED: {}".format(self.lowest_supported_version),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        header_size_bytes = pack_u32_le(value=self.header_size)
        fw_version_bytes = pack_u32_le(value=self.fw_version)
        lsv_bytes = pack_u32_le(value=self.lowest_supported_version)

        rtnval = signature_bytes + header_size_bytes + fw_version_bytes + lsv_bytes
        return rtnval

    @classmethod
    def from_bytes(cls, data: bytes) -> "FmpPayloadHeader":
        """
            Decode a 16-byte buffer into an :class:`FmpPayloadHeader`.

            :param data: A bytes-like buffer at least
                         :data:`FMP_PAYLOAD_HEADER_SIZE` bytes long.

            :returns: The decoded header.
            :raises: UefiCapsuleError
        """
        if not isinstance(data, (bytes, bytearray, memoryview)):
            err_msg_lines = [
                "FmpPayloadHeader.from_bytes: 'data' must be a bytes-like object.",
                "GOT: value={!r} type={}".format(data, type(data).__name__),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        buffer = bytes(data)
        if len(buffer) < FMP_PAYLOAD_HEADER_SIZE:
            err_msg_lines = [
                "FmpPayloadHeader.from_bytes: buffer is shorter than the FMP payload header.",
                "EXPECTED: length >= {}".format(FMP_PAYLOAD_HEADER_SIZE),
                "OBSERVED: length={}".format(len(buffer)),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        signature = buffer[0:4]
        header_size = unpack_u32_le(buf=buffer[4:8])
        fw_version = unpack_u32_le(buf=buffer[8:12])
        lowest_supported_version = unpack_u32_le(buf=buffer[12:16])

        rtnval = cls(
            signature=signature,
            header_size=header_size,
            fw_version=fw_version,
            lowest_supported_version=lowest_supported_version,
        )
        return rtnval


# ---------------------------------------------------------------------------
# Capsule aggregate
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Capsule:
    """
        A fully-assembled UEFI capsule: the :class:`CapsuleHeader`
        concatenated with the body bytes that follow.  The body is an
        opaque blob from the capsule framework's perspective — it may
        be an FMP-wrapped payload, a vendor capsule body, or any
        other shape the target firmware understands.

        :ivar header: The decoded :class:`CapsuleHeader`.
        :ivar body: The bytes that follow the header on the wire.
    """

    header: CapsuleHeader
    body: bytes

    @classmethod
    def from_bytes(cls, data: bytes) -> "Capsule":
        """
            Parse a complete capsule buffer.

            :param data: Bytes-like input whose length is at least
                         :data:`CAPSULE_HEADER_SIZE`.

            :returns: The decoded :class:`Capsule`.
            :raises: UefiCapsuleError
        """
        if not isinstance(data, (bytes, bytearray, memoryview)):
            err_msg_lines = [
                "Capsule.from_bytes: 'data' must be a bytes-like object.",
                "GOT: value={!r} type={}".format(data, type(data).__name__),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        buffer = bytes(data)
        observed_length = len(buffer)

        header = CapsuleHeader.from_bytes(data=buffer)

        if header.header_size < CAPSULE_HEADER_SIZE or header.header_size > observed_length:
            err_msg_lines = [
                "Capsule.from_bytes: 'header_size' is outside the buffer.",
                "HEADER_SIZE: {}".format(header.header_size),
                "OBSERVED_LENGTH: {}".format(observed_length),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        if header.capsule_image_size != observed_length:
            err_msg_lines = [
                "Capsule.from_bytes: 'capsule_image_size' disagrees with buffer length.",
                "HEADER_CAPSULE_IMAGE_SIZE: {}".format(header.capsule_image_size),
                "OBSERVED_LENGTH: {}".format(observed_length),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        body = buffer[header.header_size:]

        rtnval = cls(header=header, body=body)
        return rtnval

    def to_bytes(self) -> bytes:
        """
            Re-serialize the capsule to its on-wire form.

            :returns: The concatenation of the header bytes and the body.
            :raises: UefiCapsuleError
        """
        header_bytes = self.header.to_bytes()

        if not isinstance(self.body, (bytes, bytearray, memoryview)):
            err_msg_lines = [
                "Capsule.to_bytes: 'body' must be a bytes-like object.",
                "GOT: value={!r} type={}".format(self.body, type(self.body).__name__),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        body_bytes = bytes(self.body)

        # The extended header is re-emitted verbatim by
        # CapsuleHeader.to_bytes; zero padding covers only a declared
        # header_size that no extended bytes fill.
        padding_length = self.header.header_size - len(header_bytes)
        if padding_length < 0:
            err_msg_lines = [
                "Capsule.to_bytes: 'header.header_size' is smaller than CAPSULE_HEADER_SIZE.",
                "HEADER_SIZE: {}".format(self.header.header_size),
                "REQUIRED: >= {}".format(CAPSULE_HEADER_SIZE),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        padding_bytes = b"\x00" * padding_length

        rtnval = header_bytes + padding_bytes + body_bytes
        return rtnval

    @property
    def sha256(self) -> str:
        """
            SHA-256 of the on-wire capsule bytes, rendered as a lowercase
            hex string.  Used for log correlation and report lookup.

            :returns: The 64-character hex digest.
        """
        hasher = hashlib.sha256()
        hasher.update(self.to_bytes())
        rtnval = hasher.hexdigest()
        return rtnval


# ---------------------------------------------------------------------------
# CapsuleBuilder
# ---------------------------------------------------------------------------

class CapsuleBuilder:
    """
        Assembles an :class:`EFI_CAPSULE_HEADER` with an optional FMP
        payload wrapping per §23.3.  The builder is synchronous and
        performs no I/O — it produces a :class:`Capsule` dataclass whose
        bytes the caller passes to :class:`CapsuleDelivery`.

        :param capsule_guid: The capsule identifier GUID placed in the
                             header.  For FMP-wrapped capsules this is
                             typically
                             ``EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID``.
        :param flags: Capsule-level flags bitfield.  See the
                      ``CAPSULE_FLAGS_*`` module constants.
    """

    def __init__(self, capsule_guid: uuid.UUID, flags: int = 0) -> None:
        """
            Initialize the builder.

            :param capsule_guid: The capsule identifier GUID.
            :param flags: The capsule-level flags bitfield.

            :raises: UefiCapsuleError
        """
        if not isinstance(capsule_guid, uuid.UUID):
            err_msg_lines = [
                "CapsuleBuilder: 'capsule_guid' must be a uuid.UUID.",
                "GOT: value={!r} type={}".format(capsule_guid, type(capsule_guid).__name__),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        if not isinstance(flags, int) or isinstance(flags, bool):
            err_msg_lines = [
                "CapsuleBuilder: 'flags' must be an int.",
                "GOT: value={!r} type={}".format(flags, type(flags).__name__),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        if flags < 0 or flags > _MAX_U32:
            err_msg_lines = [
                "CapsuleBuilder: 'flags' is out of range for UINT32.",
                "OBSERVED: 0x{:X}".format(flags),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        self._capsule_guid: uuid.UUID = capsule_guid
        self._flags: int = flags
        self._fmp_payload: Optional[bytes] = None
        self._fmp_fw_version: int = 0
        self._fmp_lowest_supported: int = 0
        self._fmp_image_type_id: Optional[uuid.UUID] = None
        self._fmp_image_index: int = 1
        self._fmp_hardware_instance: int = 0
        self._raw_body: Optional[bytes] = None
        return

    def with_raw_body(self, body: bytes) -> "CapsuleBuilder":
        """
            Attach a raw body that is placed directly after the capsule
            header with no FMP wrapping.  This is mutually exclusive with
            :meth:`with_fmp_payload`.

            :param body: The raw body bytes.

            :returns: ``self``, for fluent chaining.
            :raises: UefiCapsuleError
        """
        if not isinstance(body, (bytes, bytearray, memoryview)):
            err_msg_lines = [
                "CapsuleBuilder.with_raw_body: 'body' must be a bytes-like object.",
                "GOT: value={!r} type={}".format(body, type(body).__name__),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        if self._fmp_payload is not None:
            err_msg_lines = [
                "CapsuleBuilder.with_raw_body: FMP payload already configured.",
                "HINT: construct a fresh CapsuleBuilder when switching between raw and FMP modes.",
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        self._raw_body = bytes(body)
        rtnval = self
        return rtnval

    def with_fmp_payload(self, fw_version: int, lowest_supported: int,
                               payload: bytes, *,
                               update_image_type_id: Optional[uuid.UUID] = None,
                               update_image_index: int = 1,
                               update_hardware_instance: int = 0) -> "CapsuleBuilder":
        """
            Wrap ``payload`` in the FMP capsule/payload envelope per
            UEFI 2.10 sec. 23.3 so that the assembled capsule is
            consumable by the target's EFI_FIRMWARE_MANAGEMENT_PROTOCOL.
            The builder must have been created with
            :data:`EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID`.

            The resulting body is laid out as:

            * :class:`FmpCapsuleHeader` (version=1, no drivers, one
              payload item, one UINT64 item offset);
            * :class:`FmpCapsuleImageHeader` (version 3) naming the
              target image, with ``UpdateImageSize`` covering the next
              two parts;
            * :class:`FmpPayloadHeader` (``MSS1``, version, lowest
              supported version);
            * Raw ``payload`` bytes.

            :param fw_version: The firmware version the payload
                               represents.  UINT32.
            :param lowest_supported: Minimum firmware version the
                                     payload may overwrite.  UINT32.
            :param payload: Raw vendor payload bytes.
            :param update_image_type_id: Required.  The ImageTypeId of the
                                         FMP image to update (from the
                                         ESRT / GetImageInfo).
            :param update_image_index: The FMP image index (1-based).
            :param update_hardware_instance: The hardware instance; 0
                                             matches any instance.

            :returns: ``self``, for fluent chaining.
            :raises: UefiCapsuleError, ConfigurationError
        """
        if update_image_type_id is None:
            err_msg_lines = [
                "CapsuleBuilder.with_fmp_payload: 'update_image_type_id' is required.",
                "HINT: pass update_image_type_id=<ESRT FwClass GUID> (and update_image_index / "
                "update_hardware_instance when the device has several); a capsule without an "
                "EFI_FIRMWARE_MANAGEMENT_CAPSULE_IMAGE_HEADER is not dispatched by firmware.",
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise ConfigurationError(err_msg) from None

        if not isinstance(update_image_type_id, uuid.UUID):
            err_msg_lines = [
                "CapsuleBuilder.with_fmp_payload: 'update_image_type_id' must be a uuid.UUID.",
                "GOT: value={!r} type={}".format(update_image_type_id, type(update_image_type_id).__name__),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        if self._capsule_guid != EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID:
            err_msg_lines = [
                "CapsuleBuilder.with_fmp_payload: an FMP capsule must use the FMP capsule GUID.",
                "EXPECTED: {}".format(EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID),
                "OBSERVED: {}".format(self._capsule_guid),
                "HINT: CapsuleBuilder(capsule_guid=EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID, ...).",
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        for field_name, value, maximum in (("update_image_index", update_image_index, _MAX_U8),
                                           ("update_hardware_instance", update_hardware_instance, _MAX_U64)):
            if not isinstance(value, int) or isinstance(value, bool) or value < 0 or value > maximum:
                err_msg_lines = [
                    "CapsuleBuilder.with_fmp_payload: '{}' is out of range.".format(field_name),
                    "EXPECTED: 0 <= value <= 0x{:X}".format(maximum),
                    "OBSERVED: {!r}".format(value),
                ]
                err_msg = os.linesep.join(err_msg_lines)
                raise UefiCapsuleError(err_msg) from None

        if not isinstance(fw_version, int) or isinstance(fw_version, bool):
            err_msg_lines = [
                "CapsuleBuilder.with_fmp_payload: 'fw_version' must be an int.",
                "GOT: value={!r} type={}".format(fw_version, type(fw_version).__name__),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        if not isinstance(lowest_supported, int) or isinstance(lowest_supported, bool):
            err_msg_lines = [
                "CapsuleBuilder.with_fmp_payload: 'lowest_supported' must be an int.",
                "GOT: value={!r} type={}".format(lowest_supported, type(lowest_supported).__name__),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        if not isinstance(payload, (bytes, bytearray, memoryview)):
            err_msg_lines = [
                "CapsuleBuilder.with_fmp_payload: 'payload' must be a bytes-like object.",
                "GOT: value={!r} type={}".format(payload, type(payload).__name__),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        if fw_version < 0 or fw_version > _MAX_U32:
            err_msg_lines = [
                "CapsuleBuilder.with_fmp_payload: 'fw_version' is out of range for UINT32.",
                "OBSERVED: {}".format(fw_version),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        if lowest_supported < 0 or lowest_supported > _MAX_U32:
            err_msg_lines = [
                "CapsuleBuilder.with_fmp_payload: 'lowest_supported' is out of range for UINT32.",
                "OBSERVED: {}".format(lowest_supported),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        if self._raw_body is not None:
            err_msg_lines = [
                "CapsuleBuilder.with_fmp_payload: raw body already configured.",
                "HINT: construct a fresh CapsuleBuilder when switching between raw and FMP modes.",
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        self._fmp_fw_version = fw_version
        self._fmp_lowest_supported = lowest_supported
        self._fmp_payload = bytes(payload)
        self._fmp_image_type_id = update_image_type_id
        self._fmp_image_index = update_image_index
        self._fmp_hardware_instance = update_hardware_instance

        rtnval = self
        return rtnval

    def _render_body(self) -> bytes:
        """
            Resolve the body bytes from the configured source.  When no
            source is configured the body is empty.

            :returns: The serialized body.
        """
        if self._fmp_payload is not None and self._fmp_image_type_id is not None:
            # One UINT64 offset entry; offsets count from the start of the
            # FMP capsule header.
            item_offset = FMP_CAPSULE_HEADER_FIXED_SIZE + 8

            fmp_header = FmpCapsuleHeader(
                version=FMP_CAPSULE_HEADER_VERSION,
                embedded_driver_count=0,
                payload_item_count=1,
                item_offsets=(item_offset,),
            )
            payload_header = FmpPayloadHeader(
                signature=FMP_PAYLOAD_SIGNATURE,
                header_size=FMP_PAYLOAD_HEADER_SIZE,
                fw_version=self._fmp_fw_version,
                lowest_supported_version=self._fmp_lowest_supported,
            )

            fmp_header_bytes = fmp_header.to_bytes()
            payload_header_bytes = payload_header.to_bytes()
            image_header = FmpCapsuleImageHeader(
                update_image_type_id=self._fmp_image_type_id,
                update_image_index=self._fmp_image_index,
                update_image_size=len(payload_header_bytes) + len(self._fmp_payload),
                update_hardware_instance=self._fmp_hardware_instance,
            )

            rtnval = fmp_header_bytes + image_header.to_bytes() + payload_header_bytes + self._fmp_payload
            return rtnval

        if self._raw_body is not None:
            rtnval = self._raw_body
            return rtnval

        rtnval = b""
        return rtnval

    def build(self) -> Capsule:
        """
            Finalize the builder state and emit a :class:`Capsule`.

            :returns: A :class:`Capsule` whose :meth:`Capsule.to_bytes`
                      reproduces the on-wire capsule buffer byte-for-byte.
            :raises: UefiCapsuleError
        """
        body_bytes = self._render_body()
        computed_total = CAPSULE_HEADER_SIZE + len(body_bytes)

        if computed_total > _MAX_U32:
            err_msg_lines = [
                "CapsuleBuilder.build: computed capsule size exceeds UINT32 maximum.",
                "COMPUTED_TOTAL: {}".format(computed_total),
                "UINT32_MAX: 0x{:08X}".format(_MAX_U32),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        header = CapsuleHeader(
            capsule_guid=self._capsule_guid,
            header_size=CAPSULE_HEADER_SIZE,
            flags=self._flags,
            capsule_image_size=computed_total,
        )

        rtnval = Capsule(header=header, body=body_bytes)
        return rtnval


# ---------------------------------------------------------------------------
# CapsuleReportEntry
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CapsuleResultFmp:
    """
        EFI_CAPSULE_RESULT_VARIABLE_FMP per UEFI 2.10 sec. 8.5.6.1; it
        follows the result header when the capsule was an FMP capsule.

        :ivar version: Structure version (0x1).
        :ivar payload_index: Index of the payload within the FMP capsule.
        :ivar update_image_index: The UpdateImageIndex of the payload.
        :ivar update_image_type_id: The UpdateImageTypeId of the payload.
        :ivar capsule_file_name: CapsuleFileName (empty unless delivered
                                 from a file on mass storage).
        :ivar capsule_target: CapsuleTarget (device path text of the
                              target, empty when not reported).
    """

    version: int
    payload_index: int
    update_image_index: int
    update_image_type_id: uuid.UUID
    capsule_file_name: str = ""
    capsule_target: str = ""


@dataclass(frozen=True)
class CapsuleReportEntry:
    """
        Decoded ``Capsule####`` record under ``EFI_CAPSULE_REPORT_GUID``
        per UEFI 2.10 sec. 8.5.6.1 (EFI_CAPSULE_RESULT_VARIABLE_HEADER plus
        the optional EFI_CAPSULE_RESULT_VARIABLE_FMP).

        :ivar capsule_guid: CapsuleGuid of the processed capsule.
        :ivar capsule_status: CapsuleStatus, the full 64-bit EFI_STATUS.
                              Zero indicates success.
        :ivar capsule_processed: ``True`` when CapsuleProcessed holds a
                                 time (a zeroed EFI_TIME means not
                                 processed).
        :ivar processed_time: CapsuleProcessed as an aware datetime, or
                              ``None`` when zeroed.
        :ivar fmp: The FMP result record, or ``None`` when absent.
    """

    capsule_guid: uuid.UUID
    capsule_status: int
    capsule_processed: bool
    processed_time: Optional[datetime.datetime] = None
    fmp: Optional[CapsuleResultFmp] = None

    @property
    def is_success(self) -> bool:
        """
            Convenience predicate; mirrors the design contract in
            ``design.md``.

            :returns: ``True`` iff the capsule status is zero.
        """
        rtnval = self.capsule_status == 0
        return rtnval


# ---------------------------------------------------------------------------
# CapsuleReport
# ---------------------------------------------------------------------------

class CapsuleReport:
    """
        Reads per-capsule outcome records from the
        :data:`EFI_CAPSULE_REPORT_GUID` variable namespace.  The reader
        is deliberately thin: it dispatches through a
        :class:`VariableStore` so the same code path works across the
        shell, host-OS, and Redfish backends.

        :param variable_store: The :class:`VariableStore` used to
                               enumerate and read the report variables.
    """

    def __init__(self, variable_store: VariableStore) -> None:
        """
            Initialize the report reader.

            :param variable_store: The :class:`VariableStore` driving
                                   every variable access.

            :raises: UefiCapsuleError
        """
        if variable_store is None:
            err_msg_lines = [
                "CapsuleReport: 'variable_store' must not be None.",
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        self._variables: VariableStore = variable_store
        return

    def list_reports(self, aspects: Optional[UefiCmdAspects] = None) -> Tuple[CapsuleReportEntry, ...]:
        """
            Enumerate every ``Capsule####`` variable scoped to
            :data:`EFI_CAPSULE_REPORT_GUID`, decode each record, and
            return the set sorted by variable name.

            :param aspects: Optional per-call aspects override.  The
                            underlying :class:`VariableStore` handles the
                            ``aspects=None`` resolution path.

            :returns: A tuple of :class:`CapsuleReportEntry` records in
                      variable-name order.  The tuple is empty when no
                      report variables are present.
            :raises: UefiCapsuleError
        """
        matching_records: List[Tuple[str, CapsuleReportEntry]] = []

        try:
            enumeration = self._variables.enumerate_variables(aspects=aspects)
            for variable_name, vendor_guid in enumeration:
                if vendor_guid != EFI_CAPSULE_REPORT_GUID:
                    continue
                if _CAPSULE_REPORT_NAME_REGEX.match(variable_name) is None:
                    continue

                record_variable = self._variables.get_variable(
                    name=variable_name,
                    vendor_guid=EFI_CAPSULE_REPORT_GUID,
                    aspects=aspects,
                )
                decoded = self._decode_record(
                    name=variable_name,
                    payload=record_variable.data,
                )
                matching_records.append((variable_name, decoded))
        except UefiCapsuleError:
            raise
        except Exception as rerr:
            # ConfigurationError / SemanticError are BaseException and
            # propagate untranslated.
            err_msg_lines = [
                "CapsuleReport.list_reports: failed to enumerate capsule report variables.",
                "EXCEPTION: {!r}".format(rerr),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from rerr

        matching_records.sort(key=lambda item: item[0])
        rtnval = tuple(record for _, record in matching_records)
        return rtnval

    @staticmethod
    def _decode_record(name: str, payload: bytes) -> CapsuleReportEntry:
        """
            Decode one ``Capsule####`` record per UEFI 2.10 sec. 8.5.6.1.

            EFI_CAPSULE_RESULT_VARIABLE_HEADER:

            ============  ====  =================================
             Offset        Size Field
            ============  ====  =================================
             0x00           4   VariableTotalSize (UINT32)
             0x04           4   Reserved
             0x08          16   CapsuleGuid (EFI_GUID)
             0x18          16   CapsuleProcessed (EFI_TIME)
             0x28           8   CapsuleStatus (EFI_STATUS)
            ============  ====  =================================

            EFI_CAPSULE_RESULT_VARIABLE_FMP (optional, from 0x30):
            Version (UINT16), PayloadIndex (UINT8), UpdateImageIndex
            (UINT8), UpdateImageTypeId (EFI_GUID), then the NUL-terminated
            CHAR16 CapsuleFileName and CapsuleTarget.

            :param name: The variable name (used only in error diagnostics).
            :param payload: The raw variable payload bytes.

            :returns: The decoded record.
            :raises: UefiCapsuleError
        """
        if not isinstance(payload, (bytes, bytearray, memoryview)):
            err_msg_lines = [
                "CapsuleReport: variable payload must be a bytes-like object.",
                "NAME: {}".format(name),
                "GOT: value={!r} type={}".format(payload, type(payload).__name__),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        buffer = bytes(payload)
        observed_length = len(buffer)
        if observed_length < _CAPSULE_RESULT_HEADER_SIZE:
            err_msg_lines = [
                "CapsuleReport: payload is shorter than EFI_CAPSULE_RESULT_VARIABLE_HEADER.",
                "NAME: {}".format(name),
                "EXPECTED: length >= {}".format(_CAPSULE_RESULT_HEADER_SIZE),
                "OBSERVED: length={}".format(observed_length),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        variable_total_size = unpack_u32_le(buf=buffer[0:4])
        if variable_total_size < _CAPSULE_RESULT_HEADER_SIZE or variable_total_size > observed_length:
            err_msg_lines = [
                "CapsuleReport: 'VariableTotalSize' is outside the payload.",
                "NAME: {}".format(name),
                "VARIABLE_TOTAL_SIZE: {}".format(variable_total_size),
                "OBSERVED: length={}".format(observed_length),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        record = buffer[:variable_total_size]
        capsule_guid = guid_from_bytes(b=record[0x08:0x18])
        processed_time = _decode_capsule_processed_time(name=name, raw=record[0x18:0x28])
        capsule_status = unpack_u64_le(buf=record[0x28:0x30])

        fmp: Optional[CapsuleResultFmp] = None
        if len(record) > _CAPSULE_RESULT_HEADER_SIZE:
            fmp = _decode_capsule_result_fmp(name=name, raw=record[_CAPSULE_RESULT_HEADER_SIZE:])

        rtnval = CapsuleReportEntry(
            capsule_guid=capsule_guid,
            capsule_status=capsule_status,
            capsule_processed=processed_time is not None,
            processed_time=processed_time,
            fmp=fmp,
        )
        return rtnval


def _decode_capsule_processed_time(name: str, raw: bytes) -> Optional[datetime.datetime]:
    """
        Decode the CapsuleProcessed EFI_TIME (UEFI 2.10 sec. 8.3.1).  A
        zeroed field is "not processed".  EFI_UNSPECIFIED_TIMEZONE is read
        as UTC; otherwise Localtime = UTC - TimeZone.

        :param name: The variable name (diagnostics).
        :param raw: The 16 EFI_TIME bytes.

        :returns: An aware datetime, or ``None`` for a zeroed field.
        :raises: UefiCapsuleError
    """
    if raw == b"\x00" * len(raw):
        rtnval = None
        return rtnval

    (year, month, day, hour, minute, second, _pad1, nanosecond,
     timezone_minutes, _daylight, _pad2) = struct.unpack("<HBBBBBBIhBB", raw)
    if timezone_minutes == 0x07FF:
        tzinfo: datetime.tzinfo = datetime.timezone.utc
    else:
        tzinfo = datetime.timezone(datetime.timedelta(minutes=-timezone_minutes))

    try:
        rtnval = datetime.datetime(year, month, day, hour, minute, second,
                                   nanosecond // 1000, tzinfo=tzinfo)
    except (ValueError, OverflowError) as terr:
        err_msg_lines = [
            "CapsuleReport: CapsuleProcessed is not a valid EFI_TIME.",
            "NAME: {}".format(name),
            "RAW: {}".format(raw.hex()),
        ]
        err_msg = os.linesep.join(err_msg_lines)
        raise UefiCapsuleError(err_msg) from terr
    return rtnval


def _decode_capsule_result_fmp(name: str, raw: bytes) -> CapsuleResultFmp:
    """
        Decode EFI_CAPSULE_RESULT_VARIABLE_FMP (UEFI 2.10 sec. 8.5.6.1).

        :param name: The variable name (diagnostics).
        :param raw: The bytes after the 0x30-byte result header.

        :returns: The decoded FMP result record.
        :raises: UefiCapsuleError
    """
    if len(raw) < _CAPSULE_RESULT_FMP_FIXED_SIZE:
        err_msg_lines = [
            "CapsuleReport: EFI_CAPSULE_RESULT_VARIABLE_FMP is truncated.",
            "NAME: {}".format(name),
            "EXPECTED: length >= {}".format(_CAPSULE_RESULT_FMP_FIXED_SIZE),
            "OBSERVED: length={}".format(len(raw)),
        ]
        err_msg = os.linesep.join(err_msg_lines)
        raise UefiCapsuleError(err_msg) from None

    strings: List[str] = []
    cursor = _CAPSULE_RESULT_FMP_FIXED_SIZE
    for _ in range(2):
        end = cursor
        while end + 1 < len(raw) and (raw[end] != 0 or raw[end + 1] != 0):
            end = end + 2
        try:
            strings.append(raw[cursor:end].decode("utf-16-le"))
        except UnicodeDecodeError as derr:
            err_msg_lines = [
                "CapsuleReport: FMP result string is not valid UCS-2.",
                "NAME: {}".format(name),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from derr
        cursor = min(end + 2, len(raw))

    rtnval = CapsuleResultFmp(
        version=unpack_u16_le(buf=raw[0:2]),
        payload_index=raw[2],
        update_image_index=raw[3],
        update_image_type_id=guid_from_bytes(b=raw[4:20]),
        capsule_file_name=strings[0],
        capsule_target=strings[1],
    )
    return rtnval


# ---------------------------------------------------------------------------
# CapsuleDelivery
# ---------------------------------------------------------------------------

class CapsuleDelivery:
    """
        Deliver a :class:`Capsule` through the :class:`UefiAgent`'s
        active transport.

        Routing table:

        * ``ssh-host`` — write the capsule bytes to
          ``/dev/efi_capsule_loader`` (the Linux kernel capsule
          character device).  When the device is absent delivery is
          unsupported and raises :class:`UefiCapsuleError`.
        * ``redfish`` — multipart HTTP push (``UpdateFile``) to the
          UpdateService ``MultipartHttpPushUri``.
        * ``serial`` / ``ipmi-sol`` — raise :class:`UefiCapsuleError`.
          Pre-boot capsule delivery through the UEFI Shell is out of
          scope for v1 and callers who need that path should drop the
          file on the ESP and rely on
          ``EFI_OS_INDICATIONS_FILE_CAPSULE_DELIVERY_SUPPORTED``.

        After delivery the caller may invoke :meth:`wait_for_report` to
        poll the post-boot :data:`EFI_CAPSULE_REPORT_GUID` variable for
        the outcome.

        :param agent: The :class:`UefiAgent` whose transport routes the
                      delivery.
        :param variable_store: The :class:`VariableStore` used by
                               :meth:`wait_for_report` to read the
                               post-boot record.
        :param aspects: The default :class:`UefiCmdAspects` used when a
                        public method is called with ``aspects=None``.
    """

    def __init__(self, agent: Any,
                       variable_store: VariableStore,
                       aspects: UefiCmdAspects = DEFAULT_CMD_ASPECTS) -> None:
        """
            Initialize the delivery facade.

            :param agent: The :class:`UefiAgent`.
            :param variable_store: The :class:`VariableStore`.
            :param aspects: The default aspects instance.

            :raises: UefiCapsuleError
        """
        if agent is None:
            err_msg_lines = [
                "CapsuleDelivery: 'agent' must not be None.",
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        if variable_store is None:
            err_msg_lines = [
                "CapsuleDelivery: 'variable_store' must not be None.",
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        self._agent: Any = agent
        self._variables: VariableStore = variable_store
        self._aspects: UefiCmdAspects = aspects
        self._report: CapsuleReport = CapsuleReport(variable_store=variable_store)
        return

    # ------------------------------------------------------------------
    # Public surface
    # ------------------------------------------------------------------

    def deliver(self, capsule: Capsule,
                      aspects: Optional[UefiCmdAspects] = None) -> None:
        """
            Dispatch the capsule through the transport associated with
            :attr:`_agent`.

            :param capsule: The capsule to deliver.
            :param aspects: Optional per-call aspects override.

            :raises: UefiCapsuleError, ConfigurationError
        """
        if not isinstance(capsule, Capsule):
            err_msg_lines = [
                "CapsuleDelivery.deliver: 'capsule' must be a Capsule.",
                "GOT: value={!r} type={}".format(capsule, type(capsule).__name__),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        effective = resolve_aspects(passed=aspects, instance_default=self._aspects)

        transport_kind = getattr(self._agent, "transport_kind", None)

        if transport_kind == "ssh-host":
            self._deliver_ssh_host(capsule=capsule, aspects=effective)
            return

        if transport_kind == "redfish":
            self._deliver_redfish(capsule=capsule, aspects=effective)
            return

        if transport_kind == "serial" or transport_kind == "ipmi-sol":
            err_msg_lines = [
                "CapsuleDelivery.deliver: pre-boot capsule delivery via shell is out of scope for v1.",
                "TRANSPORT_KIND: {!r}".format(transport_kind),
                "HINT: use the mass-storage (ESP) drop with OsIndications, or switch to an OS-runtime transport.",
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        err_msg_lines = [
            "CapsuleDelivery.deliver: unknown or unsupported 'transport_kind'.",
            "OBSERVED: transport_kind={!r}".format(transport_kind),
            "ALLOWED: 'ssh-host', 'redfish'",
        ]
        err_msg = os.linesep.join(err_msg_lines)
        raise UefiCapsuleError(err_msg) from None

    def wait_for_report(self, capsule: Capsule,
                              aspects: Optional[UefiCmdAspects] = None) -> CapsuleReportEntry:
        """
            Poll the :data:`EFI_CAPSULE_REPORT_GUID` variable namespace
            for a record whose :attr:`CapsuleReportEntry.capsule_guid`
            matches ``capsule.header.capsule_guid``.

            :param capsule: The capsule to match.
            :param aspects: Optional per-call aspects override.

            :returns: The most recent matching :class:`CapsuleReportEntry`
                      (numerically largest variable-name suffix wins).
            :raises: UefiCapsuleError
        """
        if not isinstance(capsule, Capsule):
            err_msg_lines = [
                "CapsuleDelivery.wait_for_report: 'capsule' must be a Capsule.",
                "GOT: value={!r} type={}".format(capsule, type(capsule).__name__),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        effective = resolve_aspects(passed=aspects, instance_default=self._aspects)

        # We consume only the action pattern to decide whether to
        # raise immediately on an empty list.  Retry-polling is the
        # responsibility of 6-capsule-update-workflow.
        pattern = effective.action_pattern

        records = self._report.list_reports(aspects=effective)
        target_guid = capsule.header.capsule_guid
        matches = [entry for entry in records if entry.capsule_guid == target_guid]

        if len(matches) == 0:
            err_msg_lines = [
                "CapsuleDelivery.wait_for_report: no capsule report record was found for the target GUID.",
                "CAPSULE_GUID: {}".format(target_guid),
                "OBSERVED_RECORD_COUNT: {}".format(len(records)),
                "ACTION_PATTERN: {!r}".format(pattern),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        rtnval = matches[-1]
        return rtnval

    # ------------------------------------------------------------------
    # Backend dispatchers
    # ------------------------------------------------------------------

    def _deliver_ssh_host(self, capsule: Capsule,
                                aspects: UefiCmdAspects) -> None:
        """
            Write the capsule bytes to ``/dev/efi_capsule_loader`` via
            the agent's SSH-host transport.

            * A target without the capsule loader device raises
              :class:`UefiCapsuleError` (unsupported); nothing is staged.
            * The capsule is staged in a ``mktemp`` file created under
              ``umask 077``, appended in base64 chunks that each fit one
              ``execve`` argument, and verified by SHA-256 before it is
              written to the loader.  The staging file is always removed.

            :param capsule: The capsule to deliver.
            :param aspects: The resolved aspects for this call.

            :raises: UefiCapsuleError
        """
        capsule_bytes = capsule.to_bytes()

        probe_status, _, _ = self._agent.run_cmd(
            command="test -c /dev/efi_capsule_loader",
            aspects=aspects,
        )
        if probe_status != 0:
            err_msg_lines = [
                "CapsuleDelivery: capsule delivery is unsupported on this target.",
                "TRANSPORT: ssh-host",
                "DETAIL: /dev/efi_capsule_loader is not present (CONFIG_EFI_CAPSULE_LOADER).",
                "CAPSULE_GUID: {}".format(capsule.header.capsule_guid),
                "HINT: load the capsule-loader module or stage the capsule on the ESP and set OsIndications.",
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        temp_path = self._make_ssh_host_staging_file(aspects=aspects)
        quoted_path = shlex.quote(temp_path)
        try:
            for offset in range(0, len(capsule_bytes), _SSH_HOST_STAGE_CHUNK_SIZE):
                chunk = capsule_bytes[offset:offset + _SSH_HOST_STAGE_CHUNK_SIZE]
                stage_command = "printf '%s' '{enc}' | base64 -d >> {path}".format(
                    enc=_encode_base64(data=chunk), path=quoted_path,
                )
                self._run_ssh_host_checked(command=stage_command, summary="stage capsule chunk",
                                           capsule=capsule, aspects=aspects,
                                           extra=["OFFSET: {}".format(offset)])

            verify_command = "sha256sum < {path}".format(path=quoted_path)
            verify_stdout = self._run_ssh_host_checked(command=verify_command, summary="verify staged capsule",
                                                       capsule=capsule, aspects=aspects)
            observed_digest = verify_stdout.strip().split(" ")[0].lower() if verify_stdout.strip() != "" else ""
            if observed_digest != capsule.sha256:
                err_msg_lines = [
                    "CapsuleDelivery: the staged capsule does not match the capsule bytes.",
                    "TRANSPORT: ssh-host",
                    "EXPECTED_SHA256: {}".format(capsule.sha256),
                    "OBSERVED_SHA256: {!r}".format(observed_digest),
                ]
                err_msg = os.linesep.join(err_msg_lines)
                raise UefiCapsuleError(err_msg) from None

            apply_command = "dd if={path} of=/dev/efi_capsule_loader bs={size} count=1".format(
                path=quoted_path, size=len(capsule_bytes),
            )
            self._run_ssh_host_checked(command=apply_command, summary="capsule apply command returned a non-zero status",
                                       capsule=capsule, aspects=aspects)
        finally:
            self._agent.run_cmd(command="rm -f -- {path}".format(path=quoted_path), aspects=aspects)

        return

    def _make_ssh_host_staging_file(self, aspects: UefiCmdAspects) -> str:
        """
            Create a private staging file on the target.

            :param aspects: The resolved aspects for this call.

            :returns: The path ``mktemp`` printed.
            :raises: UefiCapsuleError
        """
        command = "umask 077 && mktemp /tmp/codecraftai-capsule.XXXXXXXXXX"
        status, stdout, stderr = self._agent.run_cmd(command=command, aspects=aspects)
        lines = [line.strip() for line in stdout.splitlines() if line.strip() != ""]
        if status != 0 or len(lines) != 1 or not lines[0].startswith("/"):
            err_msg_lines = [
                "CapsuleDelivery: failed to create a staging file on the target.",
                "COMMAND: {}".format(command),
                "STATUS: {}".format(status),
                "STDOUT: {!r}".format(stdout),
                "STDERR: {!r}".format(stderr),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        rtnval = lines[0]
        return rtnval

    def _run_ssh_host_checked(self, command: str, summary: str, capsule: Capsule,
                                    aspects: UefiCmdAspects,
                                    extra: Optional[List[str]] = None) -> str:
        """
            Run one ssh-host command and raise on a non-zero status.

            :param command: The command line.
            :param summary: What the command does, for the error message.
            :param capsule: The capsule being delivered.
            :param aspects: The resolved aspects for this call.
            :param extra: Additional error-message lines.

            :returns: The command's stdout.
            :raises: UefiCapsuleError
        """
        status, stdout, stderr = self._agent.run_cmd(command=command, aspects=aspects)
        if status != 0:
            err_msg_lines = [
                "CapsuleDelivery: {}.".format(summary),
                "TRANSPORT: ssh-host",
                "COMMAND: {}".format(command if len(command) <= 200 else command[:200] + "..."),
                "STATUS: {}".format(status),
                "STDERR: {!r}".format(stderr),
                "CAPSULE_GUID: {}".format(capsule.header.capsule_guid),
            ]
            if extra is not None:
                err_msg_lines.extend(extra)
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        rtnval = stdout
        return rtnval

    def _deliver_redfish(self, capsule: Capsule,
                               aspects: UefiCmdAspects) -> None:
        """
            Push the capsule with the Redfish multipart HTTP push update
            (DMTF DSP0266, UpdateService ``MultipartHttpPushUri``): the
            URI is read from ``/redfish/v1/UpdateService`` and the capsule
            is sent as the ``UpdateFile`` part through
            :meth:`UefiAgent.redfish_upload` (``UefiRedfishTransport.upload``).

            :param capsule: The capsule to deliver.
            :param aspects: The resolved aspects for this call.

            :raises: UefiCapsuleError
        """
        redfish_upload = getattr(self._agent, "redfish_upload", None)
        if not callable(redfish_upload):
            err_msg_lines = [
                "CapsuleDelivery: the agent cannot perform a Redfish multipart upload.",
                "TRANSPORT: redfish",
                "HINT: use a UefiAgent with transport_kind='redfish' (UefiAgent.redfish_upload).",
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        status, stdout, _ = self._agent.run_cmd(command="GET {}".format(_REDFISH_UPDATE_SERVICE_PATH),
                                                aspects=aspects)
        push_uri: Any = None
        if 200 <= status < 300:
            try:
                service = json.loads(stdout) if stdout else {}
            except ValueError:
                service = {}
            if isinstance(service, dict):
                push_uri = service.get("MultipartHttpPushUri")

        if not isinstance(push_uri, str) or push_uri == "":
            err_msg_lines = [
                "CapsuleDelivery: Redfish multipart capsule delivery is not supported by this service.",
                "TRANSPORT: redfish",
                "PATH: {}".format(_REDFISH_UPDATE_SERVICE_PATH),
                "STATUS: {}".format(status),
                "DETAIL: the UpdateService does not advertise MultipartHttpPushUri.",
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise UefiCapsuleError(err_msg) from None

        capsule_bytes = capsule.to_bytes()
        redfish_upload(path=push_uri, file_obj=io.BytesIO(capsule_bytes),
                       update_parameters={}, aspects=aspects)
        return


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _encode_base64(data: bytes) -> str:
    """
        Render ``data`` as a single-line base64 ASCII string suitable
        for embedding in a shell command line.  The routine is local to
        this module to avoid dragging ``base64`` into the public
        surface.

        :param data: The buffer to encode.

        :returns: The base64 string.
    """
    import base64
    encoded_bytes = base64.b64encode(data)
    rtnval = encoded_bytes.decode("ascii")
    return rtnval
