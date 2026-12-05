"""
    .. module:: uefidmpstore
    :platform: Darwin, Linux, Unix, Windows
    :synopsis: Shared parser for the UEFI Shell ``dmpstore`` listing, used by
               :mod:`ccai.protocols.uefi.uefivariables` and
               :func:`ccai.protocols.uefi.uefishell.shell_dmpstore`.

               The format follows EDK2 ShellPkg (``DmpStore.c``,
               ``UefiShellDebug1CommandsLib.uni`` and ``DumpHex`` in
               ``UefiShellCommandLib.c``)::

                   Variable NV+RT+BS '8BE4DF61-93CA-11D2-AA0D-00E098032B8C:BootOrder' DataSize = 0x0C
                     00000000: 03 00 00 00 01 00 02 00-04 00 05 00              *............*

               * the header is one line; the vendor GUID is printed either
                 as a GUID or, for GUIDs the shell can name
                 (``STR_DMPSTORE_HEADER_LINE2``), as the GUID's name;
               * hex rows carry a ``-`` after the eighth byte;
               * ``%H`` / ``%N`` highlight codes reach a serial console as
                 VT100 escape sequences, which are stripped before matching.

    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>

"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


import re
import uuid

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from ccai.protocols.uefi.uefiguids import (
    EFI_GLOBAL_VARIABLE_GUID,
    EFI_IMAGE_SECURITY_DATABASE_GUID,
)


# VT100 / ANSI CSI sequences (``ESC [ ... final``) and the two-byte
# ``ESC <char>`` forms.
ANSI_ESCAPE_REGEX = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-Z\\-_]")

# ``Variable <attrs> '<guid-or-guid-name>:<name>' DataSize = 0x<size>``
DMPSTORE_HEADER_REGEX = re.compile(
    r"^\s*Variable\s+(?P<attr_tokens>[A-Za-z+]+)\s+"
    r"'(?P<guid_text>[^':]+):(?P<name>[^']*)'\s+"
    r"DataSize\s*=\s*0x(?P<size>[0-9A-Fa-f]+)\s*$"
)

# ``  00000000: 03 00 00 00 01 00 02 00-04 00 05 00   *............*``
# The ASCII column is optional so that hand-built listings without it
# still parse.
DMPSTORE_ROW_REGEX = re.compile(
    r"^\s*(?P<offset>[0-9A-Fa-f]{8}):\s+"
    r"(?P<hex>[0-9A-Fa-f]{2}(?:[ -][0-9A-Fa-f]{2})*)-?"
    r"\s*(?:\*.*\*)?\s*$"
)

# GUID names the EDK2 shell prints in place of a GUID, normalised with
# :func:`_normalise_guid_name`.
_KNOWN_GUID_NAMES: Dict[str, uuid.UUID] = {
    "efiglobalvariable": EFI_GLOBAL_VARIABLE_GUID,
    "globalvariable": EFI_GLOBAL_VARIABLE_GUID,
    "efiimagesecuritydatabase": EFI_IMAGE_SECURITY_DATABASE_GUID,
    "imagesecuritydatabase": EFI_IMAGE_SECURITY_DATABASE_GUID,
}


@dataclass(frozen=True)
class DmpstoreRecord:
    """
        One variable block of a ``dmpstore`` listing.

        :param name: Variable name.
        :param guid_text: The vendor GUID exactly as printed (a GUID or a
                          GUID name).
        :param vendor_guid: The resolved vendor GUID, or ``None`` when
                            ``guid_text`` is a GUID name this module does
                            not know.
        :param attr_tokens: The ``+``-joined attribute tokens.
        :param declared_size: ``DataSize`` from the header.
        :param data: The bytes collected from the hex rows.
    """
    name: str
    guid_text: str
    vendor_guid: Optional[uuid.UUID]
    attr_tokens: str
    declared_size: int
    data: bytes


def strip_ansi_escapes(text: str) -> str:
    """
        Remove VT100 / ANSI escape sequences from ``text``.

        :param text: Console text.

        :returns: ``text`` without escape sequences.
    """
    rtnval = ANSI_ESCAPE_REGEX.sub("", text)
    return rtnval


def _normalise_guid_name(text: str) -> str:
    """
        Normalise a GUID name for lookup: lower case, alphanumerics only,
        without a leading ``g`` / trailing ``guid`` (``gEfiGlobalVariableGuid``
        and ``EFI Global Variable`` normalise alike).

        :param text: The printed GUID name.

        :returns: The lookup key.
    """
    key = "".join(ch for ch in text.lower() if ch.isalnum())
    if key.startswith("gefi"):
        key = key[1:]
    if key.endswith("guid"):
        key = key[:-4]
    rtnval = key
    return rtnval


def resolve_dmpstore_guid(guid_text: str,
                          default_guid: Optional[uuid.UUID] = None) -> Optional[uuid.UUID]:
    """
        Resolve the vendor GUID field of a ``dmpstore`` header.

        :param guid_text: The printed GUID or GUID name.
        :param default_guid: The GUID the caller filtered on with
                             ``-guid``; used for a GUID name this module
                             does not know.

        :returns: The resolved GUID, or ``None`` when it cannot be
                  resolved.
    """
    candidate = guid_text.strip().strip("{}")
    try:
        rtnval: Optional[uuid.UUID] = uuid.UUID(candidate)
        return rtnval
    except ValueError:
        pass

    known = _KNOWN_GUID_NAMES.get(_normalise_guid_name(candidate))
    if known is not None:
        rtnval = known
        return rtnval

    rtnval = default_guid
    return rtnval


def parse_dmpstore_records(output: str,
                           default_guid: Optional[uuid.UUID] = None) -> Tuple[List[DmpstoreRecord], List[str]]:
    """
        Parse a ``dmpstore`` listing into :class:`DmpstoreRecord` blocks.

        The caller decides how to treat a record whose collected data is
        shorter than ``declared_size`` (a dropped row) or whose GUID did
        not resolve.

        :param output: Raw ``dmpstore`` stdout.
        :param default_guid: The GUID passed to ``dmpstore -guid``, if any.

        :returns: ``(records, unmatched_lines)``; ``unmatched_lines`` holds
                  the non-blank lines that are neither headers nor hex rows
                  of a block.
    """
    records: List[DmpstoreRecord] = []
    unmatched: List[str] = []

    current: Optional[Dict[str, object]] = None
    current_data = bytearray()

    def _flush() -> None:
        if current is not None:
            records.append(DmpstoreRecord(
                name=str(current["name"]),
                guid_text=str(current["guid_text"]),
                vendor_guid=current["vendor_guid"],  # type: ignore[arg-type]
                attr_tokens=str(current["attr_tokens"]),
                declared_size=int(current["declared_size"]),  # type: ignore[call-overload]
                data=bytes(current_data),
            ))
        return

    for raw_line in output.splitlines():
        line = strip_ansi_escapes(raw_line)

        header_match = DMPSTORE_HEADER_REGEX.match(line)
        if header_match is not None:
            _flush()
            guid_text = header_match.group("guid_text")
            current = {
                "name": header_match.group("name"),
                "guid_text": guid_text,
                "vendor_guid": resolve_dmpstore_guid(guid_text=guid_text, default_guid=default_guid),
                "attr_tokens": header_match.group("attr_tokens"),
                "declared_size": int(header_match.group("size"), 16),
            }
            current_data = bytearray()
            continue

        row_match = DMPSTORE_ROW_REGEX.match(line)
        if row_match is not None and current is not None:
            for token in re.split(r"[ -]", row_match.group("hex")):
                current_data.append(int(token, 16))
            continue

        if line.strip() != "":
            unmatched.append(raw_line)

    _flush()

    rtnval = (records, unmatched)
    return rtnval


__all__ = [
    "ANSI_ESCAPE_REGEX",
    "DMPSTORE_HEADER_REGEX",
    "DMPSTORE_ROW_REGEX",
    "DmpstoreRecord",
    "parse_dmpstore_records",
    "resolve_dmpstore_guid",
    "strip_ansi_escapes",
]
