"""
Defaults for mapping raw blobs in the disassembly viewer (templates/disassembly.html), derived from the results of the
cpu_architecture plugin.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterable

# The architectures of the cpu_architecture plugin (metadata detection) supported by the radare2 WebAssembly build.
# The build lacks many others (e.g. SPARC, SuperH, Xtensa, AVR, m68k): see `Laj` in r2.
R2_ARCHITECTURES = {'ARM': 'arm', 'MIPS': 'mips', 'PPC': 'ppc', 'x86': 'x86'}
# Values of the metadata detection, e.g. "MIPS, 32-bit, big endian (M)". The other detection methods (device tree,
# kernel config) don't name bits and endianness.
METADATA_REGEX = re.compile(r'^(?P<family>[^,]+)(?:, (?P<bits>\d+)-bit)?(?:, (?P<endian>little|big) endian)? \(M\)$')


def get_raw_defaults(architectures: Iterable[str]) -> dict | None:
    """
    The raw blob options (arch, bits and endian, see R2Core.create in r2_core.js) for the first value of the
    cpu_architecture plugin that r2 supports, or None.
    """
    for value in architectures:
        match = METADATA_REGEX.match(value)
        if match is None or match.group('family') not in R2_ARCHITECTURES:
            continue
        return {
            'arch': R2_ARCHITECTURES[match.group('family')],
            'bits': int(match.group('bits') or 32),
            'endian': match.group('endian') or 'little',
            'source': value,
        }
    return None


def sort_by_file_count(summary: dict[str, list[str]]) -> list[str]:
    """The values of a firmware's summary, the most common first (the values in the most files)."""
    return sorted(summary, key=lambda value: (-len(summary[value]), value))
