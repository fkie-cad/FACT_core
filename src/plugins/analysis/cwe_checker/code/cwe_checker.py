"""
This plugin implements a wrapper around the cwe_checker, which checks ELF executables for
several CWEs (Common Weakness Enumeration). Please refer to cwe_checkers implementation for further information.
Please note that these checks are heuristics and the checks are static.
This means that there are definitely false positives and false negatives. The objective of this
plugin is to find potentially interesting binaries that deserve a deep manual analysis or intensive fuzzing.

Currently, the plugin runs the cwe_checker on the following architectures:
- Intel x86 (32 and 64 bits)
- ARM
- PowerPC
- Mips
- RISC-V
- LoongArch
- SPARC V9 (64 bit)
32-bit SPARC (V7/V8) is excluded because the cwe_checker crashes on it.
"""

from __future__ import annotations

import json
import logging
import re
from collections import defaultdict
from typing import TYPE_CHECKING

import lief
from docker.types import Mount
from pydantic import BaseModel
from requests import RequestException
from semver import Version

import config
from analysis.plugin import AnalysisFailedError, AnalysisPluginV0
from helperFunctions.docker import run_docker_container
from plugins.analysis.cwe_checker.internal.docker import DOCKER_IMAGE

if TYPE_CHECKING:
    from io import FileIO

# Matched against the lowercase file type. 'sparc v9' deliberately excludes 32-bit SPARC
# ("SPARC" / "SPARC32PLUS"), where the cwe_checker aborts with a panic.
SUPPORTED_ARCHS = ('arm', 'x86', 'x64', 'mips', 'ppc', 'risc-v', 'loongarch', 'sparc v9')


class CweWarning(BaseModel):
    description: str
    # the addresses (hex strings) in the file as it is linked (as shown by r2, objdump, etc.), not in Ghidra
    addresses: list[str]


class CweResult(BaseModel):
    cwe_id: str
    warnings: list[str]
    plugin_version: str
    # the warnings with their addresses (missing in results of plugin versions before 1.2.0)
    warning_details: list[CweWarning] = []


class AnalysisPlugin(AnalysisPluginV0):
    class Schema(BaseModel):
        cwe_results: list

    def __init__(self):
        super().__init__(
            metadata=(
                self.MetaData(
                    name='cwe_checker',
                    description=(
                        'This plugin checks ELF binaries for several CWEs (Common Weakness Enumeration) like'
                        'CWE-243 (Creation of chroot Jail Without Changing Working Directory) and'
                        'CWE-676 (Use of Potentially Dangerous Function).'
                        'Due to the nature of static analysis, this plugin may run for a long time.'
                    ),
                    dependencies=['cpu_architecture', 'file_type'],
                    mime_whitelist=[
                        'application/x-executable',
                        'application/x-pie-executable',
                        'application/x-sharedlib',
                    ],
                    version=Version(1, 2, 0),
                    Schema=self.Schema,
                )
            )
        )
        self._log_version_string()
        self.memory_limit = getattr(config.backend.plugin.get(self.metadata.name, None), 'memory_limit', '4G')
        self.swap_limit = getattr(config.backend.plugin.get(self.metadata.name, None), 'memswap_limit', '4G')

    def _log_version_string(self) -> str:
        output = self._run_cwe_checker_to_get_version_string()
        if not output:
            logging.error('Could not get version string from cwe_checker.')
        else:
            logging.debug(f'Version is {output}')
        return output

    @staticmethod
    def _run_cwe_checker_to_get_version_string() -> str:
        result = run_docker_container(
            DOCKER_IMAGE,
            combine_stderr_stdout=True,
            timeout=60,
            command='--version',
        )
        return result.stdout

    def _run_cwe_checker_in_docker(self, file_path: str) -> bytes:
        result = run_docker_container(
            DOCKER_IMAGE,
            combine_stderr_stdout=True,
            timeout=self.metadata.timeout - 30,
            command='/input --json --quiet',
            mounts=[
                Mount('/input', file_path, type='bind'),
            ],
            mem_limit=self.memory_limit,
            memswap_limit=self.swap_limit,
        )
        return result.stdout

    @staticmethod
    def _parse_cwe_checker_output(output: str, address_offset: int = 0) -> dict[str, dict]:
        tmp = defaultdict(list)
        j_doc = json.loads(output)
        for warning in j_doc:
            tmp[warning['name']] = tmp[warning['name']] + [
                warning,
            ]

        res = {}
        for key, values in tmp.items():
            tmp_list = []
            details = []
            plugin_version = None
            for hit in values:
                tmp_list.append(hit['description'])
                details.append(
                    CweWarning(description=hit['description'], addresses=_get_addresses(hit, address_offset))
                )
                if not plugin_version:
                    plugin_version = hit['version']
            res[key] = {'plugin_version': plugin_version, 'warnings': tmp_list, 'warning_details': details}

        return res

    @staticmethod
    def _is_supported_arch(file_type_analysis: BaseModel) -> bool:
        arch_type = file_type_analysis.full.lower()
        return any(supported_arch in arch_type for supported_arch in SUPPORTED_ARCHS)

    def _do_full_analysis(self, file_path: str) -> dict:
        try:
            output = self._run_cwe_checker_in_docker(file_path)
        except RequestException as e:
            raise AnalysisFailedError('No response from cwe_checker Docker container (possible timeout)') from e
        if output is None:
            raise AnalysisFailedError('cwe_checker output is missing (timeout or error during execution)')
        try:
            return self._parse_cwe_checker_output(output, _get_ghidra_address_offset(file_path))
        except json.JSONDecodeError as error:
            raise AnalysisFailedError('cwe_checker execution failed: Could not parse output') from error

    def analyze(self, file_handle: FileIO, virtual_file_path: dict, analyses: dict[str, BaseModel]) -> Schema:
        """
        This function handles only ELF executables. Otherwise, it returns an empty dictionary.
        It calls the cwe_checker docker container.
        """
        del virtual_file_path
        if not self._is_supported_arch(analyses['file_type']):
            full_type = analyses['file_type'].full
            arch = full_type.split(',')[1].strip() if full_type.startswith('ELF') else 'Unknown'
            raise AnalysisFailedError(f'Unsupported architecture: {arch}')
        result = self._do_full_analysis(file_handle.name)

        return self.Schema(
            cwe_results=[
                CweResult(
                    cwe_id=cwe_id,
                    warnings=data['warnings'],
                    plugin_version=data['plugin_version'],
                    warning_details=data['warning_details'],
                )
                for cwe_id, data in result.items()
            ]
        )

    def summarize(self, result: Schema) -> list[str]:
        return [cwe.cwe_id for cwe in result.cwe_results] if result else []


def _get_ghidra_address_offset(file_path: str) -> int:
    """
    The difference between the addresses in Ghidra (used by the cwe_checker) and in the file as it is linked (as
    shown by r2, objdump, etc.): Ghidra loads ELF files linked at address 0 at its default image base, which depends
    on the ELF class. Files linked at other addresses (and non-ELF files) are loaded as they are.
    """
    ghidra_default_image_base = {lief.ELF.Header.CLASS.ELF32: 0x10000, lief.ELF.Header.CLASS.ELF64: 0x100000}
    elf = lief.ELF.parse(file_path)
    if elf is None or elf.imagebase != 0:
        return 0
    return ghidra_default_image_base.get(elf.header.identity_class, 0)


def _get_addresses(warning: dict, address_offset: int) -> list[str]:
    """
    The addresses of a cwe_checker warning as hex strings, in the file as it is linked (see
    `_get_ghidra_address_offset`), without duplicates.

    They are taken from the term IDs ("tids") of the warning, which contain the addresses in Ghidra as hex numbers:
    "instr_0x001012b9_2" (instruction), "blk_0x00101249" (basic block) or "fun_0x00101229" (function); older
    cwe_checker versions omit the "0x". The "addresses" field of the warning is no alternative: newer versions output
    them as decimal numbers without a prefix, so they can't be told apart from hex numbers.
    Addresses that are not in the file (below the offset, e.g. of external symbols) are skipped.
    """
    tid_address_regex = re.compile(r'^(?:instr|blk|fun)_(?:0x)?([0-9a-fA-F]+)')
    addresses = []
    for tid in warning.get('tids', []):
        if (match := tid_address_regex.match(tid)) is None:
            continue
        value = int(match.group(1), 16) - address_offset
        address = f'{value:#x}'
        if value >= 0 and address not in addresses:
            addresses.append(address)
    return addresses
