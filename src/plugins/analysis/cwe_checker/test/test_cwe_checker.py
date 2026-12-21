from pathlib import Path

import pytest

from helperFunctions.fileSystem import get_src_dir
from plugins.analysis.cwe_checker.code.cwe_checker import AnalysisPlugin, _get_addresses, _get_ghidra_address_offset
from plugins.analysis.file_type.code.file_type import AnalysisPlugin as FileTypePlugin

TEST_FILE = Path(__file__).parent / 'data' / 'cwe_367'
PLUGINS_DIR = Path(get_src_dir()) / 'plugins' / 'analysis'
FILE_TYPE_ANALYSIS = FileTypePlugin.Schema(
    full=(
        'ELF 64-bit LSB shared object, x86-64, version 1 (SYSV), dynamically linked, '
        'interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 2.6.32, '
        'BuildID[sha1]=8e756708f62592be105b5e8b423080d38ddc8391, stripped'
    ),
    mime='application/x-sharedlib',
)


@pytest.mark.AnalysisPluginTestConfig(plugin_class=AnalysisPlugin)
class TestCweCheckerFunctions:
    def test_parse_cwe_checker_output(self, analysis_plugin):
        test_data = """[
            {
                "name": "CWE676",
                "version": "0.1",
                "addresses": [
                    "00103042"
                ],
                "tids": [
                    "instr_00103042_2"
                ],
                "symbols": [
                    "FUN_00102ef0"
                ],
                "other": [
                    [
                        "dangerous_function",
                        "strlen"
                    ]
                ],
                "description": "(Use of Potentially Dangerous Function) FUN_00102ef0 (00103042) -> strlen"
            }
        ]"""
        result = analysis_plugin._parse_cwe_checker_output(test_data, address_offset=0x100000)
        assert isinstance(result, dict)
        assert len(result.keys()) == 1
        assert isinstance(result['CWE676'], dict)
        details = result['CWE676']['warning_details']
        assert [(warning.description, warning.addresses) for warning in details] == [
            ('(Use of Potentially Dangerous Function) FUN_00102ef0 (00103042) -> strlen', ['0x3042'])
        ]

    @pytest.mark.parametrize(
        ('tids', 'offset', 'expected'),
        [
            (['instr_00103042_2'], 0x100000, ['0x3042']),  # older cwe_checker versions
            (['instr_0x001012b9_2', 'blk_0x00101249', 'instr_0x001012b9_3'], 0x100000, ['0x12b9', '0x1249']),
            (['instr_0x0002657c_1'], 0, ['0x2657c']),
            (['fun_0x00001000', 'instr_0x00101000_1'], 0x100000, ['0x1000']),  # not in the file: skipped
            (['something_else'], 0, []),
        ],
    )
    def test_get_addresses(self, tids, offset, expected):
        assert _get_addresses({'tids': tids}, offset) == expected

    @pytest.mark.parametrize(
        ('file', 'expected'),
        [
            (TEST_FILE, 0x100000),  # 64 bit, linked at 0
            (PLUGINS_DIR / 'qemu_exec/test/data/test_tmp_dir/lib/ld.so.1', 0x10000),  # 32 bit, linked at 0
            (PLUGINS_DIR / 'cpu_architecture/test/data/hello_world_arm32', 0),  # linked at 0x10000
            (Path(__file__), 0),  # no ELF file
        ],
    )
    def test_get_ghidra_address_offset(self, file, expected):
        assert _get_ghidra_address_offset(str(file)) == expected

    @pytest.mark.parametrize(
        ('full_type', 'expected'),
        [
            (FILE_TYPE_ANALYSIS.full, True),
            ('ELF 64-bit LSB executable, UCB RISC-V, RVC, double-float ABI, version 1 (SYSV)', True),
            ('ELF 32-bit LSB executable, UCB RISC-V, RVC, double-float ABI, version 1 (SYSV)', True),
            ('ELF 64-bit LSB executable, LoongArch, version 1 (SYSV), dynamically linked', True),
            ('ELF 64-bit MSB executable, SPARC V9, relaxed memory ordering, version 1 (SYSV)', True),
            ('ELF 32-bit MSB executable, SPARC32PLUS, V8+ Required, total store ordering, version 1 (SYSV)', False),
            ('ELF 32-bit MSB executable, SPARC, version 1 (SYSV), dynamically linked', False),
        ],
    )
    def test_is_supported_arch(self, analysis_plugin, full_type, expected):
        file_type = FileTypePlugin.Schema(full=full_type, mime='application/x-executable')
        assert analysis_plugin._is_supported_arch(file_type) == expected

    def test_analyze_and_summarize(self, analysis_plugin: AnalysisPlugin):
        with TEST_FILE.open('rb') as fp:
            dependencies = {
                'file_type': FILE_TYPE_ANALYSIS,
            }
            results = analysis_plugin.analyze(fp, {}, dependencies)
        summary = analysis_plugin.summarize(results)

        assert sorted(summary) == ['CWE119', 'CWE252', 'CWE367', 'CWE676']
        cwe_676 = next(cwe for cwe in results.cwe_results if cwe.cwe_id == 'CWE676')
        assert cwe_676.warning_details[0].addresses == ['0x1287']  # call memset in main (as in r2 and objdump)
