"""
Contract test for the radare2 WebAssembly build used by the disassembly viewer.

The viewer runs radare2 in the browser and parses the JSON output of r2 commands. The format of this output changes
between r2 versions, so this test runs the pinned build (see `R2_WASM_VERSION` in `install/frontend.py`) with
wasmtime the same way the browser does and checks all commands and fields the viewer uses.
"""

from __future__ import annotations

import ctypes
import json
import shutil
from pathlib import Path

import lief
import pytest

from helperFunctions.fileSystem import get_src_dir
from install.frontend import R2_WASM_PATH
from test.common_helper import get_test_data_dir

wasmtime = pytest.importorskip('wasmtime', reason='wasmtime not installed (frontend requirements)')

pytestmark = pytest.mark.skipif(not R2_WASM_PATH.is_file(), reason='radare2 wasm not installed (frontend install)')

# x86-64: fcn_a at 0x1000 calls fcn_b at 0x100f
#   0x1000 push rbp; mov rbp, rsp; call 0x100f; nop; pop rbp; ret; nop; nop; nop
#   0x100f push rbp; mov rbp, rsp; pop rbp; ret
RAW_BLOB = bytes.fromhex('554889e5e806000000905dc3909090554889e55dc3')
RAW_BASE = 0x1000
RAW_CALL_ADDR = 0x1004
RAW_CALL_TARGET = 0x100F
HIGH_BASE = 0xFFFFFFFF81000000  # not representable as JS number


def num(value: str) -> int:
    """With `cfg.json.num=hex` (set by r2_core.js), addresses are hex strings: JS numbers can't hold 64 bit values."""
    assert isinstance(value, str), f'{value!r} is not a hex string'
    assert value.startswith('0x'), f'{value!r} is not a hex string'
    return int(value, 16)


class R2Wasm:
    """Minimal Python equivalent of the JS client: one r2 core on files in the preopened directory `/work`."""

    def __init__(self, engine: wasmtime.Engine, module: wasmtime.Module, work_dir: str):
        self.store = wasmtime.Store(engine)
        wasi = wasmtime.WasiConfig()
        wasi.preopen_dir(work_dir, '/work')
        self.store.set_wasi(wasi)
        linker = wasmtime.Linker(engine)
        linker.define_wasi()
        self.exports = linker.instantiate(self.store, module).exports(self.store)
        self.exports['_initialize'](self.store)
        self.core = self.exports['r_core_new'](self.store)
        self.cmd('e scr.color=0')
        self.cmd('e cfg.json.num=hex')

    def cmd(self, command: str) -> str:
        memory = self.exports['memory']
        data = command.encode() + b'\0'
        command_ptr = self.exports['malloc'](self.store, len(data))
        memory.write(self.store, data, command_ptr)
        result_ptr = self.exports['r_core_cmd_str'](self.store, self.core, command_ptr)
        self.exports['free'](self.store, command_ptr)
        base = ctypes.addressof(memory.data_ptr(self.store).contents)
        result = ctypes.string_at(base + result_ptr).decode()
        self.exports['free'](self.store, result_ptr)
        return result

    def cmdj(self, command: str):
        return json.loads(self.cmd(command))


@pytest.fixture(scope='module')
def r2_module() -> tuple[wasmtime.Engine, wasmtime.Module]:
    config = wasmtime.Config()
    config.cache = True  # compiling the module takes a while: reuse it across test runs
    engine = wasmtime.Engine(config)
    return engine, wasmtime.Module.from_file(engine, str(R2_WASM_PATH))


@pytest.fixture
def r2(r2_module, tmp_path) -> R2Wasm:
    shutil.copy(get_test_data_dir() / 'test_executable', tmp_path / 'test_executable')
    (tmp_path / 'blob.bin').write_bytes(RAW_BLOB)
    return R2Wasm(*r2_module, str(tmp_path))


def test_file_info(r2):
    r2.cmd('o /work/test_executable')
    info = r2.cmdj('ij')
    assert info['bin']['arch'] == 'x86'
    assert info['bin']['bits'] == 64  # some small numbers stay numbers
    assert num(info['bin']['baddr']) == 0
    assert info['core']['format'] == 'elf64'

    entries = r2.cmdj('iej')
    assert any(entry['type'] == 'program' and num(entry['vaddr']) == 0x540 for entry in entries)


def test_functions_disassembly_and_xrefs(r2):
    r2.cmd('o /work/test_executable')
    r2.cmd('aa; aac; aar')

    functions = {function['name']: function for function in r2.cmdj('aflj')}
    main = functions['main']
    printf = functions['sym.imp.printf']
    assert {'addr', 'name', 'size', 'nbbs', 'signature'} <= main.keys()
    assert num(main['addr']) == 0x64A

    disassembly = r2.cmdj(f'pdfj @ {main["addr"]}')
    assert {'name', 'addr', 'size', 'ops'} <= disassembly.keys()
    assert disassembly['name'] == 'main'
    ops = disassembly['ops']
    assert all({'addr', 'size', 'bytes', 'disasm', 'type'} <= op.keys() for op in ops)
    assert 'main' in ops[0]['flags']

    call = next(op for op in ops if op['type'] == 'call')
    assert call['jump'] == printf['addr']
    assert call['disasm'] == 'call sym.imp.printf'
    assert {'addr': printf['addr'], 'type': 'CALL'}.items() <= call['refs'][0].items()
    # the function containing an address
    assert {'name': 'main', 'addr': main['addr']}.items() <= r2.cmdj(f'afij @ {call["addr"]}')[0].items()

    string_ref = next(op for op in ops if op['type'] == 'lea')
    assert string_ref['refs'][0]['type'] == 'DATA'

    xrefs = r2.cmdj(f'axtj @ {printf["addr"]}')
    assert len(xrefs) == 1
    expected = {
        'from': call['addr'],
        'type': 'CALL',
        'fcn_addr': main['addr'],
        'fcn_name': 'main',
        'opcode': call['disasm'],  # with names after the analysis
    }
    assert expected.items() <= xrefs[0].items()


def test_strings(r2):
    r2.cmd('o /work/test_executable')
    strings = r2.cmdj('izj')
    assert {'string': 'test', 'section': '.rodata', 'type': 'ascii'}.items() <= strings[0].items()
    assert num(strings[0]['vaddr']) == 0x6F4
    assert num(strings[0]['length']) == 4


def test_raw_blob(r2):
    r2.cmd(f'o /work/blob.bin {RAW_BASE:#x}')
    r2.cmd('e asm.arch=x86')
    r2.cmd('e asm.bits=64')

    maps = r2.cmdj('omj')
    assert len(maps) == 1
    assert maps[0]['perm'] == 'rw-'
    assert (num(maps[0]['from']), num(maps[0]['to'])) == (RAW_BASE, RAW_BASE + len(RAW_BLOB) - 1)

    r2.cmd(f'af @ {RAW_BASE:#x}')
    assert r2.cmdj('aflj') == [], 'without an executable map, af should find nothing'

    r2.cmd(f'omp {maps[0]["map"]} r-x')
    r2.cmd(f'af @ {RAW_BASE:#x}; aac; aar')
    assert sorted(num(function['addr']) for function in r2.cmdj('aflj')) == [RAW_BASE, RAW_CALL_TARGET]

    xrefs = r2.cmdj(f'axtj @ {RAW_CALL_TARGET:#x}')
    assert xrefs[0]['type'] == 'CALL'
    assert (num(xrefs[0]['from']), num(xrefs[0]['fcn_addr'])) == (RAW_CALL_ADDR, RAW_BASE)


def test_raw_blob_big_endian(r2, tmp_path):
    """
    The code of a big endian MIPS ELF file, as raw blob at the address of its .text section (like firmware without
    loader information): with the options of the viewer, it is disassembled like the ELF file.
    """
    elf_path = Path(get_src_dir()) / 'plugins/analysis/cpu_architecture/test/data/hello_world_mips3'
    text = lief.ELF.parse(str(elf_path)).get_section('.text')
    (tmp_path / 'mips.bin').write_bytes(bytes(text.content))
    shutil.copy(elf_path, tmp_path / 'mips.elf')

    r2.cmd('o /work/mips.elf')
    expected = [op['disasm'] for op in r2.cmdj(f'pdj 16 @ {text.virtual_address:#x}')]
    r2.cmd('o-*')

    r2.cmd(f'o /work/mips.bin {text.virtual_address:#x}')
    r2.cmd('e asm.arch=mips')
    r2.cmd('e asm.bits=32')
    r2.cmd('e cfg.bigendian=true')
    assert [op['disasm'] for op in r2.cmdj(f'pdj 16 @ {text.virtual_address:#x}')] == expected
    r2.cmd(f'omp {r2.cmdj("omj")[0]["map"]} r-x')
    r2.cmd(f'af @ {text.virtual_address:#x}')
    assert num(r2.cmdj('aflj')[0]['addr']) == text.virtual_address


def test_architectures(r2):
    """The viewer lists the architectures of this build with `Laj` and checks `e asm.arch` after setting it."""
    plugins = r2.cmdj('Laj')
    assert {'arm', 'mips', 'ppc', 'x86'} <= {plugin['arch'] for plugin in plugins}
    mips = next(plugin for plugin in plugins if plugin['arch'] == 'mips')
    assert sorted(num(bits) for bits in mips['bits']) == [16, 32, 64]

    r2.cmd('e asm.arch=mips')
    r2.cmd('e asm.arch=unknown')
    assert r2.cmd('e asm.arch').strip() == 'mips', 'r2 ignores unknown architectures'


def test_64_bit_addresses(r2):
    """
    Addresses above 2**53 are not exact as JS numbers. With `cfg.json.num=hex`, r2 outputs them as hex strings
    (which the viewer reads with BigInt): check that they are exact.

    The raw blob (see RAW_BLOB) is mapped at HIGH_BASE instead of RAW_BASE:
        HIGH_BASE + 0x0  fcn_a: push rbp; mov rbp, rsp; call fcn_b; nop; pop rbp; ret
        HIGH_BASE + 0xc  padding: nop; nop; nop (in no function: the viewer shows linear disassembly there)
        HIGH_BASE + 0xf  fcn_b: push rbp; mov rbp, rsp; pop rbp; ret
    """
    fcn_a = HIGH_BASE
    padding = HIGH_BASE + 0xC
    fcn_b = HIGH_BASE + RAW_CALL_TARGET - RAW_BASE
    r2.cmd(f'o /work/blob.bin {HIGH_BASE:#x}')
    r2.cmd('e asm.arch=x86')
    r2.cmd('e asm.bits=64')
    r2.cmd(f'omp {r2.cmdj("omj")[0]["map"]} r-x')
    r2.cmd(f'af @ {fcn_a:#x}')

    # listing of fcn_a: the function address and the call target are exact
    disassembly = r2.cmdj(f'pdfj @ {fcn_a:#x}')
    assert num(disassembly['addr']) == fcn_a
    call = next(op for op in disassembly['ops'] if op['type'] == 'call')
    assert num(call['jump']) == fcn_b

    # padding: in no function (afij is empty), the linear disassembly starts exactly at its address
    assert r2.cmdj(f'afij @ {padding:#x}') == []
    assert num(r2.cmdj(f'pdj 1 @ {padding:#x}')[0]['addr']) == padding
