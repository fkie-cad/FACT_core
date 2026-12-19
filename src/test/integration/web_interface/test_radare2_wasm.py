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

import pytest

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
    assert info['bin']['bits'] == 64
    assert info['bin']['baddr'] == 0
    assert info['core']['format'] == 'elf64'

    entries = r2.cmdj('iej')
    assert any(entry['type'] == 'program' and entry['vaddr'] == 0x540 for entry in entries)


def test_functions_disassembly_and_xrefs(r2):
    r2.cmd('o /work/test_executable')
    r2.cmd('aa; aac; aar')

    functions = {function['name']: function for function in r2.cmdj('aflj')}
    main = functions['main']
    printf = functions['sym.imp.printf']
    assert {'addr', 'name', 'size', 'nbbs', 'signature'} <= main.keys()
    assert main['addr'] == 0x64A

    disassembly = r2.cmdj(f'pdfj @ {main["addr"]}')
    assert {'name', 'addr', 'size', 'ops'} <= disassembly.keys()
    assert disassembly['name'] == 'main'
    ops = disassembly['ops']
    assert all({'addr', 'size', 'bytes', 'disasm', 'type'} <= op.keys() for op in ops)

    call = next(op for op in ops if op['type'] == 'call')
    assert call['jump'] == printf['addr']
    assert call['disasm'] == 'call sym.imp.printf'
    assert {'addr': printf['addr'], 'type': 'CALL'}.items() <= call['refs'][0].items()

    string_ref = next(op for op in ops if op['type'] == 'lea')
    assert string_ref['refs'][0]['type'] == 'DATA'

    xrefs = r2.cmdj(f'axtj @ {printf["addr"]}')
    assert len(xrefs) == 1
    assert {'from': call['addr'], 'type': 'CALL', 'fcn_addr': main['addr'], 'fcn_name': 'main'}.items() <= xrefs[
        0
    ].items()


def test_strings(r2):
    r2.cmd('o /work/test_executable')
    strings = r2.cmdj('izj')
    assert {'vaddr': 0x6F4, 'string': 'test', 'section': '.rodata', 'type': 'ascii', 'length': 4}.items() <= strings[
        0
    ].items()


def test_raw_blob(r2):
    r2.cmd(f'o /work/blob.bin {RAW_BASE:#x}')
    r2.cmd('e asm.arch=x86')
    r2.cmd('e asm.bits=64')

    maps = r2.cmdj('omj')
    assert len(maps) == 1
    assert {'from': RAW_BASE, 'to': RAW_BASE + len(RAW_BLOB) - 1, 'perm': 'rw-'}.items() <= maps[0].items()

    r2.cmd(f'af @ {RAW_BASE:#x}')
    assert r2.cmdj('aflj') == [], 'without an executable map, af should find nothing'

    r2.cmd(f'omp {maps[0]["map"]} r-x')
    r2.cmd(f'af @ {RAW_BASE:#x}; aac; aar')
    assert sorted(function['addr'] for function in r2.cmdj('aflj')) == [RAW_BASE, RAW_CALL_TARGET]

    xrefs = r2.cmdj(f'axtj @ {RAW_CALL_TARGET:#x}')
    assert {'from': RAW_CALL_ADDR, 'type': 'CALL', 'fcn_addr': RAW_BASE}.items() <= xrefs[0].items()
