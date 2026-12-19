"""Runs the JavaScript tests of the radare2 worker and client (js/r2_client.test.js) with bun."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from install.frontend import BUN_BINARY, R2_WASM_PATH
from test.common_helper import get_test_data_dir
from test.integration.web_interface.test_radare2_wasm import RAW_BLOB

JS_TEST_DIR = Path(__file__).parent / 'js'
LARGE_FILE_SIZE = 4 * 1024 * 1024  # see r2_core.js


def _find_bun() -> str | None:
    return str(BUN_BINARY) if BUN_BINARY.is_file() else shutil.which('bun')


@pytest.mark.skipif(not R2_WASM_PATH.is_file(), reason='radare2 wasm not installed (frontend install)')
@pytest.mark.skipif(_find_bun() is None, reason='bun not installed (frontend install)')
def test_r2_client(tmp_path):
    test_executable = (get_test_data_dir() / 'test_executable').read_bytes()
    (tmp_path / 'test_executable').write_bytes(test_executable)
    (tmp_path / 'large_executable').write_bytes(test_executable.ljust(LARGE_FILE_SIZE + 1, b'\0'))
    (tmp_path / 'blob.bin').write_bytes(RAW_BLOB)

    process = subprocess.run(  # noqa: S603 (fixed arguments, bun from the installation)
        [_find_bun(), 'test', './r2_client.test.js'],
        cwd=JS_TEST_DIR,
        env={'R2_WASM_PATH': str(R2_WASM_PATH), 'R2_TEST_DIR': str(tmp_path), 'NO_COLOR': '1'},
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    assert process.returncode == 0, f'JS tests failed:\n{process.stdout}\n{process.stderr}'
