import pytest

from web_interface.disassembly import get_raw_defaults, sort_by_file_count


@pytest.mark.parametrize(
    ('architectures', 'expected'),
    [
        ([], None),
        (['MIPS, 32-bit, big endian (M)'], {'arch': 'mips', 'bits': 32, 'endian': 'big'}),
        (['ARM, 64-bit, little endian (M)'], {'arch': 'arm', 'bits': 64, 'endian': 'little'}),
        (['PPC (M)'], {'arch': 'ppc', 'bits': 32, 'endian': 'little'}),  # bits and endianness unknown
        # only the metadata detection names bits and endianness; architectures r2 doesn't support are skipped
        (['armv7', 'SuperH, 32-bit, little endian (M)', 'x86, 64-bit, little endian (M)'], {'arch': 'x86', 'bits': 64}),
    ],
)
def test_get_raw_defaults(architectures, expected):
    result = get_raw_defaults(architectures)
    if expected is None:
        assert result is None
    else:
        assert result.items() >= expected.items()
        assert result['source'] in architectures


def test_sort_by_file_count():
    summary = {'b': ['1'], 'a': ['2'], 'c': ['1', '2', '3']}
    assert sort_by_file_count(summary) == ['c', 'a', 'b']
