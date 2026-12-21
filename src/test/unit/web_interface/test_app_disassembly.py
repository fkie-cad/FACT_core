import re
from http import HTTPStatus
from pathlib import Path

import pytest

from helperFunctions.fileSystem import get_src_dir
from test.common_helper import TEST_FW, CommonDatabaseMock, create_test_file_object, generate_analysis_entry
from test.unit.conftest import CommonIntercomMock
from web_interface.components import analysis_routes


def test_disassembly_page_unknown_uid(test_client):
    rv = test_client.get('/disassembly/unknown_uid')
    assert rv.status_code == HTTPStatus.NOT_FOUND
    assert b'unknown_uid' in rv.data


CWE_RESULT = {
    'cwe_results': [
        {
            'cwe_id': 'CWE676',
            'plugin_version': '0.1',
            'warnings': ['(Use of Potentially Dangerous Function) main (1053319) -> memset'],
            'warning_details': [
                {
                    'description': '(Use of Potentially Dangerous Function) main (1053319) -> memset',
                    'addresses': ['0x1287'],
                }
            ],
        },
        # results of plugin versions before 1.2.0 have no warning_details
        {'cwe_id': 'CWE215', 'plugin_version': '0.2', 'warnings': ['(Information Exposure) old result']},
    ]
}
INPUT_VECTORS_RESULT = {
    'inputs': {'environment': [{'name': 'getenv', 'xrefs': ['0x125b7', '0x12a40'], 'count': None}]},
    'configs': [],
    'url_paths': [],
    'domains': [],
}


def _elf_result(machine_type: str, entrypoint: int, exported: list[tuple[str, int]]) -> dict:
    return {
        'header': {'entrypoint': entrypoint, 'machine_type': machine_type},
        'exported_functions': [{'name': name, 'offset': offset} for name, offset in exported],
        'imported_functions': [{'name': 'printf', 'offset': 0}],
    }


PLUGIN_VERSIONS = {'cwe_checker': '1.2.0', 'input_vectors': '1.0.0', 'elf_analysis': '1.0.1'}
CODE_FO = create_test_file_object(
    uid='code_uid',
    analyses={
        plugin: generate_analysis_entry(plugin_version=PLUGIN_VERSIONS[plugin], analysis_result=result)
        for plugin, result in [
            ('cwe_checker', CWE_RESULT),
            ('input_vectors', INPUT_VECTORS_RESULT),
            # on x86, functions can start at odd addresses
            ('elf_analysis', _elf_result('x86_64', 0x1140, [('main', 0x1229)])),
        ]
    },
)
# 32 bit ARM: the lowest bit of the addresses of Thumb functions is set; shared object: entry point 0
ARM_FO = create_test_file_object(
    uid='arm_uid',
    analyses={
        'elf_analysis': generate_analysis_entry(
            plugin_version='1.0.1', analysis_result=_elf_result('arm', 0, [('main', 0x62D), ('arm_function', 0x700)])
        )
    },
)
CONTAINER_FO = create_test_file_object(uid='container_uid')
CONTAINER_FO.files_included = {CODE_FO.uid}
BLOB_FO = create_test_file_object(uid='blob_uid')
BLOB_FO.parent_firmware_uids = {CONTAINER_FO.uid}
TEST_OBJECTS = {fo.uid: fo for fo in (CODE_FO, ARM_FO, CONTAINER_FO, BLOB_FO)}
CPU_ARCHITECTURE_RESULTS = {CODE_FO.uid: ['ARM, 32-bit, little endian (M)', 'armv7']}
FIRMWARE_SUMMARY = {
    'ARM, 32-bit, little endian (M)': ['uid_1'],
    'MIPS, 32-bit, big endian (M)': ['uid_2', 'uid_3'],
    'mips32r2': ['uid_2', 'uid_3', 'uid_4'],  # most common, but r2 needs bits and endianness as well
}


class IntercomMock(CommonIntercomMock):
    def get_available_analysis_plugins(self):
        plugins = super().get_available_analysis_plugins()
        for plugin, version in PLUGIN_VERSIONS.items():
            plugins[plugin] = (plugin, False, {'default': True}, version, *self._common_fields[1:])
        return plugins


class DbMock(CommonDatabaseMock):
    def get_object(self, uid, analysis_filter=None):
        if uid in TEST_OBJECTS:
            return TEST_OBJECTS[uid]
        return super().get_object(uid, analysis_filter=analysis_filter)

    @staticmethod
    def get_analysis(uid, plugin):
        if plugin != 'cpu_architecture' or uid not in CPU_ARCHITECTURE_RESULTS:
            return None
        architectures = [{'value': value, 'detection_method': 'x'} for value in CPU_ARCHITECTURE_RESULTS[uid]]
        return {'result': {'architectures': architectures}}

    @staticmethod
    def get_summary(fo, selected_analysis, *_, **__):
        return FIRMWARE_SUMMARY if (fo.uid, selected_analysis) == (CONTAINER_FO.uid, 'cpu_architecture') else None

    @staticmethod
    def get_view(plugin_name):
        view = Path(get_src_dir()) / 'plugins' / 'analysis' / plugin_name / 'view' / f'{plugin_name}.html'
        return view.read_bytes() if plugin_name in PLUGIN_VERSIONS else b''


def _links(page: str, uid: str) -> list[str]:
    return re.findall(rf'href="/disassembly/{uid}\?addr=([^"]+)"', page)


def _get_analysis_page(test_client, monkeypatch, uid: str, plugin: str | None = None, may_download=True) -> str:
    monkeypatch.setattr(
        analysis_routes, 'user_has_privilege', lambda _, privilege: privilege != 'download' or may_download
    )
    return test_client.get(f'/analysis/{uid}/{plugin}' if plugin else f'/analysis/{uid}').data.decode()


@pytest.mark.WebInterfaceUnitTestConfig(database_mock_class=DbMock, intercom_mock_class=IntercomMock)
def test_cwe_checker_view_links(test_client, monkeypatch):
    page = _get_analysis_page(test_client, monkeypatch, CODE_FO.uid, 'cwe_checker')
    assert _links(page, CODE_FO.uid) == ['0x1287']  # none for the old result
    assert 'view at 0x1287' in page
    assert '(Information Exposure) old result' in page

    page = _get_analysis_page(test_client, monkeypatch, CODE_FO.uid, 'cwe_checker', may_download=False)
    assert _links(page, CODE_FO.uid) == []
    assert 'view at 0x' not in page


@pytest.mark.WebInterfaceUnitTestConfig(database_mock_class=DbMock, intercom_mock_class=IntercomMock)
def test_input_vectors_view_links(test_client, monkeypatch):
    page = _get_analysis_page(test_client, monkeypatch, CODE_FO.uid, 'input_vectors')
    assert _links(page, CODE_FO.uid) == ['0x125b7', '0x12a40']

    page = _get_analysis_page(test_client, monkeypatch, CODE_FO.uid, 'input_vectors', may_download=False)
    assert _links(page, CODE_FO.uid) == []
    assert '0x125b7</span>, <span class="text-monospace">0x12a40' in page


@pytest.mark.WebInterfaceUnitTestConfig(database_mock_class=DbMock, intercom_mock_class=IntercomMock)
@pytest.mark.parametrize(
    ('uid', 'expected'),
    [
        (CODE_FO.uid, ['0x1229', '0x1140']),  # main (exported_functions comes before header), entry point
        (ARM_FO.uid, ['0x62c', '0x700']),  # Thumb bit cleared; no link for entry point 0 (and imports)
    ],
)
def test_elf_analysis_view_links(test_client, monkeypatch, uid, expected):
    page = _get_analysis_page(test_client, monkeypatch, uid, 'elf_analysis')
    assert _links(page, uid) == expected
    if uid == ARM_FO.uid:
        assert '>0x62d</a> (1581)' in page  # the stored value is shown

    page = _get_analysis_page(test_client, monkeypatch, uid, 'elf_analysis', may_download=False)
    assert _links(page, uid) == []
    assert '0x1229</span> (4649)' in page or '0x62d</span> (1581)' in page


@pytest.mark.WebInterfaceUnitTestConfig(database_mock_class=DbMock)
@pytest.mark.parametrize('may_download', [True, False])
@pytest.mark.parametrize('uid', [CODE_FO.uid, CONTAINER_FO.uid])  # also for files with included files
def test_disassembly_button(test_client, monkeypatch, uid, may_download):
    page = _get_analysis_page(test_client, monkeypatch, uid, may_download=may_download)
    button = re.search(r'<button id="disassembly-button"[^>]*>', page).group(0)
    assert ('disabled' not in button) == may_download
    assert f'/disassembly/{uid}' in button


@pytest.mark.WebInterfaceUnitTestConfig(database_mock_class=DbMock)
@pytest.mark.parametrize(('size', 'enabled'), [(50 * 1024 * 1024, True), (50 * 1024 * 1024 + 1, False)])
def test_disassembly_button_size(test_client, monkeypatch, size, enabled):
    monkeypatch.setattr(CODE_FO, 'size', size)
    page = test_client.get(f'/analysis/{CODE_FO.uid}').data.decode()
    button = re.search(r'<button id="disassembly-button"[^>]*>', page).group(0)
    assert ('disabled' not in button) == enabled


@pytest.mark.WebInterfaceUnitTestConfig(database_mock_class=DbMock)
def test_disassembly_page(test_client):
    rv = test_client.get(f'/disassembly/{TEST_FW.uid}')
    assert rv.status_code == HTTPStatus.OK
    page = rv.data.decode()
    assert f'Disassembly of {TEST_FW.file_name}' in page
    assert 'js/disassembly/viewer.js' in page
    assert f'"fileUrl": "/download/{TEST_FW.uid}"' in page
    assert '/static/r2/' in page
    assert 'radare2.wasm' in page
    assert 'radare2</a> 6.2.6' in page
    assert '"rawDefaults": null' in page
    assert 'id="dis-raw-form"' in page


@pytest.mark.WebInterfaceUnitTestConfig(database_mock_class=DbMock)
@pytest.mark.parametrize(
    ('uid', 'expected'),
    [
        # from the result of the file
        ('code_uid', '{"arch": "arm", "bits": 32, "endian": "little", "from_firmware": false, '),
        # raw blobs rarely have one: from the most common result in the firmware
        ('blob_uid', '{"arch": "mips", "bits": 32, "endian": "big", "from_firmware": true, '),
    ],
)
def test_disassembly_page_raw_defaults(test_client, uid, expected):
    page = test_client.get(f'/disassembly/{uid}').data.decode()
    assert f'"rawDefaults": {expected}' in page
