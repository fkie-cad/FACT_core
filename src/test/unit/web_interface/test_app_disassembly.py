import re
from http import HTTPStatus
from pathlib import Path

import pytest

from helperFunctions.fileSystem import get_src_dir
from test.common_helper import TEST_FW, CommonDatabaseMock, create_test_file_object, generate_analysis_entry
from test.unit.conftest import CommonIntercomMock
from web_interface.components import analysis_routes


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
CWE_FO = create_test_file_object(
    uid='cwe_uid', analyses={'cwe_checker': generate_analysis_entry(plugin_version='1.2.0', analysis_result=CWE_RESULT)}
)
CWE_VIEW = (Path(get_src_dir()) / 'plugins/analysis/cwe_checker/view/cwe_checker.html').read_text()
CONTAINER_FO = create_test_file_object(uid='container_uid')
CONTAINER_FO.files_included = {CWE_FO.uid}
TEST_OBJECTS = {fo.uid: fo for fo in (CWE_FO, CONTAINER_FO)}


class IntercomMock(CommonIntercomMock):
    def get_available_analysis_plugins(self):
        plugins = super().get_available_analysis_plugins()
        plugins['cwe_checker'] = ('cwe_checker', False, {'default': True}, '1.2.0', *self._common_fields[1:])
        return plugins


class DbMock(CommonDatabaseMock):
    def get_object(self, uid, analysis_filter=None):
        if uid in TEST_OBJECTS:
            return TEST_OBJECTS[uid]
        return super().get_object(uid, analysis_filter=analysis_filter)

    @staticmethod
    def get_view(plugin_name):
        return CWE_VIEW.encode() if plugin_name == 'cwe_checker' else b''


@pytest.mark.WebInterfaceUnitTestConfig(database_mock_class=DbMock, intercom_mock_class=IntercomMock)
def test_cwe_checker_view_links(test_client):
    page = test_client.get(f'/analysis/{CWE_FO.uid}/cwe_checker').data.decode()
    assert f'href="/disassembly/{CWE_FO.uid}?addr=0x1287"' in page
    assert 'view at 0x1287' in page
    assert '(Information Exposure) old result' in page
    assert page.count('?addr=') == 1  # none for the old result


@pytest.mark.WebInterfaceUnitTestConfig(database_mock_class=DbMock)
@pytest.mark.parametrize('may_download', [True, False])
@pytest.mark.parametrize('uid', [CWE_FO.uid, CONTAINER_FO.uid])  # also for files with included files
def test_disassembly_button(test_client, monkeypatch, uid, may_download):
    monkeypatch.setattr(
        analysis_routes, 'user_has_privilege', lambda _, privilege: privilege != 'download' or may_download
    )
    page = test_client.get(f'/analysis/{uid}').data.decode()
    button = re.search(r'<button id="disassembly-button"[^>]*>', page).group(0)
    assert ('disabled' not in button) == may_download
    assert f'/disassembly/{uid}' in button


@pytest.mark.WebInterfaceUnitTestConfig(database_mock_class=DbMock)
@pytest.mark.parametrize(('size', 'enabled'), [(50 * 1024 * 1024, True), (50 * 1024 * 1024 + 1, False)])
def test_disassembly_button_size(test_client, monkeypatch, size, enabled):
    monkeypatch.setattr(CWE_FO, 'size', size)
    page = test_client.get(f'/analysis/{CWE_FO.uid}').data.decode()
    button = re.search(r'<button id="disassembly-button"[^>]*>', page).group(0)
    assert ('disabled' not in button) == enabled
