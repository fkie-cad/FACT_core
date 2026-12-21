from http import HTTPStatus

from test.common_helper import TEST_FW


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
