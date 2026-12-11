import json
from pathlib import Path
from time import sleep, time

import pytest

from test.common_helper import get_firmware_for_rest_upload_test

# the file inside the uploaded test file, that is matched by the binary search
MATCH_FILE_UID = 'd558c9339cb967341d701e3184f863d3928973fccdc1d96042583730b5c7b76a_62'


class TestRestBinarySearch:
    @pytest.mark.usefixtures('intercom_backend_binding')
    def test_binary_search(self, test_client, file_service):
        self._upload_firmware(test_client)
        self._wait_for_binary(Path(file_service.generate_path_from_uid(MATCH_FILE_UID)))
        search_id = self._post_binary_search(test_client)
        self._get_binary_search_result(test_client, search_id)

    def _upload_firmware(self, test_client):
        data = get_firmware_for_rest_upload_test()
        rv = test_client.put('/rest/firmware', json=data, follow_redirects=True)
        assert 'uid' in rv.json, 'rest upload not successful'

    def _post_binary_search(self, test_client):
        data = {'rule_file': 'rule rulename {strings: $a = "MyTestRule" condition: $a }'}
        rv = test_client.post('/rest/binary_search', json=data, follow_redirects=True)
        result = json.loads(rv.data.decode())
        assert 'message' in result
        assert 'Started binary search' in result['message']
        assert 'request' in result
        assert 'search_id' in result['request']
        return result['request']['search_id']

    def _get_binary_search_result(self, test_client, search_id):
        rv = test_client.get(f'/rest/binary_search/{search_id}', follow_redirects=True)
        results = json.loads(rv.data.decode())
        assert 'binary_search_results' in results
        assert 'rulename' in results['binary_search_results']

    def _wait_for_binary(self, path: Path):
        # generous timeout: on CI, this may be the first test of a pytest-xdist worker, and its upload waits for the
        # unpacking containers to start while the other workers start theirs at the same time
        timeout = time() + 30
        while time() < timeout:
            if path.is_file():
                return
            sleep(0.5)
        raise TimeoutError('Binary not found after upload')
