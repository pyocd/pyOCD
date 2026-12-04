# pyOCD debugger
# Copyright (c) 2026 Farhan Islam
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import pytest
from unittest import mock

from pyocd.probe import stlink_probe
from pyocd.probe.stlink_probe import StlinkProbe

SERIAL = "066BFF495053"

@pytest.fixture(autouse=True)
def clear_cache():
    StlinkProbe._mbed_board_id_cache.clear()
    yield
    StlinkProbe._mbed_board_id_cache.clear()

@pytest.fixture
def probe():
    p = StlinkProbe(mock.Mock())
    link = mock.Mock()
    link.serial_number = SERIAL
    link.get_board_id.return_value = None
    p._link = link
    return p

def _detector(*infos):
    detector = mock.Mock()
    detector.list_mbeds.return_value = list(infos)
    return mock.patch.object(stlink_probe, 'create_mbed_detector', return_value=detector)

class TestGetBoardId:
    def test_valid_target_id(self, probe):
        with _detector({'target_id_usb_id': SERIAL, 'target_id_mbed_htm': '0750ABCDEF'}):
            assert probe._get_board_id() == '0750'

    def test_missing_htm_key(self, probe):
        with _detector({'target_id_usb_id': SERIAL}):
            assert probe._get_board_id() is None

    def test_unparsable_htm_is_none(self, probe):
        # mbed.htm present but no TargetID: the detector stores None under the key.
        with _detector({'target_id_usb_id': SERIAL, 'target_id_mbed_htm': None}):
            assert probe._get_board_id() is None
        assert StlinkProbe._mbed_board_id_cache[SERIAL] is None

    def test_unrelated_volume_unparsable_htm(self, probe):
        # A different volume (e.g. DAPLink) with an unparsable mbed.htm must not break lookup.
        with _detector({'target_id_usb_id': 'OTHER', 'target_id_mbed_htm': None},
                       {'target_id_usb_id': SERIAL, 'target_id_mbed_htm': '0750ABCDEF'}):
            assert probe._get_board_id() == '0750'
        assert StlinkProbe._mbed_board_id_cache['OTHER'] is None

    def test_associated_board_info_does_not_raise(self, probe):
        with _detector({'target_id_usb_id': 'OTHER', 'target_id_mbed_htm': None}):
            assert probe.board_id is None
            assert probe.associated_board_info is None
