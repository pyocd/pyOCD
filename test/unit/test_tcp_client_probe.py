# pyOCD debugger
# Copyright (c) 2026 Umut Karacelebi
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

import json
from unittest.mock import patch

from pyocd.probe.debug_probe import DebugProbe
from pyocd.probe.tcp_client_probe import TCPClientProbe


class FakeClientSocket:
    """@brief In-memory replacement for pyocd.utility.sockets.ClientSocket.

    Replies to every request with a successful (status 0) response. A `result`
    field is only included for 'readprop' requests whose property name is present
    in `property_values`, matching the server behaviour when a property has no value.
    """

    def __init__(self, host, port):
        self.host = host
        self.port = port
        self.property_values = {}
        self._request = None

    def connect(self):
        pass

    def set_timeout(self, timeout):
        pass

    def close(self):
        pass

    def write(self, data):
        self._request = json.loads(data.decode('utf-8').strip())

    def readline(self):
        response = {'id': self._request['id'], 'status': 0}
        if self._request['request'] == 'readprop':
            name = self._request['arguments'][0]
            if name in self.property_values:
                response['result'] = self.property_values[name]
        return (json.dumps(response) + '\n').encode('utf-8')


def make_open_probe(property_values=None):
    """@brief Create an opened TCPClientProbe backed by a FakeClientSocket."""
    with patch('pyocd.probe.tcp_client_probe.ClientSocket', FakeClientSocket):
        probe = TCPClientProbe("localhost:5555")
    probe._socket.property_values = property_values or {}
    probe.open()
    return probe


def test_capabilities_missing_value_does_not_raise():
    # The server replies with status 0 but no 'result' field, i.e. a None value.
    probe = make_open_probe()
    capabilities = probe.capabilities
    assert capabilities == []
    assert DebugProbe.Capability.SWO not in capabilities


def test_supported_wire_protocols_missing_value_does_not_raise():
    probe = make_open_probe()
    protocols = probe.supported_wire_protocols
    assert protocols == []
    assert DebugProbe.Protocol.SWD not in protocols


def test_wire_protocol_missing_value_returns_none():
    probe = make_open_probe()
    assert probe.wire_protocol is None


def test_capabilities_are_converted():
    probe = make_open_probe({'capabilities': ['SWO', 'SWJ_SEQUENCE']})
    assert probe.capabilities == [DebugProbe.Capability.SWO, DebugProbe.Capability.SWJ_SEQUENCE]


def test_supported_wire_protocols_are_converted():
    probe = make_open_probe({'supported_wire_protocols': ['SWD']})
    assert probe.supported_wire_protocols == [DebugProbe.Protocol.SWD]
