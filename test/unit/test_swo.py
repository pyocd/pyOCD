# pyOCD debugger
# Copyright (c) 2026 Adafruit Industries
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

from unittest.mock import Mock

import pytest

from pyocd.trace.events import TraceITMEvent, TraceOverflow
from pyocd.trace.sink import TraceEventSink
from pyocd.trace.swo import SWOParser


@pytest.mark.parametrize("header", [0xC0, 0xD0, 0xE0, 0xF0])
@pytest.mark.parametrize("payload, expected", [
    ([0x00], 0),
    ([0x7F], 127),
    ([0x81, 0x02], 257),
    ([0xDA, 0xEB, 0x02], 46554),
    ([0x80, 0x80, 0x80, 0x01], 2097152),
])
def test_local_timestamp_format1(mockcore, header, payload, expected):
    sink = Mock(spec=TraceEventSink)
    parser = SWOParser(mockcore, sink)
    parser.parse([0x01, ord('A'), header, *payload])
    sink.receive.assert_called_once()
    event = sink.receive.call_args.args[0]
    assert isinstance(event, TraceITMEvent)
    assert (event.port, event.data, event.width, event.timestamp) == (0, ord('A'), 1, expected)


@pytest.mark.parametrize("delta", range(1, 7))
def test_local_timestamp_format2(mockcore, delta):
    sink = Mock(spec=TraceEventSink)
    parser = SWOParser(mockcore, sink)
    parser.parse([0x01, ord('A'), delta << 4])
    sink.receive.assert_called_once()
    assert sink.receive.call_args.args[0].timestamp == delta


@pytest.mark.parametrize("header", [0x80, 0x90, 0xA0, 0xB0])
def test_reserved_header_does_not_consume_source_packet(mockcore, header):
    sink = Mock(spec=TraceEventSink)
    parser = SWOParser(mockcore, sink)
    parser.parse([header, 0x01, ord('S'), 0x10])
    sink.receive.assert_called_once()
    event = sink.receive.call_args.args[0]
    assert (event.data, event.timestamp) == (ord('S'), 1)


# Consecutive packets captured from an nRF52840. TC=3 (0xF0) must not
# consume the following port-0 'S'. Both deltas use least-significant groups first.
CAPTURE = bytes.fromhex('01 0d f0 9e ad 04 01 53 c0 b2 d9 22')


@pytest.mark.parametrize("split", range(len(CAPTURE) + 1))
def test_captured_timestamps_across_reads(mockcore, split):
    sink = Mock(spec=TraceEventSink)
    parser = SWOParser(mockcore, sink)
    parser.parse(CAPTURE[:split])
    parser.parse(CAPTURE[split:])
    events = [call.args[0] for call in sink.receive.call_args_list]
    assert len(events) == 2
    assert all(isinstance(event, TraceITMEvent) for event in events)
    assert bytes(event.data for event in events) == b'\rS'
    assert [event.timestamp for event in events] == [71326, 639824]
    assert parser.bytes_parsed == len(CAPTURE)


def test_overflow_is_not_a_short_timestamp(mockcore):
    sink = Mock(spec=TraceEventSink)
    parser = SWOParser(mockcore, sink)
    parser.parse([0x70, 0x01, ord('A'), 0x10])
    events = [call.args[0] for call in sink.receive.call_args_list]
    assert isinstance(events[0], TraceOverflow)
    assert events[0].timestamp == 0
    assert isinstance(events[1], TraceITMEvent)
    assert events[1].timestamp == 1
