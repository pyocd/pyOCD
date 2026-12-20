# pyOCD debugger
# Copyright (c) 2026 Solarboaters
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

import io
import zipfile
from unittest.mock import Mock, patch

import pytest

from pyocd.debug.svd import loader


XML = (b'<device><name>Example</name><version>1</version><description>Test</description>'
       b'<addressUnitBits>8</addressUnitBits><width>32</width><peripherals/></device>')


@pytest.fixture
def resource(monkeypatch):
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, 'w') as z:
        z.writestr('device.svd', XML)
    streams = [io.BytesIO(archive.getvalue()) for _ in range(2)]
    reference = Mock()
    reference.joinpath.return_value.open.side_effect = streams
    monkeypatch.setattr(loader.importlib_resources, 'files', lambda package: reference)
    return streams


def test_builtin_closes_archive_before_deferred_load(resource):
    with patch.object(zipfile.ZipExtFile, 'read', side_effect=AssertionError('early read')):
        svd = loader.SVDFile.from_builtin('device.svd')
    assert resource[0].closed
    svd.load()
    assert resource[1].closed
    assert svd.device.name == 'Example'


def test_archive_error_during_load(resource):
    svd = loader.SVDFile.from_builtin('device.svd')
    resource[1].truncate(0)
    with pytest.raises(OSError):
        svd.load()
    assert resource[1].closed


def test_missing_member_closes_archive(resource):
    assert loader.SVDFile.from_builtin('absent.svd') is None
    assert resource[0].closed


def test_invalid_archive_closes_stream(resource):
    resource[0].truncate(0)
    assert loader.SVDFile.from_builtin('device.svd') is None
    assert resource[0].closed


def test_caller_owned_stream_remains_open():
    stream = io.BytesIO(XML)
    svd = loader.SVDFile(stream)
    svd.load()
    assert svd.device.name == 'Example'
    assert not stream.closed
