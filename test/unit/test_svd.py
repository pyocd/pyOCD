# pyOCD debugger
# Copyright (c) 2023 Chris Reed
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

from pyocd.debug.svd.loader import (
    SVDFile,
    SVDLoader,
)

class TestIntervalSvdAccess:
    def builtin_svd(self, name: str) -> SVDLoader:
        def completion(dev):
            pass
        loader = SVDLoader(SVDFile.from_builtin(name), completion)
        loader.run()
        return loader

    def test_load(self):
        loader = self.builtin_svd('Musca_B1.svd')
        assert loader.device
        assert [p for p in loader.device.peripherals if p.name == 'UART0']


class TestInvalidBitRange:
    def _parser(self):
        from xml.etree import ElementTree as ET
        from pyocd.debug.svd.parser import SVDParser
        return SVDParser.__new__(SVDParser), ET

    def test_bit_range_with_msb_below_lsb_rejected(self):
        parser, ET = self._parser()
        field_node = ET.fromstring(
            '<field>'
            '<name>BAD</name>'
            '<bitRange>[0:2]</bitRange>'
            '</field>')
        with pytest.raises(ValueError):
            parser._parse_field(field_node)

    def test_msb_lsb_elements_with_msb_below_lsb_rejected(self):
        parser, ET = self._parser()
        field_node = ET.fromstring(
            '<field>'
            '<name>BAD</name>'
            '<msb>1</msb>'
            '<lsb>3</lsb>'
            '</field>')
        with pytest.raises(ValueError):
            parser._parse_field(field_node)

    def test_valid_bit_range_accepted(self):
        parser, ET = self._parser()
        field_node = ET.fromstring(
            '<field>'
            '<name>GOOD</name>'
            '<bitRange>[2:0]</bitRange>'
            '</field>')
        field = parser._parse_field(field_node)
        assert field.bit_offset == 0
        assert field.bit_width == 3
