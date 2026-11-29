# pyOCD debugger
# Copyright (c) 2026 Andrew Jessop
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

from pyocd.utility.mask import bfxw


@pytest.mark.parametrize("value, lsb, width, expected", [
    (0x1f0, 4, 4, 0xf),
    (0xffffcfff, 12, 2, 0),
    (0x3, 0, 1, 1),
    (0x2, 0, 1, 0),
    (0x80000000, 31, 1, 1),
    (0x1ffffffff, 0, 32, 0xffffffff),
    (0x1ffffffffffffffff, 0, 64, 0xffffffffffffffff),
    (0xffff, 4, 0, 0),
    (0xffff, 0, 0, 0),
    (0x5a, 0, 8, 0x5a),
    (0, 4, 4, 0),
])
def test_extract_width(value, lsb, width, expected):
    assert bfxw(value, lsb, width) == expected


def test_every_field_in_a_byte():
    for value in range(256):
        bits = format(value, "08b")
        for lsb in range(8):
            for width in range(1, 9 - lsb):
                selected = bits[8 - lsb - width:8 - lsb]
                assert bfxw(value, lsb, width) == int(selected, 2)
