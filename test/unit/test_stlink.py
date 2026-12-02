# pyOCD debugger
# Copyright (c) 2026 Arm Limited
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

import struct

import pytest

from pyocd.core import exceptions
from pyocd.probe.stlink.stlink import STLink
from pyocd.probe.stlink.constants import Status


def make_stlink():
    # Bypass __init__; _check_status does not touch the USB device.
    return object.__new__(STLink)


# Tests for STLink._check_status.
class TestCheckStatus:
    def test_ok(self):
        make_stlink()._check_status(struct.pack('<H', Status.JTAG_OK))

    def test_vendor_status_carries_code(self):
        with pytest.raises(exceptions.ProbeError) as exc_info:
            make_stlink()._check_status(struct.pack('<H', Status.BAD_AP))
        assert exc_info.value.status == Status.BAD_AP

    def test_unknown_vendor_status_carries_code(self):
        with pytest.raises(exceptions.ProbeError) as exc_info:
            make_stlink()._check_status(struct.pack('<H', 0x7f))
        assert exc_info.value.status == 0x7f

    def test_swd_status_maps_to_transfer_error(self):
        with pytest.raises(exceptions.TransferFaultError):
            make_stlink()._check_status(struct.pack('<H', Status.SWD_AP_FAULT))

    def test_jtag_unknown_error_carries_code(self):
        with pytest.raises(exceptions.ProbeError) as exc_info:
            make_stlink()._check_status(struct.pack('<H', Status.JTAG_UNKNOWN_ERROR))
        assert exc_info.value.status == Status.JTAG_UNKNOWN_ERROR
