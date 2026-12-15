# pyOCD debugger
# Copyright (c) 2026 Benjamin Cabé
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

from types import SimpleNamespace
import pytest

usb_util = pytest.importorskip("usb.util")

from pyocd.probe.pydapaccess.interface.pyusb_v2_backend import PyUSBv2


def make_interface(speed, max_packet_size):
    """@brief A CMSIS-DAP v2 interface on a fake open device, at the given speed."""
    dev = SimpleNamespace(idVendor=0x1234, idProduct=0x5678, product="Probe", manufacturer="Vendor",
                          serial_number="0001", bus=1, address=2, speed=speed)
    interface = PyUSBv2(dev)
    interface.dev = dev
    interface.ep_out = SimpleNamespace(wMaxPacketSize=max_packet_size)
    return interface


class TestPyUSBv2PacketSize:
    def test_full_speed_limited_to_one_packet(self):
        interface = make_interface(usb_util.SPEED_FULL, 64)
        interface.set_packet_size(512)
        assert interface.get_packet_size() == 64

    def test_full_speed_single_packet_kept(self):
        interface = make_interface(usb_util.SPEED_FULL, 64)
        interface.set_packet_size(64)
        assert interface.get_packet_size() == 64

    def test_high_speed_kept(self):
        interface = make_interface(usb_util.SPEED_HIGH, 512)
        interface.set_packet_size(1024)
        assert interface.get_packet_size() == 1024

    def test_unknown_speed_kept(self):
        interface = make_interface(None, 64)
        interface.set_packet_size(512)
        assert interface.get_packet_size() == 512
