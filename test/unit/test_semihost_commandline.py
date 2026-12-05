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

from pyocd.core.session import Session
from pyocd.debug.context import DebugContext
from pyocd.debug.semihost import SemihostAgent


@pytest.fixture
def agent(mockcore):
    mockcore.session = Session(None, options={"no_config": True})
    return SemihostAgent(DebugContext(mockcore))


@pytest.mark.parametrize("commandline, capacity, expected", [
    ("abc", 4, b"abc"),
    ("abc", 16, b"abc"),
    ("abc", 3, b"ab"),
    ("abc", 1, b""),
    ("é €", 7, "é €".encode("utf-8")),
    ("é €", 16, "é €".encode("utf-8")),
    ("é abc", 4, "é ".encode("utf-8")),
    ("a" * 80, 81, b"a" * 80),
])
def test_commandline_bytes_and_length(agent, mockcore, commandline, capacity, expected):
    args = mockcore.ram_region.start
    buffer = args + 32
    agent.context.session.options["semihost.commandline"] = commandline
    agent.context.write_memory_block32(args, [buffer, capacity])
    agent.context.write_memory_block8(buffer - 1, [0xa5] * (capacity + 2))

    assert agent.handle_sys_get_cmdline(args) == 0

    assert agent.context.read32(args) == buffer
    assert agent.context.read32(args + 4) == len(expected)
    assert bytes(agent.context.read_memory_block8(buffer, len(expected) + 1)) == expected + b"\0"
    assert agent.context.read8(buffer - 1) == 0xa5
    assert agent.context.read_memory_block8(buffer + len(expected) + 1, capacity - len(expected)) == (
        [0xa5] * (capacity - len(expected)))


def test_zero_capacity_does_not_write(agent, mockcore):
    args = mockcore.ram_region.start
    buffer = args + 32
    agent.context.session.options["semihost.commandline"] = "abc"
    agent.context.write_memory_block32(args, [buffer, 0])
    agent.context.write_memory_block8(buffer, [0xa5] * 8)
    before = bytes(mockcore.ram)

    assert agent.handle_sys_get_cmdline(args) == -1
    assert bytes(mockcore.ram) == before


@pytest.mark.parametrize("commandline", [None, ""])
def test_unset_commandline_does_not_write(agent, mockcore, commandline):
    args = mockcore.ram_region.start
    agent.context.session.options["semihost.commandline"] = commandline
    agent.context.write_memory_block32(args, [args + 32, 16])
    before = bytes(mockcore.ram)

    assert agent.handle_sys_get_cmdline(args) == -1
    assert bytes(mockcore.ram) == before
