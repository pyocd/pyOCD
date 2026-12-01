# pyOCD debugger
# Copyright (c) 2021 Chris Reed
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

from pyocd.gdbserver.gdbserver import (
    escape,
    unescape,
)

# escaped chars: '#$}*'
# escaped by prefixing with '}' and xor'ing the char with 0x20
#
# '#' (0x23) -> '}\x03'
# '$' (0x24) -> '}\x04'
# '}' (0x7d) -> '}]'
# '*' (0x2a) -> '}\x0a'

class TestGdbServerEscaping:
    def test_escape_transparent(self):
        assert escape(b"hello") == b"hello"

    def test_escape_individual(self):
        assert escape(b"hello#foo") == b"hello}\x03foo"
        assert escape(b"hello$foo") == b"hello}\x04foo"
        assert escape(b"hello}foo") == b"hello}]foo"
        assert escape(b"hello*foo") == b"hello}\x0afoo"

    def test_escape_single(self):
        assert escape(b"#") == b"}\x03"
        assert escape(b"$") == b"}\x04"
        assert escape(b"}") == b"}]"
        assert escape(b"*") == b"}\x0a"

    def test_escape_combined(self):
        assert escape(b"#$}*") == b"}\x03}\x04}]}\x0a"
        assert escape(b'}}}') == b"}]}]}]"

    def test_unescape_transparent(self):
        assert unescape(b"bytes") == list(b"bytes")

    def test_unescape_individual(self):
        assert unescape(b"hello}\x03foo") == list(b"hello#foo")
        assert unescape(b"hello}\x04foo") == list(b"hello$foo")
        assert unescape(b"hello}]foo") == list(b"hello}foo")
        assert unescape(b"hello}\x0afoo") == list(b"hello*foo")

    def test_unescape_single(self):
        assert unescape(b"}\x03") == [b'#'[0]]
        assert unescape(b"}\x04") == [b'$'[0]]
        assert unescape(b"}]") == [b'}'[0]]
        assert unescape(b"}\x0a") == [b'*'[0]]

    def test_unescape_combined(self):
        assert unescape(b"}\x03}\x04}]}\x0a") == list(b"#$}*")
        assert unescape(b"}]}]}]") == list(b"}}}")

class TestBinaryMemoryWriteValidation:
    """Validation of the X (write memory binary) packet length."""

    def _server(self):
        from unittest import mock
        from pyocd.gdbserver.gdbserver import GDBServer
        server = GDBServer.__new__(GDBServer)
        server.target_context = mock.Mock()
        return server

    def test_write_memory_matching_length(self):
        server = self._server()
        resp = server.write_memory(None, b"20000000,4:abcd#00")
        assert resp.startswith(b"$OK#")
        server.target_context.write_memory_block8.assert_called_once_with(0x20000000, list(b"abcd"))

    def test_write_memory_short_data_rejected(self):
        server = self._server()
        resp = server.write_memory(None, b"20000000,4:ab#00")
        assert resp.startswith(b"$E01#")
        server.target_context.write_memory_block8.assert_not_called()

    def test_write_memory_long_data_rejected(self):
        server = self._server()
        resp = server.write_memory(None, b"20000000,1:abcd#00")
        assert resp.startswith(b"$E01#")
        server.target_context.write_memory_block8.assert_not_called()

    def test_write_memory_zero_length(self):
        server = self._server()
        resp = server.write_memory(None, b"20000000,0:#00")
        assert resp.startswith(b"$OK#")
        server.target_context.write_memory_block8.assert_not_called()

class TestRegisterDataValidation:
    """Validation of G/P packet register data lengths."""

    def _facade(self):
        from types import SimpleNamespace
        from unittest import mock
        from pyocd.gdbserver.context_facade import GDBDebugContextFacade
        facade = GDBDebugContextFacade.__new__(GDBDebugContextFacade)
        regs = [SimpleNamespace(name=f"r{i}", index=i, gdb_regnum=i, bitsize=32) for i in range(3)]
        facade._register_list = regs
        facade._gdb_regnum_map = {r.gdb_regnum: r for r in regs}
        facade._context = mock.Mock()
        return facade

    def test_set_register_context_valid(self):
        facade = self._facade()
        facade.set_register_context(b"01000000" b"02000000" b"03000000" + b"#00")
        facade._context.write_core_registers_raw.assert_called_once_with([0, 1, 2], [1, 2, 3])

    def test_set_register_context_truncated(self):
        facade = self._facade()
        with pytest.raises(ValueError):
            # One full register plus a single trailing nibble.
            facade.set_register_context(b"01000000" b"0" + b"#00")
        facade._context.write_core_registers_raw.assert_not_called()

    def test_set_register_valid(self):
        facade = self._facade()
        facade.set_register(1, b"04030201")
        facade._context.write_core_register_raw.assert_called_once_with("r1", 0x01020304)

    def test_set_register_short_data(self):
        facade = self._facade()
        with pytest.raises(ValueError):
            facade.set_register(1, b"0102")
        facade._context.write_core_register_raw.assert_not_called()

    def test_set_register_long_data(self):
        facade = self._facade()
        with pytest.raises(ValueError):
            facade.set_register(1, b"0403020100")
        facade._context.write_core_register_raw.assert_not_called()
