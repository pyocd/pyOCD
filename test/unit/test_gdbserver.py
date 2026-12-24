# pyOCD debugger
# Copyright (c) 2021 Chris Reed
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

import threading
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from pyocd.core.session import Session
from pyocd.core.target import Target
from pyocd.gdbserver.gdbserver import (
    GDBServer,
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


class StubThreadProvider:
    """RTOS provider with observable queries and a known current thread."""

    def __init__(self):
        self.read_from_target = False
        self.thread = SimpleNamespace(unique_id=7, context=Mock())
        self.queries = Mock()

    @property
    def is_enabled(self):
        self.queries.is_enabled()
        return True

    @property
    def current_thread(self):
        self.queries.current_thread()
        return self.thread


@pytest.fixture
def gdbserver(monkeypatch):
    # Use a real server with an isolated simulated target, no socket or worker.
    monkeypatch.setattr('pyocd.gdbserver.gdbserver.ListenerSocket', Mock())
    session = Session(None, no_config=True, options={
        'stdio_mode': 'off',
        'gdbserver_port': 0,
        'debug.status_fault_retry_timeout': 0.01,
    })
    context = Mock()
    context.read_core_register.return_value = 0
    target = Mock(core_number=0, run_token=0)
    target.get_target_context.return_value = context
    target.get_state.return_value = Target.State.HALTED
    target.selected_core = target
    target.cores = {0: target}
    target.session = session
    session._board = SimpleNamespace(target=target)
    session._inited = True
    session._closed = False
    # Prevent the constructor from starting the background polling thread.
    with patch.object(threading.Thread, 'start'):
        server = GDBServer(session, rtt_config=SimpleNamespace(channels=None))
    assert not server._service_thread.is_alive()
    session.gdbservers[0] = server
    try:
        yield server
    finally:
        server.stdio_handler.shutdown()
        server.listen_socket.close()
        session._closed = True


@pytest.fixture
def gdbclient():
    client = Mock()
    client.non_stop = False
    client.shutdown_event = threading.Event()
    client.is_connection_closed = False
    client.is_interrupted.return_value = False
    client.target_facade.get_t_response.return_value = b'T05'
    return client


@pytest.fixture
def rtos_provider(gdbserver):
    provider = StubThreadProvider()
    gdbserver.thread_provider = provider
    return provider


def send_command(server, client, data):
    """Send a framed GDB command through the normal packet dispatcher."""
    reply = server.handle_message(client, server.create_rsp_packet(data))
    assert reply is not None and reply.startswith(b'$')
    return reply[1:].rsplit(b'#', 1)[0]


def monitor(server, client, command):
    data = b'qRcmd,' + command.encode().hex().encode()
    reply = send_command(server, client, data)
    return bytes.fromhex(reply.decode()).decode()


class TestGdbServerThreadReporting:
    def test_before_first_continue(self, gdbserver, gdbclient, rtos_provider):
        reply = send_command(gdbserver, gdbclient, b'?')
        assert reply.startswith(b'T05')
        assert b'thread:1;' in reply
        assert not rtos_provider.read_from_target
        assert not rtos_provider.queries.mock_calls

    def test_automatic_reporting(self, gdbserver, gdbclient, rtos_provider):
        reply = send_command(gdbserver, gdbclient, b'c')
        assert reply.startswith(b'T05')
        assert b'thread:7;' in reply
        rtos_provider.queries.is_enabled.assert_called()
        rtos_provider.queries.current_thread.assert_called()
        assert rtos_provider.read_from_target
        gdbclient.target_facade.set_context.assert_called_with(
            rtos_provider.thread.context)

    @pytest.mark.parametrize('after_reset', [False, True])
    def test_explicit_disable(
            self, gdbserver, gdbclient, rtos_provider, after_reset):
        response = monitor(gdbserver, gdbclient, 'threads disable')
        assert response.strip() == 'Threads disabled'
        if after_reset:
            # Model a reset after the initial bootloader Continue.
            send_command(gdbserver, gdbclient, b'c')
            notification = SimpleNamespace(event=Target.Event.POST_RESET)
            gdbserver.event_handler(notification)
        rtos_provider.queries.reset_mock()
        reply = send_command(gdbserver, gdbclient, b'c')
        assert reply.startswith(b'T05')
        assert b'thread:1;' in reply
        assert not rtos_provider.read_from_target
        assert not rtos_provider.queries.mock_calls
        gdbclient.target_facade.set_context.assert_called_with(
            gdbserver.target_context)

    def test_manual_enable(self, gdbserver, gdbclient, rtos_provider):
        response = monitor(gdbserver, gdbclient, 'threads disable')
        assert response.strip() == 'Threads disabled'
        assert b'thread:1;' in send_command(gdbserver, gdbclient, b'c')
        response = monitor(gdbserver, gdbclient, 'threads enable')
        assert response.strip() == 'Threads enabled'
        rtos_provider.queries.reset_mock()
        reply = send_command(gdbserver, gdbclient, b'c')
        assert reply.startswith(b'T05')
        assert b'thread:7;' in reply
        rtos_provider.queries.is_enabled.assert_called()
        rtos_provider.queries.current_thread.assert_called()
