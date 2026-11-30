# pyOCD debugger
# Copyright (c) 2025-2026 Arm Limited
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

from __future__ import annotations

import logging
import sys
import time
import threading
from typing import Dict, Optional, Tuple, Type

from ..utility.compatibility import to_bytes_safe, to_str_safe
from ..core.session import Session
from .server import StreamServer
import os

class _StdioLogFilter(logging.Filter):
    """Prefix records with explicit STDIO core metadata, including core zero."""

    def filter(self, record: logging.LogRecord) -> bool:
        if not hasattr(record, 'core_number'):
            return True
        core = record.core_number
        try:
            message = record.getMessage()
        except Exception:
            message = str(record.msg)
        record.msg = "STDIO %s: %s" % (core if core is not None else '?', message)
        record.args = ()
        return True

LOG = logging.getLogger(__name__)
LOG.addFilter(_StdioLogFilter())

class StdioBase:
    """Abstract STDIO interface."""

    def __init__(self, session: Session = None, core=0) -> None:
        self._log = logging.LoggerAdapter(LOG, {'core_number': core})

    def write(self, data: bytes) -> int:
        return len(data)

    def read(self, max_bytes: int) -> bytes:
        return b""

    def shutdown(self) -> None:
        pass

    @property
    def info(self) -> str:
        return ""

class StdioOff(StdioBase):
    """STDIO backend that discards all input/output."""
    @property
    def info(self) -> str:
        return "off"

class StdioServer(StdioBase):
    """STDIO backend that uses a telnet server for reading from and writing to stdin/stdout."""

    def __init__(self, session: Session, core: int = 0) -> None:
        super().__init__(session, core)
        _stdio_ports = session.options.get('stdio_port')
        if isinstance(_stdio_ports, (list, tuple)):
            if len(_stdio_ports) <= core or _stdio_ports[core] is None:
                raise ValueError(f"STDIO: server for core {core} requires a port number in the 'stdio_port' list")
            stdio_port = _stdio_ports[core]
        else:
            stdio_port = _stdio_ports
            if stdio_port != 0:
                stdio_port += core
        serve_local_only = session.options.get('serve_local_only')

        self._server = StreamServer(
            port=stdio_port,
            serve_local_only=serve_local_only,
            name=f"STDIO {core}:",
            is_read_only=False,
        )

        if stdio_port == 0:
            stdio_port = self._server.port

        self._stdio_port = stdio_port

        # ToDo: consider waiting for client to connect
        # while self._server._connected_socket is None:
        #     time.sleep(0.1)

    def write(self, data: bytes) -> int:
        try:
            return self._server.write(data)
        except Exception as e:
            self._log.warning("Failed to write to telnet server (port=%d): %s", self._stdio_port, e)
            return 0

    def read(self, max_bytes: int) -> bytes:
        data = None
        try:
            data = self._server.read(max_bytes)
        except Exception as e:
            self._log.warning("Failed to read from telnet server (port=%d): %s", self._stdio_port, e)
        if data is None:
            return b""
        return bytes(data)

    def shutdown(self) -> None:
        try:
            self._server.stop()
        except Exception as e:
            self._log.warning("Failed to stop telnet server (port=%d): %s", self._stdio_port, e)

    @property
    def info(self) -> str:
        return f"server (port: {self._server.port})"

class StdioFile(StdioBase):
    """STDIO backend that reads from and writes to files."""

    def __init__(self, session: Session, core: int = 0) -> None:
        super().__init__(session, core)

        is_multi_core = len(session.board.target.cores) > 1
        # Get file paths from session options
        if session.options.is_set('stdio_file_out'):
            _stdio_file_out = session.options.get('stdio_file_out')
            if isinstance(_stdio_file_out, (list, tuple)):
                if len(_stdio_file_out) <= core or _stdio_file_out[core] is None:
                    raise ValueError(f"STDIO file for core {core} requires a valid output file path")
                stdio_file_out = _stdio_file_out[core]
            else:
                if is_multi_core:
                    root, ext = os.path.splitext(_stdio_file_out)
                    _stdio_file_out = root + f"_{core}" + ext
                stdio_file_out = _stdio_file_out
        else:
            # Default
            target_type = session.board.target_type
            stdio_file_out = f"{target_type}_{core}.out" if is_multi_core else f"{target_type}.out"

        stdio_file_in = None
        if session.options.is_set('stdio_file_in'):
            _stdio_file_in = session.options.get('stdio_file_in')
            if isinstance(_stdio_file_in, (list, tuple)):
                if len(_stdio_file_in) <= core or _stdio_file_in[core] is None:
                    self._log.debug("No input file configured")
                stdio_file_in = _stdio_file_in[core]
            else:
                if is_multi_core:
                    root, ext = os.path.splitext(_stdio_file_in)
                    _stdio_file_in = root + f"_{core}" + ext
                stdio_file_in = _stdio_file_in
        else:
            # Default
            target_type = session.board.target_type
            stdio_file_in = f"{target_type}_{core}.in" if is_multi_core else f"{target_type}.in"

        # Check if the folder exists for input/output files
        dir_out = os.path.dirname(stdio_file_out)
        self._fname_out =  os.path.basename(stdio_file_out)
        if dir_out and not os.path.exists(dir_out):
            raise FileNotFoundError(f"Directory {dir_out} for STDIO file {self._fname_out} does not exist")

        # Open files
        if stdio_file_in is not None and os.path.exists(stdio_file_in):
            self._input_file = open(stdio_file_in, 'rb')
            self._fname_in = os.path.basename(stdio_file_in)
        else:
            if stdio_file_in is None:
                self._log.debug("No input file configured; STDIN disabled")
            else:
                self._log.warning("Input file %r does not exist; STDIN disabled", stdio_file_in)
            self._input_file = None
            self._fname_in = None

        try:
            self._output_file = open(stdio_file_out, 'wb')
        except OSError as e:
            if self._input_file:
                self._input_file.close()
            raise IOError(f"Failed to open STDIO file {stdio_file_out}: {e}")

    def write(self, data: bytes) -> int:
        # Output file is valid - else exception raised in constructor
        bytes_written = self._output_file.write(data)
        return bytes_written

    def read(self, max_bytes: int) -> bytes:
        if self._input_file is None:
            return b""
        try:
            data = self._input_file.read(max_bytes)
            return data if data else b""
        except Exception:
            return b""

    def shutdown(self) -> None:
        if self._output_file:
            self._output_file.flush()
            self._output_file.close()
        if self._input_file:
            self._input_file.close()

    @property
    def info(self) -> str:
        if self._input_file is None:
            return f"file (file-out: {self._fname_out})"
        else:
            return f"file (file-out: {self._fname_out}, file-in: {self._fname_in})"

class StdioConsole(StdioBase):
    """STDIO backend that reads from and writes to the console (stdin/stdout)."""

    def __init__(self, session: Session, core: int = 0) -> None:
        super().__init__(session, core)
        # Prefer binary buffered streams (available in most cases).
        self._out_bin = getattr(sys.stdout, "buffer", None)
        self._in_bin = getattr(sys.stdin, "buffer", None)

        # Keep text streams, for fallback.
        self._out_text = sys.stdout
        self._in_text = sys.stdin

        # Reader thread setup for non-blocking stdin
        self._read_buffer = bytearray()
        self._buffer_lock = threading.Lock()
        self._stop_reader = threading.Event()

        # Start the reader thread
        self._reader_thread = threading.Thread(
            target=self._reader_worker,
            name=f"StdioConsole-Reader-{core}",
            daemon=True
        )
        self._reader_thread.start()

    def _reader_worker(self) -> None:
        """Background thread that reads from stdin and puts data in buffer."""
        while not self._stop_reader.is_set():
            try:
                # Read from binary stdin if available
                if self._in_bin is not None:
                    # Read one byte at a time to be responsive to stop event
                    data = self._in_bin.read(1)
                    if data:
                        with self._buffer_lock:
                            self._read_buffer.extend(data)
                    else:
                        time.sleep(0.01)
                else:
                    # Fallback: read from text stdin
                    char = self._in_text.read(1)
                    if char:
                        with self._buffer_lock:
                            self._read_buffer.extend(to_bytes_safe(char))
                    else:
                        time.sleep(0.01)
            except Exception as e:
                self._log.warning("Failed to read console input: %s; reader thread exiting", e)
                break

    def write(self, data: bytes) -> int:
        if self._out_bin is not None:
            try:
                written = self._out_bin.write(data)
                self._out_bin.flush()
                return written
            except Exception:
                # Fallback
                pass

        # Fallback: stdout has no .buffer, treat as text.
        try:
            text = to_str_safe(data)
            self._out_text.write(text)
            self._out_text.flush()
            # We still report how many *bytes* we consumed.
            return len(data)
        except Exception:
            return 0

    def read(self, max_bytes: int) -> bytes:
        with self._buffer_lock:
            if not self._read_buffer:
                return b""

            # Get all available data (up to max_bytes if specified)
            data = bytes(self._read_buffer[:max_bytes])
            # Remove the read data from buffer
            del self._read_buffer[:max_bytes]
            return data

    def shutdown(self) -> None:
        self._stop_reader.set()
        self._reader_thread.join(timeout=1.0)

    @property
    def info(self) -> str:
        return "console"

# Backend mapping
_BACKEND_CLASSES: Dict[str or bool, Type[StdioBase]] = {
     False:    StdioOff,
    "off":     StdioOff,
    "server":  StdioServer,
    "telnet":  StdioServer,
    "file":    StdioFile,
    "console": StdioConsole
}

class StdioHandler(StdioBase):
    """
        Per-core STDIO handler that builds its backend(s) from session options.
    """

    def __init__(self, session: Session, core: int = 0, eot_enabled: bool = False) -> None:
        super().__init__(session, core)
        if session.options.is_set('stdio_mode'):
            _stdio_mode = session.options.get('stdio_mode')
            if isinstance(_stdio_mode, (list, tuple)):
                if len(_stdio_mode) <= core or _stdio_mode[core] is None:
                    raise ValueError(f"STDIO mode for core {core} requires a 'stdio_mode'")
                stdio_mode = _stdio_mode[core]
            else:
                stdio_mode = _stdio_mode
        else:
            stdio_mode = session.options.get('semihost_console_type')

        if stdio_mode not in _BACKEND_CLASSES:
            self._log.warning("Invalid mode %r; defaulting to 'off'", stdio_mode)
            stdio_mode = "off"
        else:
            self._log.debug("Mode: %s", stdio_mode)

        self._mode = stdio_mode
        self._core = core

        # Get the backend class
        backend_class = _BACKEND_CLASSES.get(self._mode)

        # Instantiate the backend
        self._backend = backend_class(session, self._core)

        # EOT signalling
        if self._mode == "off":
            # EOT handling makes no sense with no output
            self._eot_enabled = False
        else:
            self._eot_enabled = eot_enabled
        self._eot_event = threading.Event()
        self._eot_seen = False

    # StdioBackend API: forward to the chosen backend
    def write(self, data) -> int:
        """Write data to stdout.

        If EOT (0x04) is detected, data is trimmed at EOT position.
        Data at and after EOT is discarded. EOT event is set only after
        all data before EOT has been successfully written.

        Args:
            data: String or bytes to write.

        Returns:
            Number of bytes written.
        """
        if not data:
            return 0

        # Convert to bytes if needed
        data_bytes = to_bytes_safe(data)

        if self._eot_enabled:
            # Check for EOT and trim data if found
            data_to_write, eot_found = self._eot_handler(data_bytes)
        else:
            data_to_write = data_bytes
            eot_found = False

        # Write the data (before EOT, if any)
        if data_to_write:
            bytes_written = self._backend.write(data_to_write)
        else:
            bytes_written = 0

        # Only set EOT after successful write
        if self._eot_enabled and eot_found:
            self._set_eot()

        return bytes_written

    def read(self, max_bytes: int) -> bytes:
        if max_bytes <= 0:
            return b""
        return self._backend.read(max_bytes)

    def shutdown(self) -> None:
        self._backend.shutdown()

    @property
    def info(self) -> str:
        return self._backend.info

    # EOT Handling
    @property
    def eot_event(self) -> threading.Event:
        """Event that becomes set when 0x04 is first seen."""
        return self._eot_event

    @property
    def eot_seen(self) -> bool:
        """Whether 0x04 has been seen on stdout/stderr."""
        return self._eot_seen

    def wait_for_eot(self, timeout: Optional[float] = None) -> bool:
        """Block until EOT (0x04) seen or timeout.

        Returns True if EOT occurred, False on timeout.
        """
        if not self._eot_enabled:
            return False
        return self._eot_event.wait(timeout)

    def _eot_handler(self, data: bytes) -> Tuple[bytes, bool]:
        """ Check for EOT (0x04) in data and trim if found.
            Tuple of (data_to_write, eot_found):
                - data_to_write: Data before EOT (or full data if no EOT)
                - eot_found: True if EOT was detected
        """
        if self._eot_seen:
            # EOT already seen - should we even be here?
            self._log.debug("Data received after EOT (0x04); discarding")
            return b"", False

        # Look for EOT character
        eot_index = data.find(b"\x04")

        if eot_index == -1:
            # No EOT found - return all data
            return data, False

        # EOT found - trim data at EOT position
        data_before_eot = data[:eot_index]
        self._log.debug("EOT (0x04) detected")

        return data_before_eot, True

    def _set_eot(self) -> None:
        """Mark EOT as seen and set the event.

        Called only after data before EOT has been successfully written.
        """
        if not self._eot_seen:
            self._eot_seen = True
            self._eot_event.set()
