# pyOCD debugger
# Copyright (c) 2015,2018-2019,2026 Arm Limited
# Copyright (c) 2022 Chris Reed
# Copyright (c) 2026 Aamir Abdul Azeez
# Copyright (c) 2026 Andrew Jessop
# Copyright (c) 2026 Ying-Chun Lee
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

import argparse
from unittest.mock import MagicMock, Mock

import pytest
from pyocd.utility.compatibility import to_bytes_safe

from pyocd.utility.cmdline import (
    split_command_line,
    convert_vector_catch,
    VECTOR_CATCH_CHAR_MAP,
    convert_session_options,
    )
from pyocd.__main__ import PyOCDTool
from pyocd.core.target import Target
from pyocd.target import normalise_target_type_name
from pyocd.subcommands.commander_cmd import CommanderSubcommand
from pyocd.subcommands.load_cmd import LoadSubcommand


class TestCommanderSubcommand:
    @pytest.mark.parametrize("exit_code", [0, 1, 2, 3, 4])
    def test_exit_code(self, monkeypatch, exit_code):
        args = argparse.Namespace(commands=None)
        commander = Mock()
        commander.return_value.run.return_value = exit_code
        monkeypatch.setattr("pyocd.subcommands.commander_cmd.PyOCDCommander", commander)

        assert CommanderSubcommand(args).invoke() == exit_code
        commander.assert_called_once_with(args, None)
        commander.return_value.run.assert_called_once_with()

@pytest.mark.parametrize("command", ["commander", "erase", "load", "gdbserver", "info", "reset", "rtt", "run"])
class TestConnectMode:
    @pytest.mark.parametrize("mode", ["under_reset", "asdf"])
    def test_reject_invalid_mode(self, command, mode, capsys):
        parser = PyOCDTool().build_parser()
        with pytest.raises(SystemExit) as error:
            parser.parse_args([command, "--connect", mode])
        assert error.value.code == 2
        diagnostic = capsys.readouterr().err
        assert mode in diagnostic
        for allowed in ("halt", "pre-reset", "under-reset", "attach"):
            assert allowed in diagnostic

    def test_supported_modes_and_default(self, command):
        parser = PyOCDTool().build_parser()
        assert parser.parse_args([command]).connect_mode is None
        for mode in ("halt", "pre-reset", "under-reset", "attach"):
            assert parser.parse_args([command, "--connect", mode]).connect_mode == mode
            assert parser.parse_args([command, "-M", mode]).connect_mode == mode


class TestLoadSubcommand:
    @pytest.fixture
    def load(self, monkeypatch, tmp_path):
        """Run the load subcommand with --cbuild-run against a mocked session and programmer."""
        monkeypatch.chdir(tmp_path)
        (tmp_path / "out").mkdir()
        for name in ("out/app.hex", "boot.hex", "data.bin"):
            (tmp_path / name).write_bytes(b"")
        session = MagicMock()
        session.options.get.return_value = "off"
        session.target.get_output.return_value = {
            str((tmp_path / "out/app.hex").resolve()): ("hex", 0x1000, None),
            }
        programmer = Mock()
        monkeypatch.setattr("pyocd.subcommands.load_cmd.ConnectHelper.session_with_chosen_probe",
                            Mock(return_value=session))
        monkeypatch.setattr("pyocd.subcommands.load_cmd.FileProgrammer", Mock(return_value=programmer))

        def run(*files):
            args = PyOCDTool().build_parser().parse_args(["load", "--cbuild-run", "app.cbuild-run.yml", *files])
            assert LoadSubcommand(args).invoke() == 0
            return [(call.args[0], call.kwargs["file_format"], call.kwargs["base_address"])
                    for call in programmer.add_file.call_args_list]
        return run

    def test_cbuild_run_output(self, load, tmp_path):
        assert load() == [(str((tmp_path / "out/app.hex").resolve()), "hex", 0x1000)]

    def test_cbuild_run_output_relative_path(self, load, tmp_path):
        assert load("out/app.hex") == [(str((tmp_path / "out/app.hex").resolve()), "hex", 0x1000)]

    def test_file_not_in_cbuild_run_output(self, load, tmp_path):
        assert load("boot.hex", "data.bin@0x8000") == [
            (str((tmp_path / "boot.hex").resolve()), None, None),
            (str((tmp_path / "data.bin").resolve()), None, 0x8000),
            ]


class TestSplitCommandLine(object):
    def test_split(self):
        assert split_command_line('foo') == ['foo']
        assert split_command_line(['foo']) == ['foo']
        assert split_command_line('foo bar') == ['foo', 'bar']
        assert split_command_line(['foo bar']) == ['foo', 'bar']

    def test_split_strings(self):
        assert split_command_line('"foo"') == ['foo']
        assert split_command_line('"foo bar"') == ['foo bar']
        assert split_command_line(['"foo"']) == ['foo']
        assert split_command_line('a "b c" d') == ['a', "b c", 'd']
        assert split_command_line("'foo bar'") == ['foo bar']

    def test_split_whitespace(self):
        assert split_command_line('a b') == ['a', 'b']
        assert split_command_line('a\tb') == ['a', 'b']
        assert split_command_line('a\rb') == ['a', 'b']
        assert split_command_line('a\nb') == ['a', 'b']
        assert split_command_line('a   \tb') == ['a', 'b']

    @pytest.mark.parametrize(("input", "result"), [
        (r'\h\e\l\l\o', ['hello']),
        (r'"\"hello\""', ['"hello"']),
        ('x "a\\"b" y', ['x', 'a"b', 'y']),
        ('hello"there"', ['hello', 'there']),
        (r"'raw\string'", [r'raw\string']),
        ('"foo said \\"hi\\"" and \'C:\\baz\'', ['foo said "hi"', 'and', 'C:\\baz']),
        ("foo;bar", ["foo", ";", "bar"]),
        ])
    def test_em(self, input, result):
        assert split_command_line(input) == result

    # ;!@#$%^&*()+=[]{}|<>,?
    @pytest.mark.parametrize("sep",
        list(c for c in ';!@#$%^&*()+=[]{}|<>,?')
        )
    def test_word_separators(self, sep):
        assert split_command_line(f"foo{sep}bar") == ["foo", sep, "bar"]
        assert split_command_line(f"foo{sep} bar") == ["foo", sep, "bar"]
        assert split_command_line(f"foo {sep}bar") == ["foo", sep, "bar"]
        assert split_command_line(f"foo {sep} bar") == ["foo", sep, "bar"]

class TestConvertVectorCatch(object):
    def test_none_str(self):
        assert convert_vector_catch('none') == 0

    def test_all_str(self):
        assert convert_vector_catch('all') == Target.VectorCatch.ALL

    def test_none_b(self):
        assert convert_vector_catch(b'none') == 0

    def test_all_b(self):
        assert convert_vector_catch(b'all') == Target.VectorCatch.ALL

    @pytest.mark.parametrize(("vc", "msk"),
        list(VECTOR_CATCH_CHAR_MAP.items()))
    def test_vc_str(self, vc, msk):
        assert convert_vector_catch(vc) == msk

    @pytest.mark.parametrize(("vc", "msk"),
        [(to_bytes_safe(x), y) for x, y in VECTOR_CATCH_CHAR_MAP.items()])
    def test_vc_b(self, vc, msk):
        assert convert_vector_catch(vc) == msk

class TestConvertSessionOptions(object):
    def test_empty(self):
        assert convert_session_options([]) == {}

    def test_unknown_option(self):
        # No value.
        assert convert_session_options(['dumkopf']) == {}
        # With a value
        assert convert_session_options(['dumkopf=123']) == {'dumkopf': "123"}

    def test_bool(self):
        assert convert_session_options(['auto_unlock']) == {'auto_unlock': True}
        assert convert_session_options(['no-auto_unlock']) == {'auto_unlock': False}
        assert convert_session_options(['auto_unlock=1']) == {'auto_unlock': True}
        assert convert_session_options(['auto_unlock=true']) == {'auto_unlock': True}
        assert convert_session_options(['auto_unlock=yes']) == {'auto_unlock': True}
        assert convert_session_options(['auto_unlock=on']) == {'auto_unlock': True}
        assert convert_session_options(['auto_unlock=0']) == {'auto_unlock': False}
        assert convert_session_options(['auto_unlock=false']) == {'auto_unlock': False}
        assert convert_session_options(['auto_unlock=True']) == {'auto_unlock': True}
        assert convert_session_options(['auto_unlock=False']) == {'auto_unlock': False}
        assert convert_session_options(['auto_unlock=YES']) == {'auto_unlock': True}
        assert convert_session_options(['auto_unlock=oFF']) == {'auto_unlock': False}
        assert convert_session_options(['auto_unlock=anything-goes-here']) == {}

    def test_noncasesense(self):
        # Test separate paths for with and without a value.
        assert convert_session_options(['AUTO_Unlock']) == {'auto_unlock': True}
        assert convert_session_options(['AUTO_Unlock=0']) == {'auto_unlock': False}

    def test_int(self):
        # Non-bool with no value is ignored (and logged).
        assert convert_session_options(['frequency']) == {}
        # Invalid int value is ignored and logged
        assert convert_session_options(['frequency=abc']) == {}
        # Ignore with no- prefix
        assert convert_session_options(['no-frequency']) == {}
        # Valid int
        assert convert_session_options(['frequency=1000']) == {'frequency': 1000}
        # Valid hex int
        assert convert_session_options(['frequency=0x40']) == {'frequency': 64}

    def test_str(self):
        # Ignore with no value
        assert convert_session_options(['test_binary']) == {}
        # Ignore with no- prefix
        assert convert_session_options(['no-test_binary']) == {}
        # Valid
        assert convert_session_options(['test_binary=abc']) == {'test_binary': 'abc'}

    def test_option_alias(self):
        assert convert_session_options(['telnet_mode=file']) == {'stdio_mode': 'file'}
        assert convert_session_options(['telnet_port=4445']) == {'stdio_port': 4445}

class TestTargetTypeNormalisation:
    def test_passthrough(self):
        assert normalise_target_type_name("foobar") == "foobar"
        assert normalise_target_type_name("foo123bar") == "foo123bar"
        assert normalise_target_type_name("foo_bar") == "foo_bar"

    def test_lower(self):
        assert normalise_target_type_name("TARGET") == "target"
        assert normalise_target_type_name("BIGtarget") == "bigtarget"
        assert normalise_target_type_name("someTARGET123") == "sometarget123"

    def test_trans(self):
        assert normalise_target_type_name("foo-bar") == "foo_bar"
        assert normalise_target_type_name("foo--bar") == "foo_bar"
        assert normalise_target_type_name("foo!@#$%^&*()x") == "foo_x"

