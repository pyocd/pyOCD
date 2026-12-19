# pyOCD debugger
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

"""Compatibility names and device-declared processor names, without hardware."""

import io
import logging
from dataclasses import FrozenInstanceError
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import yaml

from pyocd.core import core_target
from pyocd.coresight import core_ids, component_ids
from pyocd.coresight.ap import APv1Address, APv2Address
from pyocd.coresight.coresight_target import CoreSightTarget
from pyocd.coresight.cortex_m import CortexM
from pyocd.coresight.cortex_m_v8m import CortexM_v8M
from pyocd.coresight.dwt import DWTv2
from pyocd.coresight.fpb import FPB
from pyocd.coresight.itm import ITM
from pyocd.coresight.rom_table import CoreSightComponentID
from pyocd.coresight.tpiu import TPIU
from pyocd.target.csolution import cbuild_run
from pyocd.target.csolution.cbuild_run import CbuildRun, CbuildRunTargetMethods
from pyocd.target.pack import cmsis_pack, pack_target

from .test_rom_table import MockCoreSight, MockCoreSightComponent


@pytest.fixture
def make_core():
    def create(implementer=0x63, part=0xD25, core_class=CortexM_v8M,
               ap_address=None, core_num=0, registers=None):
        session = MagicMock()
        session.options.get.return_value = False
        ap = MagicMock()
        ap.address = ap_address if ap_address is not None else APv1Address(0)
        core = core_class(session, ap, core_num=core_num)
        # Synthetic r1p2 CPUID; feature registers default to zero.
        values = {core.CPUID: (implementer << 24) | (1 << 20) | (0xF << 16) | (part << 4) | 2}
        values.update(registers or {})

        def read32(address, now=True):
            value = values.get(address, 0)
            return value if now else lambda: value

        core.read32 = MagicMock(side_effect=read32)
        core._read_core_type()
        return core

    return create


@pytest.fixture
def make_pack_device():
    def create(processors, debugs='<debug __ap="0"/>', extra='', version='1.0.0'):
        pack = MagicMock()
        pack.pack_path = f'/selected/Example_DFP/{version}'
        pdsc = io.BytesIO(f'''
            <package>
              <vendor>Example</vendor><name>Example_DFP</name>
              <releases><release version="{version}"/></releases>
              <devices><family Dvendor="Example" Dfamily="ExampleFamily">
                <device Dname="ExampleDevice">
                  {processors}{debugs}{extra}
                </device>
              </family></devices>
            </package>
            '''.encode())
        return cmsis_pack.CmsisPackDescription(pack, pdsc).devices[0]

    return create


@pytest.fixture
def bind_pack_core(monkeypatch):
    add_core = MagicMock()
    monkeypatch.setattr(CoreSightTarget, 'add_core', add_core)

    def bind(device, core):
        target = SimpleNamespace(_pack_device=device, cores={core.core_number: core})
        pack_target._PackTargetMethods._pack_target_add_core(target, core)
        pack_target._PackTargetMethods._pack_target_update_processor_name(target)
        return target

    return bind


@pytest.fixture
def make_cbuild_run(tmp_path, monkeypatch):
    monkeypatch.setenv('CMSIS_PACK_ROOT', str(tmp_path / 'packs'))

    def create(processors=None, topology=None, memory=None):
        data = {
            'device': 'Example::ExampleDevice',
            'device-pack': 'Example::Example_DFP@2.0.0',
            'debugger': {'name': 'pyOCD', 'protocol': 'swd', 'clock': 1000000},
            'output': [],
            'system-resources': {'processors': processors, 'memory': memory or []},
            'debug-topology': topology or {},
        }
        path = tmp_path / 'example.cbuild-run.yml'
        path.write_text(yaml.safe_dump({'cbuild-run': data}), encoding='utf-8')
        return CbuildRun(str(path))

    return create


@pytest.fixture
def bind_cbuild_core(monkeypatch):
    monkeypatch.setattr(CoreSightTarget, 'add_core', MagicMock())

    def bind(device, core):
        target = SimpleNamespace(_cbuild_device=device, cores={core.core_number: core})
        CbuildRunTargetMethods._cbuild_target_add_core(target, core)
        CbuildRunTargetMethods._cbuild_target_update_processor_name(target)
        return target

    return bind


def topology_for(*pnames):
    return {
        'processors': [{'pname': pname, 'apid': i} for i, pname in enumerate(pnames)],
        'debugports': [{'dpid': 0, 'accessports': [
            {'apid': i, 'index': i} for i in range(len(pnames))
        ]}],
    }


def test_legacy_constant_is_importable():
    from pyocd.coresight.core_ids import ARM_China_StarMC3, ARM_CortexM42
    assert ARM_China_StarMC3 == ARM_CortexM42 == 0xD25


def test_legacy_core_name(make_core):
    assert core_ids.CORE_TYPE_NAME[(0x63, 0xD25)] == 'Star-MC3'
    assert make_core().name == 'Star-MC3'


@pytest.mark.parametrize('name', ['Star-MC3', 'Cortex-M42', 'star-mc3', ' cortex-m42 '])
def test_shared_core_name_aliases(make_core, name):
    core = make_core()
    assert core.name_aliases == frozenset({'Star-MC3', 'Cortex-M42'})
    assert core.matches_name(name)
    assert not core.matches_name('Cortex-M52')
    assert not core.matches_name('cpu0')


@pytest.mark.parametrize('core_class,implementer,part,name', [
    (CortexM, 0x41, 0xC24, 'Cortex-M4'),
    (CortexM_v8M, 0x63, 0xD24, 'Cortex-M52'),
    (CortexM_v8M, 0x63, 0x132, 'Star-MC1'),
])
def test_other_core_names_unchanged(make_core, core_class, implementer, part, name):
    core = make_core(implementer, part, core_class)
    assert core.name == name
    assert core.name_aliases == frozenset({name})
    assert core.matches_name(name.lower())
    assert not core.matches_name('Cortex-M42')


def test_unknown_cpuid_has_no_product_name(make_core):
    core = make_core(part=0xFFF)
    assert core.name == 'Unknown (CPUID=0x631ffff2)'
    assert core.name_aliases == frozenset({core.name})
    assert core.product_name is None
    assert core.product_name_source is None


def test_declared_name_does_not_override_hardware_or_log(make_core, caplog):
    core = make_core(registers={CortexM_v8M.ISAR0: 3 << CortexM_v8M.ISAR0_CMPBRANCH_SHIFT})
    core.set_product_name('Cortex-M42')
    assert core.name == 'Star-MC3'
    assert core.core_type == 0xD25
    assert core.architecture == core_ids.CoreArchitecture.ARMv8M_MAIN
    assert core.architecture_version == (8, 1)
    assert not core.matches_name('cpu0')
    with caplog.at_level(logging.INFO):
        core._log_core_description()
    assert caplog.messages == ['CPU core #0: Star-MC3 r1p2, v8.1-M architecture']


def test_base_core_product_name_is_optional():
    core = core_target.CoreTarget(MagicMock())
    assert core.product_name is None
    assert core.product_name_source is None
    source = core_target.CoreProductNameSource('pack', '/selected.pack', 'ExampleDevice', 'Example::DFP@1.0')
    core.set_product_name('Cortex-M42', source)
    assert core.product_name == 'Cortex-M42'
    assert core.product_name_source == source
    with pytest.raises(FrozenInstanceError):
        source.kind = 'cbuild-run'
    core.set_product_name(None, source)
    assert core.product_name is None
    assert core.product_name_source is None


@pytest.mark.parametrize('name,devtype,archid,factory', [
    ('PMU', 0x16, 0x0A06, None),
    ('EWIC', 0, 0x0A07, None),
    ('ITM', 0x43, 0x1A01, ITM.factory),
    ('DWT', 0, 0x1A02, DWTv2.factory),
    ('BPU', 0, 0x1A03, FPB.factory),
    ('CTI', 0x14, 0x1A14, None),
    ('SCS', 0, 0x2A04, CortexM_v8M.factory),
    ('TPIU', 0x11, 0, TPIU.factory),
    ('ETM', 0x13, 0x4A13, None),
])
def test_component_ids_factories_and_legacy_description(name, devtype, archid, factory):
    assert component_ids.ARM_CHINA_ID == 0xA75
    # Synthetic PIDR with Arm China's JEP106 continuation/code, not CPUID implementer.
    pidr = (0xA << 32) | (0x75 << 12) | (1 << 19) | 0xD25
    component = MockCoreSightComponent(0xE000E000, cidr=0xB105900D, pidr=pidr,
            devtype=devtype, devarch=(0xA75 << 21) | (1 << 20) | archid if archid else 0)
    cmpid = CoreSightComponentID(None, MockCoreSight([component]), 0xE000E000)
    cmpid.read_id_registers()
    assert cmpid.valid
    assert cmpid.designer == 0xA75
    assert cmpid.part == 0xD25
    assert cmpid.name == name
    assert cmpid.factory == factory
    assert cmpid.product_name == 'Star-MC3'
    assert f':{name} Star-MC3 class=' in repr(cmpid)


@pytest.mark.parametrize('dcore', ['Star-MC3', 'Cortex-M42'])
@pytest.mark.parametrize('pname', [None, 'cpu0'])
def test_pack_dcore_is_separate_from_instance_name(make_pack_device, make_core, bind_pack_core, dcore, pname):
    pname_attr = f'Pname="{pname}"' if pname else ''
    device = make_pack_device(f'<processor {pname_attr} Dcore="{dcore}"/>')
    key = pname or dcore
    proc = device.processors_map[key]
    assert proc.name == key
    assert proc.dcore == dcore
    core = make_core()
    bind_pack_core(device, core)
    assert core.name == 'Star-MC3'
    assert core.product_name == dcore
    assert core.node_name == key
    assert list(device.processors_map) == [key]


def test_inherited_and_overridden_dcore():
    pdsc = io.BytesIO(b'''
        <package><name>Example_DFP</name><devices>
          <family Dvendor="Example" Dfamily="Family">
            <processor Pname="cpu0" Dcore="Star-MC3"/>
            <subFamily DsubFamily="SubFamily">
              <processor Pname="cpu0" Dclock="1000000"/>
              <device Dname="Device">
                <processor Pname="cpu0"/>
                <variant Dvariant="NewName"><processor Pname="cpu0" Dcore="Cortex-M42"/></variant>
                <variant Dvariant="Inherited"><processor Pname="cpu0" Dclock="2000000"/></variant>
              </device>
            </subFamily>
          </family>
        </devices></package>
        ''')
    devices = {d.part_number: d for d in cmsis_pack.CmsisPackDescription(None, pdsc).devices}
    assert devices['Device'].processors_map['cpu0'].dcore == 'Star-MC3'
    assert devices['NewName'].processors_map['cpu0'].dcore == 'Cortex-M42'
    assert devices['Inherited'].processors_map['cpu0'].dcore == 'Star-MC3'
    assert all(list(d.processors_map) == ['cpu0'] for d in devices.values())


@pytest.mark.parametrize('processors', [
    '', '<processor Pname="cpu0"/>', '<processor Pname="cpu0" Dcore=""/>',
    '<processor Pname="cpu0" Dcore="   "/>',
])
def test_missing_dcore_is_not_inferred_from_pname(make_pack_device, make_core, bind_pack_core, processors):
    device = make_pack_device(processors)
    bind_pack_core(device, core := make_core())
    assert core.product_name is None
    assert core.product_name_source is None
    assert all(proc.dcore is None for proc in device.processors_map.values())


def test_pack_multicore_binding_and_routing(make_pack_device, make_core, bind_pack_core):
    device = make_pack_device(
        '<processor Pname="cpu0" Dcore="Star-MC3"/><processor Pname="cpu1" Dcore="Cortex-M42"/>',
        '<debug Pname="cpu0" __ap="0"/><debug Pname="cpu1" __ap="1"/>',
        '''<memory name="ROM" start="0" size="0x1000" access="rx" Pname="cpu0"/>
           <sequences><sequence name="ResetProcessor" Pname="cpu0"><block>__var test = 0;</block></sequence></sequences>''')
    original_map = device.memory_map
    original_attributes = [dict(region.attributes) for region in original_map.regions]
    core0 = make_core()
    core1 = make_core(ap_address=APv1Address(1), core_num=1)
    bind_pack_core(device, core0)
    bind_pack_core(device, core1)
    assert (core0.product_name, core1.product_name) == ('Star-MC3', 'Cortex-M42')
    assert (core0.node_name, core1.node_name) == ('cpu0', 'cpu1')
    assert set(device.processors_map) == {'cpu0', 'cpu1'}
    # Preserve the existing pack memory parser's attributes, including its Pname limitations.
    assert device.memory_map is original_map
    assert [dict(region.attributes) for region in original_map.regions] == original_attributes
    assert {seq.pname for seq in device.sequences} == {'cpu0'}


def test_ambiguous_pack_ap_does_not_guess_product(make_pack_device, make_core, bind_pack_core):
    device = make_pack_device(
        '<processor Pname="cpu0" Dcore="Star-MC3"/><processor Pname="cpu1" Dcore="Cortex-M42"/>',
        '<debug Pname="cpu0" __ap="0"/><debug Pname="cpu1" __ap="0"/>')
    bind_pack_core(device, core := make_core())
    assert core.product_name is None
    assert core.product_name_source is None
    assert set(device.processors_map) == {'cpu0', 'cpu1'}


@pytest.mark.parametrize('version', ['1.0.0', '2.0.0'])
def test_selected_pack_name_source(make_pack_device, make_core, bind_pack_core, monkeypatch, version):
    monkeypatch.setattr(pack_target.ManagedPacks, 'get_installed_targets',
                        MagicMock(side_effect=AssertionError('must not scan other packs')))
    device = make_pack_device('<processor Pname="cpu0" Dcore="Cortex-M42"/>', version=version)
    bind_pack_core(device, core := make_core())
    source = core.product_name_source
    assert source.kind == 'pack'
    assert source.path == device.pack_path
    assert source.device == 'ExampleDevice'
    assert source.pack == f'Example::Example_DFP@{version}'


@pytest.mark.parametrize('address,accessport', [
    (APv1Address(2, 1), '<accessportV1 __apid="10" __dp="1" index="2"/>'),
    (APv2Address(0x10000, 1), '<accessportV2 __apid="10" __dp="1" address="0x10000"/>'),
])
def test_pack_product_name_binding_respects_dp_and_apid(make_pack_device, make_core, bind_pack_core,
                                                      address, accessport):
    device = make_pack_device('<processor Pname="cpu0" Dcore="Cortex-M42"/>',
        '<debugport __dp="1"/>' + accessport + '<debug Pname="cpu0" __apid="10"/>')
    bind_pack_core(device, core := make_core(ap_address=address))
    assert core.node_name == 'cpu0'
    assert core.product_name == 'Cortex-M42'
    assert core.product_name_source.kind == 'pack'


@pytest.mark.parametrize('module', [cmsis_pack, cbuild_run])
def test_processor_info_positional_arguments_remain_compatible(module):
    proc = module.ProcessorInfo('cpu0', 1, 2, APv1Address(3), 0x1000, 'cpu.svd', 'ResetProcessor')
    assert (proc.name, proc.unit, proc.total_units) == ('cpu0', 1, 2)
    assert proc.default_reset_sequence == 'ResetProcessor'
    assert proc.dcore is None


def test_cbuild_product_names_match_pname_not_list_order(make_cbuild_run, make_core, bind_cbuild_core):
    device = make_cbuild_run([
        {'pname': 'cpu1', 'core': 'CM42'},
        {'pname': 'cpu0', 'core': 'Star-MC3'},
    ], topology_for('cpu0', 'cpu1'))
    cores = [make_core(), make_core(ap_address=APv1Address(1), core_num=1)]
    for core in cores:
        bind_cbuild_core(device, core)
    assert [core.product_name for core in cores] == ['Star-MC3', 'CM42']
    assert [core.node_name for core in cores] == ['cpu0', 'cpu1']
    assert set(device.processors_map) == {'cpu0', 'cpu1'}
    assert all(core.name == 'Star-MC3' for core in cores)
    assert all(core.product_name_source.kind == 'cbuild-run' for core in cores)
    assert all(core.product_name_source.path == device._cbuild_run_path for core in cores)
    assert all(core.product_name_source.pack == 'Example::Example_DFP@2.0.0' for core in cores)


@pytest.mark.parametrize('topology', [{}, topology_for('cpu0')])
def test_single_unnamed_cbuild_declaration(make_cbuild_run, make_core, bind_cbuild_core, topology):
    device = make_cbuild_run([{'core': 'CM42'}], topology)
    bind_cbuild_core(device, core := make_core())
    assert core.product_name == 'CM42'
    assert core.node_name == ('cpu0' if topology else 'Star-MC3')


@pytest.mark.parametrize('processors', [
    None, [], 'invalid', [None], [{'pname': 'cpu0'}], [{'pname': 'cpu1', 'core': 'CM42'}],
    [{'pname': 'cpu0', 'core': None}], [{'pname': 'cpu0', 'core': ''}], [{'pname': 'cpu0', 'core': '   '}],
    [{'pname': 'cpu0', 'core': 42}],
    [{'pname': 'cpu0', 'core': 'CM42'}, {'pname': 'cpu0', 'core': 'Star-MC3'}],
])
def test_missing_or_ambiguous_cbuild_type_stays_empty(make_cbuild_run, make_core, bind_cbuild_core, processors):
    device = make_cbuild_run(processors, topology_for('cpu0'))
    bind_cbuild_core(device, core := make_core())
    assert core.node_name == 'cpu0'
    assert core.product_name is None
    assert core.product_name_source is None


def test_legacy_cbuild_without_system_resources(make_cbuild_run, make_core, bind_cbuild_core):
    device = make_cbuild_run(topology=topology_for('cpu0'))
    device._data.pop('system-resources')
    bind_cbuild_core(device, core := make_core())
    assert core.node_name == 'cpu0'
    assert core.product_name is None
    assert core.product_name_source is None


def test_unnamed_cbuild_type_is_not_copied_to_multiple_cores(make_cbuild_run, make_core, bind_cbuild_core):
    device = make_cbuild_run([{'core': 'CM42'}], topology_for('cpu0', 'cpu1'))
    for i in range(2):
        bind_cbuild_core(device, core := make_core(ap_address=APv1Address(i), core_num=i))
        assert core.product_name is None


@pytest.mark.parametrize('ap_address,accessport', [
    (APv1Address(0, 1), {'apid': 1, 'index': 0}),
    (APv2Address(0x10000, 1), {'apid': 1, 'address': 0x10000}),
])
def test_cbuild_binding_respects_dp_and_ap_addresses(make_cbuild_run, make_core, bind_cbuild_core,
                                                   ap_address, accessport):
    topology = topology_for('cpu0', 'cpu1')
    topology['debugports'] = [
        {'dpid': 0, 'accessports': [{'apid': 0, 'index': 0}]},
        {'dpid': 1, 'accessports': [accessport]},
    ]
    device = make_cbuild_run([
        {'pname': 'cpu0', 'core': 'Star-MC3'}, {'pname': 'cpu1', 'core': 'CM42'},
    ], topology)
    bind_cbuild_core(device, core := make_core(ap_address=ap_address))
    assert core.node_name == 'cpu1'
    assert core.product_name == 'CM42'


def test_ambiguous_cbuild_ap_does_not_guess_product(make_cbuild_run, make_core, bind_cbuild_core):
    topology = topology_for('cpu0', 'cpu1')
    topology['debugports'][0]['accessports'][1]['index'] = 0
    device = make_cbuild_run([
        {'pname': 'cpu0', 'core': 'Star-MC3'}, {'pname': 'cpu1', 'core': 'CM42'},
    ], topology)
    bind_cbuild_core(device, core := make_core())
    assert core.product_name is None
    assert core.product_name_source is None


def test_duplicate_cbuild_apid_does_not_guess_product(make_cbuild_run, make_core, bind_cbuild_core):
    topology = topology_for('cpu0', 'cpu1')
    topology['processors'][1]['apid'] = 0
    device = make_cbuild_run([
        {'pname': 'cpu0', 'core': 'Star-MC3'}, {'pname': 'cpu1', 'core': 'CM42'},
    ], topology)
    bind_cbuild_core(device, core := make_core())
    assert core.product_name is None
    assert core.product_name_source is None


def test_duplicate_cbuild_accessport_id_does_not_guess_product(make_cbuild_run, make_core, bind_cbuild_core):
    topology = topology_for('cpu0')
    topology['debugports'][0]['accessports'].append({'apid': 0, 'index': 1})
    device = make_cbuild_run([{'pname': 'cpu0', 'core': 'CM42'}], topology)
    bind_cbuild_core(device, core := make_core(ap_address=APv1Address(1)))
    assert core.product_name is None
    assert core.product_name_source is None


def test_duplicate_cbuild_pname_does_not_guess_product(make_cbuild_run, make_core, bind_cbuild_core):
    device = make_cbuild_run([{'pname': 'cpu0', 'core': 'CM42'}], topology_for('cpu0', 'cpu0'))
    bind_cbuild_core(device, core := make_core(ap_address=APv1Address(1)))
    assert core.product_name is None
    assert core.product_name_source is None


def test_unmapped_cbuild_topology_does_not_brand_fallback_core(make_cbuild_run, make_core, bind_cbuild_core):
    topology = topology_for('cpu0')
    topology['processors'][0]['apid'] = 99
    device = make_cbuild_run([{'core': 'CM42'}], topology)
    bind_cbuild_core(device, core := make_core())
    assert core.product_name is None
    assert core.product_name_source is None


def test_cbuild_product_name_does_not_rewrite_memory_pname(make_cbuild_run, make_core, bind_cbuild_core):
    device = make_cbuild_run([{'pname': 'cpu0', 'core': 'CM42'}], topology_for('cpu0'), [
        {'name': 'RAM', 'access': 'rw', 'start': 0x20000000, 'size': 0x1000, 'pname': 'cpu0'},
    ])
    device._use_default_memory_map = False
    memory_map = device.memory_map
    region = memory_map.get_region_for_address(0x20000000, 'cpu0')
    assert region.attributes['pname'] == 'cpu0'
    original_attributes = dict(region.attributes)
    bind_cbuild_core(device, core := make_core())
    assert region.attributes == original_attributes
    assert memory_map.get_region_for_address(0x20000000, core.node_name) is region
    assert memory_map.get_region_for_address(0x20000000, core.product_name) is None
    assert core.node_name == 'cpu0'