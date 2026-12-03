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

from dataclasses import dataclass
from functools import cached_property
import os
from pathlib import Path
import re
from typing import Dict, Iterator, List, Tuple
from urllib.parse import unquote, urlsplit
from xml.etree import ElementTree

from .cmsis_pack import CmsisPack, CmsisPackDevice, MalformedCmsisPackError
from .cmsis_pack import get_cmsis_pack_root
from .. import normalise_target_type_name
from ...core.exceptions import TargetSupportError


class TargetIndexError(TargetSupportError):
    """@brief A target index or an indexed provider could not be used."""


@dataclass(frozen=True)
class TargetIndexPack:
    """@brief Identity and PDSC directory URL of a pack providing device support."""
    vendor: str
    name: str
    version: str
    url: str

    @property
    def pack_id(self) -> str:
        return f"{self.vendor}::{self.name}@{self.version}"

    @cached_property
    def version_key(self) -> Tuple:
        """@brief Semantic-version precedence, ignoring build metadata."""
        release, separator, prerelease = self.version.partition(':')[0].partition('+')[0].partition('-')
        if not re.fullmatch(r'[0-9]+(?:\.[0-9]+){0,2}', release):
            raise TargetIndexError(f"Invalid provider version {self.version!r} for {self.pack_id}")
        try:
            # cpackget allows leading zeros and omitted minor or patch components.
            numbers = (*map(int, release.split('.')), 0, 0)[:3]
            parts = prerelease.split('.') if separator else []
            # Numeric prerelease identifiers sort before text identifiers.
            prerelease_key = tuple((0, int(part)) if part.isdecimal() else (1, part) for part in parts)
        except ValueError as err:
            raise TargetIndexError(f"Invalid provider version {self.version!r} for {self.pack_id}") from err
        return numbers, not separator, prerelease_key

    @cached_property
    def pack_path(self) -> Path:
        """@brief Decode the provider location without accessing its directory.

        Only absolute file URLs are supported. Validate lazily so an unusable provider does not
        prevent looking up unrelated devices. Directory/PDSC existence is checked when loading a pack.
        """
        try:
            parsed = urlsplit(self.url)
            if parsed.scheme.lower() != 'file' or not parsed.path.startswith('/'):
                raise ValueError("expected an absolute file URL")
            if parsed.query or parsed.fragment:
                raise ValueError("file URL must not contain a query or fragment")
            if re.search(r'%(?![0-9a-fA-F]{2})', self.url):
                raise ValueError("invalid percent escape in file URL")

            host = unquote(parsed.netloc, errors='strict')
            if any(char in host for char in '@:/\\'):
                raise ValueError("file URL authority must be a host name")
            path = unquote(parsed.path, errors='strict')
            if host and host.lower() != 'localhost':
                path = '//' + host + path
            elif path.startswith('//'):
                path = '//' + path.lstrip('/')
            elif os.name == 'nt' and re.match(r'^/[A-Za-z]:', path):
                path = path[1:]
            result = Path(path)
            if '\0' in str(result) or not result.is_absolute():
                raise ValueError("file URL does not identify an absolute path on this platform")
            return result
        except (ValueError, OSError) as err:
            raise TargetIndexError(f"Invalid provider URL {self.url!r} for {self.pack_id}: {err}") from err

    @cached_property
    def resolved_pack_path(self) -> Path:
        """@brief Resolve the provider directory for installed-versus-local comparisons."""
        return self.pack_path.resolve()

    @cached_property
    def devices_by_identity(self) -> Dict[Tuple[str, str], List[CmsisPackDevice]]:
        """@brief Index the provider's PDSC devices by vendor and part number."""
        path = self.pack_path
        devices: Dict[Tuple[str, str], List[CmsisPackDevice]] = {}
        try:
            if not path.is_dir():
                raise TargetIndexError(f"Indexed pack directory '{path}' does not exist or is not a directory")
            for device in CmsisPack(path).devices:
                identity = (device.vendor, device.part_number)
                devices.setdefault(identity, []).append(device)
        except (ElementTree.ParseError, ValueError, LookupError, MalformedCmsisPackError, OSError) as err:
            raise TargetIndexError(f"Invalid PDSC in '{path}': {err}") from err
        return devices


@dataclass(frozen=True)
class TargetIndexDevice:
    """@brief Concrete device identity and its providing pack."""
    vendor: str
    name: str
    provider: TargetIndexPack


class TargetIndex:
    """@brief Read-only view of the installed CMSIS-Pack target index.

    Reads index.tidx as emitted by cpackget (TargetIndex.xsd, schema 1.0.0). Only device metadata
    is consumed. Board descriptions and optional metadata are left to other consumers.
    Construction and enumeration do not open packs. Only load_device() reads a provider's PDSC.
    Parsed providers are reused within this index instance, never shared across instances.
    No targets are registered, and no filesystem changes or network requests are made.
    """
    SUPPORTED_SCHEMA_VERSION = '1.0.0'

    def __init__(self) -> None:
        try:
            self._pack_root = get_cmsis_pack_root()
        except (ValueError, OSError) as err:
            raise TargetIndexError(f"Cannot resolve target index path: {err}") from err
        self._path = self._pack_root / '.Targets' / 'index.tidx'
        devices = self._read_index_devices()

        providers: Dict[Tuple[str, str, str, str], TargetIndexPack] = {}
        self._devices_by_name: Dict[str, List[TargetIndexDevice]] = {}
        for element in devices.iterfind('device'):
            vendor = self._required_attribute(element, 'vendor')
            name = self._required_attribute(element, 'name')
            pdsc = self._required_element(element, 'pdsc')
            provider_key = (
                self._required_attribute(pdsc, 'vendor'),
                self._required_attribute(pdsc, 'name'),
                self._required_attribute(pdsc, 'version'),
                self._required_attribute(pdsc, 'url'),
                )
            provider = providers.get(provider_key)
            if provider is None:
                provider = TargetIndexPack(*provider_key)
                providers[provider_key] = provider
            # Keep distinct CMSIS device identities even when their pyOCD aliases match.
            device = TargetIndexDevice(vendor, name, provider)
            matches = self._devices_by_name.setdefault(normalise_target_type_name(name), [])
            if device not in matches:
                matches.append(device)

    @property
    def devices(self) -> Iterator[TargetIndexDevice]:
        """@brief Enumerate device entries grouped by normalized name."""
        for matches in self._devices_by_name.values():
            yield from matches

    def _select_pack_copies(self, matches: List[TargetIndexDevice]) -> List[TargetIndexDevice]:
        highest_version_key = max(dev.provider.version_key for dev in matches)
        latest = [dev for dev in matches if dev.provider.version_key == highest_version_key]
        if len(latest) == 1:
            return latest

        # The index stores directory URLs without identifying how each pack was registered.
        try:
            local = [dev for dev in latest if not dev.provider.resolved_pack_path.is_relative_to(self._pack_root)]
        except (OSError, RuntimeError) as err:
            raise TargetIndexError(f"Cannot resolve provider paths in '{self._path}': {err}") from err
        return local or latest

    def load_device(self, name: str) -> CmsisPackDevice:
        """@brief Load one indexed device from its provider without registering a target.

        Match the complete normalized target name. For copies of the same pack providing that
        device, prefer the highest version and then a local copy. Raise TargetIndexError for
        missing or ambiguous entries and unusable providers.
        """
        matches = self._devices_by_name.get(normalise_target_type_name(name))
        if not matches:
            raise TargetIndexError(f"Target {name!r} is not listed in target index '{self._path}'")

        if len(matches) > 1:
            identities = {(dev.vendor, dev.name,
                           dev.provider.vendor.casefold(), dev.provider.name.casefold()) for dev in matches}
            if len(identities) == 1:
                matches = self._select_pack_copies(matches)
            if len(matches) > 1:
                candidates = '; '.join(
                    f"{dev.vendor}::{dev.name} [{dev.provider.pack_id}] ({dev.provider.url})" for dev in matches)
                raise TargetIndexError(
                    f"Target {name!r} is ambiguous in target index '{self._path}': {candidates}. "
                    "Select a provider explicitly with --pack PATH.")

        entry = matches[0]
        identity = (entry.vendor.partition(':')[0], entry.name)
        devices = entry.provider.devices_by_identity.get(identity, [])
        if len(devices) != 1:
            raise TargetIndexError(
                f"Indexed PDSC in '{entry.provider.pack_path}' must contain exactly one device "
                f"{entry.vendor}::{entry.name}; found {len(devices)}")
        return devices[0]

    def _read_index_devices(self) -> ElementTree.Element:
        """@brief Read the device list from an index with a supported schema version."""
        try:
            root = ElementTree.parse(self._path).getroot()
        except FileNotFoundError as err:
            raise TargetIndexError(f"Target index '{self._path}' does not exist") from err
        except (ElementTree.ParseError, LookupError, ValueError) as err:
            raise TargetIndexError(f"Malformed target index '{self._path}': {err}") from err
        except OSError as err:
            raise TargetIndexError(f"Cannot read target index '{self._path}': {err}") from err

        if root.tag != 'index':
            raise TargetIndexError(f"Target index '{self._path}' must have an 'index' root element")
        version = root.get('schemaVersion', '').strip()
        if version != self.SUPPORTED_SCHEMA_VERSION:
            raise TargetIndexError(
                f"Unsupported target-index schema version {version!r} in '{self._path}'; "
                f"supported version is {self.SUPPORTED_SCHEMA_VERSION}")

        return self._required_element(root, 'devices')

    def _required_attribute(self, element: ElementTree.Element, name: str) -> str:
        value = element.get(name, '').strip()
        if not value:
            raise TargetIndexError(
                f"Target index '{self._path}': '{element.tag}' requires a non-empty '{name}' attribute")
        return value

    def _required_element(self, parent: ElementTree.Element, tag: str) -> ElementTree.Element:
        elements = parent.findall(tag)
        if len(elements) != 1:
            raise TargetIndexError(
                f"Target index '{self._path}': '{parent.tag}' requires exactly one '{tag}' element")
        return elements[0]
