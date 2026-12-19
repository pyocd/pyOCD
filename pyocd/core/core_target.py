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

from dataclasses import dataclass
from typing import (FrozenSet, Literal, Optional, TYPE_CHECKING)

from .target import (Target, TargetGraphNode)

if TYPE_CHECKING:
    from .session import Session
    from .memory_map import MemoryMap
    from ..debug.context import DebugContext
    from ..debug.elf.elf import ELFBinaryFile

@dataclass(frozen=True)
class CoreProductNameSource:
    """@brief Origin of a device-declared CPU name, not proof of hardware identity."""
    kind: Literal['pack', 'cbuild-run']
    ## Path to the selected pack (archive or directory), or the cbuild-run file.
    path: str
    ## Device or variant selected from that description.
    device: str
    ## Vendor::Pack@version when available in the selected description.
    pack: Optional[str] = None

class CoreTarget(TargetGraphNode):
    """@brief Target base class for CPU cores."""

    def __init__(self, session: "Session", memory_map: Optional["MemoryMap"] = None) -> None:
        super().__init__(session, memory_map)
        self._product_name: Optional[str] = None
        self._product_name_source: Optional[CoreProductNameSource] = None

    @property
    def name(self) -> str:
        """@brief Compatibility CPU type name, independent of device-declared names."""
        raise NotImplementedError()

    @property
    def name_aliases(self) -> FrozenSet[str]:
        """@brief Accepted CPU type names, including the compatibility name."""
        return frozenset((self.name,))

    def matches_name(self, name: str) -> bool:
        """@brief Match a CPU type name ignoring case and surrounding whitespace.

        This does not select a processor instance or match unverified product metadata.
        """
        name = name.strip().casefold()
        return any(alias.casefold() == name for alias in self.name_aliases)

    @property
    def product_name(self) -> Optional[str]:
        """@brief CPU type declared by the selected device description, or None.

        For a pack target this is the effective Dcore; for cbuild-run it is the generated
        processor 'core' value. Neither is inferred from a processor instance's Pname.
        """
        return self._product_name

    @property
    def product_name_source(self) -> Optional[CoreProductNameSource]:
        """@brief Source metadata for product_name, or None if unavailable."""
        return self._product_name_source

    def set_product_name(self, name: Optional[str], source: Optional[CoreProductNameSource] = None) -> None:
        """@brief Set declaration metadata without changing CPU or processor instance names."""
        self._product_name = name if name and name.strip() else None
        self._product_name_source = source if self._product_name is not None else None

    @property
    def core_number(self) -> int:
        raise NotImplementedError()

    @property
    def elf(self) -> Optional["ELFBinaryFile"]:
        raise NotImplementedError()

    @elf.setter
    def elf(self, filename: "ELFBinaryFile") -> None:
        raise NotImplementedError()

    def set_reset_catch(self, reset_type: Target.ResetType) -> None:
        raise NotImplementedError()

    def clear_reset_catch(self, reset_type: Target.ResetType) -> None:
        raise NotImplementedError()

    def set_target_context(self, context: "DebugContext") -> None:
        raise NotImplementedError()

    def exception_number_to_name(self, exc_num: int) -> Optional[str]:
        raise NotImplementedError()
