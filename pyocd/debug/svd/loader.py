# pyOCD debugger
# Copyright (c) 2015-2020 Arm Limited
# Copyright (c) 2021-2023 Chris Reed
# Copyright (c) 2026 Solarboaters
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
import logging
import importlib_resources
import zipfile

from .parser import SVDParser

LOG = logging.getLogger(__name__)

## Path within the pyocd package to the generated zip containing builting SVD files.
BUILTIN_SVD_DATA_PATH = "debug/svd/svd_data.zip"

class SVDFile(object):
    @classmethod
    def from_builtin(cls, svd_name):
        try:
            zip_ref = importlib_resources.files("pyocd").joinpath(BUILTIN_SVD_DATA_PATH)
            with zip_ref.open('rb') as zip_stream:
                with zipfile.ZipFile(zip_stream, 'r') as archive:
                    # Check for missing members now, but defer decompression to load().
                    archive.getinfo(svd_name)
            svd = cls(svd_name)
            svd._builtin_path = zip_ref
            return svd
        except (KeyError, FileNotFoundError, zipfile.BadZipFile) as err:
            from ...core.session import Session
            LOG.warning("unable to open builtin SVD file: %s", err, exc_info=Session.get_current().log_tracebacks)
            return None

    def __init__(self, filename=None):
        self.filename = filename
        self.device = None
        self._builtin_path = None

    def load(self):
        if self._builtin_path is None:
            parser = SVDParser.for_xml_file(self.filename)
        else:
            try:
                with self._builtin_path.open('rb') as stream, zipfile.ZipFile(stream) as archive:
                    with archive.open(self.filename) as member:
                        parser = SVDParser.for_xml_file(member)
            except (KeyError, zipfile.BadZipFile) as err:
                # SVDLoader handles I/O failures if the archive changed since lookup.
                raise OSError(str(err)) from err
        self.device = parser.get_device()

class SVDLoader(threading.Thread):
    """@brief Thread to read an SVD file in the background."""

    def __init__(self, svdFile, completionCallback):
        super(SVDLoader, self).__init__(name='load-svd')
        self.daemon = True
        self._svd_location = svdFile
        self._svd_device = None
        self._callback = completionCallback

    @property
    def device(self):
        if not self._svd_device:
            self.join()
        return self._svd_device

    def load(self):
        if not self._svd_device and self._svd_location:
            self.start()

    def run(self):
        try:
            self._svd_location.load()
            self._svd_device = self._svd_location.device
            if self._callback:
                self._callback(self._svd_device)
        except IOError:
            LOG.warning("Failed to load SVD file %s", self._svd_location.filename)
