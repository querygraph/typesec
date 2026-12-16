"""Build hook: compile the OxCaml runtime and ship it inside the package.

`typesec._native` loads `typesec_native.so` with ctypes. Before packaging,
this builds it from ../../oxcaml with dune on the OxCaml switch (override the
switch with TYPESEC_OPAM_SWITCH, or point TYPESEC_NATIVE_LIB at a prebuilt
library) and copies it next to `_native.py`.
"""

import os
import shutil
import subprocess
from pathlib import Path

from setuptools import setup
from setuptools.command.bdist_wheel import bdist_wheel
from setuptools.command.build_py import build_py
from setuptools.command.sdist import sdist
from setuptools.dist import Distribution

HERE = Path(__file__).resolve().parent
OXCAML = HERE / "oxcaml"
if not OXCAML.is_dir():
    OXCAML = HERE.parent.parent / "oxcaml"
TARGET = HERE / "python" / "typesec" / "typesec_native.so"


def build_native() -> None:
    prebuilt = os.environ.get("TYPESEC_NATIVE_LIB")
    if prebuilt:
        shutil.copyfile(prebuilt, TARGET)
        return
    switch = os.environ.get("TYPESEC_OPAM_SWITCH", "5.4.0+ox")
    subprocess.run(
        ["opam", "exec", "--switch", switch, "--", "dune", "build", "native/typesec_native.so"],
        cwd=OXCAML,
        check=True,
    )
    shutil.copyfile(OXCAML / "_build" / "default" / "native" / "typesec_native.so", TARGET)


class SourceDistribution(sdist):
    """Keep the native build self-contained when pip unpacks the archive."""

    def make_release_tree(self, base_dir, files):
        super().make_release_tree(base_dir, [f for f in files if not f.endswith(".so")])
        dest = Path(base_dir) / "oxcaml"
        dest.mkdir(exist_ok=True)
        shutil.copyfile(OXCAML / "dune-project", dest / "dune-project")
        for name in ("lib", "memory", "native"):
            (dest / name).mkdir(exist_ok=True)
            for source in (OXCAML / name).iterdir():
                if source.name in ("dune", "conformance_corpus.json") or source.suffix in (
                    ".ml", ".mli", ".c", ".h"
                ):
                    shutil.copyfile(source, dest / name / source.name)
        shutil.copyfile(OXCAML.parent / "LICENSE", dest.parent / "LICENSE")


class BuildPyWithNative(build_py):
    def run(self) -> None:
        build_native()
        super().run()


class BinaryDistribution(Distribution):
    """The wheel carries a native library, so it is platform-specific."""

    def has_ext_modules(self) -> bool:
        return True


class PlatformWheel(bdist_wheel):
    """ctypes needs no CPython ABI: one wheel serves every Python 3 on a platform."""

    def get_tag(self):
        _, _, platform = super().get_tag()
        return "py3", "none", platform


setup(
    cmdclass={"sdist": SourceDistribution, "build_py": BuildPyWithNative, "bdist_wheel": PlatformWheel},
    distclass=BinaryDistribution,
)
