"""
Compiler-internal temporaries must not share a symbol-table slot with a user
local, whatever the local is called.
"""

import re

from tests.framework.compiler import run_ir_generation

PROGRAM = """
from pythonbpf import bpf, map, section, bpfglobal
from pythonbpf.maps import HashMap
from ctypes import c_void_p, c_int64, c_uint64


@bpf
@map
def m() -> HashMap:
    return HashMap(key=c_uint64, value=c_uint64, max_entries=16)


@bpf
@section("xdp")
def prog(ctx: c_void_p) -> c_int64:
    m.update(1, 10)
    x = m.lookup(1)
    if x:
        x = x + 1
        x_tmp = x + 100
        return x
    return 99


@bpf
@bpfglobal
def LICENSE() -> str:
    return "GPL"
"""


def test_local_named_like_lookup_temporary(tmp_path):
    source = tmp_path / "prog.py"
    source.write_text(PROGRAM)
    output = tmp_path / "output.ll"

    run_ir_generation(source, output)
    ir = output.read_text()

    # the slot `x` points at after `x = x + 1`
    rebound = re.findall(r'store i64\* (%"[^"]+"), i64\*\* %"x"', ir)[-1]
    assert rebound != '%"x_tmp"'
    assert re.search(r'%"x_tmp" = alloca i64\b', ir)
