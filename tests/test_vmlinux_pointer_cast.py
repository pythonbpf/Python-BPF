"""Vmlinux cast handler must accept pointer members, not only integer ctypes."""

import ast
import ctypes

from llvmlite import ir

from pythonbpf.expr import expr_pass
from pythonbpf.expr.vmlinux_registry import VmlinuxHandlerRegistry
from pythonbpf.vmlinux_parser.dependency_node import Field


class LP_struct_request_queue:
    """Stand-in for clang2py's pointer class of the same name."""


def test_vmlinux_cast_accepts_pointer_field(monkeypatch):
    module = ir.Module()
    fn_type = ir.FunctionType(ir.IntType(64), [ir.PointerType(ir.IntType(8))])
    func = ir.Function(module, fn_type, "probe")
    builder = ir.IRBuilder(func.append_basic_block("entry"))

    field = Field(
        name="q",
        type=LP_struct_request_queue,
        ctype_complex_type=ctypes._Pointer,
        containing_type=None,
        type_size=None,
        bitfield_size=None,
        offset=0,
    )
    value = ir.Constant(ir.IntType(64), 4096)
    monkeypatch.setattr(expr_pass, "eval_expr", lambda *args, **kwargs: (value, field))

    struct_type = object()
    monkeypatch.setattr(
        VmlinuxHandlerRegistry,
        "get_struct_type",
        classmethod(lambda cls, name: struct_type),
    )

    expr = ast.parse("struct_request_queue(req.q)", mode="eval").body
    result = expr_pass._handle_vmlinux_cast(func, None, builder, expr, {})

    assert result is not None
    casted_ptr, got_type = result
    assert got_type is struct_type
    assert isinstance(casted_ptr.type, ir.PointerType)
