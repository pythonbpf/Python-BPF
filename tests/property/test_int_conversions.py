"""
Integer conversions at every place PythonBPF converts: PythonBPF computes what
clang computes.

A value of one type is converted to another at each site where integers.md
says a conversion happens (constructor calls, typed and untyped locals,
globals, `return`, augmented assignment). Random expressions reach these sites
only by accident; here every site is tested with every source and destination
type on every run, with Hypothesis choosing the values, the edge values of
each type first.
"""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.property.cints import (
    ALL_TYPES,
    ARITH_OPS,
    C_INT64,
    DIV_OPS,
    SHIFT_OPS,
    binary,
    common_type,
    convert,
    promote,
    untyped_local_type,
)
from tests.property.harness import CLANG, check_against_clang
from tests.property.programs import (
    INT64_MAX,
    Bin,
    Cast,
    Lit,
    Program,
    Var,
    as_literal,
    input_decl,
    literal_source,
    values_of,
)

pytestmark = pytest.mark.skipif(CLANG is None, reason="clang is not installed")


# How the converted value is read back. `return x` alone shows the value but
# not the type it was stored as, and a later use depends on that type: these
# read it through an operation whose result changes with its sign and width.
PROBES = {
    "value": lambda x: x,
    # -1 in x's type (promoted), halved: 0 if signed, and u32 and u64 differ
    "sign_and_width": lambda x: Bin("/", Bin("-", Bin("*", x, Lit(0)), Lit(1)), Lit(2)),
    # INT_MAX + 1 wraps if x's type promotes to a 32-bit int, not if 64-bit
    "int_overflow": lambda x: Bin(
        "+", Bin("+", Bin("*", x, Lit(0)), Lit(2**31 - 1)), Lit(1)
    ),
}


def _site_program(site, src, dst, value, other, probe):
    """(Program, model) for converting `a0`, a `src` holding `value`, to `dst`
    at `site`, then returning probe(the converted value). `other` is a second
    value, used where a site needs one."""
    decl_py, decl_c = input_decl("a0", src, value)

    def read_back(name, ty, stored, py, c, globals=()):
        """Finish a program whose statements stored `stored` into `name`."""
        expr = probe(Var(name, ty))
        program = Program(
            py + [f"return {expr.py()}"],
            c + [f"return {expr.c()};"],
            globals=list(globals),
        )
        return program, lambda: convert(expr.eval({name: stored()}), C_INT64)

    if site == "constructor":
        expr = probe(Cast(dst, Var("a0", src)))
        return Program(
            [decl_py, f"return {expr.py()}"], [decl_c, f"return {expr.c()};"]
        ), lambda: convert(expr.eval({"a0": value}), C_INT64)
    if site == "declare":
        return read_back(
            "x",
            dst,
            lambda: convert(value, dst),
            [decl_py, f"x = {dst.name}(a0)"],
            [decl_c, f"{dst.c_name} x = a0;"],
        )
    if site == "reassign":
        return read_back(
            "x",
            dst,
            lambda: convert(value, dst),
            [decl_py, f"x = {dst.name}(0)", "x = a0"],
            [decl_c, f"{dst.c_name} x = 0;", "x = a0;"],
        )
    if site == "untyped_local":
        # dst plays no part: an undeclared local is 64 bits with a0's sign
        local = untyped_local_type(src)
        return read_back(
            "x",
            local,
            lambda: convert(value, local),
            [decl_py, "x = a0"],
            [decl_c, f"{local.c_name} x = a0;"],
        )
    if site == "global_store":
        return read_back(
            "out",
            dst,
            lambda: convert(value, dst),
            [decl_py, "global out", "out = a0"],
            [decl_c, "out = a0;"],
            globals=[("out", dst, 0)],
        )
    if site == "return":
        # Read through the function's own return type, so no probe.
        return Program([decl_py, "return a0"], [decl_c, "return a0;"], ret=dst), (
            lambda: convert(value, dst)
        )
    if site == "global_init":
        # `value` is used as the initialiser literal itself
        lit = as_literal(value, src)
        return read_back("g", dst, lambda: convert(lit, dst), [], [], [("g", dst, lit)])
    if site.startswith("augassign"):
        op = site.split(" ")[1]
        init = as_literal(other, dst)
        return read_back(
            "x",
            dst,
            lambda: convert(binary(op, convert(init, dst), dst, value, src), dst),
            [decl_py, f"x = {dst.name}({literal_source(init)})", f"x {op}= a0"],
            [
                decl_c,
                f"{dst.c_name} x = {literal_source(init)};",
                f"x {'/' if op == '//' else op}= a0;",
            ],
        )
    raise ValueError(site)


ASSIGNMENT_SITES = [
    "constructor",
    "declare",
    "reassign",
    "untyped_local",
    "global_store",
    "return",
    "global_init",
]


def _gap(site, src, dst):
    """The known gap converting `src` to `dst` at `site` always hits, if any
    (test_known_gaps.py pins each one)."""
    if site in ("augassign <<", "augassign >>"):
        # `x >>= a` is typed by both operands: right only for a source that
        # leaves the type at x's own promoted type
        if common_type(dst, src) != promote(dst):
            return "shift-result-type"
    if site == "untyped_local" and untyped_local_type(src) != src:
        # `x = a0` keeps a0's type: right only for a 64-bit a0
        return "untyped-copy-keeps-source-type"
    if site == "global_init" and dst.is_bool:
        return "global-initialiser: c_bool(2) keeps its low bit"
    return None


def _cases(sites):
    """Every (site, source, destination), a pair that always hits a known gap
    as a skip naming it."""
    for site in sites:
        for src in ALL_TYPES:
            # dst plays no part in an untyped local: one case per source
            for dst in [src] if site == "untyped_local" else ALL_TYPES:
                gap = _gap(site, src, dst)
                yield pytest.param(
                    site,
                    src,
                    dst,
                    id=f"{site}-{src.name}-{dst.name}",
                    marks=[pytest.mark.skip(reason=f"known gap {gap}")] if gap else [],
                )


def _conversion_test(sites):
    # 81 type pairs per site, so a 144th of the profile's examples each, and
    # at least two (the first is each type's minimum, then Hypothesis draws).
    @pytest.mark.parametrize("site, src, dst", _cases(sites))
    @settings(max_examples=max(2, settings.default.max_examples // 144))
    @given(data=st.data())
    def test(site, src, dst, data):
        if site in ("augassign <<", "augassign >>"):
            # a count out of range is undefined in C
            top = min(promote(dst).bits - 1, src.max)
            value = data.draw(st.integers(0, top), label="count")
        elif site == "global_init":
            # global-initialiser: a negative initialiser is emitted as 0.
            # `value` is the initialiser literal itself, out-of-range ones
            # included.
            value = data.draw(st.integers(0, INT64_MAX), label="initialiser")
        else:
            value = data.draw(values_of(src), label="value")
        other = data.draw(values_of(dst), label="other")
        # Every probe on every example, not one drawn: the type probes
        # multiply the value away, so each reads only half of what was
        # stored, and at two examples a case a drawn probe left most cases
        # without the value or the sign check. global_init's gap is the value
        # itself, which the type probes multiply away (global_store reads a
        # global's type through them).
        for probe in ["value"] if site == "global_init" else sorted(PROBES):
            program, expected = _site_program(
                site, src, dst, value, other, PROBES[probe]
            )
            check_against_clang(program, expected)

    return test


# One test per group of sites, not one for all 1386 cases: Hypothesis's
# pytest plugin wraps a parametrized test's settings once per case, each
# wrapping the last, and past about 950 cases reading them overflows the
# stack (hypothesis 6.170, _hypothesis_pytestplugin.py).
test_assignment_conversion_matches_clang = _conversion_test(ASSIGNMENT_SITES)
test_augassign_arithmetic_matches_clang = _conversion_test(
    [f"augassign {op}" for op in ARITH_OPS]
)
test_augassign_division_and_shift_matches_clang = _conversion_test(
    [f"augassign {op}" for op in DIV_OPS + SHIFT_OPS]
)
