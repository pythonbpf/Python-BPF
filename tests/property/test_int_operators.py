"""
Every binary operator on every pair of operand types: PythonBPF computes what
clang computes.

test_int_expressions finds bugs in how operations combine, but random trees
rarely put, say, a negative dividend under a signed `%` and then return the
result undisturbed (about 3 programs in 600 did). This property is the
enumerated complement: `a0 op a1` for each operator and pair of operand types,
with Hypothesis choosing the operand values, the edge values of each type
first. Shift counts are drawn in range, since an out-of-range count is
undefined in C.
"""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.property.cints import (
    ALL_TYPES,
    ARITH_OPS,
    COMPARE_OPS,
    DIV_OPS,
    SHIFT_OPS,
    promote,
)
from tests.property.harness import CLANG, check_against_clang
from tests.property.known_gaps import gap_of
from tests.property.programs import Bin, ExpressionProgram, Var, values_of

pytestmark = pytest.mark.skipif(CLANG is None, reason="clang is not installed")


def _program(op, left_ty, left, right_ty, right):
    return ExpressionProgram(
        [("a0", left_ty, left), ("a1", right_ty, right)],
        [],
        Bin(op, Var("a0", left_ty), Var("a1", right_ty)),
    )


def _cases(ops):
    """Every (operator, left type, right type), so a derandomized run still
    reaches each pair. A pair that always hits a known gap is a skip naming
    it; the gaps these programs can hit depend on the types alone."""
    for op in ops:
        for left_ty in ALL_TYPES:
            for right_ty in ALL_TYPES:
                gap = gap_of(_program(op, left_ty, 0, right_ty, 0))
                yield pytest.param(
                    op,
                    left_ty,
                    right_ty,
                    id=f"{op}-{left_ty.name}-{right_ty.name}",
                    marks=[pytest.mark.skip(reason=f"known gap {gap.name}")]
                    if gap
                    else [],
                )


def _operator_test(ops):
    # 81 type pairs per operator, so a 144th of the profile's examples each,
    # and at least two (the first is each type's minimum, then Hypothesis
    # draws).
    @pytest.mark.parametrize("op, left_ty, right_ty", _cases(ops))
    @settings(max_examples=max(2, settings.default.max_examples // 144))
    @given(data=st.data())
    def test(op, left_ty, right_ty, data):
        left = data.draw(values_of(left_ty), label="left")
        if op in SHIFT_OPS:
            count = st.integers(0, min(promote(left_ty).bits - 1, right_ty.max))
            right = data.draw(count, label="right")
        else:
            right = data.draw(values_of(right_ty), label="right")
        program = _program(op, left_ty, left, right_ty, right)
        check_against_clang(program.program(), program.expected)

    return test


# One test per kind of operator, not one for all 1377 cases: Hypothesis's
# pytest plugin wraps a parametrized test's settings once per case, each
# wrapping the last, and past about 950 cases reading them overflows the
# stack (hypothesis 6.170, _hypothesis_pytestplugin.py).
test_arithmetic_matches_clang = _operator_test(ARITH_OPS)
test_division_matches_clang = _operator_test(DIV_OPS)
test_shift_matches_clang = _operator_test(SHIFT_OPS)
test_comparison_matches_clang = _operator_test(COMPARE_OPS)
