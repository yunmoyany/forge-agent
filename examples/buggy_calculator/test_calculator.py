import pytest

from calculator import add, apply_discount, safe_divide


def test_add():
    assert add(2, 3) == 5


def test_safe_divide_normal():
    assert safe_divide(10, 2) == 5


def test_safe_divide_by_zero_raises_value_error():
    with pytest.raises(ValueError, match="Cannot divide by zero"):
        safe_divide(10, 0)


def test_apply_discount_20_percent_off():
    # 20% off $100 should be $80.0, not $20.0
    assert apply_discount(100.0, 0.2) == 80.0
