"""Sample calculator module with two intentional bugs for ForgeAgent end-to-end demos."""


def add(a: float, b: float) -> float:
    return a + b


def safe_divide(a: float, b: float) -> float:
    if b == 0:
        raise ValueError("Cannot divide by zero")
    return a / b


def apply_discount(price: float, discount_rate: float) -> float:
    if discount_rate < 0 or discount_rate > 1:
        raise ValueError("discount_rate must be between 0 and 1")
    return round(price * (1 - discount_rate), 2)
