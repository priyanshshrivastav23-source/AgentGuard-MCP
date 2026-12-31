import pytest
from pydantic import ValidationError

from agentguard.models import (
    GetCustomerInput,
    RequestDeleteCustomerInput,
    UpdateCustomerInput,
)


def test_get_customer_input_valid():
    item = GetCustomerInput(customer_id=1)
    assert item.customer_id == 1


def test_get_customer_input_rejects_non_positive_and_extra():
    with pytest.raises(ValidationError):
        GetCustomerInput(customer_id=0)
    with pytest.raises(ValidationError):
        GetCustomerInput(customer_id=1, role="admin")


def test_update_customer_input_validation():
    item = UpdateCustomerInput(customer_id=2, name="  Alice  ", email="alice@example.com")
    assert item.name == "Alice"

    with pytest.raises(ValidationError):
        UpdateCustomerInput(customer_id=2)

    with pytest.raises(ValidationError):
        UpdateCustomerInput(customer_id=2, email="not-an-email")

    with pytest.raises(ValidationError):
        UpdateCustomerInput(customer_id=2, name="Bob", actor="spoofed")

    with pytest.raises(ValidationError):
        UpdateCustomerInput(customer_id=2, notes="cannot update notes")


def test_request_delete_customer_input_validation():
    item = RequestDeleteCustomerInput(customer_id=3, reason="  GDPR erasure request  ")
    assert item.reason == "GDPR erasure request"

    with pytest.raises(ValidationError):
        RequestDeleteCustomerInput(customer_id=3, reason="no")
