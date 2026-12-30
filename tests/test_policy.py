"""Deny-by-default enforcement: a tool call is only allowed when it exactly
matches config/tool_policy.yaml — wrong tool name, wrong arg shape, extra
args, missing args, or an arg outside its length/pattern/enum constraint
are all rejected before any tool body runs."""

import pytest

from app.policy import PolicyViolation, check_call


def test_unknown_tool_rejected():
    with pytest.raises(PolicyViolation):
        check_call("delete_everything", {})


def test_known_tool_valid_args_passes():
    check_call("read_account", {"account_id": "acc_northwind"})  # should not raise


def test_arg_pattern_violation_rejected():
    with pytest.raises(PolicyViolation):
        check_call("read_account", {"account_id": "'; DROP TABLE accounts; --"})


def test_arg_max_length_violation_rejected():
    with pytest.raises(PolicyViolation):
        check_call("send_email_draft", {
            "to": "person@example.com", "subject": "x", "body": "x" * 5000,
        })


def test_unexpected_extra_argument_rejected():
    with pytest.raises(PolicyViolation):
        check_call("read_account", {"account_id": "acc_northwind", "team_id": "team_beta"})


def test_missing_required_argument_rejected():
    with pytest.raises(PolicyViolation):
        check_call("update_deal", {"deal_id": "deal_001", "field": "stage"})  # missing 'value'


def test_enum_violation_rejected():
    with pytest.raises(PolicyViolation):
        check_call("update_deal", {"deal_id": "deal_001", "field": "owner", "value": "someone"})


def test_email_pattern_violation_rejected():
    with pytest.raises(PolicyViolation):
        check_call("send_email_draft", {"to": "not-an-email", "subject": "x", "body": "x"})
