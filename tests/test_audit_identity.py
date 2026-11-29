import pytest
from pydantic import ValidationError

import app  # Load the application before its mounted router to avoid import-order cycles.
from operational_audit import OperationalEventIn


def test_audit_event_rejects_caller_supplied_actor_id():
    with pytest.raises(ValidationError):
        OperationalEventIn(
            source_system="UNG-NEXUS",
            module="transport",
            entity_type="message",
            entity_id="msg-123",
            action="accepted",
            actor_id="forged-admin",
        )


def test_audit_event_accepts_event_without_actor_field():
    event = OperationalEventIn(
        source_system="UNG-NEXUS",
        module="transport",
        entity_type="message",
        entity_id="msg-123",
        action="accepted",
    )
    assert not hasattr(event, "actor_id")
