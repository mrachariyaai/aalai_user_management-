"""Events from other services."""
from __future__ import annotations

from aalai_common.errors import ValidationFailed
from aalai_common.events import CloudEvent
from aalai_common.ids import is_valid_id
from aalai_common.subscriber import EventHandler
from aalai_common.uow import UoW

from .accounts import AccountStore


def user_registered_handler(accounts: AccountStore) -> EventHandler:
    def on_user_registered(uow: UoW, event: CloudEvent) -> None:
        """Create a new person's account."""
        if event.source != "identity":
            raise ValidationFailed("source_mismatch", "Only the identity service may report a new person",
                                   details={"event_source": event.source})
        identity_id = event.data.get("identity_id")
        if not is_valid_id(identity_id, "usr"):
            raise ValidationFailed("invalid_user_event", "Event data needs the person's identity_id")
        if accounts.ensure(uow.conn, identity_id):
            uow.audit("user_profile.account.created", details={"trigger": "user.registered"})

    return on_user_registered
