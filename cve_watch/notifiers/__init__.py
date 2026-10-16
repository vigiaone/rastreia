"""Notifier registry: add a module with a Notifier subclass and list it here."""
from .email import Email
from .mastodon import Mastodon
from .mattermost import Mattermost

NOTIFIERS = {cls.name: cls for cls in (Email, Mastodon, Mattermost)}
