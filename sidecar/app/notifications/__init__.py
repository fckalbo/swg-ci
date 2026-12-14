"""Enterprise notification control plane — catalog, routing, channels.

Feature modules import ``NotificationService`` from ``.notifications.service``
only. Do not import ``notifications.channels`` from outside this package.
"""

__all__ = [
    "NotificationService",
    "UnknownEventError",
    "get_notification_service",
]
