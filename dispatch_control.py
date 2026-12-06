"""F.4 local admission decisions, not evidence of a network rejection."""


class BotCooldownDeferred(RuntimeError):
    """No transport or journal intent was started for this operation."""
    def __init__(self, seconds):
        super().__init__('Shared bot admission deferred')
        self.seconds = seconds


class JournalCapacityDeferred(RuntimeError):
    """Protected alert capacity precludes a new manual operation, no transport."""
    def __init__(self, seconds=5):
        super().__init__('Manual journal admission deferred')
        self.seconds = seconds
