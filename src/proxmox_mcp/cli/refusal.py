"""The one exception of the operator command line's intake and writer modules (T-196)."""

__all__ = ["RefusedError"]


class RefusedError(Exception):
    """A step was refused and nothing more will be done.

    The message is server-authored: it may name a path, a key or a rule. It never
    holds file content, input bytes or a secret (SR-46), and the exception is
    raised so that no chained exception holds them either.
    """
