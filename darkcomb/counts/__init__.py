"""Count locks. ``register`` is what the darkcomb command discovers."""

from darkcomb.counts.lock import check_counts, measure, update_lock

__all__ = ["check_counts", "measure", "register", "update_lock"]


def register(subparsers):
    from darkcomb.counts.lock import register as register_lock

    return register_lock(subparsers)
