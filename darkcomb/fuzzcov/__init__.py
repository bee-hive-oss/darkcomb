"""Fuzz coverage gaps. ``register`` is what the darkcomb command discovers."""

from darkcomb.fuzzcov.report import draft_seed_ticket, unhit_spots

__all__ = ["draft_seed_ticket", "register", "unhit_spots"]


def register(subparsers):
    from darkcomb.fuzzcov.report import register as register_report

    return register_report(subparsers)
