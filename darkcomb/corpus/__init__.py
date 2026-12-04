"""Corpus tools. ``register`` is what the darkcomb command discovers."""

from darkcomb.corpus.grow import merge_kept, refuse_shrink, starting_corpus

__all__ = ["merge_kept", "refuse_shrink", "register", "starting_corpus"]


def register(subparsers):
    from darkcomb.corpus.grow import register as register_grow
    from darkcomb.corpus.minimize import register as register_min

    register_min(subparsers)
    return register_grow(subparsers)
