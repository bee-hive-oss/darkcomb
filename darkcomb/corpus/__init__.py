"""Corpus minimizer. ``register`` is what the darkcomb command discovers."""


def register(subparsers):
    from darkcomb.corpus.minimize import register as register_cmd

    return register_cmd(subparsers)
