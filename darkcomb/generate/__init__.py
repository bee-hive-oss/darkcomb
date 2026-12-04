"""Seed generators. ``register`` is what the darkcomb command discovers."""


def register(subparsers):
    from darkcomb.generate.cmd import register as register_cmd

    return register_cmd(subparsers)
