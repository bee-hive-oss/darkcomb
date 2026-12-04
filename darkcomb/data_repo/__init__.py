"""Per tool data repo export. ``register`` is what the darkcomb command discovers."""

from darkcomb.data_repo.export import export_results

__all__ = ["export_results", "register"]


def register(subparsers):
    from darkcomb.data_repo.export import register as register_export

    return register_export(subparsers)
