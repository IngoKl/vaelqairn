"""The built-in import formats, one module or package each. Importing one registers its class."""


def load_builtin_importers() -> None:
    """Register the built-in formats, in the order the import explains them."""
    from vaelqairn.importers.formats import har  # noqa: F401, I001  registers; the recording first, it says most
    from vaelqairn.importers.formats import curl  # noqa: F401  registers
