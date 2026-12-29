"""Built-in connectors. Importing a connector module registers its class."""


def load_builtin_connectors() -> None:
    """Register the built-in connector types (each module registers its class when imported)."""
    from vaelqairn.connectors import (  # noqa: F401  registers
        a2a_agent,
        anthropic_messages,
        http_chat,
        mcp_server,
        mock,
        openai_chat,
        openai_responses,
        website,
        ws_chat,
    )
