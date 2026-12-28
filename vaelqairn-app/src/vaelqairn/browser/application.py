"""A web application to open in the browser: its address, its scope and the accounts to use it with."""

from __future__ import annotations

from pydantic import Field

from vaelqairn.schemas import Strict

#: The account that logs in to nothing.
GUEST = "Guest"


class Login(Strict):
    """An account of yours that the session may use. The password is kept in memory only."""

    label: str = Field(
        ..., min_length=1, max_length=60, description="What the account is called in the session"
    )
    role: str = Field(
        default="", max_length=60, description="Its role, e.g. Customer. Accounts of one role are compared"
    )
    username: str = Field(default="", max_length=300)
    password: str = Field(default="", max_length=1000, description="Or ${ENV:NAME}")
    by_hand: bool = Field(default=False, description="You log in yourself in the browser window")


class NewAccounts(Strict):
    """The accounts a session signs up when it may (``Permissions.create_accounts``)."""

    per_role: int = Field(
        default=2, ge=1, le=5, description="How many accounts of the role the session has in the end"
    )
    role: str = Field(
        default="User", min_length=1, max_length=60, description="The role a new account has, e.g. Customer"
    )
    email: str = Field(
        default="{user}@example.com", max_length=200, description="{user} is replaced by the user name"
    )


class WebApplication(Strict):
    """A web application to explore in a browser."""

    url: str = Field(..., min_length=1, max_length=2000)
    #: Everything in the project's scope is in the session's, too. A session never leaves that scope either way.
    project_scope: bool = False
    #: Hosts in scope besides the one of ``url`` (with ``project_scope``, the project's as they were at the start).
    allowed_hosts: list[str] = Field(default_factory=list, max_length=500)
    #: Hosts and addresses (with all below them) out of scope although an entry above covers them, the project's
    #: included.
    excluded_hosts: list[str] = Field(default_factory=list, max_length=500)
    #: Empty: the session looks for the login page.
    login_url: str = Field(default="", max_length=2000)
    logins: list[Login] = Field(default_factory=list, max_length=10)
    new_accounts: NewAccounts = Field(default_factory=NewAccounts)
    #: Look at the application without logging in as well.
    as_guest: bool = True
    show_browser: bool = False
    verify_tls: bool = True
