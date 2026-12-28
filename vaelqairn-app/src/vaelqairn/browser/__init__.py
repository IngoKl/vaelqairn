"""A real browser under the assessment's control, for applications whose assistants live in a web page.

:mod:`.driver` says what a browser session can do (one isolated :class:`~.driver.Tab` per account),
:mod:`.chrome` does it with Playwright and an installed Chrome or Edge, and :mod:`.scope` decides which hosts it
may reach: a local proxy enforces that on every connection, so also on redirects and WebSockets.

On top of that, a web application as a whole: :mod:`.application` describes it (address, logins, sign-up),
:mod:`.webapp` opens it with one tab per account and types the passwords, :mod:`.reading` says what a page
shows (forms, a chat field, its openers). The request or frame a chat message travelled in is found by
:mod:`vaelqairn.importers.captured`.

Playwright is an optional extra (``uv sync --extra browser``); :mod:`.available` says what is missing. Nothing here
imports it before a browser is opened."""
