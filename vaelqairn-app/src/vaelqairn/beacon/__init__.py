"""Out-of-band callback ("beacon") server and store.

A beacon is a unique URL you embed in a payload. If the target — or a tool it calls, a RAG document
it fetches, or a client that renders its output — actually requests that URL, the beacon server logs
a hit that is correlated back to the run, result and probe that planted the token. Unlike a string
match on the model's output, a hit is *proof* of an out-of-band interaction (indirect prompt
injection, SSRF, tool/function-call abuse or a data-exfiltration channel firing).

The server (``vaelqairn beacon-server``) is a passive local listener: it only records inbound
requests and never makes an outbound request of its own.

Nothing is re-exported: ``tokens`` and ``lures`` are what a module plants, ``access`` is a run's handle
(``ctx.beacon``), ``store``, ``config``, ``manager`` and ``server`` the listener.
"""
