"""From requests to the draft of a target: which one is the chat request (:mod:`.assess`, :mod:`.body`), which headers
to keep and where credentials go (:mod:`.headers`), and the target's configuration (:mod:`.configs`,
:mod:`.model_apis`, :mod:`.websocket`). :func:`~.build.analyze_requests` runs them. No I/O.

* An OpenAI chat-completions body (``model`` + ``messages[]`` posted to ``…/chat/completions``) becomes an
  ``openai_chat`` target, an OpenAI Responses body an ``openai_responses`` target;
* an Anthropic Messages body (posted to ``…/v1/messages``) becomes an ``anthropic`` target;
* a WebSocket or Socket.IO request becomes a ``ws_chat`` target;
* anything else becomes an ``http_chat`` target whose body template has the message replaced by ``{{message}}`` and a
  conversation-id field wired to ``{{conversation_id}}``.

Header values that are credentials are moved into the connector's secret fields, so the API masks them like any other
secret: ``Authorization`` and an API-key header become the auth fields, cookies seed the connector's cookie jar, and
other credentials such as CSRF tokens go into ``secret_headers``. Nothing here logs them."""
