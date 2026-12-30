"""Learning a target from what a browser sent: a recording, a copied request, or a format of a plugin.

A format (:mod:`.formats`, contract in :mod:`.base`) only *reads* its input into a :class:`~.base.Recording`. What
follows is the same for all of them, in :func:`vaelqairn.importers.service.import_target`:

1. :mod:`.draft`: which request carried a chat message, and the target that repeats it;
2. :mod:`.trace`: what the requests around it say, when the input is a recording: where the conversation id came from,
   whether the reply came with a second request, how later messages are sent;
3. :mod:`.learning`: where the reply is in an answer, a recorded one or that to a test message.

:mod:`.captured` does the same for a page that Vaelqairn itself has open (Autopilot). Rules follow what a recording
shows, never one application."""
