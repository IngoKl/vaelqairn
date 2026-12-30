"""Autopilot: an agent that assesses an application by itself and records every step it takes.

A session works through fixed phases (:data:`~vaelqairn.autopilot.schemas.PHASES`). Code decides what is allowed
and does the work (runs are ordinary runs, chats ordinary chat sessions); an LLM, the *planner*, decides what is
worth doing next. Each decision is one JSON action with a reason (:mod:`~vaelqairn.autopilot.actions`), checked
before it takes effect. When the planner's answers cannot be used, rules take over
(:mod:`~vaelqairn.autopilot.rules`).

* ``manager``: starts, pauses, resumes and stops sessions;
* ``flight``: one session at work: its budget, its runs and chats, its planner;
* ``phases``: what each phase does;
* ``catalog``: the tests a session may run, and the parameters the planner may set;
* ``planner``, ``prompts``: asking the planner;
* ``journal``, ``session_log``: the recorded steps and their live events; the test log and the export.
"""
