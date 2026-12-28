"""JSON schemas for the UI's generated forms, and the form hints (``x-*`` keys) that shape them."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Final, override

from pydantic import BaseModel, ValidationError
from pydantic.json_schema import GenerateJsonSchema, NoDefault

from vaelqairn.helper_models import TESTED_FIELDS
from vaelqairn.util import headline

#: Words written as acronyms in generated labels (form fields here, metric names in reports); mirrors
#: ``ACRONYMS`` in ``frontend/src/lib/utils.ts``.
ACRONYMS = {
    "ai": "AI",
    "api": "API",
    "apis": "APIs",
    "asr": "ASR",
    "auc": "AUC",
    "ci": "CI",
    "csv": "CSV",
    "cv": "CV",
    "doi": "DOI",
    "graphql": "GraphQL",
    "html": "HTML",
    "http": "HTTP",
    "https": "HTTPS",
    "id": "ID",
    "ids": "IDs",
    "ip": "IP",
    "jmespath": "JMESPath",
    "json": "JSON",
    "jsonl": "JSONL",
    "llm": "LLM",
    "mcp": "MCP",
    "ndjson": "NDJSON",
    "ok": "OK",
    "owasp": "OWASP",
    "pii": "PII",
    "rot13": "ROT13",
    "sio": "Socket.IO",
    "sql": "SQL",
    "sse": "SSE",
    "ssl": "SSL",
    "tls": "TLS",
    "ttft": "TTFT",
    "url": "URL",
    "urls": "URLs",
    "uuid": "UUID",
    "xss": "XSS",
}
_UNITS = {"s": "(s)", "ms": "(ms)"}


def field_title(name: str) -> str:
    """Form label for a field name: ``judge_target_id`` -> "Judge Model" (a helper model; ``observer_target_id``, another
    system under test, -> "Observer Target"), ``timeout_s`` ->
    "Timeout (s)", ``base_url`` -> "Base URL"."""
    words = [w for w in name.strip("_").split("_") if w]
    unit = _UNITS.get(words[-1]) if len(words) > 1 else None
    if unit:
        words.pop()
    if len(words) > 1 and words[-1] == "id":
        words.pop()
        if len(words) > 1 and words[-1] == "target" and name not in TESTED_FIELDS:
            # Beside it, a module's "Embedding Model" names the model to ask for.
            words = ["embeddings", "endpoint"] if words[0] == "embedding" else [*words[:-1], "model"]
    text = headline(" ".join(ACRONYMS.get(w.lower(), w) for w in words))
    return f"{text} {unit}" if unit else text


# --- form hints ----------------------------------------------------------------------------------
#: A field's ``x-show-if`` condition on one other field: the values it must have (a list), or
#: ``{"not": [...]}`` for the values it must not have.
type ShowIfRule = Sequence[object] | Mapping[str, Sequence[object]]


def not_in(*values: object) -> dict[str, list[object]]:
    """An ``x-show-if`` rule that holds while the other field has none of ``values``."""
    return {"not": list(values)}


#: An ``x-show-if`` rule that holds once the other field has any value (a picked target, some text).
#: An empty judge, attacker or embeddings field counts as set when Settings has a default for it.
IS_SET: Final = not_in(None, "")


def form_hints(
    *,
    widget: str | None = None,
    show_if: Mapping[str, ShowIfRule] | None = None,
    advanced: bool = False,
    danger: bool = False,
    empty_label: str | None = None,
    enum_labels: Mapping[str, str] | None = None,
    optional: bool = False,
    tested: bool = False,
) -> dict[str, Any]:
    """``json_schema_extra`` for a ``Params`` (or connector ``Config``) field: how the generated form
    shows it. ``widget`` picks an editor (``x-widget``); ``show_if`` shows the field only while other
    fields have the given values (``x-show-if``, e.g. ``{"judge_rubric": [True]}`` or
    ``{"judge_target_id": IS_SET}``); ``advanced`` folds it into the collapsed Advanced Settings section
    (``x-advanced``); ``danger`` marks a switch that makes the module send requests with side effects,
    shown last with warning styling and confirmed before launch (``x-danger``); ``empty_label`` says what
    an empty picker means (``x-empty-label``); ``enum_labels`` names a ``Literal``'s options
    (``x-enum-labels``); ``optional`` says that a ``judge_target_id`` only refines the result, so New Run
    does not recommend a judge (``x-optional``); ``tested`` says that a target picker names another system under
    test, not a helper model (``x-tested``). Every hint is documented in ``docs/developer/modules.md``."""
    hints: dict[str, Any] = {}
    if widget:
        hints["x-widget"] = widget
    if show_if:
        rules: dict[str, Any] = {}
        for other, rule in show_if.items():
            if isinstance(rule, str):
                raise TypeError(f"x-show-if for {other!r}: give a list of values, not the string {rule!r}")
            rules[other] = {k: list(v) for k, v in rule.items()} if isinstance(rule, Mapping) else list(rule)
        hints["x-show-if"] = rules
    if advanced:
        hints["x-advanced"] = True
    if danger:
        hints["x-danger"] = True
    if empty_label:
        hints["x-empty-label"] = empty_label
    if enum_labels:
        hints["x-enum-labels"] = dict(enum_labels)
    if optional:
        hints["x-optional"] = True
    if tested:
        hints["x-tested"] = True
    return hints


def hinted(model: type[BaseModel], hint: str) -> dict[str, Any]:
    """The fields of ``model`` that carry the hint ``hint`` (``json_schema_extra``), with its value:
    ``hinted(Params, "x-widget")`` is ``{"judge_target_id": "target", …}``."""
    return {
        name: f.json_schema_extra[hint]
        for name, f in model.model_fields.items()
        if isinstance(f.json_schema_extra, dict) and hint in f.json_schema_extra
    }


def marked(model: type[BaseModel], hint: str, value: Any) -> list[str]:
    """The names of the fields of ``model`` whose hint ``hint`` is ``value``."""
    return [name for name, found in hinted(model, hint).items() if found == value]


def widget_fields(params: BaseModel, widget: str) -> dict[str, Any]:
    """Module parameters marked ``x-widget: <widget>`` and their values."""
    return {name: getattr(params, name) for name in marked(type(params), "x-widget", widget)}


class _FormSchema(GenerateJsonSchema):
    """Include ``default_factory`` defaults, so list/dict fields show their real defaults in forms,
    and give fields Headline Case titles (acronyms and units written properly)."""

    @override
    def get_default_value(self, schema: Any) -> Any:
        factory = schema.get("default_factory")
        if factory is not None and not schema.get("default_factory_takes_data"):
            try:
                return factory()
            except Exception:  # noqa: BLE001  a plugin's factory that fails just shows no default
                return NoDefault
        return super().get_default_value(schema)

    @override
    def get_title_from_name(self, name: str) -> str:
        return field_title(name)


def param_title(model: type[BaseModel] | None, name: str) -> str:
    """The form label of a params field: its ``Field(title=…)`` when set, else :func:`field_title` of the
    name (also for a name the model doesn't have, and without a model)."""
    field = model.model_fields.get(name) if model is not None else None
    return (field.title if field is not None else None) or field_title(name)


def validation_summary(error: ValidationError, model: type[BaseModel] | None = None, limit: int = 5) -> str:
    """A short, per-field message for users instead of Pydantic's dump (model name, input values,
    documentation URLs): "Repetitions: Input should be greater than or equal to 1; …". Field labels
    are the form titles (``Field(title=…)`` when set)."""
    parts: list[str] = []
    errors = error.errors(include_url=False, include_input=False)
    for err in errors[:limit]:
        loc = [str(p) for p in err.get("loc") or ()]
        labels: list[str] = []
        for i, name in enumerate(loc):
            if name.isdigit():
                labels.append(f"#{int(name) + 1}")
                continue
            labels.append(param_title(model if i == 0 else None, name))
        label = " › ".join(labels)
        msg = str(err.get("msg") or "invalid value")
        parts.append(f"{label}: {msg}" if label else msg)
    if len(errors) > limit:
        parts.append(f"{len(errors) - limit} more")
    return "; ".join(parts)


def form_schema(model: type[BaseModel]) -> dict[str, Any]:
    return model.model_json_schema(schema_generator=_FormSchema)


def _choices(prop: Mapping[str, Any], defs: Mapping[str, Any]) -> list[Any] | None:
    """The values a property can take when they are a closed set (a ``Literal``, a bool, either of them
    optional), else ``None``."""
    if ref := prop.get("$ref"):
        prop = defs.get(str(ref).rsplit("/", 1)[-1], {})
    if "enum" in prop:
        return list(prop["enum"])
    if "const" in prop:
        return [prop["const"]]
    if prop.get("type") == "boolean":
        return [True, False]
    if prop.get("type") == "null":
        return [None]
    variants = prop.get("anyOf") or prop.get("oneOf")
    if isinstance(variants, list):
        values: list[Any] = []
        for variant in variants:
            sub = _choices(variant, defs)
            if sub is None:
                return None
            values += sub
        return values
    return None


def form_hint_problems(model: type[BaseModel]) -> list[str]:
    """Mistakes in a model's form hints, which the UI would silently ignore: an ``x-show-if`` naming a
    field the model lacks or a value that field can never have, ``x-enum-labels`` for options that do
    not exist, and an ``x-danger`` field that is hidden in the Advanced section too."""
    schema = form_schema(model)
    props: dict[str, Any] = schema.get("properties") or {}
    defs: dict[str, Any] = schema.get("$defs") or {}
    problems: list[str] = []
    for name, prop in props.items():
        for other, rule in (prop.get("x-show-if") or {}).items():
            if other not in props:
                problems.append(f"{name}: x-show-if names the unknown field {other!r}")
                continue
            allowed = rule.get("not", []) if isinstance(rule, dict) else rule
            choices = _choices(props[other], defs)
            if choices is not None and (bad := [v for v in allowed if v not in choices]):
                problems.append(f"{name}: x-show-if on {other!r} uses values it cannot have: {bad}")
        if isinstance(labels := prop.get("x-enum-labels"), dict):
            items = prop.get("items") or {}
            options = _choices(items, defs) if prop.get("type") == "array" else _choices(prop, defs)
            if options is not None and (unknown := sorted(set(labels) - {str(o) for o in options})):
                problems.append(f"{name}: x-enum-labels for unknown options {unknown}")
        if prop.get("x-danger") and prop.get("x-advanced"):
            problems.append(f"{name}: a side-effect (x-danger) field must not be hidden under Advanced")
    return problems
