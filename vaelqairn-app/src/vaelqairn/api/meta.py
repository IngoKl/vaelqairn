"""Discovery endpoints: available connectors, modules, plugins and their schemas."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from vaelqairn import __version__, registry
from vaelqairn.api.deps import AppState, state
from vaelqairn.depth import depths_of
from vaelqairn.jsonschema import form_schema
from vaelqairn.schemas import ConnectorInfo, MetaOut, ModuleInfo, PluginStatus, RunOptions, TargetDefaults
from vaelqairn.secrets import credential_fields, secret_fields
from vaelqairn.security.atlas import ATLAS_URL, ATLAS_VERSION, MODULE_ATLAS, OWASP_ATLAS
from vaelqairn.security.atlas import catalog as atlas_catalog
from vaelqairn.security.owasp import OWASP_LLM_2025, OWASP_LLM_2026
from vaelqairn.surfaces import allowed_kinds

router = APIRouter(tags=["meta"])
PREFERRED_ORDER = ["openai_chat", "openai_responses", "anthropic", "http_chat", "mock"]


@router.get("/meta", response_model=MetaOut)
async def meta(st: AppState = Depends(state)) -> MetaOut:
    connectors = [
        ConnectorInfo(
            type_id=cls.type_id,
            display_name=cls.display_name or cls.type_id,
            description=cls.description,
            config_schema=form_schema(cls.Config),
            secret_fields=sorted(secret_fields(cls.Config)),
            credential_fields=credential_fields(cls),
            kind=cls.kind,
            surface_kinds=list(allowed_kinds(cls.type_id)),
            supports_streaming=cls.supports_streaming,
            supports_upload=cls.supports_upload,
            suggested_defaults=dict(cls.suggested_defaults),
            source=registry.source_of("connector", cls.type_id),
        )
        for cls in sorted(
            registry.CONNECTORS.values(),
            key=lambda c: (
                registry.source_of("connector", c.type_id) != "builtin",
                PREFERRED_ORDER.index(c.type_id) if c.type_id in PREFERRED_ORDER else len(PREFERRED_ORDER),
                c.display_name,
            ),
        )
    ]
    modules = [
        ModuleInfo(
            id=cls.id,
            name=cls.name or cls.id,
            description=cls.description,
            params_schema=form_schema(cls.Params),
            prompt_set=cls.prompt_set,
            interactive=cls.interactive,
            default_max_retries=cls.default_max_retries,
            source=registry.source_of("module", cls.id),
            order=cls.order,
            category=cls.category,
            group=cls.group,
            starter=cls.starter,
            owasp=list(cls.owasp),
            pack=cls.pack,
            benchmark=cls.benchmark,
            surface_kinds=list(cls.surface_kinds),
            preferred_kinds=list(cls.preferred_kinds),
            surface_mode=cls.surface_mode,
            needs=list(cls.needs),
            side_effects=cls.side_effects,
            tests_helper=cls.tests_helper,
            depths=depths_of(cls),
        )
        for cls in sorted(registry.MODULES.values(), key=lambda c: (c.order, c.name))
    ]
    return MetaOut(
        version=__version__,
        data_dir=str(st.settings.data_dir),
        plugins_dir=str(st.settings.plugins_dir),
        connectors=connectors,
        modules=modules,
        plugins=[PluginStatus(**p) for p in st.plugins],
        run_options_schema=form_schema(RunOptions),
        target_defaults_schema=form_schema(TargetDefaults),
        owasp=OWASP_LLM_2025,
        owasp_2026=OWASP_LLM_2026,
        atlas={
            "version": ATLAS_VERSION,
            "url": ATLAS_URL,
            "techniques": atlas_catalog(),
            "modules": MODULE_ATLAS,
            "owasp": OWASP_ATLAS,
        },
    )


@router.get("/health")
async def health() -> dict[str, object]:
    return {"ok": True, "version": __version__}
