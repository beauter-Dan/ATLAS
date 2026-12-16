from __future__ import annotations


async def assessment_names(api) -> dict[str, str]:
    return {a["id"]: a["name"] for a in await api.list_all("/assessments")}


async def with_names(api, path: str, **params) -> list[dict]:
    rows = await api.list_all(path, **params)
    names = await assessment_names(api)
    for r in rows:
        r["_assessment"] = names.get(r.get("assessment_id"), "Unknown assessment")
    return rows
