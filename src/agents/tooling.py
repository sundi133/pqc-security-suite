"""Turn AuditSession methods into plain, typed callables for LLM SDKs and MCP."""
from __future__ import annotations

import inspect
import json
import typing
from typing import Callable

from src.agents.session import AuditSession


def session_tools(get_session: Callable[[], AuditSession], as_json: bool = False) -> list[Callable]:
    """One callable per AuditSession tool, with the method's real signature (minus self) and docstring.
    Every call goes through AuditSession.call so validation, guardrails and tracing always apply."""
    tools = []
    for name in AuditSession.TOOLS:
        method = getattr(AuditSession, name)
        hints = typing.get_type_hints(method)
        params = [p.replace(annotation=hints.get(p.name, p.annotation))
                  for p in list(inspect.signature(method).parameters.values())[1:]]

        def make(tool_name: str):
            def tool(**kwargs):
                result = get_session().call(tool_name, kwargs)
                return json.dumps(result, indent=1, default=str) if as_json else result
            return tool

        fn = make(name)
        fn.__name__ = fn.__qualname__ = name
        fn.__doc__ = inspect.getdoc(method)
        fn.__signature__ = inspect.Signature(params, return_annotation=str if as_json else dict)
        fn.__annotations__ = {p.name: p.annotation for p in params} | {"return": str if as_json else dict}
        tools.append(fn)
    return tools
