"""LLM providers for the autonomous swarm: Gemini, Claude, and open models via OpenRouter.

Every provider runs the same contract:

    agent.run(system, prompt, tools, is_done, log) -> dict

`tools` are the AuditSession callables from tooling.session_tools(); providers only translate
them into their API's tool format and feed results back. Guardrails, validation of what a tool
may do, tracing and signing all live in AuditSession, so they are identical across providers.
Each loop also validates tool *arguments* against the tool's schema before calling it, so a
malformed or truncated tool call is returned to the model as an error instead of being run.
"""
from __future__ import annotations

import inspect
import json
import os
import time
import types as pytypes
import typing
from typing import Callable

NUDGE = "The audit is not finalized yet. Continue with the remaining roles and call `finalize`."

_JSON_TYPES = {str: "string", int: "integer", float: "number", bool: "boolean", dict: "object"}


# --------------------------------------------------------------------------- shared tool plumbing
def _schema_for(annotation) -> dict:
    origin = typing.get_origin(annotation)
    if origin in (typing.Union, pytypes.UnionType):
        inner = [a for a in typing.get_args(annotation) if a is not type(None)]
        return _schema_for(inner[0]) if len(inner) == 1 else {}
    if origin is list:
        (item,) = typing.get_args(annotation) or (str,)
        return {"type": "array", "items": _schema_for(item)}
    if origin is dict:
        return {"type": "object"}
    return {"type": _JSON_TYPES.get(annotation, "string")}


def tool_specs(tools: list[Callable]) -> list[dict]:
    """JSON-Schema tool specs ({name, description, parameters}) from typed tool callables."""
    specs = []
    for fn in tools:
        props, required = {}, []
        for p in inspect.signature(fn).parameters.values():
            props[p.name] = _schema_for(p.annotation)
            if p.default is inspect.Parameter.empty:
                required.append(p.name)
            else:
                props[p.name]["description"] = f"Optional, default {p.default!r}."
        specs.append({
            "name": fn.__name__,
            "description": inspect.getdoc(fn) or fn.__name__,
            "parameters": {"type": "object", "properties": props, "required": required, "additionalProperties": False},
        })
    return specs


def validate_args(spec: dict, args) -> tuple[dict | None, str | None]:
    """Check tool arguments against the spec. Returns (coerced_args, None) or (None, error)."""
    if not isinstance(args, dict):
        return None, f"arguments must be a JSON object, got {type(args).__name__}"
    params = spec["parameters"]
    missing = [r for r in params["required"] if r not in args]
    if missing:
        return None, f"missing required argument(s): {missing}"
    unknown = sorted(set(args) - set(params["properties"]))
    if unknown:
        return None, f"unknown argument(s): {unknown}"
    out = {}
    for k, v in args.items():
        t = params["properties"][k].get("type")
        if t == "integer":
            if isinstance(v, float) and v.is_integer():
                v = int(v)  # some APIs send every JSON number as a float
            if not isinstance(v, int) or isinstance(v, bool):
                return None, f"argument {k!r} must be an integer"
        elif t == "string" and not isinstance(v, str):
            return None, f"argument {k!r} must be a string"
        elif t == "array" and not isinstance(v, list):
            return None, f"argument {k!r} must be an array"
        elif t == "boolean" and not isinstance(v, bool):
            return None, f"argument {k!r} must be a boolean"
        out[k] = v
    return out, None


def _invoke(by_name: dict, specs: dict, name: str, raw_args) -> tuple[dict, bool]:
    """Validate and run one tool call. Returns (result, is_error)."""
    fn, spec = by_name.get(name), specs.get(name)
    if fn is None:
        return {"error": f"unknown tool {name!r}; available: {sorted(by_name)}"}, True
    args, err = validate_args(spec, raw_args)
    if err:
        return {"error": f"invalid arguments for {name}: {err}"}, True
    result = fn(**args)
    return result, isinstance(result, dict) and "error" in result


def _fmt_args(args) -> str:
    if not isinstance(args, dict):
        return repr(args)[:80]
    return ", ".join(f"{k}={repr(v)[:60]}" for k, v in args.items())


# --------------------------------------------------------------------------- Gemini
class GeminiAgent:
    """Manual function-calling loop for google-genai (no 10-call AFC cap, explicit step budget, retries)."""

    provider = "gemini"
    default_model = "gemini-2.5-flash"

    def __init__(self, model: str | None = None, client=None, max_steps: int = 80, temperature: float = 0.1):
        self.model, self.client = model or self.default_model, client
        self.max_steps, self.temperature = max_steps, temperature

    def _generate(self, client, contents, config):
        from google.genai import errors

        for attempt in range(5):
            try:
                return client.models.generate_content(model=self.model, contents=contents, config=config)
            except errors.APIError as exc:
                if getattr(exc, "code", None) in (429, 500, 502, 503, 504) and attempt < 4:
                    time.sleep(2 ** (attempt + 1))
                    continue
                raise

    def run(self, system: str, prompt: str, tools: list[Callable], is_done: Callable[[], bool],
            log: Callable[[str], None] = lambda m: None) -> dict:
        from google import genai
        from google.genai import types

        client = self.client or genai.Client()
        by_name = {t.__name__: t for t in tools}
        specs = {s["name"]: s for s in tool_specs(tools)}
        config = types.GenerateContentConfig(
            system_instruction=system, tools=tools, temperature=self.temperature,
            automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True),
        )
        contents = [types.Content(role="user", parts=[types.Part.from_text(text=prompt)])]
        calls_made, nudged, final_text, step = 0, False, "", 0
        for step in range(1, self.max_steps + 1):
            resp = self._generate(client, contents, config)
            if resp.candidates and resp.candidates[0].content:
                contents.append(resp.candidates[0].content)
            calls = resp.function_calls or []
            if not calls:
                final_text = resp.text or ""
                if is_done() or nudged:
                    break
                nudged = True
                contents.append(types.Content(role="user", parts=[types.Part.from_text(text=NUDGE)]))
                continue
            parts = []
            for fc in calls:
                calls_made += 1
                args = dict(fc.args or {})
                log(f"[step {step}] {fc.name}({_fmt_args(args)})")
                result, _ = _invoke(by_name, specs, fc.name, args)
                kwargs = {"name": fc.name, "response": {"result": result}}
                if fc.id:
                    kwargs["id"] = fc.id
                parts.append(types.Part.from_function_response(**kwargs))
            contents.append(types.Content(role="user", parts=parts))
            if is_done():
                final_text = "finalized"
                break
        return {"steps": step, "tool_calls": calls_made, "final_text": final_text}


# --------------------------------------------------------------------------- Claude
class ClaudeAgent:
    """Manual tool-use loop on the Claude Messages API (anthropic SDK).

    * Streams every turn (propose_fix carries whole files) with eager tool-input streaming, so
      arguments are validated client-side before any tool runs.
    * Adaptive thinking is on by default for current models; `effort` is set explicitly because
      Claude Opus 5.5 defaults to `medium` and this is long-horizon agentic coding work.
    * Server-side refusal fallbacks ("default" routing) are enabled for models that support them.
    * The full assistant content (thinking + tool_use blocks) is appended back unchanged every turn,
      and history is append-only, as preserved thinking requires.
    * Prompt caching (top-level automatic cache_control) keeps the long, growing transcript cheap.
    """

    provider = "claude"
    default_model = "claude-opus-5-5"
    FALLBACK_BETA = "server-side-fallback-2026-07-01"
    FALLBACK_MODELS = {"claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5", "claude-fable-5-2", "claude-fable-5-1"}

    def __init__(self, model: str | None = None, client=None, max_steps: int = 80, effort: str = "high",
                 max_tokens: int = 64000, fallbacks: bool = True, max_bad_streams: int = 3):
        self.model, self.client, self.max_steps = model or self.default_model, client, max_steps
        self.effort, self.max_tokens, self.fallbacks, self.max_bad_streams = effort, max_tokens, fallbacks, max_bad_streams

    def _params(self, system: str, specs: list[dict]) -> dict:
        params = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": system,
            "tools": [{"name": s["name"], "description": s["description"], "input_schema": s["parameters"],
                       "eager_input_streaming": True} for s in specs],
            "output_config": {"effort": self.effort},
            "cache_control": {"type": "ephemeral"},
        }
        if self.fallbacks and self.model in self.FALLBACK_MODELS:
            params["betas"] = [self.FALLBACK_BETA]
            params["fallbacks"] = "default"
        return params

    def run(self, system: str, prompt: str, tools: list[Callable], is_done: Callable[[], bool],
            log: Callable[[str], None] = lambda m: None) -> dict:
        import anthropic

        client = self.client or anthropic.Anthropic(max_retries=5)
        by_name = {t.__name__: t for t in tools}
        spec_list = tool_specs(tools)
        specs = {s["name"]: s for s in spec_list}
        params = self._params(system, spec_list)
        messages: list = [{"role": "user", "content": prompt}]
        calls_made, nudged, final_text, bad_streams, stopped, step = 0, False, "", 0, None, 0

        for step in range(1, self.max_steps + 1):
            try:
                with client.beta.messages.stream(messages=messages, **params) as stream:
                    resp = stream.get_final_message()
            except ValueError as exc:
                # The SDK could not parse a streamed tool input at all. There is no tool_use id to
                # answer, so re-issue the same request (bounded). Typed API errors propagate.
                bad_streams += 1
                log(f"[step {step}] unparseable streamed tool input ({exc}); re-issuing")
                if bad_streams > self.max_bad_streams:
                    raise
                continue

            messages.append({"role": "assistant", "content": resp.content})
            if resp.stop_reason == "refusal":
                category = getattr(getattr(resp, "stop_details", None), "category", None)
                stopped = f"refusal (category={category})"
                log(f"[step {step}] model declined: {stopped}; stopping")
                break
            if resp.stop_reason == "pause_turn":
                continue

            tool_uses = [b for b in resp.content if b.type == "tool_use"]
            if not tool_uses:
                final_text = "".join(b.text for b in resp.content if b.type == "text")
                if is_done() or nudged:
                    break
                nudged = True
                messages.append({"role": "user", "content": NUDGE})
                continue

            results = []
            for block in tool_uses:
                calls_made += 1
                log(f"[step {step}] {block.name}({_fmt_args(block.input)})")
                if resp.stop_reason == "max_tokens":
                    # A truncated input usually still parses as a partial object: never run it.
                    result, is_error = {"error": "your output hit max_tokens, so this tool input was truncated and "
                                                 "was NOT executed. Re-issue it; keep one call per turn for large files."}, True
                else:
                    result, is_error = _invoke(by_name, specs, block.name, block.input)
                results.append({"type": "tool_result", "tool_use_id": block.id,
                                "content": json.dumps(result, default=str), "is_error": is_error})
            messages.append({"role": "user", "content": results})  # all results in one message
            if is_done():
                final_text = "finalized"
                break

        out = {"steps": step, "tool_calls": calls_made, "final_text": final_text}
        if stopped:
            out["stopped"] = stopped
        return out


# --------------------------------------------------------------------------- OpenRouter (open models)
class OpenRouterAgent:
    """Tool-calling loop for open-weight models on OpenRouter's OpenAI-compatible API.

    By default requests only route to providers that support every parameter sent (tools) and
    that do not collect prompt data; relax with allow_data_collection=True.
    """

    provider = "openrouter"
    default_model = "z-ai/glm-5.3"
    BASE_URL = "https://openrouter.ai/api/v1"

    def __init__(self, model: str | None = None, client=None, max_steps: int = 80, max_tokens: int = 32000,
                 temperature: float = 0.1, allow_data_collection: bool = False):
        self.model, self.client, self.max_steps = model or self.default_model, client, max_steps
        self.max_tokens, self.temperature = max_tokens, temperature
        self.provider_prefs = {"require_parameters": True,
                               "data_collection": "allow" if allow_data_collection else "deny"}

    def _client(self):
        from openai import OpenAI

        return OpenAI(base_url=self.BASE_URL, api_key=os.environ["OPENROUTER_API_KEY"],
                      max_retries=5, default_headers={"X-Title": "pqc-security-suite"})

    def _extra_body(self) -> dict | None:
        return {"provider": self.provider_prefs}

    def run(self, system: str, prompt: str, tools: list[Callable], is_done: Callable[[], bool],
            log: Callable[[str], None] = lambda m: None) -> dict:
        client = self.client or self._client()
        by_name = {t.__name__: t for t in tools}
        spec_list = tool_specs(tools)
        specs = {s["name"]: s for s in spec_list}
        tool_defs = [{"type": "function", "function": s} for s in spec_list]
        messages: list[dict] = [{"role": "system", "content": system}, {"role": "user", "content": prompt}]
        calls_made, nudged, final_text, step = 0, False, "", 0

        for step in range(1, self.max_steps + 1):
            extra = self._extra_body()
            resp = client.chat.completions.create(
                model=self.model, messages=messages, tools=tool_defs, tool_choice="auto",
                temperature=self.temperature, max_tokens=self.max_tokens,
                **({"extra_body": extra} if extra else {}),
            )
            if not resp.choices:
                raise RuntimeError(f"{self.provider} returned no choices: {getattr(resp, 'error', None) or resp}")
            choice = resp.choices[0]
            msg = choice.message
            calls = msg.tool_calls or []
            assistant = {"role": "assistant", "content": msg.content or ""}
            if calls:
                assistant["tool_calls"] = [{"id": c.id, "type": "function",
                                            "function": {"name": c.function.name, "arguments": c.function.arguments}}
                                           for c in calls]
            messages.append(assistant)

            if not calls:
                final_text = msg.content or ""
                if is_done() or nudged:
                    break
                nudged = True
                messages.append({"role": "user", "content": NUDGE})
                continue

            for c in calls:
                calls_made += 1
                if choice.finish_reason == "length":
                    result = {"error": "output was cut off at max_tokens, so this tool call was NOT executed. "
                                       "Re-issue it; keep one call per turn for large files."}
                else:
                    try:
                        args = json.loads(c.function.arguments or "{}")
                    except json.JSONDecodeError:
                        result = {"error": "INVALID_JSON", "received": (c.function.arguments or "")[:2000]}
                    else:
                        log(f"[step {step}] {c.function.name}({_fmt_args(args)})")
                        result, _ = _invoke(by_name, specs, c.function.name, args)
                messages.append({"role": "tool", "tool_call_id": c.id, "content": json.dumps(result, default=str)})
            if is_done():
                final_text = "finalized"
                break
        return {"steps": step, "tool_calls": calls_made, "final_text": final_text}


# --------------------------------------------------------------------------- self-hosted (air-gapped)
class SelfHostedAgent(OpenRouterAgent):
    """Any OpenAI-compatible server you run yourself: vLLM, Ollama, LM Studio, TGI, llama.cpp server,
    LiteLLM proxy, or an Azure OpenAI / private gateway. Source code never leaves your network.

    base_url: PQC_LLM_BASE_URL (e.g. http://vllm.internal:8000/v1, http://localhost:11434/v1)
    api key:  PQC_LLM_API_KEY (optional; most local servers ignore it)
    The model must support tool / function calling (e.g. Qwen3-Coder, GLM, Llama 3.3+, gpt-oss).
    """

    provider = "self-hosted"
    default_model = None

    def __init__(self, model: str | None = None, client=None, max_steps: int = 80, max_tokens: int = 16000,
                 temperature: float = 0.1, base_url: str | None = None):
        super().__init__(model=model, client=client, max_steps=max_steps, max_tokens=max_tokens, temperature=temperature)
        self.base_url = base_url or os.environ.get("PQC_LLM_BASE_URL", "")
        if not self.model:
            raise ValueError("--model is required for the self-hosted provider (the name your server serves)")

    def _client(self):
        from openai import OpenAI

        return OpenAI(base_url=self.base_url, api_key=os.environ.get("PQC_LLM_API_KEY") or "not-needed",
                      max_retries=3, timeout=600)

    def _extra_body(self) -> dict | None:
        return None


# --------------------------------------------------------------------------- scripted (tests / dry runs)
class ScriptedAgent:
    """Deterministic agent for tests and dry runs: replays a list of (tool, args)."""

    provider = "scripted"
    model = "n/a"

    def __init__(self, script: list[tuple[str, dict]]):
        self.script = script

    def run(self, system, prompt, tools, is_done, log=lambda m: None) -> dict:
        by_name = {t.__name__: t for t in tools}
        results = []
        for name, args in self.script:
            results.append(by_name[name](**args))
            log(f"{name} -> {str(results[-1])[:120]}")
        return {"steps": len(self.script), "tool_calls": len(self.script), "final_text": "script done", "results": results}


PROVIDERS = {"gemini": GeminiAgent, "claude": ClaudeAgent, "openrouter": OpenRouterAgent,
             "self-hosted": SelfHostedAgent}


def credentials_problem(provider: str) -> str | None:
    """Return a human-readable message if the provider clearly has no credentials, else None."""
    env = os.environ
    if provider == "gemini":
        if env.get("GEMINI_API_KEY") or env.get("GOOGLE_API_KEY") or env.get("GOOGLE_GENAI_USE_VERTEXAI", "").lower() in ("1", "true"):
            return None
        return "Set GEMINI_API_KEY (or GOOGLE_API_KEY, or GOOGLE_GENAI_USE_VERTEXAI=true for Vertex AI)."
    if provider == "claude":
        # The SDK also resolves `ant auth login` profiles and workload identity federation.
        if any(env.get(k) for k in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE",
                                    "ANTHROPIC_FEDERATION_RULE_ID")):
            return None
        if os.path.isdir(os.path.expanduser("~/.config/anthropic")):
            return None
        return "Set ANTHROPIC_API_KEY (or log in with `ant auth login`)."
    if provider == "openrouter":
        return None if env.get("OPENROUTER_API_KEY") else "Set OPENROUTER_API_KEY."
    if provider == "self-hosted":
        return None if env.get("PQC_LLM_BASE_URL") else \
            "Set PQC_LLM_BASE_URL (or --llm-base-url) to your OpenAI-compatible server, e.g. http://vllm:8000/v1."
    return f"Unknown provider {provider!r}; choose one of {sorted(PROVIDERS)}."
