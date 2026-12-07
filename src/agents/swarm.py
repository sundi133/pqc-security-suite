import argparse
import os
from google import genai
from google.genai import types

from src.mcp.pqc_mcp_server import (
    cartographer_scan_and_cbom,
    redteamer_probe_endpoint,
    planner_generate_plan,
    surgeon_verify_in_sandbox,
    prover_and_reporter_export,
)

SYSTEM_PROMPT = """You are an enterprise Post-Quantum Cryptography (PQC) Autonomous Swarm:
1. CARTOGRAPHER: Generates CycloneDX 1.7 CBOMs.
2. RED-TEAMER: Probes live endpoints for X25519MLKEM768, classical fallback, and MTU drops.
3. PLANNER: Writes REMEDIATION-PLAN.md mapped to NIST IR 8547 & EO 14412.
4. SURGEON: Verifies refactors inside an isolated, network-disabled Docker sandbox.
5. PROVER & REPORTER: Signs the proof bundle with ML-DSA-65 and outputs EXECUTIVE-REPORT.md.

GUARDRAIL: Never hand-roll crypto. Always route through CryptoAgileEngine or VersionedEnvelopeManager.
"""


def run_pqc_swarm(repo_path: str, target_host: str | None = None, model: str = "gemini-2.5-flash") -> str:
    if not os.environ.get("GEMINI_API_KEY"):
        raise RuntimeError("Set GEMINI_API_KEY environment variable.")

    client = genai.Client()
    tools = [
        cartographer_scan_and_cbom,
        redteamer_probe_endpoint,
        planner_generate_plan,
        surgeon_verify_in_sandbox,
        prover_and_reporter_export,
    ]
    prompt = f"Run a full Plan -> Prove -> Report PQC audit on '{repo_path}'."
    if target_host:
        prompt += f" Also red-team '{target_host}:443'."

    chat = client.chats.create(
        model=model,
        config=types.GenerateContentConfig(system_instruction=SYSTEM_PROMPT, tools=tools, temperature=0.1),
    )
    return chat.send_message(prompt).text


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", required=True)
    parser.add_argument("--host", default=None)
    args = parser.parse_args()
    print(run_pqc_swarm(args.repo, args.host))
