"""Stage 3: Audit-Checks ausführen und die KI (Cybersteps) einen Report schreiben lassen."""
import os, sys, json
from datetime import datetime
from dotenv import load_dotenv
from openai import OpenAI
from azure.identity import DefaultAzureCredential, get_bearer_token_provider

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from tools.audit_checks import run_all

load_dotenv(".env")
env = lambda word: next(v for k, v in os.environ.items() if k.startswith("AOAI_") and word in k)
endpoint, deployment = env("ENDPOINT").rstrip("/"), env("DEPLOY")
token = get_bearer_token_provider(DefaultAzureCredential(), "https://ai.azure.com/.default")
client = OpenAI(base_url=f"{endpoint}/openai/v1/", api_key=token)


def slim(report):
    """Nur nötige Felder an die KI: SP-Rechte pro App zusammenfassen."""
    for c in report["checks"]:
        if c.get("check") == "powerful_service_principals":
            grouped = {}
            for f in c["findings"]:
                grouped.setdefault((f["sp"], f["kind"]), []).append(f["detail"])
            c["findings"] = [{"sp": sp, "kind": k, "details": d} for (sp, k), d in grouped.items()]
    return report


if __name__ == "__main__":
    checks = slim(run_all())
    system = open("prompts/system_audit.md", encoding="utf-8").read()
    resp = client.responses.create(
        model=deployment,
        instructions=system,
        input="Prüfergebnisse:\n" + json.dumps(checks, ensure_ascii=False, separators=(",", ":")),
        reasoning={"effort": "low"},
        max_output_tokens=3000,
    )
    text = resp.output_text
    os.makedirs("reports/raw", exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M")
    with open(f"reports/raw/audit-{stamp}.json", "w", encoding="utf-8") as f:
        json.dump(checks, f, indent=2, ensure_ascii=False)
    with open(f"reports/raw/audit-{stamp}.md", "w", encoding="utf-8") as f:
        f.write(text)
    print(text)
    print(f"\n[Tokens] in={resp.usage.input_tokens} out={resp.usage.output_tokens} -> reports/raw/audit-{stamp}.*")
