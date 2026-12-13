import json, os, sys
from pathlib import Path
from dotenv import load_dotenv
from openai import OpenAI
from azure.identity import DefaultAzureCredential, get_bearer_token_provider

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # Repo-Root, damit tools/ importierbar ist
from tools.graph_tools import list_users, get_role_members, list_ca_policies

load_dotenv()
client = OpenAI(
    base_url=os.environ["AOAI_ENDPOINT"].rstrip("/") + "/openai/v1/",
    api_key=get_bearer_token_provider(DefaultAzureCredential(), "https://ai.azure.com/.default"),
)
MODEL = os.environ["AOAI_DEPLOYMENT"]
SYSTEM_PROMPT = open("prompts/system_entra.md", encoding="utf-8").read()

NO_PARAMS = {"type": "object", "properties": {}, "required": [], "additionalProperties": False}
TOOLS = [
    {"type": "function", "name": "list_users", "strict": True, "parameters": NO_PARAMS,
     "description": "Listet alle Benutzer des Entra-Tenants (Name, UPN, aktiv, Member/Guest)."},
    {"type": "function", "name": "get_role_members", "strict": True,
     "description": "Listet aktive Entra-Admin-Rollen mit Mitgliedern. role_name z. B. 'Global Administrator', oder null fuer alle Rollen.",
     "parameters": {"type": "object",
                    "properties": {"role_name": {"type": ["string", "null"], "description": "Englischer Rollenname oder null"}},
                    "required": ["role_name"], "additionalProperties": False}},
    {"type": "function", "name": "list_ca_policies", "strict": True, "parameters": NO_PARAMS,
     "description": "Listet die Conditional-Access-Policies (Name, Status, Zielgruppe, Client-App-Typen, Grant-Controls)."},
]
FUNCTIONS = {"list_users": list_users, "get_role_members": get_role_members, "list_ca_policies": list_ca_policies}

def ask(history: list) -> str:
    for _ in range(5):  # max. 5 Tool-Runden
        resp = client.responses.create(
            model=MODEL, instructions=SYSTEM_PROMPT, input=history,
            tools=TOOLS, reasoning={"effort": "low"}, max_output_tokens=800,
        )
        history += resp.output
        calls = [o for o in resp.output if o.type == "function_call"]
        if not calls:
            print(f"   [Tokens] in={resp.usage.input_tokens} out={resp.usage.output_tokens}")
            return resp.output_text
        for c in calls:
            args = json.loads(c.arguments)
            try:
                result = FUNCTIONS[c.name](**args)
            except Exception as e:
                result = {"error": str(e)}
            print(f"   [Tool] {c.name}({args}) -> {len(json.dumps(result))} Zeichen")
            history.append({"type": "function_call_output", "call_id": c.call_id,
                            "output": json.dumps(result, ensure_ascii=False)})
    return "Abbruch: zu viele Tool-Aufrufe."

if __name__ == "__main__":
    print("EntraBot (Live-Graph, nur lesend). 'exit' zum Beenden.")
    history = []
    while (q := input("\nDu: ").strip()).lower() != "exit":
        history.append({"role": "user", "content": q})
        print("Bot:", ask(history))
