import json, os, sys
from datetime import datetime
from zoneinfo import ZoneInfo
from dotenv import load_dotenv
from openai import OpenAI
from azure.identity import DefaultAzureCredential, get_bearer_token_provider

load_dotenv()
client = OpenAI(
    base_url=os.environ["AOAI_ENDPOINT"].rstrip("/") + "/openai/v1/",
    api_key=get_bearer_token_provider(DefaultAzureCredential(), "https://ai.azure.com/.default"),
)
MODEL = os.environ["AOAI_DEPLOYMENT"]
PROMPT_FILE = sys.argv[1] if len(sys.argv) > 1 else "prompts/system_agent.md"
SYSTEM_PROMPT = open(PROMPT_FILE, encoding="utf-8").read()

# --- Tool: die echte Python-Funktion ---
def get_current_time(timezone: str) -> dict:
    try:
        now = datetime.now(ZoneInfo(timezone))
        return {"timezone": timezone, "time": now.strftime("%Y-%m-%d %H:%M:%S")}
    except Exception as e:
        return {"error": f"Unbekannte Zeitzone: {timezone} ({e})"}

# --- Tool-Beschreibung fuer die KI ---
TOOLS = [{
    "type": "function",
    "name": "get_current_time",
    "description": "Gibt die aktuelle Uhrzeit in einer Zeitzone zurück.",
    "parameters": {
        "type": "object",
        "properties": {"timezone": {"type": "string", "description": "IANA-Zeitzone, z. B. Europe/Berlin"}},
        "required": ["timezone"],
        "additionalProperties": False,
    },
    "strict": True,
}]
FUNCTIONS = {"get_current_time": get_current_time}

def ask(history: list) -> str:
    for _ in range(5):  # Sicherheitsgrenze: max. 5 Tool-Runden
        resp = client.responses.create(
            model=MODEL, instructions=SYSTEM_PROMPT, input=history,
            tools=TOOLS, reasoning={"effort": "low"}, max_output_tokens=600,
        )
        history += resp.output
        calls = [o for o in resp.output if o.type == "function_call"]
        if not calls:
            print(f"   [Tokens] in={resp.usage.input_tokens} out={resp.usage.output_tokens}")
            return resp.output_text
        for c in calls:
            args = json.loads(c.arguments)
            result = FUNCTIONS[c.name](**args)
            print(f"   [Tool] {c.name}({args}) -> {result}")
            history.append({"type": "function_call_output", "call_id": c.call_id, "output": json.dumps(result)})
    return "Abbruch: zu viele Tool-Aufrufe."

if __name__ == "__main__":
    print(f"EntraBot bereit (Prompt: {PROMPT_FILE}). 'exit' zum Beenden.")
    history = []
    while (q := input("\nDu: ").strip()).lower() != "exit":
        history.append({"role": "user", "content": q})
        print("Bot:", ask(history))
