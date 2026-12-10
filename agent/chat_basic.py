import os
from dotenv import load_dotenv
from openai import OpenAI
from azure.identity import DefaultAzureCredential, get_bearer_token_provider

load_dotenv()

token_provider = get_bearer_token_provider(
    DefaultAzureCredential(), "https://ai.azure.com/.default"
)

client = OpenAI(
    base_url=os.environ["AOAI_ENDPOINT"].rstrip("/") + "/openai/v1/",
    api_key=token_provider,
)

response = client.responses.create(
    model=os.environ["AOAI_DEPLOYMENT"],
    input="Sag Hallo und erkläre in einem Satz, was Microsoft Entra ID ist.",
    reasoning={"effort": "low"},
    max_output_tokens=400,
)

print(response.output_text)
print(f"\n[Tokens] input={response.usage.input_tokens} output={response.usage.output_tokens}")
