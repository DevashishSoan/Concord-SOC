import os
import dotenv
import urllib.request
import json

dotenv.load_dotenv()

req = urllib.request.Request(
    'https://api.groq.com/openai/v1/chat/completions',
    data=json.dumps({
        'model': 'llama-3.1-8b-instant',
        'messages': [{'role': 'user', 'content': 'hello'}]
    }).encode(),
    headers={
        'Authorization': 'Bearer ' + os.getenv('GROQ_API_KEY'),
        'Content-Type': 'application/json',
        'User-Agent': 'Mozilla/5.0'
    }
)

try:
    res = urllib.request.urlopen(req)
    headers = res.headers
    body = res.read().decode()
    print("SUCCESS")
except Exception as e:
    headers = getattr(e, "headers", {})
    body = e.fp.read().decode() if getattr(e, "fp", None) else str(e)
    print("FAILED")

print("--- Rate Limit Headers ---")
for k, v in headers.items():
    if 'ratelimit' in k.lower() or 'retry' in k.lower():
        print(f"{k}: {v}")
print("--- Response Body ---")
print(body)
