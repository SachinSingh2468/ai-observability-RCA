import requests

response = requests.post(
    "http://localhost:11434/api/generate",
    json={
        "model": "qwen2.5:0.5b",
        "prompt": "What does CrashLoopBackOff mean in Kubernetes? understand in 2 lines only",
        "stream": False
    }
)

print(response.json()["response"])
