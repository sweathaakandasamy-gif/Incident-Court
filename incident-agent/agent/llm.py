"""LLM wrapper (Groq). Tracks token + call totals for the usage declaration."""
import os, time
import requests
from dotenv import load_dotenv

load_dotenv(override=True)

class LLM:
    def __init__(self):
        self.provider = "groq"
        self.model = os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")
        self.key = os.environ["GROQ_API_KEY"]
        self.seed = 42
        print("USING:", self.provider, self.model)
        self.usage = {"provider": self.provider, "model": self.model,
                      "calls": 0, "prompt_tokens": 0, "output_tokens": 0}

    def generate_json(self, system: str, prompt: str) -> str:
        for attempt in range(4):
            r = requests.post(
                "https://api.groq.com/openai/v1/chat/completions",
                headers={"Authorization": f"Bearer {self.key}"},
                timeout=120,
                json={"model": self.model, "temperature": 0.0, "seed": self.seed,
                      "reasoning_effort": "low",
                      "max_completion_tokens": 4096,
                      "messages": [{"role": "system", "content": system + "\n\nReply with ONLY one JSON object, no extra text."},
                                   {"role": "user", "content": prompt}]})
            if r.status_code == 429:  # rate limit: wait and retry
                time.sleep(5 * (attempt + 1))
                continue
            if r.status_code >= 400:
                raise RuntimeError(f"Groq error {r.status_code}: {r.text[:500]}")
            d = r.json()
            u = d.get("usage", {})
            self.usage["calls"] += 1
            self.usage["prompt_tokens"] += u.get("prompt_tokens", 0)
            self.usage["output_tokens"] += u.get("completion_tokens", 0)
            return d["choices"][0]["message"]["content"]
        raise RuntimeError("Groq rate limit: retries exhausted")