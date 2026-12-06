import json
import os
import re
import time
from collections import Counter

import requests

# 使う無料AIの一覧。モデル名は変わりやすいので、環境変数(GROQ_MODEL など)で差し替えられます
PROVIDERS = {
    "gemini": {"key": "GEMINI_API_KEY", "model": ("GEMINI_MODEL", "gemini-3.5-flash-lite"),
               "gap": 4, "label": "Gemini"},
    "groq": {"key": "GROQ_API_KEY", "model": ("GROQ_MODEL", "openai/gpt-oss-120b"),
             "base": "https://api.groq.com/openai/v1", "gap": 4, "label": "Groq"},
    "openrouter": {"key": "OPENROUTER_API_KEY", "model": ("OPENROUTER_MODEL", "openai/gpt-oss-120b:free"),
                   "base": "https://openrouter.ai/api/v1", "gap": 5, "label": "OpenRouter"},
    "mistral": {"key": "MISTRAL_API_KEY", "model": ("MISTRAL_MODEL", "mistral-small-latest"),
                "base": "https://api.mistral.ai/v1", "gap": 31, "label": "Mistral"},
}
# 役割ごとの優先順。キーのないAIは飛ばし、失敗したら次のAIに切り替えます
ROLE_ORDER = {
    "analyst": ["gemini", "groq", "mistral", "openrouter"],      # 記事の分析
    "mitigation": ["groq", "gemini", "openrouter", "mistral"],   # 対策のとりまとめ
    "editor": ["openrouter", "mistral", "groq", "gemini"],       # サマリー・優先事項
}
ROLE_LABEL = {"analyst": "分析官", "mitigation": "対策担当", "editor": "編集長"}
FATAL = ("429", "RESOURCE_EXHAUSTED", "401", "403", "404", "quota", "API key", "api key")

USED = Counter()
_last, _dead = {}, set()


def configured():
    return [n for n, p in PROVIDERS.items() if os.environ.get(p["key"])]


def model_of(name):
    env, default = PROVIDERS[name]["model"]
    return os.environ.get(env) or default


def extract_json(text):
    t = re.sub(r"^```(?:json)?\s*|\s*```$", "", (text or "").strip(), flags=re.S).strip()
    try:
        return json.loads(t)
    except Exception:
        pass
    for a, b in (("{", "}"), ("[", "]")):
        i, j = t.find(a), t.rfind(b)
        if i != -1 and j > i:
            try:
                return json.loads(t[i:j + 1])
            except Exception:
                continue
    raise ValueError("JSONとして読み取れませんでした")


def _call(name, prompt):
    p, key, model = PROVIDERS[name], os.environ[PROVIDERS[name]["key"]], model_of(name)
    if name == "gemini":
        from google import genai
        from google.genai import types
        r = genai.Client(api_key=key).models.generate_content(
            model=model, contents=prompt,
            config=types.GenerateContentConfig(response_mime_type="application/json", temperature=0.2),
        )
        return r.text
    r = requests.post(
        p["base"] + "/chat/completions",
        headers={"Authorization": f"Bearer {key}"},
        json={"model": model, "temperature": 0.2, "messages": [{"role": "user", "content": prompt}]},
        timeout=120,
    )
    if r.status_code != 200:
        raise RuntimeError(f"HTTP {r.status_code}: {r.text[:150]}")
    return r.json()["choices"][0]["message"]["content"]


def ask_json(role, prompt, check=None):
    """役割の優先順にAIを呼び、(結果, 使ったAI名) を返す。全部失敗したら例外"""
    errors = []
    for name in ROLE_ORDER[role]:
        if name in _dead or not os.environ.get(PROVIDERS[name]["key"]):
            continue
        for attempt in range(2):
            wait = PROVIDERS[name]["gap"] - (time.time() - _last.get(name, 0))
            if wait > 0:
                time.sleep(wait)
            _last[name] = time.time()
            try:
                data = extract_json(_call(name, prompt))
                if check and not check(data):
                    raise ValueError("JSONの形が想定と違います")
                USED[(role, name)] += 1
                return data, name
            except Exception as e:
                msg = str(e)
                errors.append(f"{name}: {msg[:100]}")
                if any(k in msg for k in FATAL):
                    _dead.add(name)          # 以降このAIは使わない
                    break
                if "503" in msg or "UNAVAILABLE" in msg or "overloaded" in msg.lower():
                    time.sleep(15)
    raise RuntimeError("全てのAIで失敗しました: " + " / ".join(errors))


def usage_summary():
    out = {}
    for (role, name), n in USED.items():
        out.setdefault(ROLE_LABEL[role], {})[PROVIDERS[name]["label"]] = n
    return out
