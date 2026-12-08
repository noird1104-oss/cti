import time

from dotenv import load_dotenv

load_dotenv()
import llm

print("使えるAIを、1つずつ直接テストします(各1回だけ呼びます)\n")
for name, p in llm.PROVIDERS.items():
    if name not in llm.configured():
        print(f"- {p['label']}: キー未設定(スキップ)")
        continue
    t = time.time()
    try:
        text = llm._call(name, '次のJSONだけを返してください: {"ok": true}')
        print(f"- {p['label']} ({llm.model_of(name)}): 成功 {time.time() - t:.1f}秒 → {text.strip()[:60]!r}")
    except Exception as e:
        print(f"- {p['label']} ({llm.model_of(name)}): 失敗 → {str(e)[:300]}")
