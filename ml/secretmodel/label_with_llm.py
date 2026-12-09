"""Label secret candidates with a code LLM on the GPU (teacher model).

For each candidate the model reads the surrounding code and answers whether the
value is a real credential. We keep P(yes) from the first-token logits, which
gives a soft label for distillation. Default model: Qwen2.5-Coder-7B-Instruct
(fits one 24 GB GPU in bf16; use --model Qwen/Qwen2.5-Coder-32B-Instruct with
--device-map auto across GPUs for a stronger teacher).

    CUDA_VISIBLE_DEVICES=0 python -m secretmodel.label_with_llm \
        --inp data/secret_candidates.jsonl --out data/secret_labels.jsonl
"""

import argparse
import json
from pathlib import Path

import torch
from transformers import AutoModelForCausalLM, AutoTokenizer

PROMPT = """You review source code for leaked credentials.
File: {path}
Code:
```
{context}
```
The variable `{name}` is assigned the value `{value}`.
Is this value a real, usable secret (password, API key, token, signing key) rather than a placeholder, example, test fixture, public identifier or non-secret configuration?
Answer with exactly one word: yes or no."""


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--inp", default="data/secret_candidates.jsonl")
    ap.add_argument("--out", default="data/secret_labels.jsonl")
    ap.add_argument("--model", default="Qwen/Qwen2.5-Coder-7B-Instruct")
    ap.add_argument("--batch", type=int, default=16)
    args = ap.parse_args()

    tok = AutoTokenizer.from_pretrained(args.model)
    tok.padding_side = "left"
    model = AutoModelForCausalLM.from_pretrained(
        args.model, torch_dtype=torch.bfloat16, device_map="auto"
    ).eval()
    yes = [tok.encode(w, add_special_tokens=False)[0] for w in ("yes", "Yes")]
    no = [tok.encode(w, add_special_tokens=False)[0] for w in ("no", "No")]

    rows = [json.loads(line) for line in Path(args.inp).open()]
    with Path(args.out).open("w") as fh:
        for i in range(0, len(rows), args.batch):
            batch = rows[i: i + args.batch]
            texts = [
                tok.apply_chat_template(
                    [{"role": "user", "content": PROMPT.format(**r)}],
                    tokenize=False, add_generation_prompt=True,
                )
                for r in batch
            ]
            enc = tok(texts, return_tensors="pt", padding=True, truncation=True, max_length=1024).to(model.device)
            with torch.no_grad():
                logits = model(**enc).logits[:, -1, :].float()
            p_yes = torch.logsumexp(logits[:, yes], -1)
            p_no = torch.logsumexp(logits[:, no], -1)
            probs = torch.sigmoid(p_yes - p_no).tolist()
            for r, p in zip(batch, probs, strict=True):
                fh.write(json.dumps({**r, "p_secret": round(p, 4)}) + "\n")
            print(f"{min(i + args.batch, len(rows))}/{len(rows)}", flush=True)


if __name__ == "__main__":
    main()
