# Code Security Auditor - CLI & File Inference Engine
# scripts/audit.py

import argparse
import os
import sys
import torch
from peft import PeftModel
from transformers import AutoModelForCausalLM, AutoTokenizer

BASE_MODEL = "Qwen/Qwen2.5-Coder-1.5B-Instruct"
ADAPTER_DIR = os.path.join(os.path.dirname(__file__), "..", "output", "qwen2.5-coder-security-lora")

SYSTEM_PROMPT = (
    "You are an expert security auditor and vulnerability research engine. "
    "Inspect the provided source code for vulnerabilities, specify the CWE and severity, "
    "explain the exploit vector, and provide the production-ready secure patch."
)

def load_auditor():
    print(f"[*] Loading model: {BASE_MODEL}")
    tokenizer = AutoTokenizer.from_pretrained(BASE_MODEL, trust_remote_code=True)
    model = AutoModelForCausalLM.from_pretrained(
        BASE_MODEL,
        torch_dtype=torch.bfloat16,
        device_map="cuda",
        trust_remote_code=True,
    )

    if os.path.exists(os.path.join(ADAPTER_DIR, "adapter_config.json")):
        print(f"[*] Attaching fine-tuned security LoRA adapter: {ADAPTER_DIR}")
        model = PeftModel.from_pretrained(model, ADAPTER_DIR)
    else:
        print("[!] No LoRA adapter found at output path. Running base model zero-shot.")

    model.eval()
    return tokenizer, model

def audit_code(code_snippet, tokenizer, model, language="code"):
    user_prompt = f"Audit this {language} snippet for security vulnerabilities:\n\n```{language}\n{code_snippet}\n```"
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_prompt},
    ]

    prompt_text = tokenizer.apply_chat_template(
        messages,
        tokenize=False,
        add_generation_prompt=True,
    )

    inputs = tokenizer(prompt_text, return_tensors="pt").to("cuda")

    with torch.no_grad():
        output_ids = model.generate(
            **inputs,
            max_new_tokens=1024,
            temperature=0.2,
            top_p=0.9,
            repetition_penalty=1.05,
            do_sample=True,
        )

    response = tokenizer.decode(output_ids[0][inputs.input_ids.shape[1]:], skip_special_tokens=True)
    return response

def main():
    parser = argparse.ArgumentParser(description="Audit source code for security vulnerabilities using fine-tuned Qwen2.5-Coder LoRA.")
    parser.add_argument("--file", "-f", type=str, help="Path to code file to audit.")
    parser.add_argument("--code", "-c", type=str, help="Inline code snippet to audit.")
    parser.add_argument("--lang", "-l", type=str, default="python", help="Programming language of snippet.")
    args = parser.parse_args()

    code = None
    if args.file:
        with open(args.file, "r", encoding="utf-8") as f:
            code = f.read()
    elif args.code:
        code = args.code
    elif not sys.stdin.isatty():
        code = sys.stdin.read()

    if not code:
        print("Usage: python scripts/audit.py --file <path> OR --code '<code>' OR pipe via stdin")
        sys.exit(1)

    tokenizer, model = load_auditor()
    print("\n" + "=" * 60)
    print("           SECURITY AUDIT IN PROGRESS")
    print("=" * 60 + "\n")
    report = audit_code(code, tokenizer, model, language=args.lang)
    print(report)

if __name__ == "__main__":
    main()
