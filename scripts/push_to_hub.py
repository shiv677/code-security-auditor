# Code Security Auditor - Push LoRA Adapter to Hugging Face Hub
# scripts/push_to_hub.py

import argparse
import os
from huggingface_hub import HfApi, create_repo

ADAPTER_DIR = os.path.join(os.path.dirname(__file__), "..", "output", "qwen2.5-coder-security-lora")

MODEL_CARD_TEMPLATE = """---
language:
- en
license: apache-2.0
tags:
- security
- code-security
- vulnerability-detection
- qwen2.5-coder
- lora
- peft
- exploit-analysis
base_model: Qwen/Qwen2.5-Coder-1.5B-Instruct
pipeline_tag: text-generation
---

# Code Security Auditor (Qwen2.5-Coder-1.5B LoRA)

Fine-tuned on high-fidelity security auditing traces. Analyzes code for critical security vulnerabilities, identifies CWE identifiers and CVSS severities, breaks down adversary exploit vectors, and synthesizes production-ready remediated patches.

## Key Capabilities
- **Vulnerability Identification**: Maps flaws to industry-standard CWE IDs (e.g. CWE-89, CWE-78, CWE-502, CWE-22, CWE-120).
- **Exploit Vector Explanation**: Details how an adversary weaponizes the vulnerability.
- **Secure Remediation**: Emits production-hardened replacement code following secure coding guidelines.
- **Supported Languages**: Python, C/C++, Go, JavaScript/TypeScript, Rust, and Solidity.

## Usage Example

```python
import torch
from peft import PeftModel
from transformers import AutoModelForCausalLM, AutoTokenizer

base_model = "Qwen/Qwen2.5-Coder-1.5B-Instruct"
adapter_id = "{repo_id}"

tokenizer = AutoTokenizer.from_pretrained(base_model, trust_remote_code=True)
model = AutoModelForCausalLM.from_pretrained(
    base_model,
    torch_dtype=torch.bfloat16,
    device_map="auto",
    trust_remote_code=True,
)
model = PeftModel.from_pretrained(model, adapter_id)

code = '''
def execute_query(user_input):
    query = f"SELECT * FROM users WHERE name = '{user_input}'"
    return db.execute(query)
'''

messages = [
    {"role": "system", "content": "You are an expert security auditor and vulnerability research engine. Inspect the provided source code for vulnerabilities, specify the CWE and severity, explain the exploit vector, and provide the production-ready secure patch."},
    {"role": "user", "content": f"Audit this Python snippet for security vulnerabilities:\\n\\n```python\\n{code}\\n```"}
]

inputs = tokenizer(tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True), return_tensors="pt").to("cuda")
outputs = model.generate(**inputs, max_new_tokens=1024, temperature=0.2)
print(tokenizer.decode(outputs[0][inputs.input_ids.shape[1]:], skip_special_tokens=True))
```

## Training Details
- **Base Model**: `Qwen/Qwen2.5-Coder-1.5B-Instruct`
- **Method**: Parameter-Efficient Fine-Tuning (PEFT) via LoRA (r=16, alpha=32, target: all linear layers)
- **Precision**: bfloat16 on NVIDIA RTX 5070 GPU
- **Dataset**: Curated real-world vulnerability audit scenarios
"""

def main():
    parser = argparse.ArgumentParser(description="Upload fine-tuned security LoRA adapter to Hugging Face Hub.")
    parser.add_argument("--repo_id", "-r", type=str, default="shivanshDIMRI/code-security-auditor-qwen", help="Hugging Face repo ID (e.g. username/repo-name)")
    parser.add_argument("--private", action="store_true", help="Set repository to private")
    args = parser.parse_args()

    if not os.path.exists(os.path.join(ADAPTER_DIR, "adapter_model.safetensors")):
        print(f"Error: No LoRA weights found at {ADAPTER_DIR}. Run scripts/train_lora.py first.")
        return

    print(f"[*] Preparing Hugging Face repository: {args.repo_id}")
    api = HfApi()
    create_repo(repo_id=args.repo_id, exist_ok=True, private=args.private, repo_type="model")

    readme_content = MODEL_CARD_TEMPLATE.replace("{repo_id}", args.repo_id)
    readme_path = os.path.join(ADAPTER_DIR, "README.md")
    with open(readme_path, "w", encoding="utf-8") as f:
        f.write(readme_content)

    print(f"[*] Uploading LoRA adapter folder to Hugging Face: {args.repo_id}")
    api.upload_folder(
        folder_path=ADAPTER_DIR,
        repo_id=args.repo_id,
        repo_type="model",
        ignore_patterns=["checkpoint-*"],
    )
    print(f"[+] Successfully published to Hugging Face Hub: https://huggingface.co/{args.repo_id}")

if __name__ == "__main__":
    main()
