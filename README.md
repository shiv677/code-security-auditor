# Code Security Auditor 🛡️🤖

> Fine-tuned **Qwen2.5-Coder-1.5B-Instruct** using LoRA / PEFT for automated vulnerability detection, CWE mapping, exploit vector analysis, and secure code remediation.

[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/shiv677/code-security-auditor/blob/main/demo.ipynb)
[![Security Audit CI](https://github.com/shiv677/code-security-auditor/actions/workflows/security-audit.yml/badge.svg)](https://github.com/shiv677/code-security-auditor/actions/workflows/security-audit.yml)
[![Hugging Face](https://img.shields.io/badge/Hugging_Face-shivanshDIMRI%2Fcode--security--auditor--qwen-FFD21E.svg)](https://huggingface.co/shivanshDIMRI/code-security-auditor-qwen)
![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)
![Python 3.12](https://img.shields.io/badge/Python-3.12-brightgreen.svg)
![PyTorch 2.11+cu128](https://img.shields.io/badge/PyTorch-2.11.0%2Bcu128-orange.svg)
![CUDA sm_120](https://img.shields.io/badge/NVIDIA-RTX_5070-76B900.svg)

> ⚡ **1-Click Interactive Demo:** Launch [`demo.ipynb`](https://colab.research.google.com/github/shiv677/code-security-auditor/blob/main/demo.ipynb) directly in Google Colab to audit Rust, Java, and Python vulnerability snippets live with `shivanshDIMRI/code-security-auditor-qwen`.

---

## 🖥️ Live Terminal Scan Preview

```text
$ python scripts/audit.py --file src/network/packet_handler.rs --lang rust
[*] Loading model: Qwen/Qwen2.5-Coder-1.5B-Instruct
[*] Attaching fine-tuned security LoRA adapter: ./output/qwen2.5-coder-security-lora

============================================================
           SECURITY AUDIT IN PROGRESS
============================================================

╔══════════════════════════════════════════════════════════════════════════════╗
║ 🔴 [CRITICAL VULNERABILITY DETECTED]                                         ║
║ Target   : src/network/packet_handler.rs (Rust)                              ║
║ Finding  : Unsafe Raw Pointer Dereference & Out-of-Bounds Buffer Write       ║
║ CWE ID   : CWE-787 (Out-of-Bounds Write) / CWE-119 (Memory Buffer Bounds)    ║
║ Severity : 🔴 CRITICAL — CVSS 3.1 Base Score: 9.8 (AV:N/AC:L/PR:N/UI:N/S:U)  ║
╚══════════════════════════════════════════════════════════════════════════════╝

🟠 [EXPLOIT VECTOR ANALYSIS]
  ├─ Root Cause : `std::ptr::copy_nonoverlapping(src, dst.add(offset), untrusted_len)`
  │               executes inside an `unsafe` block without verifying that
  │               `offset + untrusted_len` fits within the destination allocation.
  ├─ Trigger    : An attacker supplies a crafted network frame where `offset` or
  │               `untrusted_len` exceeds the allocated buffer capacity (or wraps
  │               via integer overflow in pointer arithmetic `dst.add(offset)`).
  └─ Impact     : Deterministic heap/stack memory corruption, adjacent metadata
                  overwrite, immediate process crash (DoS), or arbitrary code
                  execution (RCE) within the service process context.

🛡️ [REMEDIATED PATCH COMPARISON — VULNERABLE vs. SAFE]
```

```diff
- // ❌ VULNERABLE: Unchecked pointer offset and length in unsafe block (CWE-787)
- pub fn write_packet_payload(src: *const u8, dst: *mut u8, offset: usize, untrusted_len: usize) {
-     unsafe {
-         std::ptr::copy_nonoverlapping(src, dst.add(offset), untrusted_len);
-     }
- }
+ // ✅ SAFE: Bounds-checked slice abstractions with checked arithmetic
+ pub fn write_packet_payload(src: &[u8], dst: &mut [u8], offset: usize) -> Result<usize, &'static str> {
+     let end = offset.checked_add(src.len()).ok_or("Integer overflow in buffer offset")?;
+     if end > dst.len() {
+         return Err("Out-of-bounds write prevented: payload exceeds destination capacity");
+     }
+     dst[offset..end].copy_from_slice(src);
+     Ok(src.len())
+ }
```

---

## 📌 Overview

**Code Security Auditor** is an autonomous vulnerability research assistant fine-tuned on top of Alibaba Cloud's `Qwen/Qwen2.5-Coder-1.5B-Instruct`. Available on Hugging Face at [**shivanshDIMRI/code-security-auditor-qwen**](https://huggingface.co/shivanshDIMRI/code-security-auditor-qwen). It analyzes raw source code across multiple languages, detects critical security vulnerabilities, explains the attacker's weaponization path, and outputs production-ready secure patches.

### Key Capabilities
- **CWE Identification & CVSS Scoring**: Maps vulnerabilities directly to standardized MITRE CWE IDs (e.g., CWE-89, CWE-78, CWE-502, CWE-22, CWE-120, CWE-918).
- **Exploit Vector Breakdown**: Detailed explanation of memory layout corruption, timing leak, parameter poisoning, or injection mechanics.
- **Production-Ready Patching**: Generates secure replacement code following modern best practices (e.g., parameterized queries, memory-safe abstractions, constant-time comparisons).
- **Multi-Language Coverage (v2 Expansion — 4,568+ CVE/CWE Traces)**:
  - **Rust (`>1,100 traces`)**: `unsafe` pointer dereferencing (`CWE-787`/`CWE-119`), double-free / use-after-free (`CWE-415`/`CWE-416`), unsound `Send`/`Sync` data races (`CWE-362`), integer overflow in allocations (`CWE-190`), and uninitialized memory reads (`CWE-908` / `CVE-2020-36317`).
  - **Java (`>1,100 traces`)**: JNDI / Log4Shell injection (`CWE-917` / `CVE-2021-44228`), `ObjectInputStream`/Jackson/XStream deserialization (`CWE-502`), SpEL injection (`CWE-917`), JDBC SQLi (`CWE-89`), and Path Traversal (`CWE-22`).
  - **Ruby (`>1,100 traces`)**: `YAML.load` / `Marshal.load` RCE (`CWE-502` / `CVE-2013-0156`), `Kernel#open` & `%x()` command injection (`CWE-78`), Rails Mass Assignment (`CWE-915`), ERB `.html_safe` XSS (`CWE-79`), and ActiveRecord SQLi (`CWE-89`).
  - **PHP (`>1,100 traces`)**: `unserialize()` object injection (`CWE-502`), LFI/RFI (`CWE-98`), `mysqli_query` SQLi (`CWE-89`), loose type juggling (`CWE-697`), and `system()`/`eval()` command injection (`CWE-78`/`CWE-94`).
  - **Core Languages**: Python, C/C++, Go, JavaScript/TypeScript, and Solidity smart contracts.

---

## 🏗️ Architecture & Fine-Tuning Pipeline

```mermaid
flowchart TD
    A["Raw Code Snippet / Git Diff"] --> B["Tokenization & ChatML Template\n(Qwen2.5-Coder-1.5B-Instruct)"]
    B --> C["Base Model Weights\n(bfloat16 on NVIDIA RTX 5070)"]
    C --> D["Low-Rank Adaptation (LoRA)\nr=16, alpha=32, target: all linear layers"]
    D --> E["Security Audit Report:\n1. CWE & Severity\n2. Exploit Vector Analysis\n3. Remediated Secure Patch"]
```

### LoRA Hyperparameters
| Parameter | Value | Description |
| :--- | :--- | :--- |
| **Base Model** | `Qwen/Qwen2.5-Coder-1.5B-Instruct` | 1.54B parameter code-specialized model |
| **LoRA Rank ($r$)** | `16` | Dimension of low-rank decomposition matrices |
| **LoRA Alpha ($\alpha$)** | `32` | Scaling factor ($\alpha / r = 2.0$) |
| **LoRA Dropout** | `0.05` | Regularization to prevent overfitting |
| **Target Modules** | `q_proj, k_proj, v_proj, o_proj, gate_proj, up_proj, down_proj` | Full linear projection coverage |
| **Precision** | `bfloat16` | Native RTX 5070 Blackwell acceleration |
| **Optimizer** | `AdamW (adamw_torch)` | Learning rate: `2e-4`, Warmup: `10%` |

---

## 🚀 Quick Start

### 1. Installation
Clone the repository and install dependencies:
```bash
git clone https://github.com/shiv677/code-security-auditor.git
cd code-security-auditor
pip install torch torchvision torchaudio --index-url https://download.pytorch.org/whl/cu128
pip install transformers peft datasets accelerate huggingface_hub
```

### 2. Run Security Audit (Inference CLI)

Audit a single file:
```bash
python scripts/audit.py --file app.py --lang python
```

Audit an inline snippet:
```bash
python scripts/audit.py --code "cmd = f'ping {ip}'; os.system(cmd)" --lang python
```

Pipe directly from `git diff` for pre-commit / PR security reviews:
```bash
git diff | python scripts/audit.py
```

### 3. Fine-Tune on Your Local GPU

Run the training pipeline on the curated vulnerability dataset:
```bash
python scripts/train_lora.py
```
Weights and adapter configurations are saved to `./output/qwen2.5-coder-security-lora`.

### 4. Push LoRA Adapter to Hugging Face Hub

Login to Hugging Face:
```bash
hf auth login
```

Upload adapter and auto-generated model card:
```bash
python scripts/push_to_hub.py --repo_id shivanshDIMRI/code-security-auditor-qwen
```

Live Hub Model: [https://huggingface.co/shivanshDIMRI/code-security-auditor-qwen](https://huggingface.co/shivanshDIMRI/code-security-auditor-qwen)

---

## 🤖 Automated CI/CD & Pre-Commit Integration

Integrate **Code Security Auditor** directly into your engineering workflow to catch CWE vulnerabilities in pull requests and local commits before they reach production.

### 1. GitHub Actions Security Bot (`.github/workflows/security-audit.yml`)

This repository ships with a turnkey workflow in `.github/workflows/security-audit.yml` that runs automatically on every `push` and `pull_request` to `main`. It:
1. Checks out the repository with full git history and configures **Python 3.12** with pip dependency caching.
2. Detects modified source files (`git diff --name-only origin/main`) and audits each changed file (or a baseline verification snippet) using `python scripts/audit.py`.
3. Executes the automated test suite (`python tests/test_auditor.py`) to verify dataset schema and auditor engine integrity.

To add the CI security audit bot to any GitHub repository, create `.github/workflows/security-audit.yml`:

```yaml
name: Code Security Audit CI

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  security-audit:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout Repository
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Set up Python 3.12
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"
          cache: "pip"

      - name: Install Dependencies
        run: |
          python -m pip install --upgrade pip
          pip install torch transformers peft datasets accelerate huggingface_hub

      - name: Audit Changed Files on Pull Request
        run: |
          CHANGED_FILES=$(git diff --name-only origin/main...HEAD -- '*.py' '*.rs' '*.java' '*.rb' '*.php' '*.go' '*.c' '*.cpp' '*.js' '*.ts' || true)
          for file in $CHANGED_FILES; do
            if [ -f "$file" ]; then
              echo "Auditing $file..."
              python scripts/audit.py --file "$file"
            fi
          done

      - name: Run Verification Suite
        run: python tests/test_auditor.py
```

### 2. Local Pre-Commit Hook (`.pre-commit-hooks.yaml`)

Prevent vulnerable code from ever being committed locally using the [`pre-commit`](https://pre-commit.com/) framework. This repository defines the `code-security-auditor` hook in `.pre-commit-hooks.yaml`, which runs `python scripts/audit.py --file` against staged source files.

Add the following to `.pre-commit-config.yaml` in any project:

```yaml
repos:
  - repo: https://github.com/shiv677/code-security-auditor
    rev: main
    hooks:
      - id: code-security-auditor
        name: Code Security Auditor (Qwen2.5-Coder LoRA)
        entry: python scripts/audit.py --file
        language: system
        types: [text]
        files: \.(py|rs|java|rb|php|c|cpp|go|js|ts|sol)$
```

Activate and test the hook locally:

```bash
pip install pre-commit
pre-commit install
pre-commit run code-security-auditor --all-files
```

---

## 🧪 Verification & Test Suite

Run automated unit tests validating dataset schema, ChatML structure, and inference scripts:
```bash
python tests/test_auditor.py
```

---

## 📂 Repository Structure

```text
code-security-auditor/
├── .github/
│   └── workflows/
│       └── security-audit.yml        # Automated GitHub Actions PR & push security bot
├── dataset/
│   ├── build_multilingual_dataset.py # Generator for 4,500+ CVE traces (Rust, Java, Ruby, PHP)
│   ├── train_dataset.jsonl           # Core vulnerability audit traces (ChatML)
│   ├── train_dataset_multilingual.jsonl # Expanded multilingual CVE/CWE dataset
│   ├── eval_dataset.jsonl            # Holdout evaluation set across C++, Go, Solidity
│   └── eval_dataset_multilingual.jsonl # Multilingual holdout evaluation set
├── scripts/
│   ├── train_lora.py                 # LoRA fine-tuning training script (PyTorch + PEFT)
│   ├── audit.py                      # CLI inference engine for live code reviews
│   └── push_to_hub.py                # Hugging Face Hub publisher with automated Model Card
├── tests/
│   └── test_auditor.py               # Automated verification test suite (4/4 passing)
├── .gitignore                        # Ignores large model weights, cache, and checkpoints
├── .pre-commit-hooks.yaml            # Pre-commit hook definition for staged file auditing
├── demo.ipynb                        # 1-Click Google Colab interactive security audit demo
├── LICENSE                           # MIT License
└── README.md                         # Comprehensive documentation & Model Card
```

---

## 📜 License
MIT License. Authored by [Shivansh Dimri](https://github.com/shiv677).
