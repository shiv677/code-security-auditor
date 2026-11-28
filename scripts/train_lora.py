# Code Security Auditor - Qwen2.5-Coder LoRA Fine-Tuning (v2 Multilingual Expansion)
# scripts/train_lora.py

import json
import os
import torch
from datasets import Dataset
from peft import LoraConfig, PeftModel, get_peft_model, TaskType
from transformers import (
    AutoModelForCausalLM,
    AutoTokenizer,
    TrainingArguments,
    Trainer,
    DataCollatorForSeq2Seq,
)

BASE_MODEL = "Qwen/Qwen2.5-Coder-1.5B-Instruct"
MULTI_DATASET_PATH = os.path.join(
    os.path.dirname(__file__), "..", "dataset", "train_dataset_multilingual.jsonl"
)
FALLBACK_DATASET_PATH = os.path.join(
    os.path.dirname(__file__), "..", "dataset", "train_dataset.jsonl"
)
DATASET_PATH = (
    MULTI_DATASET_PATH if os.path.exists(MULTI_DATASET_PATH) else FALLBACK_DATASET_PATH
)
OUTPUT_DIR = os.path.join(
    os.path.dirname(__file__), "..", "output", "qwen2.5-coder-security-lora"
)


def load_jsonl_dataset(filepath):
    records = []
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                records.append(json.loads(line))
    return Dataset.from_list(records)


def format_chat_records(batch, tokenizer):
    texts = []
    for messages in batch["messages"]:
        formatted = tokenizer.apply_chat_template(
            messages,
            tokenize=False,
            add_generation_prompt=False,
        )
        texts.append(formatted)
    encodings = tokenizer(texts, truncation=True, max_length=640)
    encodings["labels"] = [ids.copy() for ids in encodings["input_ids"]]
    return encodings


def main():
    print(f"[1/5] Loading tokenizer: {BASE_MODEL}")
    tokenizer = AutoTokenizer.from_pretrained(BASE_MODEL, trust_remote_code=True)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    print(f"[2/5] Loading multilingual CVE/CWE dataset: {DATASET_PATH}")
    raw_dataset = load_jsonl_dataset(DATASET_PATH).shuffle(seed=42)
    print(f"      Loaded {len(raw_dataset)} ChatML vulnerability training traces.")
    tokenized_dataset = raw_dataset.map(
        lambda b: format_chat_records(b, tokenizer),
        batched=True,
        remove_columns=["messages"],
    )

    print(f"[3/5] Loading base model on RTX 5070 in bfloat16: {BASE_MODEL}")
    model = AutoModelForCausalLM.from_pretrained(
        BASE_MODEL,
        torch_dtype=torch.bfloat16,
        device_map="cuda",
        trust_remote_code=True,
    )
    model.enable_input_require_grads()

    adapter_cfg_path = os.path.join(OUTPUT_DIR, "adapter_config.json")
    if os.path.exists(adapter_cfg_path):
        print(f"[4/5] Continuing from existing LoRA v1 adapter at: {OUTPUT_DIR}")
        model = PeftModel.from_pretrained(model, OUTPUT_DIR, is_trainable=True)
    else:
        print("[4/5] Attaching fresh LoRA adapter (r=16, alpha=32)")
        lora_config = LoraConfig(
            task_type=TaskType.CAUSAL_LM,
            r=16,
            lora_alpha=32,
            lora_dropout=0.05,
            target_modules=[
                "q_proj",
                "k_proj",
                "v_proj",
                "o_proj",
                "gate_proj",
                "up_proj",
                "down_proj",
            ],
        )
        model = get_peft_model(model, lora_config)
    model.print_trainable_parameters()

    training_args = TrainingArguments(
        output_dir=OUTPUT_DIR,
        per_device_train_batch_size=2,
        gradient_accumulation_steps=1,
        learning_rate=2e-4,
        max_steps=160,
        warmup_steps=10,
        logging_steps=20,
        save_strategy="no",
        bf16=True,
        optim="adamw_torch",
        report_to="none",
        dataloader_pin_memory=False,
    )

    trainer = Trainer(
        model=model,
        args=training_args,
        train_dataset=tokenized_dataset,
        data_collator=DataCollatorForSeq2Seq(
            tokenizer, pad_to_multiple_of=8, return_tensors="pt"
        ),
    )

    print("[5/5] Commencing LoRA v2 multilingual fine-tuning on RTX 5070...")
    trainer.train()

    print(f"Saving fine-tuned LoRA v2 weights to: {OUTPUT_DIR}")
    model.save_pretrained(OUTPUT_DIR)
    tokenizer.save_pretrained(OUTPUT_DIR)
    print("Fine-tuning v2 completed successfully!")


if __name__ == "__main__":
    main()
