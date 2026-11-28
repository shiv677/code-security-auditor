# Code Security Auditor - Verification & Test Suite
# tests/test_auditor.py

import json
import os
import unittest

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TRAIN_DATASET = os.path.join(ROOT_DIR, "dataset", "train_dataset.jsonl")
MULTI_TRAIN_DATASET = os.path.join(ROOT_DIR, "dataset", "train_dataset_multilingual.jsonl")
EVAL_DATASET = os.path.join(ROOT_DIR, "dataset", "eval_dataset.jsonl")
MULTI_EVAL_DATASET = os.path.join(ROOT_DIR, "dataset", "eval_dataset_multilingual.jsonl")

class TestCodeSecurityAuditor(unittest.TestCase):

    def test_train_dataset_format_and_keys(self):
        self.assertTrue(os.path.exists(TRAIN_DATASET), "Train dataset file missing")
        with open(TRAIN_DATASET, "r", encoding="utf-8") as f:
            lines = [l.strip() for l in f if l.strip()]
        
        self.assertGreaterEqual(len(lines), 5, "Train dataset should contain multiple records")
        for idx, line in enumerate(lines):
            record = json.loads(line)
            self.assertIn("messages", record, f"Line {idx} missing 'messages' key")
            messages = record["messages"]
            self.assertEqual(len(messages), 3, f"Line {idx} should have exactly [system, user, assistant]")
            self.assertEqual(messages[0]["role"], "system")
            self.assertEqual(messages[1]["role"], "user")
            self.assertEqual(messages[2]["role"], "assistant")
            
            assistant_content = messages[2]["content"]
            self.assertTrue(
                "Vulnerability" in assistant_content or "Status" in assistant_content,
                f"Line {idx} assistant reply lacks Vulnerability/Status section"
            )

    def test_eval_dataset_format(self):
        self.assertTrue(os.path.exists(EVAL_DATASET), "Eval dataset file missing")
        with open(EVAL_DATASET, "r", encoding="utf-8") as f:
            lines = [l.strip() for l in f if l.strip()]
        
        self.assertGreaterEqual(len(lines), 2, "Eval dataset should contain records")
        for line in lines:
            record = json.loads(line)
            self.assertEqual(len(record["messages"]), 3)

    def test_scripts_exist_and_executable(self):
        scripts = ["train_lora.py", "audit.py", "push_to_hub.py"]
        for s in scripts:
            script_path = os.path.join(ROOT_DIR, "scripts", s)
            self.assertTrue(os.path.exists(script_path), f"Script {s} is missing")

    def test_multilingual_dataset_scale_and_language_coverage(self):
        self.assertTrue(
            os.path.exists(MULTI_TRAIN_DATASET),
            "Multilingual train dataset file missing",
        )
        with open(MULTI_TRAIN_DATASET, "r", encoding="utf-8") as f:
            lines = [l.strip() for l in f if l.strip()]

        self.assertGreaterEqual(
            len(lines),
            3000,
            f"Expected at least 3,000 multilingual training records, found {len(lines)}",
        )

        lang_counts = {"rust": 0, "java": 0, "ruby": 0, "php": 0}
        for idx, line in enumerate(lines):
            record = json.loads(line)
            messages = record["messages"]
            self.assertEqual(len(messages), 3, f"Record {idx} must have 3 ChatML turns")
            user_text = messages[1]["content"]
            assistant_text = messages[2]["content"]
            for lang in lang_counts:
                if f"```{lang}" in user_text:
                    lang_counts[lang] += 1
            self.assertTrue(
                "Vulnerability" in assistant_text or "Status" in assistant_text,
                f"Record {idx} missing Vulnerability/Status header",
            )

        for lang, count in lang_counts.items():
            self.assertGreaterEqual(
                count,
                700,
                f"Language {lang} should have >= 700 examples, found {count}",
            )

if __name__ == "__main__":
    unittest.main()
