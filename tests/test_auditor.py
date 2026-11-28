# Code Security Auditor - Verification & Test Suite
# tests/test_auditor.py

import json
import os
import unittest

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TRAIN_DATASET = os.path.join(ROOT_DIR, "dataset", "train_dataset.jsonl")
EVAL_DATASET = os.path.join(ROOT_DIR, "dataset", "eval_dataset.jsonl")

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

if __name__ == "__main__":
    unittest.main()
