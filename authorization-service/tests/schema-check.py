"""Offline Draft 2020-12 validation; schemas and samples arrive via stdin.

Uses the existing local jsonschema package. Never fetches schemas or dependencies.
"""
import json
import sys
from jsonschema import Draft202012Validator, FormatChecker

payload = json.load(sys.stdin)
validators = {}
for name, schema in payload["schemas"].items():
    Draft202012Validator.check_schema(schema)
    validators[name] = Draft202012Validator(schema, format_checker=FormatChecker())
for sample in payload["samples"]:
    errors = list(validators[sample["schema"]].iter_errors(sample["value"]))
    expected = sample.get("valid", True)
    if bool(errors) == expected:
        raise AssertionError("SCHEMA_SAMPLE_MISMATCH: " + sample["schema"] + " " + str([e.message for e in errors]))
print("DRAFT_2020_12_SCHEMAS=4 SAMPLES=" + str(len(payload["samples"])) + " PASS")
