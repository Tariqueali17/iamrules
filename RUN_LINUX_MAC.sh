#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
python -m pytest -q
python -m iamrules compare examples/requirement_comparison/aws_storage_policy.json --requirements dataset/requirements/aws_storage_reader.json
