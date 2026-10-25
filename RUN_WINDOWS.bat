@echo off
setlocal
cd /d %~dp0
if not exist .venv (
  py -m venv .venv
)
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt
python -m pytest -q
python -m iamrules compare examples\requirement_comparison\aws_storage_policy.json --requirements dataset\requirements\aws_storage_reader.json
pause
