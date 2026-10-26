# Run this from the root of your iam-rules project in PowerShell.
# It saves the raw scanner output and automatically creates a formatted PDF + Excel report.
$ErrorActionPreference = "Stop"

$rawReport = "scan-report.txt"
$reportDir = "reports"

Write-Host "Running IAM policy scan..." -ForegroundColor Cyan
python -m iamrules scan corpus/samples 2>&1 | Tee-Object -FilePath $rawReport

if ($LASTEXITCODE -ne 0) {
    Write-Warning "The scan command returned a non-zero exit code. The raw output has still been saved; report generation will continue."
}

Write-Host "`nGenerating formatted PDF and Excel reports..." -ForegroundColor Cyan
python .\generate_iam_report.py $rawReport --out-dir $reportDir

if ($LASTEXITCODE -eq 0) {
    Write-Host "`nDone. Check the reports folder for the PDF and Excel files." -ForegroundColor Green
} else {
    Write-Error "Report generation failed. Check Python dependencies and the scan output format."
}
