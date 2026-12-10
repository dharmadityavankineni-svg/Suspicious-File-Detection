# Suspicious File Detection Using Machine Learning

## Project overview
A small computer-forensics demonstration that extracts static features from a selected file and uses a Random Forest classifier to label it as **Suspicious** or **Non-suspicious**.

## Important academic limitation
`data/sample_dataset.csv` is a **synthetic demonstration dataset** generated for this project. Its labels are simulated from simple feature patterns; it is not a verified malware corpus. The reported test metrics measure performance on this synthetic dataset only. They must not be presented as real-world malware-detection accuracy. For a research-grade result, replace it with a properly sourced, permission-cleared and independently labelled dataset, then repeat evaluation on a separate test set.

## Requirements
- Python 3.10 or newer
- Internet access only to install the listed Python packages (the application itself does not need an external API).

## Run on Windows
Open Command Prompt or PowerShell in this project folder:

```powershell
py -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python train_model.py
streamlit run app.py
```

A browser tab opens. Select a file that you are authorised to examine.

## Files
- `app.py` — Streamlit user interface
- `feature_extraction.py` — safe static feature extraction
- `train_model.py` — training and evaluation
- `data/sample_dataset.csv` — synthetic labelled sample dataset
- `models/suspicious_file_model.joblib` — trained demonstration model
- `models/metrics.json` — held-out test metrics

## Features used
1. Extension
2. File size
3. Shannon entropy of up to the first 1 MiB
4. Printable-character ratio
5. Known file-header mismatch (where a header rule exists)
6. Count of selected suspicious strings
7. Double-extension indicator
8. Executable/script extension indicator

The application computes a SHA-256 hash for identification. It does not execute, unpack or modify the submitted file.

## Safe forensic handling
- Work on forensic copies; preserve the original evidence.
- Record acquisition details and hashes according to your institution's forensic procedure.
- Do not open or execute unknown recovered files.
- A suspicious prediction is only a triage signal. A non-suspicious prediction does not prove a file is safe.
- Use a controlled, authorised environment and qualified forensic tools for further examination.

## What to say in the demonstration
"This is a static-analysis prototype. It extracts metadata and measurable file characteristics, converts them into model inputs, and uses a Random Forest classifier to produce a triage label and score. The dataset in this academic prototype is synthetic, so the metrics demonstrate the workflow, not production detection capability."
