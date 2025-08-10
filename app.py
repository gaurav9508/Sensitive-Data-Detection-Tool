import pandas as pd
import re
import spacy
from openpyxl import Workbook

# Load spaCy English model
nlp = spacy.load("en_core_web_sm")

# Simple regex patterns for PII detection
regex_patterns = {
    "Email": r"[\w\.-]+@[\w\.-]+\.\w+",
    "Phone": r"\b\d{10}\b"  # Simple 10-digit pattern
}

# Sensitivity labels
sensitivity_map = {
    "Email": "High",
    "Phone": "Medium",
    "PERSON": "Medium"
}

# Function to detect PII in text
def detect_pii(text):
    findings = []
    text = str(text)

    # Regex-based detection
    for label, pattern in regex_patterns.items():
        if re.search(pattern, text):
            findings.append(label)

    # NER-based detection
    doc = nlp(text)
    for ent in doc.ents:
        if ent.label_ == "PERSON":
            findings.append(ent.label_)

    return list(set(findings))

# Load CSV file
def load_csv(file_path):
    return pd.read_csv(file_path)

# Create data inventory
def create_inventory(df):
    inventory = []
    for col in df.columns:
        detected = []
        for val in df[col].dropna():
            detected.extend(detect_pii(val))
        detected = list(set(detected))
        sensitivity = max(
            [sensitivity_map.get(lbl, "Low") for lbl in detected],
            default="Low"
        )
        inventory.append({
            "Column": col,
            "Detected_PII": ", ".join(detected) if detected else "None",
            "Sensitivity": sensitivity
        })
    return pd.DataFrame(inventory)

# Export results to Excel
def export_excel(inventory_df, output_file):
    wb = Workbook()
    ws = wb.active
    ws.title = "Data Inventory"

    # Write headers
    ws.append(list(inventory_df.columns))

    # Write rows
    for row in inventory_df.itertuples(index=False):
        ws.append(list(row))

    wb.save(output_file)

# Main function
def main():
    csv_file = "employees.csv"  # Change to your CSV file path
    df = load_csv(csv_file)
    inventory_df = create_inventory(df)
    export_excel(inventory_df, "pii_report.xlsx")
    print("PII scan completed. Report saved to pii_report.xlsx")

if __name__ == "__main__":
    main()
