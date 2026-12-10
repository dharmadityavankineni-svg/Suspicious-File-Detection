
import streamlit as st
import pandas as pd
import joblib
from feature_extraction import extract_features_from_bytes

st.set_page_config(page_title="Suspicious File Detection", page_icon="🔎", layout="wide")
st.title("🔎 Suspicious File Detection Using Machine Learning")
st.caption("Computer Forensics Project | Safe, static file triage demonstration")

@st.cache_resource
def load_model():
    return joblib.load("models/suspicious_file_model.joblib")

model = load_model()
st.warning("This is a demonstration triage tool, not an antivirus product or proof that a file is malicious. It never executes uploaded files.")
uploaded = st.file_uploader("Choose a file to inspect", accept_multiple_files=False)

if uploaded is not None:
    raw = uploaded.getvalue()
    feat = extract_features_from_bytes(uploaded.name, raw)
    row = pd.DataFrame([{
        "extension": feat["extension"],
        "size_bytes": feat["size_bytes"],
        "entropy": feat["entropy"],
        "printable_ratio": feat["printable_ratio"],
        "magic_mismatch": feat["magic_mismatch"],
        "keyword_count": feat["keyword_count"],
        "double_extension": feat["double_extension"],
        "executable_extension": feat["executable_extension"],
    }])
    prediction = int(model.predict(row)[0])
    probabilities = model.predict_proba(row)[0]
    suspicious_probability = float(probabilities[list(model.classes_).index(1)])
    c1,c2,c3 = st.columns(3)
    c1.metric("Prediction", "SUSPICIOUS" if prediction else "NON-SUSPICIOUS")
    c2.metric("Suspicion score", f"{suspicious_probability:.1%}")
    c3.metric("File size", f"{feat['size_bytes']:,} bytes")
    st.subheader("Extracted features")
    display = {k:v for k,v in feat.items() if k != "sha256"}
    st.json(display)
    st.write("SHA-256:", feat["sha256"])
    st.info("A high score means the model found patterns similar to suspicious examples in its training data. Verify using trusted forensic tools and preserve the original evidence.")
    st.download_button("Download analysis as CSV", row.assign(prediction="Suspicious" if prediction else "Non-suspicious",
        suspicion_score=round(suspicious_probability,4), sha256=feat["sha256"]).to_csv(index=False),
        file_name="file_analysis.csv", mime="text/csv")
else:
    st.markdown("### How to use")
    st.write("1. Start the application using the command in README.md.")
    st.write("2. Select a file you are authorised to examine.")
    st.write("3. Review the prediction, extracted indicators and SHA-256 hash.")
    st.write("4. Treat the result as a triage hint and continue forensic validation.")
