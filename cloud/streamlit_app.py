"""Online demo: rules only, no FastAPI, no Ollama, nothing is saved."""
import sys
from pathlib import Path

import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # find 'backend'
from backend import advanced_checks, detector


def show(rule):
    result = detector.build_result(rule, None)
    box = {"LOW": st.success, "MEDIUM": st.warning, "HIGH": st.error}[result["label"]]
    box(f"{result['label']} RISK: {result['score']}/100")
    st.subheader("Why")
    for reason in result["reasons"]:
        st.text("• " + reason)
    st.subheader("What to do")
    for step in result["playbook"]:
        st.markdown("- " + step)


st.title("🛡️ CyberGuard (online demo)")
url_tab, text_tab, eml_tab = st.tabs(["URL", "SMS / Email", ".eml Headers"])
with url_tab:
    url = st.text_input("URL to check")
    if st.button("Analyse URL") and url.strip():
        show(detector.analyze_url(url))
with text_tab:
    text = st.text_area("Paste the message", max_chars=20000)
    if st.button("Analyse message") and text.strip():
        show(detector.analyze_text(text))
with eml_tab:
    file = st.file_uploader("Upload an .eml file", type=["eml"])
    if file and st.button("Analyse email"):
        try:
            show(advanced_checks.analyze_eml(file.getvalue()))
        except ValueError as error:
            st.error(str(error))
