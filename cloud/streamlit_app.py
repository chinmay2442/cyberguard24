"""Online demo: rules only, no FastAPI, no Ollama, nothing is saved."""
import sys
from pathlib import Path

import pytesseract
import streamlit as st
from PIL import Image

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
url_tab, text_tab, eml_tab, qr_tab, shot_tab = st.tabs(
    ["URL", "SMS / Email", ".eml Headers", "QR Code", "Screenshot"])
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
with qr_tab:
    image = st.file_uploader("Upload a QR code image", type=["png", "jpg", "jpeg"], key="qr")
    if image and st.button("Analyse QR"):
        try:
            content = advanced_checks.decode_qr(image.getvalue())
            st.code(content, language=None)
            is_link = content.lower().startswith(("http://", "https://", "www."))
            show(detector.analyze_url(content) if is_link else detector.analyze_text(content))
        except ValueError as error:
            st.error(str(error))
with shot_tab:
    shot = st.file_uploader("Upload a screenshot", type=["png", "jpg", "jpeg"], key="shot")
    if shot and st.button("Analyse screenshot"):
        try:
            text = pytesseract.image_to_string(Image.open(shot), timeout=60).strip()
            if text:
                st.code(text, language=None)
                show(detector.analyze_text(text))
            else:
                st.error("No text found. Try a clearer screenshot.")
        except (OSError, RuntimeError) as error:
            st.error(f"Could not read the image: {error}")
