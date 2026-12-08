"""Home page (rendered through the router in ``dashboard/app.py``)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pandas as pd
import streamlit as st

from dashboard import ui

b = ui.init("Home")
st.title(b.cfg["dashboard"]["title"])
st.caption(b.cfg["dashboard"]["subtitle"])
ui.experimental_note()

c1, c2, c3 = st.columns(3)
c1.metric("CVEs in dataset", f"{len(b.df):,}", help="Unique CVEs published in the NVD window loaded for this mode.")
c2.metric("With primary CVSS (v3.x)", f"{b.df['cvss'].notna().mean():.0%}", help="Share of CVEs with a v3.1/v3.0 base score. v4.0 is never substituted.")
c3.metric("With EPSS", f"{b.df['epss'].notna().mean():.0%}", help="Share of CVEs present in the EPSS snapshot.")
ui.caption(ui.sources_caption(b))

st.subheader("How to read this dashboard")
st.markdown("""
| Page | Question it answers | Audience |
|---|---|---|
| **Threat Landscape** | What does the vulnerability population look like and how is risk distributed? | Executives, CISOs |
| **Vulnerability Intelligence** | How do severity, exploitation probability and known exploitation relate? | Analysts, researchers |
| **Business Impact** | What do published aggregate reports say about breach costs and attack patterns? | Executives, risk managers |
| **Risk Prioritization** | How would CVEs rank under different weightings, and why? | Vulnerability managers |
""")

st.subheader("Data status")
cov = (b.meta or {}).get("coverage", {})
if cov:
    st.dataframe(pd.DataFrame({"value": {k: ("n/a" if v is None else str(v)) for k, v in cov.items()}}), width="stretch")
if b.meta.get("built_at"):
    st.caption(f"Dataset built at {b.meta['built_at']} (origin: {b.meta.get('data_origin', 'n/a')}).")

st.subheader("Key limitations")
st.markdown("""
- **CVSS** measures technical severity, not business risk. **EPSS** is a probability from an external model (FIRST), not a certainty.
- **KEV** is a curated catalog: *not in KEV* does **not** mean *not exploited*. KEV and EPSS signals overlap.
- **Missing data is never treated as zero risk**: absent components are excluded and weights renormalised; read every score with its *data completeness*.
- Business statistics are **aggregates** with different samples and definitions; no CVE is linked to a financial loss.
- Scoring weights are **experimental** assumptions, tested by sensitivity analysis, not optimised.
""")
