"""Cyber Risk Intelligence dashboard entry point. Run from the repository root:

    streamlit run dashboard/app.py

This file only defines navigation; every page (``home.py`` and ``pages/*.py``) bootstraps itself through ``dashboard.ui``.
"""
import streamlit as st

PAGES = [
    st.Page("home.py", title="Home", icon="🏠", default=True),
    st.Page("pages/01_threat_landscape.py", title="Threat Landscape", icon="🌐", url_path="threat_landscape"),
    st.Page("pages/02_vulnerability_intelligence.py", title="Vulnerability Intelligence", icon="🔬", url_path="vulnerability_intelligence"),
    st.Page("pages/03_business_impact.py", title="Business Impact", icon="💼", url_path="business_impact"),
    st.Page("pages/04_risk_prioritization.py", title="Risk Prioritization", icon="🎯", url_path="risk_prioritization"),
]

st.navigation(PAGES).run()
