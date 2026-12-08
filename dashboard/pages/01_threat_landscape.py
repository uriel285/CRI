"""Page 1 - Threat Landscape: executive overview."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from dashboard import ui
from src.risk.scoring import load_scoring_settings
from src.visualization import charts

b = ui.init("Threat Landscape", "🌐")
settings = load_scoring_settings(b.cfg)
scored = ui.score(b.df, tuple(settings.weights.items()), tuple(settings.thresholds.items()))

st.title("Threat Landscape")
st.caption("Executive overview of the vulnerability population under the experimental Cyber Risk Score (CRS).")
ui.experimental_note()

known = b.df["is_kev"].dropna()
n_kev = int(known.sum())
valid = scored["cyber_risk_score"].dropna()
k1, k2, k3, k4 = st.columns(4)
k1.metric("Vulnerabilities analysed", f"{len(b.df):,}", help="Unique CVEs (count) published in the loaded NVD window.")
k2.metric("In CISA KEV", f"{n_kev:,}", help=f"Count of CVEs listed in KEV. KEV status is known for {len(known):,} of {len(b.df):,} CVEs; "
                                              "unknown status is not counted as 'not in KEV'.")
k3.metric("Average CRS (0-100)", f"{valid.mean():.1f}" if len(valid) else "n/a",
          help=f"Mean experimental score over {len(valid):,} scored CVEs. Mean data completeness: {scored['data_completeness'].mean():.0%}.")
k4.metric("Critical (CRS >= 80)", f"{int((scored['risk_level'] == 'Critical').sum()):,}",
          help="Experimental visualization category, not a remediation SLA.")
ui.caption(ui.sources_caption(b))
if scored["data_completeness"].mean() < 0.67:
    st.warning(f"Mean data completeness is {scored['data_completeness'].mean():.0%}: most scores rest on fewer than all three components "
               "(CVSS, EPSS, KEV). Interpret scores together with completeness.")

left, right = st.columns(2)
with left:
    st.plotly_chart(charts.risk_category_bar(scored, title=b.title("Experimental risk categories")), width="stretch")
    ui.caption("How many CVEs fall in each category. Gray = unclassified (no usable score component).")
with right:
    if len(valid):
        st.plotly_chart(charts.risk_hist(scored, title=b.title("CRS distribution")), width="stretch")
        ui.caption("Dotted lines mark the category thresholds 40 / 60 / 80.")
    else:
        st.info("No CVE has a usable score component in this dataset.")

st.plotly_chart(charts.timeline(b.df, "W", b.title("CVEs published per week")), width="stretch")
ui.caption("Publication date is NVD's `published` timestamp (UTC). Recent weeks may look different because NVD analysis lags publication.")

st.subheader("KEV inclusion")
kev_dates = b.df.loc[b.df["is_kev"] == True, "kev_date_added"].dropna() if "kev_date_added" in b.df else pd.Series(dtype="datetime64[ns, UTC]")  # noqa: E712
if len(kev_dates):
    by_month = kev_dates.dt.to_period("M").dt.to_timestamp().value_counts().sort_index()
    fig = go.Figure(go.Bar(x=by_month.index, y=by_month.values, marker_color=charts.ACCENTS["orange"]))
    fig.update_layout(template="cri_dark", title=b.title("Date added to KEV (CVEs in this dataset only)"), yaxis_title="CVEs")
    st.plotly_chart(fig, width="stretch")
st.info("A **historical KEV trend** needs repeated catalog snapshots. Only the latest snapshot is available, so the growth of the "
        "catalog over time cannot be reconstructed here; the chart above (when shown) only dates CVEs of this dataset that are in KEV.")
