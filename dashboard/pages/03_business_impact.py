"""Page 3 - Business Impact: aggregate report statistics (IBM, Verizon). Never joined to individual CVEs."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from dashboard import ui
from src.visualization import charts

b = ui.init("Business Impact", "💼")
st.title("Business Impact")
st.caption("Context from published aggregate reports. These figures are **not** linked to individual CVEs and cannot attribute a financial loss to any vulnerability.")

if b.synthetic:
    st.info("Synthetic mode has no business tables (they are never fabricated). Switch off the synthetic option to see the loaded business data.")
    st.stop()
if b.ibm is None and b.vz is None:
    st.warning("Business tables not found. Build them with notebook `02_data_cleaning.ipynb` (section 7) from the IBM and Verizon extraction files.")
    st.stop()

with st.sidebar:
    st.markdown("#### Filters")
    include_amb = st.checkbox("Include metrics flagged 'ambiguous' in validation", value=False, key="bi_amb",
                              help="Ambiguous extractions are excluded by default.")
def keep(d):
    return d if include_amb else d[d["validation_status"] != "ambiguous"]

tab_ibm, tab_vz, tab_method = st.tabs(["IBM - breach cost", "Verizon DBIR - patterns", "Methodology & sources"])

with tab_ibm:
    if b.ibm is None:
        st.info("IBM table not loaded.")
    else:
        ibm = keep(b.ibm)
        head = ibm[ibm["metric_name"].eq("Global average cost of a data breach") & ibm["unit"].eq("million")]
        if len(head):
            r = head.sort_values("year").iloc[-1]
            st.metric(f"Global average cost of a data breach ({int(r['year'])} report)", f"{r['value']:.2f} {r['unit']} {r['currency']}",
                      help=f"Reported average; {r['report_name']}, page(s) {r['page']}; validation: {r['validation_status']}.")
        hist = ibm[ibm["metric_name"].eq("Global average cost of a data breach by historical year") & ibm["unit"].eq("million")]
        c1, c2 = st.columns(2)
        if len(hist) >= 2:
            c1.plotly_chart(charts.cost_evolution(hist, "Reported global average breach cost by year (USD millions)"), width="stretch")
            ui.caption("Each point is a figure reported by the IBM report, not recomputed. Reports may differ in sampling and inflation basis.")
        else:
            c1.info("The historical cost series is not available in the loaded IBM rows.")
        ind = ibm[ibm["category"].eq("Industry Costs") & ibm["industry"].notna() & ibm["unit"].eq("million")]
        if len(ind):
            c2.plotly_chart(charts.industry_comparison(ind, "Reported average breach cost by industry (USD millions)"), width="stretch")
            ui.caption(f"Report year(s): {', '.join(map(str, sorted(ind['year'].dropna().unique())))}. Aggregate averages; industries differ in sample size.")
        else:
            c2.info("Industry-level cost rows are not available in the loaded IBM rows.")
        st.markdown("**Other reported IBM metrics**")
        cats = sorted(ibm["category"].dropna().unique())
        sel = st.selectbox("Category", cats, key="bi_ibm_cat") if cats else None
        if sel:
            show = ibm[ibm["category"] == sel][["metric_id", "metric_name", "value", "unit", "currency", "year", "page", "dimension_values_raw", "validation_status"]]
            st.dataframe(show, width="stretch", hide_index=True)

with tab_vz:
    if b.vz is None:
        st.info("Verizon table not loaded.")
    else:
        vz = keep(b.vz)
        names = sorted(vz["dataset_name"].unique())
        ds = st.selectbox("Verizon dataset", names, key="bi_vz_ds",
                          format_func=lambda s: s.replace("verizon_", "").replace("_", " ").title(),
                          help="Attack vectors, incident patterns, breach characteristics, threat actors, vulnerabilities, industry statistics.")
        d = vz[vz["dataset_name"] == ds]
        pct = d[d["unit"].eq("percent") & d["percentage"].notna()].copy()
        if pct.empty:
            st.info("No percentage-based metrics in this dataset. Table below.")
        else:
            top = pct.sort_values("percentage", ascending=False).head(12).iloc[::-1]
            labels = (top["metric_name"].str.slice(0, 70) + " (" + top["year"].astype(str) + ")")
            fig = go.Figure(go.Bar(x=top["percentage"], y=labels, orientation="h", marker_color=charts.ACCENTS["cyan"]))
            fig.update_layout(template="cri_dark", title="Top reported percentages (share, %)", xaxis_title="percent", height=460)
            st.plotly_chart(fig, width="stretch")
            ui.caption("Percentages have **different denominators and populations** (see table); do not compare them across metrics as if they shared a base. "
                       "Values above 100% are multi-response items and are flagged, not altered.")
        ind = d[d["industry"].notna() & d["percentage"].notna()]
        if len(ind):
            metric = st.selectbox("Industry-level metric", sorted(ind["metric_name"].unique()), key="bi_vz_metric")
            sub = ind[ind["metric_name"] == metric].sort_values("percentage")
            fig2 = go.Figure(go.Bar(x=sub["percentage"], y=sub["industry"], orientation="h", marker_color=charts.ACCENTS["violet"]))
            fig2.update_layout(template="cri_dark", title="Industry comparison (share, %)", xaxis_title="percent")
            st.plotly_chart(fig2, width="stretch")
        st.dataframe(d[["metric_name", "value", "unit", "percentage", "denominator_description", "industry", "year", "value_qualifier",
                        "page", "validation_status"]], width="stretch", hide_index=True)

with tab_method:
    st.markdown("""
**What these data are.** Figures extracted from the IBM *Cost of a Data Breach* and Verizon *DBIR* reports. They are aggregate statistics with each report's own
definitions (incidents vs. breaches vs. victims), sampling, currency and inflation basis. They are shown with their reporting year, unit and page reference.

**What they are not.** They are not CVE-level data, not a model input of the Cyber Risk Score, and not evidence that any CVE caused a given loss.
""")
    rows = []
    if b.ibm is not None:
        rows.append(b.ibm.assign(source="IBM Cost of a Data Breach"))
    if b.vz is not None:
        rows.append(b.vz.assign(source="Verizon DBIR"))
    allv = pd.concat(rows, ignore_index=True)
    summary = allv.groupby(["source", "report_name"]).agg(metrics=("year", "size"), years=("year", lambda s: ", ".join(map(str, sorted(s.dropna().unique())))),
                                                          pages_cited=("page", "nunique")).reset_index()
    st.dataframe(summary, width="stretch", hide_index=True)
    st.markdown("**Extraction validation status**")
    st.dataframe(pd.crosstab(allv["source"], allv["validation_status"]), width="stretch")
    if b.ibm is not None and "parse_status" in b.ibm:
        st.markdown("**IBM CSV parsing** (irregular rows are re-aligned only when unambiguous)")
        st.dataframe(b.ibm["parse_status"].value_counts().rename("rows").to_frame(), width="stretch")
