"""Page 4 - Risk Prioritization: ranked CVEs, model comparison, weight sensitivity and score explanations."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import numpy as np
import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from dashboard import ui
from src.risk import prioritization as pr
from src.risk.scoring import RISK_LEVELS, explain_score, load_scoring_settings
from src.visualization import charts

b = ui.init("Risk Prioritization", "🎯")
settings = load_scoring_settings(b.cfg)
label, weights = ui.weight_controls(settings)
scored = ui.score(b.df, tuple(weights.items()), tuple(settings.thresholds.items()))
scored = scored.assign(rank=pr.rank_scores(scored["cyber_risk_score"]), kev_status=ui.kev_status_label(scored))

st.title("Risk Prioritization")
st.caption(f"Scenario: **{label}** - weights " + ", ".join(f"{k.upper()} {v:.0%}" for k, v in weights.items()))
ui.experimental_note()
ui.caption(ui.sources_caption(b))

with st.sidebar:
    st.markdown("#### Filters")
    levels = st.multiselect("Risk category", RISK_LEVELS[::-1], default=RISK_LEVELS[::-1], key="rp_levels")
    min_comp = st.select_slider("Minimum data completeness", [0.0, 1 / 3, 2 / 3, 1.0], value=0.0, key="rp_comp",
                                format_func=lambda v: f"{v:.0%}", help="Share of the 3 components (CVSS, EPSS, KEV) available for the CVE.")
    kev_sel = st.multiselect("KEV status", list(charts.KEV_COLORS), default=list(charts.KEV_COLORS), key="rp_kev")
    query = st.text_input("Search CVE id", key="rp_query")
    top_n = st.slider("Rows shown", 10, 500, int(b.cfg["dashboard"]["default_top_n"]), 10, key="rp_topn")

mask = scored["risk_level"].astype(str).isin(levels) & (scored["data_completeness"] >= min_comp - 1e-9) & scored["kev_status"].isin(kev_sel)
if query:
    mask &= scored["cve_id"].str.contains(query.strip(), case=False, na=False)
view = scored[mask]

tab_rank, tab_models, tab_sens, tab_explain = st.tabs(["Ranked CVEs", "Model comparison", "Weight sensitivity", "Score breakdown"])

with tab_rank:
    st.markdown(f"**{len(view):,}** of {len(scored):,} CVEs match the filters ({int(view['cyber_risk_score'].notna().sum()):,} scored).")
    if view["data_completeness"].lt(1).any():
        st.warning("Scores of CVEs with data completeness below 100% rest on fewer components (weights are renormalised). "
                   "A single-component score can be extreme; read it together with completeness.")
    table = view.sort_values(["cyber_risk_score", "cve_id"], ascending=[False, True], na_position="last").head(top_n)
    st.dataframe(table[["rank", "cve_id", "cyber_risk_score", "risk_level", "cvss", "epss", "kev_status", "data_completeness", "published"]]
                 .rename(columns={"cyber_risk_score": "CRS", "risk_level": "category", "kev_status": "KEV", "data_completeness": "completeness"}),
                 width="stretch", hide_index=True,
                 column_config={"CRS": st.column_config.ProgressColumn("CRS (0-100)", min_value=0, max_value=100, format="%.1f"),
                                "completeness": st.column_config.ProgressColumn("completeness", min_value=0, max_value=1, format="%.2f"),
                                "epss": st.column_config.NumberColumn("EPSS", format="%.4f"),
                                "cvss": st.column_config.NumberColumn("CVSS", format="%.1f"),
                                "published": st.column_config.DatetimeColumn("published (UTC)", format="YYYY-MM-DD")})
    ui.caption("Rank 1 = highest CRS; ties share the lowest rank. Category colors: Critical red, High orange, Medium yellow, Low green, Unclassified gray.")
    st.download_button("Download filtered table (CSV)", view.drop(columns=["kev_status"]).to_csv(index=False).encode("utf-8"),
                       "risk_prioritization.csv", "text/csv", key="rp_dl")

with tab_models:
    st.markdown("Three scenarios are scored side by side: **A** CVSS only, **B** CVSS + EPSS, **C** full CRS. "
                "This measures *how much the ranking changes*, not which model is more accurate.")
    scen = pr.score_scenarios(b.df, settings.scenarios, settings.thresholds)
    keys = list(settings.scenarios)
    ok = scen[[f"{k}_score" for k in keys]].notna().any(axis=1).sum()
    if ok == 0:
        st.info("No CVE has a usable score in any scenario.")
    else:
        short = [k.replace("model_", "").replace("_", " ") for k in keys]
        corr = pr.rank_correlation_matrix(scen, keys, "spearman")
        fig = go.Figure(go.Heatmap(z=corr.values.astype(float), x=short, y=short, zmin=0, zmax=1, colorscale="Viridis",
                                   text=np.round(corr.values.astype(float), 2), texttemplate="%{text}"))
        fig.update_layout(template="cri_dark", title=b.title("Spearman rank correlation between scenarios"))
        c1, c2 = st.columns(2)
        c1.plotly_chart(fig, width="stretch")
        trans = pr.category_transitions(scen, keys[0], keys[2])
        fig2 = go.Figure(go.Heatmap(z=trans.values, x=trans.columns.astype(str), y=trans.index.astype(str), colorscale="Magma",
                                    text=trans.values, texttemplate="%{text}"))
        fig2.update_layout(template="cri_dark", title=b.title("Category transitions: CVSS only -> full CRS"),
                           xaxis_title="full CRS category", yaxis_title="CVSS-only category")
        c2.plotly_chart(fig2, width="stretch")
        mv = pr.level_movements(scen, keys[0], keys[2])
        st.markdown("**Movements, CVSS only -> full CRS**")
        st.dataframe(pr.movement_summary(mv).rename("CVEs").to_frame().T, width="stretch")
        ui.caption("Promoted/Demoted compare categories among CVEs classified in both models; 'Newly classified' = no usable score in CVSS-only "
                   "(e.g. CVSS missing) but classified with EPSS/KEV. Category change and rank change are different measures.")
        st.plotly_chart(charts.model_rank_scatter(scen, keys[0], keys[2], b.title("Rank: CVSS only vs full CRS (1 = highest risk)")), width="stretch")
        n = min(10, max(1, ok))
        tabs = st.tabs([f"Top {n}: {s}" for s in short])
        for t, k in zip(tabs, keys):
            with t:
                st.dataframe(pr.top_n_table(scen, k, n, ["cve_id", "cvss", "epss", "is_kev", "data_completeness", f"{k}_score", f"{k}_level"]),
                             width="stretch", hide_index=True)
        topn = min(50, max(5, len(scen) // 10))
        st.markdown(f"**Overlap of the top-{topn} lists**")
        st.dataframe(pr.top_n_overlap(scen, keys, topn), width="stretch")
        ui.caption("KEV and EPSS overlap, so agreement or disagreement between scenarios is not independent evidence about which is better.")

with tab_sens:
    st.markdown("Every weight combination on a 0.1 grid (66 vectors) is compared with the **current scenario's** weights. Dark = rankings similar to the base.")
    topn = min(50, max(5, len(b.df) // 10))
    sens = pr.weight_sensitivity(b.df, weights, step=0.1, top_n=topn, thresholds=settings.thresholds)
    if sens["spearman_vs_base"].notna().sum() == 0:
        st.info("Not enough scored CVEs to assess sensitivity.")
    else:
        c1, c2 = st.columns(2)
        c1.plotly_chart(charts.sensitivity_chart(sens, "spearman_vs_base", b.title("Rank agreement with base weights")), width="stretch")
        c2.plotly_chart(charts.sensitivity_chart(sens, "top_n_overlap", b.title(f"Top-{topn} retention vs base weights")), width="stretch")
        ui.caption("Axes: weight on CVSS (x) and KEV (y); the EPSS weight is the remainder. Hover for exact values. "
                   "Corner points put 100% weight on a single component, where CVEs missing that component become unscored.")
        st.markdown("**Weight vectors that change the ranking most**")
        st.dataframe(sens.sort_values("spearman_vs_base").head(8).round(3), width="stretch", hide_index=True)
        stab = pr.rank_stability(b.df, step=0.1, top_n=topn)
        st.markdown("**Most robust top candidates** (share of the 66 weight vectors keeping the CVE in the top-N)")
        st.dataframe(stab.sort_values(["share_in_top_n", "rank_range"], ascending=[False, True]).head(10).round(2), width="stretch", hide_index=True)

with tab_explain:
    candidates = scored.sort_values(["cyber_risk_score", "cve_id"], ascending=[False, True], na_position="last")["cve_id"].tolist()
    cve = st.selectbox("CVE to explain", candidates, key="rp_explain")
    row = scored[scored["cve_id"] == cve].iloc[0]
    e = explain_score(row, weights, settings.thresholds)
    st.markdown(f"### {cve}")
    k1, k2, k3 = st.columns(3)
    k1.metric("CRS (0-100)", "n/a" if e["score"] is None else f"{e['score']:.1f}")
    k2.metric("Category", e["risk_level"])
    k3.metric("Data completeness", f"{float(e['data_completeness']):.0%}")
    st.code(e["formula"])
    comps = pd.DataFrame(e["components"])
    shown = comps.assign(component=comps["component"].str.upper(),
                         raw_value=comps["raw_value"].map(lambda v: "n/a (excluded)" if v is None or v != v else str(v)))   # mixed float/bool -> text
    st.dataframe(shown.rename(columns={
        "raw_value": "raw value", "normalized": "normalised (0-100)", "nominal_weight": "nominal weight",
        "effective_weight": "effective weight", "contribution": "contribution (points)"}), width="stretch", hide_index=True)
    avail = comps[comps["available"] & comps["contribution"].notna()]
    if len(avail):
        fig = go.Figure()
        palette = {"cvss": charts.ACCENTS["blue"], "epss": charts.ACCENTS["cyan"], "kev": charts.ACCENTS["orange"]}
        for _, c in avail.iterrows():
            fig.add_trace(go.Bar(x=[c["contribution"]], y=["CRS"], orientation="h", name=c["component"].upper(), marker_color=palette[c["component"]]))
        fig.update_layout(template="cri_dark", barmode="stack", title=b.title("Contribution of each available component (points of 100)"),
                          xaxis=dict(range=[0, 100]), height=240)
        st.plotly_chart(fig, width="stretch")
    for note in e["notes"]:
        st.info(note)
    st.caption(e["disclaimer"])
    with st.expander("How the score is calculated"):
        st.markdown("""
`CRS = sum(w_i * x_i for available components) / sum(w_i for available components)`, with `x_cvss = CVSS*10`, `x_epss = EPSS*100`,
`x_kev = 100 if in KEV else 0`. A component that is unavailable (including *unknown* KEV status) is excluded and the remaining weights are renormalised;
it is **never** treated as zero. Categories: Critical >= 80, High >= 60, Medium >= 40, Low < 40, Unclassified (no usable component).
""")
