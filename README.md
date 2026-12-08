\# Cyber Risk Intelligence



\### An Exploratory Data-Driven Approach to Cybersecurity Risk Prioritization



\*\*Cyber Risk Intelligence (CRI)\*\* is an applied research project combining Data Science, Cybersecurity, and Threat Intelligence to explore how vulnerability prioritization can be improved by integrating technical severity, exploitation intelligence, and business impact context.



The project investigates a fundamental question:



> \*\*Does the vulnerability with the highest technical severity necessarily represent the highest practical risk?\*\*



Traditional vulnerability management relies heavily on technical severity scores. However, severity alone does not describe exploitation probability, evidence of active exploitation, or the potential business consequences of a security incident.



Cyber Risk Intelligence explores a data-driven approach to this problem by integrating public vulnerability intelligence sources, applying statistical analysis, and developing an explainable, configurable prioritization model: the \*\*Cyber Risk Score (CRS)\*\*.



The project is designed as a reproducible research pipeline, with independent ingestion, processing, analysis, and scoring components.



\---



\## Project Status



\- Data ingestion, processing, and integration pipeline implemented.

\- Experimental Cyber Risk Score engine implemented.

\- Five Data Science notebooks developed and tested.

\- Automated test suite implemented with `pytest`.

\- NVD, CISA KEV, and FIRST EPSS integration.

\- Statistical analysis and model sensitivity evaluation.

\- Aggregate business impact research using Verizon DBIR and IBM reports.

\- Streamlit dashboard and final presentation materials are separate presentation components.



Research findings and methodology are documented in the `docs/` directory.



\---



\## 1. Research Questions



\### Primary research question



How can technical vulnerability information, exploitation intelligence, and business impact indicators be combined to improve cybersecurity risk prioritization?



\### Secondary research questions



\- Does a high CVSS score necessarily indicate high practical risk?

\- How do vulnerabilities with known exploitation differ from those without documented exploitation?

\- What is the relationship between CVSS severity and EPSS exploitation probability?

\- How much does exploitation intelligence change vulnerability prioritization?

\- How sensitive are risk rankings to different scoring weights?

\- What are the economic consequences of cybersecurity incidents at an aggregate level?

\- How can technical indicators be combined with business context when allocating remediation resources?



\## 2. Objectives



\- Build a reproducible pipeline integrating NVD, CISA KEV, and FIRST EPSS.

\- Implement an explainable, configurable Cyber Risk Score with transparent missing-data handling.

\- Compare scoring scenarios and evaluate sensitivity to weighting assumptions.

\- Analyze vulnerability patterns and exploitation signals using statistical methods.

\- Provide aggregate business impact context using Verizon DBIR and IBM Cost of a Data Breach research.

\- Keep business-level indicators analytically separate from CVE-level scoring.

\- Provide a foundation for an interactive dashboard serving both technical and executive audiences.



\## 3. Architecture



The project follows a modular architecture in which ingestion, processing, analysis, and scoring are independent layers.



```text

DATA SOURCES

&#x20;    |

&#x20;    v

INGESTION

&#x20;    |

&#x20;    v

RAW STORAGE

&#x20;    |

&#x20;    v

CLEANING

&#x20;    |

&#x20;    v

NORMALIZATION

&#x20;    |

&#x20;    v

INTEGRATION

&#x20;    |

&#x20;    v

PROCESSED DATASETS

&#x20;    |

&#x20;    +----------------------------+

&#x20;    |                            |

&#x20;    v                            v

DATA SCIENCE                 RISK ENGINE

(notebooks)                  (src/risk)

&#x20;    |                            |

&#x20;    +-------------+--------------+

&#x20;                  |

&#x20;                  v

&#x20;         INTERACTIVE DASHBOARD

&#x20;              (Streamlit)

```



\### Architectural principles



\- \*\*Separation of concerns:\*\* ingestion, processing, analysis, and scoring have independent responsibilities.

\- \*\*Reproducibility:\*\* datasets and processing steps are organized to support repeatable analysis.

\- \*\*Explainability:\*\* the scoring engine exposes its components and weighting assumptions.

\- \*\*Missing-data transparency:\*\* unavailable information is not automatically interpreted as zero risk.

\- \*\*Independent scoring logic:\*\* the dashboard consumes the risk engine rather than implementing its own scoring calculations.



\## 4. Data Sources



The project integrates three primary technical intelligence sources and two aggregate business research sources.



| Source | Information | Analytical Role |

|---|---|---|

| \[NVD (NIST)](https://nvd.nist.gov/) | CVE metadata, CVSS, CWE, CPE | Technical vulnerability severity and classification |

| \[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Known Exploited Vulnerabilities catalog | Evidence of documented exploitation |

| \[FIRST EPSS](https://www.first.org/epss/) | 30-day exploitation probability estimates | External predictive signal |

| \[Verizon DBIR](https://www.verizon.com/business/resources/reports/dbir/) | Aggregate incident and breach statistics | Business and threat landscape context |

| \[IBM Cost of a Data Breach](https://www.ibm.com/reports/data-breach) | Aggregate breach cost statistics | Economic impact context |



\### Source interpretation



Each source represents a different dimension:



\- \*\*CVSS\*\* measures technical vulnerability severity.

\- \*\*EPSS\*\* estimates the probability of exploitation within the next 30 days.

\- \*\*KEV\*\* identifies vulnerabilities with known evidence of exploitation.

\- \*\*Verizon DBIR\*\* provides aggregated information about breach patterns and attack vectors.

\- \*\*IBM\*\* provides aggregated information about the financial and operational impact of data breaches.



Verizon and IBM indicators are used as business context. They are not directly correlated with individual CVEs and are not inputs to the CRS.



See \[`docs/references.md`](docs/references.md) for source documentation and references.



\## 5. Methodology



\### 5.1 Cyber Risk Score (CRS)



The Cyber Risk Score is an experimental, configurable score ranging from 0 to 100.



It combines three components:



| Component | Normalization | Weight |

|---|---|---:|

| CVSS | CVSS × 10 | 30% |

| EPSS | EPSS × 100 | 30% |

| KEV | 100 if listed, 0 otherwise | 40% |



The conceptual formula is:



```text

CRS = (

&#x20;   0.30 \* CVSS\_norm +

&#x20;   0.30 \* EPSS\_norm +

&#x20;   0.40 \* KEV\_norm

) / sum(weights of available components)



CVSS\_norm = CVSS \* 10

EPSS\_norm = EPSS \* 100

KEV\_norm  = 100 if is\_kev else 0

```



The score is calculated using only available components. Their weights are renormalized when information is missing.



\*\*Missing data does not equal zero risk.\*\*



The model also records:



```text

data\_completeness = available\_components / 3

```



This indicator represents the proportion of the three scoring components available for each vulnerability.



\### 5.2 Experimental Risk Categories



The following categories are used for exploratory classification:



| Category | CRS Range |

|---|---:|

| Critical | 80–100 |

| High | 60–79.99 |

| Medium | 40–59.99 |

| Low | 0–39.99 |

| Unclassified | No usable component |



These thresholds are experimental and should not be interpreted as formal risk thresholds, service-level agreements, or universally applicable security classifications.



\### 5.3 Model Assumptions



The initial weights are working hypotheses, not empirically optimal or validated parameters.



The CRS is not:



\- An attack probability.

\- A validated predictive model.

\- A universal vulnerability ranking.

\- A replacement for organizational risk assessment.



It is an experimental prioritization aid designed to explore how different intelligence signals affect vulnerability rankings.



Full methodology and implementation details are available in \[`docs/methodology.md`](docs/methodology.md).



\## 6. Research Findings



The analysis examines a dataset containing \*\*50,166 CVEs\*\* over a \*\*90-day period\*\*, including \*\*86 vulnerabilities listed in CISA KEV\*\*.



This corresponds to approximately \*\*0.17%\*\* of the analyzed records.



\### 6.1 CVSS vs. EPSS



Two selection criteria were compared:



| Selection Criterion | Selected CVEs | KEV Records Identified |

|---|---:|---:|

| CVSS ≥ 9 | 3,887 | 41 / 86 |

| EPSS ≥ 0.01 | 1,858 | 78 / 86 |



Within this dataset, the EPSS threshold captured more KEV-listed vulnerabilities using a substantially smaller selection set.



These are descriptive comparisons, not independent predictive validation. EPSS and KEV may contain overlapping information.



\### 6.2 Ranking Correlation vs. Top-K Agreement



One of the most significant findings emerged when comparing CVSS and CRS rankings:



\- \*\*Spearman correlation: 0.991\*\*

\- \*\*Top 50 overlap: 1 CVE\*\*



Despite their extremely high global rank correlation, the two approaches shared only one vulnerability in their respective top 50.



This illustrates an important distinction:



A high global correlation does not necessarily imply agreement on the observations that matter most for prioritization.



For vulnerability management, differences at the top of a ranking can be operationally significant even when the overall rankings are highly correlated.



\### 6.3 Class Imbalance



Only 86 out of 50,166 records were present in KEV.



This extreme imbalance makes accuracy an inadequate standalone evaluation metric.



A classifier that always predicts the absence of known exploitation would achieve approximately 99.83% accuracy while identifying none of the KEV vulnerabilities.



For this reason, the analysis considers:



\- Precision.

\- Recall.

\- F1-score.

\- Lift.

\- Rank correlation.

\- Non-parametric effect sizes.



KEV membership is treated as evidence of known exploitation, not as a complete representation of all exploited vulnerabilities. Non-KEV observations should not automatically be interpreted as true negatives.



\### 6.4 EPSS Distribution



The EPSS distribution is strongly right-skewed:



\- Approximate median: \*\*0.003\*\*.

\- Approximately 99% of observations are below \*\*0.02\*\*.

\- Only approximately 0.16% exceed \*\*0.10\*\*.



This distribution has important implications for normalization, score interpretation, and the relative influence of the EPSS component.



\### 6.5 Statistical Analysis



The project uses several statistical methods:



| Method | Purpose |

|---|---|

| Spearman correlation | Compare rankings and monotonic relationships |

| Mann-Whitney U | Compare independent KEV and non-KEV groups using ranks |

| Cliff's Delta | Measure non-parametric effect size |

| Bootstrap | Estimate uncertainty through resampling |

| Sensitivity analysis | Evaluate different CRS weighting combinations |

| Precision, Recall, F1, Lift | Assess agreement with known exploitation labels |



The analysis found an approximate probability of superiority of:



\- \*\*98.5% for EPSS\*\*

\- \*\*77.5% for CVSS\*\*



when comparing the KEV group against the non-KEV group.



Bootstrap analysis was also used to estimate uncertainty around differences between groups.



These results should be interpreted in light of the limitations of the available labels, potential dependencies between related CVEs, and temporal censoring.



\### 6.6 Model Sensitivity and Limitations Discovered



The model's own behavior was examined through sensitivity analysis, revealing several important issues:



\- The binary KEV component, with a 40% weight, has a substantial influence on the score.

\- No non-KEV CVE exceeds 55.4 points under the analyzed configuration.

\- Approximately 99.8% of records fall into the Low category under the experimental thresholds.

\- In one missing-data scenario, 33 of the top 50 records lacked EPSS values and moved up in the ranking because the unavailable component was excluded and the remaining weights renormalized.



These findings highlight why model evaluation must include not only its output but also its assumptions, sensitivity, and treatment of missing information.



\### 6.7 CVE and CWE Analysis



The vulnerability analysis includes a Top 5 CVE ranking by CRS, covering vulnerabilities affecting:



\- Adobe Commerce / Magento.

\- PHP.

\- Google Brotli.

\- GitLab CE/EE.

\- Check Point Security Management.



The CWE frequency analysis identifies the following categories:



| CWE | Weakness |

|---|---|

| CWE-79 | Cross-Site Scripting |

| CWE-862 | Missing Authorization |

| CWE-284 | Improper Access Control |

| CWE-416 | Use After Free |

| CWE-863 | Incorrect Authorization |



CWE-284 requires particular care when interpreting frequency because it is a broad, highly abstract category. MITRE discourages using it as a direct mapping for specific vulnerability trends when more precise descendant categories are available.



Detailed findings, CVE descriptions, and supporting references are documented in the `docs/` directory.



\## 7. Dashboard and Visualization



The project includes a Streamlit-based dashboard architecture designed to expose the analysis to both technical and executive audiences.



Planned analytical sections include:



| Section | Purpose |

|---|---|

| Home | Project overview and key indicators |

| Threat Landscape | Overview of vulnerability and exploitation trends |

| Vulnerability Intelligence | CVE, CVSS, CWE, EPSS, and KEV exploration |

| Business Impact | Aggregate incident and breach cost context |

| Risk Prioritization | CRS rankings, score breakdown, and weight sensitivity |



\### Screenshot validation modes



The project distinguishes between two types of visualization data:



\- \*\*Sample data:\*\* small, partial, independent real-data samples used for code validation.

\- \*\*Synthetic data:\*\* explicitly generated `CVE-2099-\*` records with random values, used exclusively for validating visualization and application behavior.



Sample and synthetic screenshots are not research findings. Each screenshot carries a mode indicator to distinguish validation data from actual analysis.



Business impact data is never synthesized.



Available screenshots:



| Dashboard Section | Sample | Synthetic |

|---|---|---|

| Home | `sample\_home.png` | `synthetic\_home.png` |

| Threat Landscape | `sample\_threat\_landscape.png` | `synthetic\_threat\_landscape.png` |

| Vulnerability Intelligence | `sample\_vulnerability\_intelligence.png` | `synthetic\_vulnerability\_intelligence.png` |

| Business Impact | `sample\_business\_impact.png` | Not applicable |

| Risk Prioritization | `sample\_risk\_prioritization.png` | `synthetic\_risk\_prioritization.png` |



Additional risk engine validation screenshots:



\- `synthetic\_risk\_score\_breakdown.png`

\- `synthetic\_risk\_weight\_sensitivity.png`



Screenshots are stored in \[`docs/screenshots/`](docs/screenshots/).



\## 8. Installation



\### Requirements



\- Python \*\*3.11 or higher\*\*.

\- Git.

\- Outbound HTTPS access to:

&#x20; - `services.nvd.nist.gov`

&#x20; - `www.cisa.gov`

&#x20; - `epss.empiricalsecurity.com`



\### Clone the repository



```bash

git clone <repo-url>

cd cyber-risk-intelligence

```



\### Create a virtual environment



Linux / macOS:



```bash

python3 -m venv .venv

source .venv/bin/activate

```



Windows PowerShell:



```powershell

python -m venv .venv

.venv\\Scripts\\Activate.ps1

```



\### Install dependencies



```bash

pip install -r requirements.txt

```



\### NVD API key (optional)



An NVD API key increases the available API request rate.



Linux / macOS:



```bash

export NVD\_API\_KEY="your-key"

```



Windows PowerShell:



```powershell

$env:NVD\_API\_KEY="your-key"

```



Never commit API keys or other credentials to the repository.



\## 9. Execution



\### 9.1 Run automated tests



```bash

pytest -q

```



The test suite includes notebook execution against validation samples.



\### 9.2 Ingest complete datasets



Complete data ingestion requires outbound access to NVD, CISA, and FIRST.



```bash

python -m src.ingestion.nvd

python -m src.ingestion.kev

python -m src.ingestion.epss

```



Alternatively, complete input files can be placed in:



```text

data/external/full/

```



\### 9.3 Process and integrate data



```bash

python -m src.processing.integration

```



This generates:



```text

data/processed/vulnerabilities.parquet

```



\### 9.4 Run the notebooks



Start Jupyter Lab:



```bash

jupyter lab notebooks/

```



By default, the project uses the `samples` data mode configured in `config.yaml`.



To run the notebooks against complete datasets:



Linux / macOS:



```bash

CRI\_DATA\_MODE=full jupyter lab notebooks/

```



Windows PowerShell:



```powershell

$env:CRI\_DATA\_MODE="full"

jupyter lab notebooks/

```



Windows CMD:



```cmd

set CRI\_DATA\_MODE=full

jupyter lab notebooks/

```



If complete datasets are missing, full mode stops and provides instructions.



\*\*Important:\*\* In `samples` mode, every chart and observation is labeled as validation output and written to:



```text

data/processed/\_sample\_validation/

```



Nothing generated in this directory should be interpreted as a research finding.



\### 9.5 Run the Streamlit dashboard



```bash

streamlit run dashboard/app.py

```



\## 10. Limitations



The project explicitly acknowledges the following methodological limitations:



1\. \*\*CVSS scope:\*\* CVSS measures technical vulnerability severity, not complete organizational or business risk.

2\. \*\*EPSS dependency:\*\* EPSS is an external probability estimate developed by FIRST; it is not a predictive model developed by this project.

3\. \*\*KEV coverage:\*\* CISA KEV is curated and non-exhaustive. Absence from KEV does not mean a vulnerability has not been exploited.

4\. \*\*Signal dependency:\*\* EPSS and KEV overlap and should not be treated as independent evidence.

5\. \*\*Missing data:\*\* Missing values are not interpreted as absence of risk.

6\. \*\*Temporal censoring:\*\* Recently disclosed vulnerabilities have had less time to be exploited or documented.

7\. \*\*Data availability:\*\* CVSS and EPSS coverage is not complete for every record.

8\. \*\*Experimental weights:\*\* CRS weights require further sensitivity analysis and empirical calibration.

9\. \*\*Snapshot limitations:\*\* Current EPSS and KEV snapshots do not independently allow reconstruction of historical comparisons.

10\. \*\*Business context:\*\* Verizon and IBM statistics are aggregated and use different methodologies. No causal relationship between an individual CVE and a specific financial loss is established.

11\. \*\*Observation dependencies:\*\* Related vulnerabilities may not represent statistically independent observations.

12\. \*\*Organizational context:\*\* Asset exposure, business criticality, compensating controls, and the organization's actual security posture are not yet fully represented.



\## 11. Future Improvements



Potential extensions include:



\- Temporal validation against subsequent KEV additions.

\- A leakage-safe predictive modeling extension.

\- Calibration and optimization of CRS weights.

\- Asset criticality and Internet exposure context.

\- Additional exploitation intelligence feeds.

\- Survival analysis to model time until documented exploitation.

\- Grouped resampling to account for dependencies between related vulnerabilities.

\- Ranking evaluation using Precision@K, Recall@K, and NDCG@K.

\- Improved business impact integration while preserving the distinction between aggregate and CVE-level evidence.



\## 12. Ethics and Scope



Cyber Risk Intelligence is designed for defensive, research-oriented use.



The project uses publicly available vulnerability and threat intelligence data.



It does not include:



\- Exploit code.

\- Unauthorized vulnerability testing.

\- Scanning of third-party systems.

\- Instructions for compromising vulnerable infrastructure.



The CRS is an exploratory prioritization aid, not a formal risk assessment or a substitute for professional security analysis.



\## 13. Documentation



Additional project documentation is available in the `docs/` directory:



| Document | Description |

|---|---|

| \[`docs/methodology.md`](docs/methodology.md) | CRS formula, normalization, weighting, and missing-data treatment |

| \[`docs/references.md`](docs/references.md) | Data sources and research references |

| \[`docs/findings.md`](docs/findings.md) | Detailed research findings |

| \[`docs/screenshots/`](docs/screenshots/) | Dashboard validation screenshots |



\## Author



\*\*Uriel Herrera\*\*



Software Developer · Cybersecurity Analyst · Data Science



An independent applied research project exploring the intersection of vulnerability intelligence, statistical analysis, and cybersecurity risk prioritization.



\- GitHub: \[uriel285](https://github.com/uriel285)

\- LinkedIn: \[urielherrera-it](https://www.linkedin.com/in/urielherrera-it/)



\---



\*Cyber Risk Intelligence — Turning vulnerability intelligence into actionable analytical context.\*



\*\*Disclaimer:\*\* This project is intended for educational, analytical, and research purposes. The Cyber Risk Score is experimental and must not be used as the sole basis for security decisions, remediation prioritization, or organizational risk assessments. Results depend on the data sources, snapshots, assumptions, and methodologies used.

