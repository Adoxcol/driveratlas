# Real-world stability validation pilot

The pilot uses consenting testers who have the actual driver installed. The aim is to estimate how well DriverAtlas ranks verified outcomes and how frequently it abstains when evidence is sparse. An official fix or community issue is evidence to show users; repeated copies of the same issue do not constitute independent outcomes.

1. Recruit testers with varied Windows builds and hardware groups. Explain that feedback is opt-in and reviewed before scoring. Assign an endpoint-specific contributor alias and a case ID; keep names and device serial numbers out of evaluation files.
2. Before a test period, archive the exact query and its assessment with `evaluate.py capture`. Preserve the specific PCI or USB identifiers, subsystem/revision where available and Windows build. Capture an unavailable score as an abstention.
3. After the tester has used the verified installed driver in normal workloads, record the observation and actual driver version. A tester can report normal operation, issues, rollback, or insufficient use. No response or insufficient use is not a success. A curator must review the workload, the timing and the evidence of any reported driver-related problem before marking it confirmed.
4. Save reviewed outcomes in a private JSONL file using the schema in the repository README. Do not train the scoring model on these held-out outcomes before evaluating the archived predictions. Distinct hardware profiles must stay matched to their original prediction.
5. Run `evaluate.py evaluate`. Review observed success fractions by score band, coverage and the distribution of positive and confirmed negative outcomes. Report sample sizes and abstentions prominently. Expand the cohort before applying broad recommendations when coverage is too sparse.

Current validation status: no consenting tester cohort or independently reviewed real-world outcomes has been provided. The evaluator can be exercised with synthetic cases and existing vendor/community records can be shown without stability scores, but neither establishes real-world calibration.
