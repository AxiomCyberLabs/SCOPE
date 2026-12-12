# v0.2.2 improvement plan

## Delivered

- Rename the public publisher to AxiomCyberLabs in packaging, workflows and distribution manifests.
- Add structured reason codes to findings and use them for correlations instead of exact status text.
- Add collector, source and evidence-type metadata to catalog controls and generated control documentation.
- Add run ID, timestamps, duration, control catalog version, state digest and collector-error metadata to reports.
- Add CLI output-file and report-comparison modes.
- Run independent collector groups with a bounded worker pool and cancel a dashboard audit when its session closes.
- Add a dashboard session countdown, activity-based reveal hiding and drag-and-drop baseline import.
- Add endpoint, browser, Linux and network controls for Defender tamper protection, ASR rules, exploit mitigation, TPM, update state, Chromium/Edge/Brave policy presence, LUKS, SSH configuration, Secure Boot, Yama/perf/BPF, proxy and time synchronization.
- Add effective-system smoke checks, representative VM documentation and catalog-contract tests.

## Boundaries

- SCOPE remains read-only. It does not change settings or start remediation.
- Reports stay local by default and hide sensitive values unless the user requests them.
- A report digest checks integrity of the exported copy. It is not a user identity or a guarantee that evidence is true.
- Windows in S mode remains unsupported because the collectors require PowerShell.
