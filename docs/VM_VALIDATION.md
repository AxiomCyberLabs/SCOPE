# Representative environment validation

Covered in CI: Linux containers, a non-root Kali container, hosted Windows, Chromium, Firefox and dedicated disposable Windows test accounts used by the MSIX workflow.

Before a stable release, validate the same cases by hand in a Kali desktop or VM and on per-user Windows installations. Record the machine image, Windows edition and build, privilege level, failed or unknown controls, and the result of each GUI and CLI smoke test. Hosted runner results do not replace those records.
