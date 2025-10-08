1. InventoryTool — list packages, kernel version, OS release. Read only.
2. ServiceScanner — lists running services and listening ports (via safe system APIs). Read only.
3. FirewallManager — reads rules and computes a safe, minimal rule diff; supports dry-run and apply-with-approval. Never applies without explicit human confirmation.
4. SyslogAnalyzer — ingests syslog segments, clusters events, and produces prioritized alerts and probable causes. Returns supporting evidence (timestamps, matched regexes).
5. FilePermInspector — enumerates files with unusual permissions (SUID/SGID world-writeable dirs). Returns findings with risk level and remediation suggestions. This tool must not expose exploit steps, only detection and mitigation guidance.
6. PackageVulnChecker — queries local packages against an up-to-date CVE feed and returns risk scores. Only reports; doesn’t modify packages.
7. ProcessMonitor — snapshots processes, parent chains, and owned files for triage. Read only.
8. ConfigDiff — given before/after configs, produces a human-readable diff and risk summary.
9. RunbookSuggester — maps findings to prioritized remediation runbook steps. Human-oriented, with commands as safe, explicit instructions for manual execution or apply-with-approval.