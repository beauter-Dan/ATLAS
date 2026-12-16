"""Navigation registry: (group, key, title, view class, minimum role)."""
from __future__ import annotations

_cache: list | None = None


def registry() -> list[tuple[str, str, str, type, str]]:
    global _cache
    if _cache is None:
        from .dashboard import DashboardView
        from .targets import TargetsView
        from .assessments import AssessmentsView
        from .intel import AnalysisView, ApisView, AppsView, AssetsView, DatabasesView, EvidenceView, ReconView
        from .architecture import ArchitectureView
        from .discovery import InvariantsView, MetricsView
        from .workflow import ExperimentsView, FindingsView, HypothesesView, ReportsView
        from .system import AuditView, SettingsView, UsersView
        _cache = [
            ("Overview", "dashboard", "Dashboard", DashboardView, "viewer"),
            ("Scope", "targets", "Targets", TargetsView, "viewer"),
            ("Scope", "assessments", "Assessments", AssessmentsView, "viewer"),
            ("Collection", "recon", "Reconnaissance", ReconView, "viewer"),
            ("Collection", "assets", "Asset inventory", AssetsView, "viewer"),
            ("Collection", "architecture", "Architecture", ArchitectureView, "viewer"),
            ("Intelligence", "apps", "Applications", AppsView, "viewer"),
            ("Intelligence", "databases", "Databases", DatabasesView, "viewer"),
            ("Intelligence", "apis", "APIs", ApisView, "viewer"),
            ("Intelligence", "evidence", "Evidence", EvidenceView, "viewer"),
            ("Analysis", "analysis", "AI analysis", AnalysisView, "viewer"),
            ("Analysis", "invariants", "Security properties", InvariantsView, "viewer"),
            ("Analysis", "hypotheses", "Hypotheses", HypothesesView, "viewer"),
            ("Analysis", "experiments", "Experiments", ExperimentsView, "viewer"),
            ("Analysis", "findings", "Findings", FindingsView, "viewer"),
            ("Analysis", "reports", "Reports", ReportsView, "viewer"),
            ("Analysis", "metrics", "Effectiveness", MetricsView, "viewer"),
            ("System", "settings", "Settings", SettingsView, "viewer"),
            ("System", "users", "Users", UsersView, "admin"),
            ("System", "audit", "Audit log", AuditView, "admin"),
        ]
    return _cache
