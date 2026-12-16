"""Turn backend error codes into text a person can act on."""
from __future__ import annotations

from .api import ApiError

MSG = {
    "invalid_credentials": "Incorrect username or password.",
    "invalid_mfa": "That code was not accepted. Use the current authenticator code (wait for the next one if you just used it), or an unused recovery code.",
    "mfa_required": "Enter the 6-digit code from your authenticator app, or one of your recovery codes.",
    "authorization_edit_forbidden": "Only an approver or administrator can change authorization details.",
    "insufficient_target_permission": "Only the person who registered this target, or an administrator, can change it.",
    "forbidden": "Your role does not allow this action.",
    "not_found": "This item does not exist, or you do not have access to it.",
    "conflict": "An item with the same name already exists, or a reference is invalid.",
    "authorization_required": "The target has no valid authorization record. Add or renew it before activating an assessment.",
    "scope_required": "Add at least one permitted (include) scope rule before activating.",
    "invalid_transition": "That status change is not allowed from the current status.",
    "insufficient_assessment_permission": "Your permission on this assessment does not allow this action.",
    "owner_immutable": "The owner's access cannot be changed or removed.",
    "separation_of_duties": "You requested this experiment, so a different approver must approve it.",
    "approval_required": "This experiment must be approved by a person before it can run.",
    "invalid_state": "That action is not possible in the current state. Reload to see the latest status.",
    "rollback_required": "Enter a rollback plan.",
    "verified_evidence_required": "Confirming a vulnerability needs at least one evidence item that a person has verified. Verify the evidence first.",
    "rationale_required": "Enter a rationale for this classification.",
    "evidence_required": "This needs at least one evidence reference.",
    "unknown_agent": "That analysis agent does not exist.",
    "ai_invalid_output": "The AI provider returned output that could not be used. Nothing was saved.",
    "mfa_already_enabled": "Two-factor authentication is already enabled.",
    "mfa_state": "Two-factor authentication is not in a state where that is possible. Start again.",
    "session_expired": "Your session expired. Please sign in again.",
    "timeout": "The server did not answer in time. Try again.",
    "rate_limiter_unavailable": "The server's rate limiter is unavailable. Try again shortly.",
}
PASSTHROUGH = {"scope_violation", "invalid_scope_rule", "invalid_collectors", "weak_password", "unsafe_synthetic_data", "invalid_parameters",
               "unsafe_parameters", "validation_missing", "job_actor_invalid", "job_access_revoked", "job_scope_invalid", "network",
               "invalid_value", "invalid_data", "use_classify"}


def describe(err: BaseException) -> str:
    if not isinstance(err, ApiError):
        return str(err) or "Something went wrong."
    c = err.code
    if c == "account_locked":
        mins = max(1, -(-int((err.details or {}).get("retry_after_seconds", 900)) // 60))
        return f"Too many failed attempts. This account is locked; try again in about {mins} minute{'s' if mins != 1 else ''}."
    if c == "rate_limited":
        wait = (err.details or {}).get("retry_after_seconds") or err.retry_after or "a few"
        return f"Too many requests. Wait {wait} seconds and try again."
    if c == "validation_error" and isinstance(err.details, list):
        parts = [f"{'.'.join(str(x) for x in e.get('loc', [])[1:]) or 'request'}: {e.get('msg', 'invalid')}" for e in err.details[:3]]
        return "Some values are not valid - " + "; ".join(parts)
    if c in MSG:
        return MSG[c]
    if c in PASSTHROUGH:
        return err.message
    return err.message or "Something went wrong."
