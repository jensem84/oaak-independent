from datetime import datetime, timezone


def evaluate(policy, request, now):
    """Evaluate fictional grants; no authentication or external side effects."""
    try:
        if not isinstance(request, dict) or not isinstance(policy, dict):
            return 'DENY', 'invalid_input'
        actor, resource, action = (request[k] for k in ('actor', 'resource', 'action'))
        if not all(isinstance(v, str) and v for v in (actor, resource, action)):
            return 'DENY', 'invalid_input'
        subject = policy['subjects'].get(actor)
        target = policy['resources'].get(resource)
        if not subject or not target:
            return 'DENY', 'unknown_subject_or_resource'
        if subject['organization'] != target['organization']:
            return 'DENY', 'organization_boundary'
        if subject['active'] is not True:
            return 'DENY', 'inactive_subject'
        expiry = datetime.fromisoformat(subject['expires'])
        if expiry.tzinfo is None or now.tzinfo is None or now >= expiry:
            return 'DENY', 'expired_or_invalid_grant'
        rule = policy['rules'].get(subject['role'], {}).get(target['kind'], {}).get(action)
        if rule == 'allow':
            return 'ALLOW', 'explicit_permission'
        if rule == 'review':
            return 'ESCALATE', 'review_required'
        return 'DENY', 'no_permission'
    except (KeyError, TypeError, ValueError, AttributeError):
        return 'DENY', 'invalid_input'
