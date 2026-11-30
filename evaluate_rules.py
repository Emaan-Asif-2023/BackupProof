"""Run the complete test suite and map passed tests to named security controls."""
import json
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

RULES = {
 'integrity': ['test_corruption_is_detected_by_integrity_check_and_revertible','test_missing_file_simulation','test_verified_run_is_saved'],
 'retention': ['test_minimum_policy_enforced','test_expired_backup_can_be_deleted'],
 'authorization': ['test_unauthorized_role_delete_blocked','test_viewer_cannot_write'],
 'audit_immutability': ['test_audit_log_is_append_only','test_audit_log_tamper_blocked'],
 'restore_accuracy': ['test_clean_backup_restores_and_matches','test_restore_detects_simulated_corruption'],
 'recovery_objectives': ['test_old_backup_breaches_rpo','test_failed_restore_breaches_rto'],
 'input_validation': ['test_rejects_oversized_upload','test_rejects_bad_retention_and_asset','test_register_blocks_path_traversal_and_bad_types'],
 'injection': ['test_sql_injection_in_search_and_fields','test_xss_is_escaped_in_pages'],
 'session_csrf': ['test_csrf_required_for_authenticated_post','test_logout_ends_session'],
 'rate_limit': ['test_repeated_login_is_rate_limited'],
 'safe_failure_and_restart': ['test_safe_errors_no_stack_trace','test_data_persists_across_restart'],
 'decision_evidence': ['test_decision_metadata'],
 'dashboard': ['test_dashboard_filters_and_recommendations'],
}
if __name__ == '__main__':
    xml = Path('test_results.xml')
    xml.unlink(missing_ok=True)
    code = subprocess.call([sys.executable,'-m','pytest','tests/','-q','--junitxml',str(xml)])
    if not xml.exists():
        raise SystemExit(code or 1)
    cases = ET.parse(xml).findall('.//testcase')
    results = {}
    for case in cases:
        name = case.attrib['name'].split('[')[0]
        passed = not any(case.find(tag) is not None for tag in ('failure','error','skipped'))
        results.setdefault(name, []).append(passed)
    covered = {rule: all(name in results and all(results[name]) for name in names) for rule,names in RULES.items()}
    passed = sum(sum(v) for v in results.values())
    report = {'scope':'Named control groups mapped to selected regression tests; not exhaustive code coverage or independent security certification', 'total_tests':len(cases),'passed_tests':passed,'pass_rate':passed/len(cases) if cases else 0,'rule_coverage':sum(covered.values())/len(covered),'rules':covered,'test_exit_code':code}
    Path('rule_evaluation_results.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps(report,indent=2))
    raise SystemExit(code)
