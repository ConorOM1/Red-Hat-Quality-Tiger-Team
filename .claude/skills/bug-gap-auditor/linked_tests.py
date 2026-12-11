"""Find tests added via tickets linked to a gap bug.

A person may file a new ticket ("add a test for X") and link it to the original bug. If that
ticket is closed and links a merged PR that adds a test file, the gap has been actioned even
before the next rerun re-judges it. This is a *proposed* actioned signal: the rerun's verdict
is still the authority.

Each bug may carry a `linked` list filled by the collector from Jira issue links:

    "linked": [{"key": "RHAI-20001", "status": "Closed", "summary": "...",
                "pr_urls": ["https://github.com/org/repo/pull/123"]}]

Network access goes through `runner`, which is injected so tests never call `gh`.
"""

import re

import pr_files

CLOSED_STATUSES = {"closed", "done", "resolved", "verified", "release pending"}

_TEST_PATH = re.compile(
    r"(^|/)(__tests__|tests?|cypress)/|_test\.go$|(\.test|\.spec|\.cy)\.(js|jsx|ts|tsx)$",
    re.I,
)


def is_test_path(path):
    return bool(path) and bool(_TEST_PATH.search(path))


def linked_test_prs(bug, runner=None, max_prs=3):
    """Merged PRs on closed linked tickets that add a test file."""
    found = []
    for link in bug.get("linked") or []:
        status = str(link.get("status") or "").strip().lower()
        if status and status not in CLOSED_STATUSES:
            continue
        urls = list(link.get("pr_urls") or [])
        for url in pr_files.pr_urls(link):
            if url not in urls:
                urls.append(url)
        for url in urls[:max_prs]:
            try:
                info = (runner or pr_files.gh_runner)(url)
            except Exception:  # noqa: BLE001 - a failed read is not proof of anything
                continue
            if not info.get("merged_at"):
                continue
            tests = [f for f in info.get("files") or [] if is_test_path(f)]
            if tests:
                found.append({
                    "jira": link.get("key"),
                    "pr": url,
                    "test_files": tests,
                })
    return found


def enrich(bugs, runner=None):
    """Attach `actioned_by` to bugs whose linked tickets add tests."""
    for bug in bugs:
        proposed = linked_test_prs(bug, runner=runner)
        if proposed:
            bug["actioned_by"] = proposed
    return bugs
