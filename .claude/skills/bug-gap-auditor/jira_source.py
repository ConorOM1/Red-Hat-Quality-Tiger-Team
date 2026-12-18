"""Jira access for CI and non-MCP use.

The preferred path is the agent fetching issues through the Atlassian MCP and writing
bugs.json. This module exists for scheduled runs and for machines with no MCP.

Credentials come from explicit flags or JIRA_SERVER / JIRA_USER / JIRA_TOKEN. It never reads
dotfiles and never prints a token.

    python3 jira_source.py --jql "project in (RHAI, RHOAIENG) AND priority = Blocker AND issuetype = Bug" \
        --out bugs.json
"""

import argparse
import base64
import json
import os
import re
import sys
import urllib.error
import urllib.request

FIELDS = [
    "key", "summary", "description", "labels", "priority", "components",
    "status", "created", "comment", "issuelinks", "issuetype", "reporter",
]

_PR_URL = re.compile(r"https?://github\.com/[\w.-]+/[\w.-]+/pull/\d+")


def _text(node):
    """Flatten Atlassian Document Format (or plain string) to text."""
    if node is None:
        return ""
    if isinstance(node, str):
        return node
    if isinstance(node, list):
        return "\n".join(_text(item) for item in node)
    if not isinstance(node, dict):
        return ""
    if node.get("type") == "text":
        return node.get("text", "")
    parts = []
    if node.get("type") == "hardBreak":
        parts.append("\n")
    parts.append(_text(node.get("content")))
    return "".join(parts)


def _linked_from(issue):
    """Linked tickets in the shape linked_tests expects: key, status, summary, pr_urls.

    Atlassian issue-link payloads carry the other issue's key and a few fields — never a
    `fields.url` — so the link has to be rebuilt from inwardIssue/outwardIssue.
    """
    out, seen = [], set()
    for link in (issue.get("fields", {}).get("issuelinks") or []):
        for side in ("outwardIssue", "inwardIssue"):
            other = link.get(side) or {}
            key = other.get("key")
            if not key or key in seen:
                continue
            seen.add(key)
            fields = other.get("fields") or {}
            out.append({
                "key": key,
                "status": (fields.get("status") or {}).get("name") or "",
                "summary": fields.get("summary") or "",
                "pr_urls": [],
            })
    return out


def _pr_urls_in(text):
    found = []
    for match in _PR_URL.finditer(text or ""):
        url = match.group(0).rstrip(".,);")
        if url not in found:
            found.append(url)
    return found


def normalise_issue(issue):
    fields = issue.get("fields", {}) or {}
    comments = []
    for comment in ((fields.get("comment") or {}).get("comments") or []):
        body = _text(comment.get("body"))
        if body.strip():
            comments.append(body.strip())
    return {
        "key": issue.get("key"),
        "reporter": (fields.get("reporter") or {}).get("displayName"),
        "summary": fields.get("summary") or "",
        "issuetype": (fields.get("issuetype") or {}).get("name"),
        "description": _text(fields.get("description")).strip(),
        "components": [c.get("name") for c in (fields.get("components") or []) if c.get("name")],
        "labels": fields.get("labels") or [],
        "priority": (fields.get("priority") or {}).get("name"),
        "status": (fields.get("status") or {}).get("name"),
        "created": fields.get("created"),
        "comments": comments,
        "links": [],
        "linked": _linked_from(issue),
    }


def _request(server, user, token, path, payload):
    url = server.rstrip("/") + path
    body = json.dumps(payload).encode("utf-8")
    auth = base64.b64encode(f"{user}:{token}".encode("utf-8")).decode("ascii")
    request = urllib.request.Request(
        url, data=body, method="POST",
        headers={
            "Authorization": f"Basic {auth}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.loads(response.read().decode("utf-8"))


def _get(server, user, token, path):
    url = server.rstrip("/") + path
    request = urllib.request.Request(url, headers={
        "Authorization": "Basic " + base64.b64encode(
            f"{user}:{token}".encode("utf-8")).decode("ascii"),
        "Accept": "application/json",
    })
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.loads(response.read().decode("utf-8"))


def _fill_linked_prs(bugs, server, user, token, max_lookups=50):
    """Read each linked ticket's comments and attach any PR URLs. Best effort."""
    cache, lookups = {}, 0
    for bug in bugs:
        for link in bug.get("linked") or []:
            key = link.get("key")
            if not key:
                continue
            if key not in cache:
                if lookups >= max_lookups:
                    return
                lookups += 1
                try:
                    data = _get(server, user, token, f"/rest/api/3/issue/{key}?fields=comment")
                    comments = ((data.get("fields") or {}).get("comment") or {}).get("comments") or []
                    cache[key] = _pr_urls_in("\n".join(_text(c.get("body")) for c in comments))
                except Exception:  # noqa: BLE001 - a failed lookup is not proof of anything
                    cache[key] = []
            link["pr_urls"] = cache[key]


def fetch(jql, server=None, user=None, token=None, page_size=50, limit=None):
    server = server or os.environ.get("JIRA_SERVER")
    user = user or os.environ.get("JIRA_USER")
    token = token or os.environ.get("JIRA_TOKEN")
    if not all([server, user, token]):
        raise SystemExit(
            "Jira credentials missing. Pass --server/--user/--token or set "
            "JIRA_SERVER, JIRA_USER, JIRA_TOKEN. (Prefer the Atlassian MCP instead.)"
        )
    issues = []
    token_next = None
    while True:
        payload = {"jql": jql, "fields": FIELDS, "maxResults": page_size}
        if token_next:
            payload["nextPageToken"] = token_next
        result = _request(server, user, token, "/rest/api/3/search/jql", payload)
        issues.extend(result.get("issues", []))
        if limit and len(issues) >= limit:
            issues = issues[:limit]
            break
        if result.get("isLast", True):
            break
        token_next = result.get("nextPageToken")
        if not token_next:
            break
    bugs = [normalise_issue(issue) for issue in issues]
    _fill_linked_prs(bugs, server, user, token)
    return bugs


def main(argv=None):
    parser = argparse.ArgumentParser(description="Fetch bugs into bugs.json")
    parser.add_argument("--jql", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--server")
    parser.add_argument("--user")
    parser.add_argument("--token")
    parser.add_argument("--limit", type=int, default=None)
    args = parser.parse_args(argv)
    bugs = fetch(args.jql, args.server, args.user, args.token, limit=args.limit)
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump({"jql": args.jql, "bugs": bugs}, handle, indent=2)
    print(f"wrote {args.out}: {len(bugs)} bugs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
