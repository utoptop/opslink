//! The same typed catalog drives the console, API, and model adapters.
//! Clients never supply an upstream URL or authorization header.
use super::*;

#[derive(Clone, Copy, Serialize)]
pub(super) struct Spec {
    pub name: &'static str,
    pub method: &'static str,
    pub path: &'static str,
    pub risk: &'static str,
    pub description: &'static str,
}

macro_rules! catalog {
    ($( $name:literal $method:ident $path:literal $risk:ident $description:literal; )*) => {
        pub(super) const SPECS: &[Spec] = &[$(Spec{name:$name,method:stringify!($method),path:$path,risk:stringify!($risk),description:$description},)*];
    }
}
catalog! {
 "repos.list" GET "/user/repos" read "List repositories accessible to the user, organization or installation";
 "repos.get" GET "/repos/{owner}/{repo}" read "Repository details and permissions";
 "repos.create" POST "/user/repos" admin "Create a repository for the authenticated user";
 "orgs.create_repo" POST "/orgs/{owner}/repos" admin "Create an organization repository";
 "repos.update" PATCH "/repos/{owner}/{repo}" admin "Change repository settings, visibility or archive state";
 "repos.transfer" POST "/repos/{owner}/{repo}/transfer" danger "Transfer a repository to a new owner";
 "repos.delete" DELETE "/repos/{owner}/{repo}" danger "Permanently delete a repository";
 "branches.list" GET "/repos/{owner}/{repo}/branches" read "List branches and protection state";
 "branches.get" GET "/repos/{owner}/{repo}/branches/{branch}" read "Resolve a branch";
 "branches.create" POST "/repos/{owner}/{repo}/git/refs" write "Create a refs/heads/ branch from a commit SHA";
 "branches.delete" DELETE "/repos/{owner}/{repo}/git/refs/heads/{branch}" danger "Delete a non-protected work branch";
 "tags.list" GET "/repos/{owner}/{repo}/tags" read "List tags";
 "tags.create" POST "/repos/{owner}/{repo}/git/refs" admin "Create a refs/tags/ reference";
 "tags.delete" DELETE "/repos/{owner}/{repo}/git/refs/tags/{tag}" danger "Remove a tag";
 "contents.get" GET "/repos/{owner}/{repo}/contents/{path}" read "List a directory or read a file at ref";
 "contents.put" PUT "/repos/{owner}/{repo}/contents/{path}" write "Create or update one file on an explicit work branch";
 "contents.delete" DELETE "/repos/{owner}/{repo}/contents/{path}" danger "Remove one file from a work branch using its SHA";
 "code.search" GET "/search/code" read "Search code within a single owner/repository";
 "commits.list" GET "/repos/{owner}/{repo}/commits" read "List commits on a branch or path";
 "commits.get" GET "/repos/{owner}/{repo}/commits/{ref}" read "Read a commit and file patches";
 "commits.batch" POST "/repos/{owner}/{repo}/git/trees" write "Atomically commit UTF-8 files to a work branch. Requires branch, base_sha, message, files";
 "compare.get" GET "/repos/{owner}/{repo}/compare/{base}...{head}" read "Compare two revisions";
 "issues.list" GET "/repos/{owner}/{repo}/issues" read "List issues including pull requests";
 "issues.get" GET "/repos/{owner}/{repo}/issues/{number}" read "Issue details";
 "issues.create" POST "/repos/{owner}/{repo}/issues" write "Open an issue";
 "issues.update" PATCH "/repos/{owner}/{repo}/issues/{number}" write "Edit, assign, label, close or reopen an issue";
 "labels.list" GET "/repos/{owner}/{repo}/labels" read "Repository labels";
 "labels.create" POST "/repos/{owner}/{repo}/labels" write "Create a label";
 "milestones.list" GET "/repos/{owner}/{repo}/milestones" read "List milestones";
 "milestones.create" POST "/repos/{owner}/{repo}/milestones" write "Create a milestone";
 "comments.list" GET "/repos/{owner}/{repo}/issues/{number}/comments" read "Issue and pull request discussion";
 "comments.create" POST "/repos/{owner}/{repo}/issues/{number}/comments" write "Comment on an issue or pull request";
 "pulls.list" GET "/repos/{owner}/{repo}/pulls" read "List pull requests";
 "pulls.get" GET "/repos/{owner}/{repo}/pulls/{number}" read "Details, head revision and merge conflict state";
 "pulls.files" GET "/repos/{owner}/{repo}/pulls/{number}/files" read "Review changed files and patch";
 "pulls.create" POST "/repos/{owner}/{repo}/pulls" write "Create a pull request from a work branch";
 "pulls.update" PATCH "/repos/{owner}/{repo}/pulls/{number}" write "Update or close a pull request";
 "reviews.list" GET "/repos/{owner}/{repo}/pulls/{number}/reviews" read "Read pull request reviews";
 "reviews.create" POST "/repos/{owner}/{repo}/pulls/{number}/reviews" write "Submit a review";
 "pulls.merge" PUT "/repos/{owner}/{repo}/pulls/{number}/merge" danger "Merge the reviewed head SHA after successful CI";
 "checks.list" GET "/repos/{owner}/{repo}/commits/{ref}/check-runs" read "Check runs for a revision";
 "workflows.list" GET "/repos/{owner}/{repo}/actions/workflows" read "List Actions workflows";
 "workflows.dispatch" POST "/repos/{owner}/{repo}/actions/workflows/{workflow_id}/dispatches" admin "Dispatch a workflow at a ref";
 "runs.list" GET "/repos/{owner}/{repo}/actions/runs" read "Actions runs filtered by ref, head_sha or status";
 "runs.get" GET "/repos/{owner}/{repo}/actions/runs/{run_id}" read "Workflow status and source revision";
 "runs.cancel" POST "/repos/{owner}/{repo}/actions/runs/{run_id}/cancel" admin "Cancel a workflow run";
 "runs.rerun" POST "/repos/{owner}/{repo}/actions/runs/{run_id}/rerun" admin "Re-run a workflow";
 "runs.retry" POST "/repos/{owner}/{repo}/actions/runs/{run_id}/rerun-failed-jobs" admin "Retry failed workflow jobs";
 "jobs.list" GET "/repos/{owner}/{repo}/actions/runs/{run_id}/jobs" read "Workflow jobs, results and step statuses";
 "jobs.logs" GET "/repos/{owner}/{repo}/actions/jobs/{job_id}/logs" read "Bounded, redacted job log text";
 "artifacts.list" GET "/repos/{owner}/{repo}/actions/runs/{run_id}/artifacts" read "Run artifacts and hashes";
 "releases.list" GET "/repos/{owner}/{repo}/releases" read "List releases";
 "releases.get" GET "/repos/{owner}/{repo}/releases/{release_id}" read "Release and assets";
 "releases.create" POST "/repos/{owner}/{repo}/releases" admin "Create a draft or publish a release";
 "releases.update" PATCH "/repos/{owner}/{repo}/releases/{release_id}" admin "Edit or publish a draft";
 "releases.delete" DELETE "/repos/{owner}/{repo}/releases/{release_id}" danger "Delete a release";
 "assets.list" GET "/repos/{owner}/{repo}/releases/{release_id}/assets" read "List release assets";
 "assets.update" PATCH "/repos/{owner}/{repo}/releases/assets/{asset_id}" admin "Rename a release asset";
 "assets.delete" DELETE "/repos/{owner}/{repo}/releases/assets/{asset_id}" danger "Delete a release asset";
 "assets.upload" POST "/repos/{owner}/{repo}/releases/{release_id}/assets" admin "Upload name and base64 content to a release (up to 32 KiB)";
 "packages.list" GET "/user/packages" read "List user or organization packages by package_type";
 "packages.versions" GET "/user/packages/{package_type}/{package_name}/versions" read "List package versions and image digests";
 "orgs.list" GET "/user/orgs" read "Organization memberships";
 "members.list" GET "/orgs/{owner}/members" read "Organization members";
 "teams.list" GET "/orgs/{owner}/teams" read "Organization teams";
 "teams.members" GET "/orgs/{owner}/teams/{team_slug}/members" read "Team members";
 "teams.add" PUT "/orgs/{owner}/teams/{team_slug}/memberships/{username}" danger "Add or update a team member";
 "teams.remove" DELETE "/orgs/{owner}/teams/{team_slug}/memberships/{username}" danger "Remove a team member";
 "collaborators.list" GET "/repos/{owner}/{repo}/collaborators" read "Repository collaborators";
 "collaborators.permission" GET "/repos/{owner}/{repo}/collaborators/{username}/permission" read "Collaborator permission";
 "collaborators.add" PUT "/repos/{owner}/{repo}/collaborators/{username}" danger "Invite or change repository permissions";
 "collaborators.remove" DELETE "/repos/{owner}/{repo}/collaborators/{username}" danger "Remove repository access";
 "hooks.list" GET "/repos/{owner}/{repo}/hooks" read "List webhook metadata";
 "hooks.create" POST "/repos/{owner}/{repo}/hooks" admin "Create an HTTPS webhook";
 "hooks.update" PATCH "/repos/{owner}/{repo}/hooks/{hook_id}" admin "Edit a webhook";
 "hooks.delete" DELETE "/repos/{owner}/{repo}/hooks/{hook_id}" danger "Remove a webhook";
 "dependabot.list" GET "/repos/{owner}/{repo}/dependabot/alerts" read "Dependabot alerts when enabled";
 "scanning.list" GET "/repos/{owner}/{repo}/code-scanning/alerts" read "Code scanning alerts when enabled";
 "secrets.list" GET "/repos/{owner}/{repo}/secret-scanning/alerts" read "Secret scanning alerts without secret values";
}

pub(super) fn get_spec(name: &str) -> AppResult<Spec> {
    SPECS
        .iter()
        .find(|s| s.name == name)
        .copied()
        .ok_or_else(|| bad("Unknown GitHub operation"))
}

pub(super) fn encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}
pub(super) fn safe_ref(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 240
        && !value.contains("..")
        && !value.ends_with('.')
        && !value.ends_with(".lock")
        && value.split('/').all(|s| {
            !s.is_empty()
                && !s.starts_with('.')
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        })
}
pub(super) fn file_path(value: &str) -> AppResult<String> {
    if value.is_empty()
        || value.len() > 480
        || value.contains(['\\', '%', '?', '#'])
        || value.chars().any(char::is_control)
        || value
            .split('/')
            .any(|s| matches!(s, "" | "." | "..") || s.eq_ignore_ascii_case(".git"))
    {
        return Err(bad("Invalid repository path"));
    }
    Ok(value.split('/').map(encode).collect::<Vec<_>>().join("/"))
}

pub(super) fn sha(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(super) fn scalar(v: &Value) -> AppResult<String> {
    let text = match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => return Err(bad("Invalid GitHub parameter type")),
    };
    if text.len() > 512 || text.chars().any(char::is_control) {
        return Err(bad("Invalid GitHub parameter"));
    }
    Ok(text)
}

pub(super) fn valid_target(op: &Spec, req: &Input) -> AppResult<()> {
    if (op.path.contains("{owner}") || op.name == "code.search" || !req.owner.is_empty())
        && !valid_github_segment(&req.owner)
        || (op.path.contains("{repo}") || op.name == "code.search" || !req.repo.is_empty())
            && !valid_github_segment(&req.repo)
    {
        return Err(bad("Invalid or missing GitHub repository identity"));
    }
    if req.account_id.is_empty()
        || req.account_id.len() > 128
        || req.account_id.trim() != req.account_id
        || req.account_id.chars().any(char::is_control)
        || !(1..=100).contains(&req.per_page)
        || !(1..=1000).contains(&req.page)
        || req.params.len() > 24
        || req
            .body
            .as_ref()
            .is_some_and(|b| !b.is_object() || b.to_string().len() > 48 * 1024)
    {
        return Err(bad("Invalid GitHub operation parameters"));
    }
    if req.idempotency_key.as_ref().is_some_and(|k| {
        k.is_empty()
            || k.len() > 100
            || !k
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    }) {
        return Err(bad("Invalid idempotency_key"));
    }
    if op.risk == "read" && req.body.is_some() {
        return Err(bad("GET does not accept a body"));
    }
    Ok(())
}

pub(super) fn render(
    op: &Spec,
    req: &Input,
    app: bool,
) -> AppResult<(String, Vec<(String, String)>)> {
    valid_target(op, req)?;
    let mut path = op
        .path
        .replace("{owner}", &req.owner)
        .replace("{repo}", &req.repo);
    let mut params = req.params.clone();
    let mut query = vec![];
    if op.name == "repos.list" {
        if app {
            path = "/installation/repositories".into();
        } else if !req.owner.is_empty() {
            path = format!("/orgs/{}/repos", req.owner);
            if let Some(v) = params.remove("visibility") {
                params.insert("type".into(), v);
            }
        }
    }
    if op.name.starts_with("packages.") && !req.owner.is_empty() {
        path = path.replacen("/user/", &format!("/orgs/{}/", req.owner), 1);
    }
    if app && path.starts_with("/user/") && op.name != "repos.create" {
        return Err(bad(
            "This endpoint requires GitHub user authorization, not an installation token",
        ));
    }
    if op.name == "contents.get" && params.get("path").is_none_or(|x| x == "") {
        path = path.trim_end_matches("/{path}").to_owned();
        params.remove("path");
    }
    while let Some((_, tail)) = path.split_once('{') {
        let field = tail.split_once('}').unwrap().0.to_string();
        let v = scalar(
            &params
                .remove(&field)
                .ok_or_else(|| bad(&format!("Missing parameter: {field}")))?,
        )?;
        let rendered = match field.as_str() {
            "path" => file_path(&v)?,
            "ref" | "branch" | "tag" | "head" | "base" if safe_ref(&v) => encode(&v),
            "username" | "team_slug" | "workflow_id" | "package_type"
                if valid_github_segment(&v) =>
            {
                v
            }
            "package_name" if safe_ref(&v) => encode(&v),
            _ if (field.ends_with("_id") || field == "number")
                && v.parse::<u64>().is_ok_and(|n| n > 0) =>
            {
                v
            }
            _ => return Err(bad(&format!("Invalid path parameter: {field}"))),
        };
        path = path.replacen(&format!("{{{field}}}"), &rendered, 1);
    }
    if op.name == "code.search" {
        let q = scalar(
            &params
                .remove("q")
                .ok_or_else(|| bad("Search text is required"))?,
        )?;
        if q.trim().is_empty() || q.contains(':') || q.contains(" OR ") {
            return Err(bad("Provide plain search text without qualifiers"));
        }
        query.push(("q".into(), format!("{} repo:{}/{}", q, req.owner, req.repo)));
    }
    for (key, value) in params {
        if op.risk != "read"
            || !matches!(
                key.as_str(),
                "ref"
                    | "sha"
                    | "path"
                    | "since"
                    | "until"
                    | "visibility"
                    | "sort"
                    | "type"
                    | "direction"
                    | "state"
                    | "status"
                    | "head_sha"
                    | "head"
                    | "base"
                    | "branch"
                    | "event"
                    | "actor"
                    | "package_type"
                    | "labels"
                    | "assignee"
                    | "creator"
                    | "milestone"
                    | "severity"
                    | "affiliation"
                    | "filter"
                    | "name"
                    | "protected"
            )
        {
            return Err(bad(&format!("Unsupported parameter: {key}")));
        }
        let value = scalar(&value)?;
        if app && op.name == "repos.list" && matches!(key.as_str(), "sort" | "visibility") {
            continue;
        }
        query.push((key, value));
    }
    if op.risk == "read" {
        query.push(("per_page".into(), req.per_page.to_string()));
        query.push(("page".into(), req.page.to_string()));
    }
    Ok((path, query))
}
