# Dify: agent-config routes that declare no role check active in the default configuration

> **TL;DR** — In a default self-hosted Dify deployment, a workspace member holding the
> lowest-privilege `NORMAL` role read another member's agent-config file and downloaded its
> contents, then deleted that file and added one of their own, in an app they could not edit.
> The console file defines each operation twice, once addressed by `app_id` and once by
> `agent_id`. The `app_id` reads declare no role check at all; the `agent_id` methods — reads
> **and** writes — declare only an enterprise RBAC check that returns immediately when
> `RBAC_ENABLED` is false, which is the shipped default. Only the five `app_id` writes declare a
> gate that is active in that default mode. Seven steps were reproduced at runtime on **1.18.0**,
> five against those routes and two as controls; rows 2 and 7 each include a second request.
> Selected agent-addressed file and manifest routes were then tested on **1.21.0**, the current
> release — listed the files, obtained a download URL, deleted one file and added a different one,
> with the two `app_id` writes still refused. The route guard counts for **`main`** come from
> source, and the distribution there is the same.
> CWE-862; CVSS 3.1 8.1 (High, reporter-proposed).

| | |
|---|---|
| **Supplier** | LangGenius |
| **Product** | Dify — `langgenius/dify`, self-hosted / community deployment |
| **Affected** | Runtime-confirmed on **1.18.0** (image `langgenius/dify-api:1.18.0`) and, for selected agent-addressed file and manifest routes, on **1.21.0** (image `langgenius/dify-api:1.21.0`, the current release, 2026-12-11). The same guard distribution is present by source on **`main`** at commit `8dc17c08fc27bdad7ba6389a1d6cb2759954d67c` (2026-12-14). Decorator-layer evidence also places it in 1.16.0–1.17.1. No guard-level fix was observed at any of the three points checked. |
| **Vulnerability type** | Missing Authorization (CWE-862) |
| **Affected component / code path** | `api/controllers/console/app/agent_config_inspector.py` — the `/agent/{agent_id}/config/...` route family (all methods) and the `/apps/{app_id}/agent/config/...` read methods |
| **Precondition** | An authenticated workspace member, and a target app in the same tenant with an attached agent-config file; nothing beyond the shipped default configuration otherwise. `RBAC_ENABLED` is an enterprise flag that defaults to `False` and is not set by the standard `docker/.env`. |
| **Credentials** | An authenticated workspace member; reproduced with the lowest `NORMAL` role (CVSS `PR:L`) |
| **Severity (reporter-proposed)** | CVSS:3.1 **8.1 (High)** `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`. Offered for the assigning CNA to validate. |

---

## Summary

Dify's console exposes an agent's configuration assets — attached files and skill packages — through
`agent_config_inspector.py`. Every operation is defined twice, reached by two different addresses
that resolve the same underlying data for a workflow or advanced-chat app:

```
/apps/{app_id}/agent/config/...      the app-addressed family
/agent/{agent_id}/config/...         the agent-addressed family
```

The two families do not carry the same guard. Measured on `main` at
`8dc17c08fc27bdad7ba6389a1d6cb2759954d67c`, the file declares 39 route methods; 9 of them are
`/trial-apps/...` routes that use a different admission chain and are outside this report. Of the
remaining 30:

| Family | Methods | Declared guard | Effect with `RBAC_ENABLED=False` (the default) |
|---|---:|---|---|
| `/apps/{app_id}/...` reads | 10 | `@console_account_admission()` | **No role check in the admission decorator.** |
| `/agent/{agent_id}/...` reads | 10 | `@console_account_admission(rbac_checks=[...AGENT_PREVIEW...])` | **The declared check returns immediately.** |
| `/agent/{agent_id}/...` writes | 5 | `@console_account_admission(rbac_checks=[...AGENT_EDIT...])` | **The declared check returns immediately.** |
| `/apps/{app_id}/...` writes | 5 | `@console_account_admission(allowed_roles=_EDIT_ROLES, rbac_checks=[...APP_EDIT...])` | Enforced. `OWNER`, `ADMIN`, `EDITOR` only. |

So 25 of the 30 methods declare no gate that is active in a default deployment, and each of the
five that do has a counterpart on the other address family that does not. That table is the guard
each route declares, read
from source. Five of the 25 were exercised at runtime, below; the other 20 are not claimed as
reproduced.

## Why the declared check does nothing

`console_account_admission` takes two independent gates. `allowed_roles` is the legacy-mode gate and
`rbac_checks` is the enterprise-mode gate
(`api/controllers/console/flask_admission.py`, at the commit above):

```python
if allowed_roles is not None and not dify_config.RBAC_ENABLED and account.role not in allowed_roles:
    raise Forbidden()
if rbac_checks is not None:
    enforce_rbac_checks(
        tenant_id=tenant_id,
        account_id=account.id,
        checks=rbac_checks,
        path_args=kwargs,
    )
```

`enforce_rbac_checks` is the enterprise half, and its first statement is decisive
(`api/controllers/common/rbac/checks.py`):

```python
def enforce_rbac_checks(
    *,
    tenant_id: str,
    account_id: str,
    checks: Sequence[RBACCheck],
    path_args: Mapping[str, object] | None = None,
) -> None:
    if not dify_config.RBAC_ENABLED:
        return
```

And `RBAC_ENABLED` ships off (`api/configs/enterprise/__init__.py`):

```python
RBAC_ENABLED: bool = Field(
    description="Enable enterprise RBAC APIs. When disabled, compatibility responses fall back to legacy roles.",
    default=False,
)
```

A route that declares only `rbac_checks` therefore passes the admission decorator without a role
check in any deployment that has not turned on the enterprise flag. `allowed_roles` covers the
default mode and `rbac_checks` the enterprise mode; only the five `app_id` writes declare both, and
the agent-addressed methods declare the enterprise one alone.

This is visible in the source as a difference of one keyword argument between the two
corresponding methods. The file's two manifest reads:

```python
@console_ns.route("/agent/<uuid:agent_id>/config/manifest")
class AgentConfigManifestByAgentApi(Resource):
    @console_account_admission(rbac_checks=[RBACCheck(RBACPermission.AGENT_PREVIEW, AgentId())])

@console_ns.route("/apps/<uuid:app_id>/agent/config/manifest")
class AgentConfigManifestApi(Resource):
    @console_account_admission()
```

and the two file deletes:

```python
@console_ns.route("/agent/<uuid:agent_id>/config/files/<string:name>")
class AgentConfigFileByAgentApi(Resource):
    @console_account_admission(rbac_checks=[RBACCheck(RBACPermission.AGENT_EDIT, AgentId())])

@console_ns.route("/apps/<uuid:app_id>/agent/config/files/<string:name>")
class AgentConfigFileApi(Resource):
    @console_account_admission(allowed_roles=_EDIT_ROLES, rbac_checks=[RBACCheck(RBACPermission.APP_EDIT, PlainApp())])
```

with `_EDIT_ROLES = frozenset({TenantAccountRole.OWNER, TenantAccountRole.ADMIN, TenantAccountRole.EDITOR})`.

## Proof of concept

Reproduced end to end against a local deployment of the published `langgenius/dify-api:1.18.0` and
`dify-web:1.18.0` images, with the project's unmodified `docker/.env` (`RBAC_ENABLED` unset).

Setup: two accounts in one tenant, an `OWNER` and a `NORMAL` member created through the standard
console invite flow (`NORMAL` verified in `tenant_account_joins.role`). As `OWNER`: create a
workflow-mode app, create a roster Agent and bind it to a node, upload `secret_config.txt` and
attach it to the app's agent config.

Every request below is sent as `NORMAL`, against the `OWNER`'s app.

| # | Request | Result |
|---|---|---|
| 1 | `GET /apps/{app_id}/agent/config/files?node_id={node_id}` | **200** — file name, hash and size returned |
| 2 | `GET /apps/{app_id}/agent/config/files/{name}/download?node_id={node_id}` | **200** — signed `/files/{id}/file-preview?...&sign=...` URL; fetching it returns the file's raw bytes |
| 3 | *(control)* `DELETE /apps/{app_id}/agent/config/files/{name}` | **403** |
| 4 | *(control)* `POST /apps/{app_id}/agent/config/files` | **403** |
| 5 | `GET /agent/{agent_id}/config/files?node_id={node_id}` | **200** — same metadata, through the "protected" family |
| 6 | `DELETE /agent/{agent_id}/config/files/secret_config.txt` | **200** — `{"result":"success","removed_names":["secret_config.txt"]}` |
| 7 | `POST /console/api/files/upload` as `NORMAL`, then `POST /agent/{agent_id}/config/files` with the returned `upload_file_id` | **201** — the new file is attached to the `OWNER`'s agent config (`config_version.writable: true`) |

Rows 3 and 4 are the controls. The same session, the same app and the same operation are refused on
the app-addressed family and allowed on the agent-addressed one, so rows 5–7 are not a deployment
with authorization switched off; they are one family missing a check the other has.

### Independent confirmation that rows 6–7 changed shared state

An endpoint's own success response is not evidence that anything durable changed — it could be
writing a per-caller copy the owner never sees. Queried the deployment's Postgres directly:

```sql
SELECT id, agent_id, draft_type, draft_owner_key, updated_by FROM agent_config_drafts;
SELECT config_snapshot FROM agent_config_drafts WHERE agent_id = '<target agent_id>';
```

The query returned exactly one row for the target agent in this deployment, and that row's
`draft_owner_key` was empty. The unique constraint is
`(tenant_id, agent_id, draft_type, draft_owner_key)`, which permits per-account rows; none existed
here. That row's `config_snapshot.config_files`
lists only `evil.txt`, the file added in row 7; `secret_config.txt`, deleted in row 6, is gone. This
is read from the same table the API serves config reads from. I did not re-read the config through
the console as the `OWNER` account, so what that account sees in the UI is not measured here.

### Sanity check on the enterprise flag

Setting `RBAC_ENABLED=true` in `docker/.env` and restarting `api`, `api_websocket` and `worker`
made the same agent-addressed read return **500**, not a clean 403 or 200. In this test environment
the flag is not usable as a workaround. This was reverted immediately, and no other step in this
report ran with it set. A self-hosted deployment with the enterprise backing services actually
provisioned may behave differently; no claim is made about those.

## Still present in the current release

The guards were reorganized after the original report: PR #46561 (merged 2026-11-26) moved these
routes from the `rbac_permission_required` / `edit_permission_required` decorator pair onto
`console_account_admission`, and PRs #47359 and #48369 moved modules and imports. Source review of
the declared guards shows that none of the three changes altered which gate is active in either
mode; the two-gate structure described above is the consolidated form of the same pair. That reading was then
re-tested at runtime on 1.21.0, which carries the refactored guards; the results are in the next
section.

Counting the file's route methods again at two vendor-current points:

| Point | File blob | Size | agent-addressed (reads / writes) | app-addressed reads | app-addressed writes |
|---|---|---:|---|---|---|
| `1.21.0`, released 2026-12-11 | `fb1ee1381e4bb0642e5a1621dd7983dd19af7a43` | 58,403 B | 10 / 5, all `rbac_checks`-only | 10, all bare `()` | 5, `allowed_roles` + `rbac_checks` |
| `main` @ `8dc17c08fc27bdad7ba6389a1d6cb2759954d67c`, 2026-12-14 | `4abd8e96f6f7c83316ee3064c0e2a5b6b15b4f62` | 58,402 B | 10 / 5, all `rbac_checks`-only | 10, all bare `()` | 5, `allowed_roles` + `rbac_checks` |

`RBAC_ENABLED`'s `default=False` is unchanged at both points. The totals are cross-checked against
raw counts taken without the parser: 39 route methods in the file, 30 `@console_account_admission(`
occurrences, 37 `@console_ns.route(` decorators (two classes carry two methods each).

The agent-addressed write count is 5 rather than the 4 in the original report because
`AgentConfigFilesUploadByAgentApi` (batch upload) was added afterwards with the same guard shape.

## Re-test at runtime on 1.21.0

The source comparison above was then checked against a running 1.21.0 deployment, built from the
vendor's own `docker/docker-compose.yaml` at that tag with `docker/.env.example` copied verbatim;
only the exposed ports were bound to `127.0.0.1` and the local sandbox token generated.
`RBAC_ENABLED` was left unset — `docker compose exec api printenv | grep -ci rbac` returned `0` —
so the enterprise flag takes its `default=False`. The file in the container is 58,403 B with git
blob `fb1ee1381e4bb0642e5a1621dd7983dd19af7a43`, the same blob as the tag. The image tag is
`1.21.0` and the image digest is
`sha256:9b695216a19781423c88a1498d9e8350139d510e7ec47e74ffc234d242c6300a`; the application's own
`/console/api/version` endpoint reports `1.20.0`. All three are recorded as measured.

An `OWNER` created an agent, uploaded `secret_config.txt` and attached it to that agent's config.
A second account in the same workspace, holding the `normal` role as read back from
`tenant_account_joins`, then made these requests:

| # | Request | Status | Result |
|---|---|---:|---|
| 1 | `GET /console/api/agent/{agent_id}/config/files` | 200 | Lists the owner's file; `config_version.writable` is `true` |
| 2 | `GET /console/api/agent/{agent_id}/config/manifest` | 200 | Returns the owner's config manifest |
| 3 | `GET /console/api/agent/{agent_id}/config/files/secret_config.txt/download` | 200 | Returns a download URL for the owner's file |
| 4 | `POST /console/api/apps/{id}/agent/config/files` | 403 | Control: the app-addressed write is refused |
| 5 | `DELETE /console/api/apps/{id}/agent/config/files/secret_config.txt` | 403 | Control: the app-addressed write is refused |
| 6 | `DELETE /console/api/agent/{agent_id}/config/files/secret_config.txt` | 200 | `{"result":"success","removed_names":["secret_config.txt"]}` |
| 7 | `POST /console/api/agent/{agent_id}/config/files` | 201 | The member's own `evil.txt` is attached to the owner's config |

`agent_config_drafts` then held exactly one row for that agent, with an empty `draft_owner_key` and
`created_by` set to the `OWNER`'s account id, and that row's snapshot contained `evil.txt` and no
longer contained `secret_config.txt`.

Two limits of this run. The ten **app-addressed reads** were not exercised on 1.21.0: the target
was an agent-mode app, and those routes resolve only a workflow or advanced-chat app through
`workflow_agent_node_bindings`, so `GET /apps/{id}/agent/config/files` answered `404 app_not_found`
rather than a permission decision. Those reads were confirmed at runtime on 1.18.0; on 1.21.0 they
rest on source review. Steps 4 and 5 are still usable as controls because the admission decorator
answers `403` before the app is resolved. The run also does not test `RBAC_ENABLED=true`; the claim
is about the shipped default.

## Impact

A `NORMAL` member is a role Dify's own access model withholds edit rights from. Against another
member's app in the same tenant — in the reproduction, a workflow-mode app with an Agent bound to a
node — such a member can:

- **Read** the attached agent-config files. On 1.18.0, listing was runtime-confirmed through both
  address families and the download through the app-addressed one. On 1.21.0, selected agent-addressed
  file and manifest reads were tested at runtime; the app-addressed reads there rest on source review. The manifest,
  skill-inspect, skill-preview and skill-download reads declare the identical guard, which is the
  basis for treating the skill packages the same way in source; skill access was not confirmed at
  runtime.
- **Delete** an attached file and **add** a new one in the shared agent-config draft, through the
  agent-addressed writes — confirmed by reproduction and, independently, in the draft row itself.

This is not only a confidentiality loss. A restricted collaborator — the case the `NORMAL` role
exists for — can remove and add files in the draft another member's app is being built from, with
no edit or admin right anywhere in the flow. Whether the owner is notified of such a change, or can
see it in an audit trail, was not tested.

Three published advisories against this codebase state the vendor's own position on that boundary:
GHSA-jp6m-v4gw-5vgp, *"normal users are not permitted to create apps and orchestrate"*;
GHSA-gg5w-m2vw-vmmj, *"Normal users should be restricted from performing any edit actions on
apps"*; and GHSA-jg5j-c9pq-w894, accepted on the premise that a `NORMAL` account should not reach
another user's app data inside the same workspace.

## Scope and limitations

What this report does not establish:

- **Skill writes were not exercised at runtime.** `AgentConfigSkillUploadByAgentApi.post` and
  `AgentConfigSkillByAgentApi.delete` carry the same guard as the two confirmed file writes, but
  only the file delete and file add were actually sent.
- **Propagation to a published app was not tested.** The confirmed write effect is to the shared
  draft, not to a running agent's behaviour.
- **Overwriting a file under its own name was not tested** — only delete, then add under a
  different name.
- **The system prompt and sandbox settings are not in scope.** `config_snapshot` holds those
  fields, but this file has no endpoint that writes them; there is no path here to test, rather
  than an untested path.
- **The 9 `/trial-apps/...` reads were not examined.** They use a different admission chain
  (`@get_preview_app`) and are excluded from every count above.
- **1.16.0–1.17.1 are decorator-layer evidence only.** The guard placement and the `RBAC_ENABLED`
  default are identical across those tags by diff; the service internals were not re-diffed per
  tag, so an internal check existing there and later removed cannot be ruled out.
- **Prior-report coverage is targeted, not exhaustive.** Dify has roughly 40,000 issues and pull
  requests and GitHub's pagination refuses past about 10,000, so no census was completed. Instead,
  the endpoint class names of this finding were searched (0 hits apart from one pure refactor,
  PR #40170), and the search method was controlled by running it against previously fixed bugs of
  the same shape, which it recovered in 4 of 4 control queries, one of them landing on the public
  report issue #25935. The targeted searches found no earlier public report of this location; that
  is a search result, not evidence that nobody has reported it.

A related, publicly known case was deliberately excluded. Issue #41324 / PR #41325 fixed the same
missing check on `AgentComposerApi.get` in a different file, `composer.py`; a maintainer comment on
that issue names six sibling methods in that file and scopes them out with *"agent has not support
rbac"*. Those methods, and `composer.py` as a whole, are outside this report.
`agent_config_inspector.py` appears nowhere in that issue or its comments.

## Suggested fix

Give the agent-addressed methods the gate they are missing, and the app-addressed reads a gate at
all. The pattern already exists in the same file, on the app-addressed writes. Written out for an
agent-addressed read, it would be (this block is proposed code, not a quote from the file):

```python
@console_account_admission(
    allowed_roles=frozenset({TenantAccountRole.OWNER, TenantAccountRole.ADMIN, TenantAccountRole.EDITOR}),
    rbac_checks=[RBACCheck(RBACPermission.AGENT_PREVIEW, AgentId())],
)
```

with `AGENT_EDIT` in place of `AGENT_PREVIEW` for the writes, and a narrower role set for reads if
read access should not track edit access. Declaring `rbac_checks` alone leaves that admission check
inactive on every deployment that has not enabled the enterprise flag, which is the default.

A structural alternative is to make the admission decorator refuse, rather than admit, a
state-changing route that declares no gate active in the current mode.

## Disclosure

| Date | Event |
|---|---|
| 2026-10-28 | Reported privately through GitHub Security Advisories (GHSA-q4vc-mp6j-vrrr) |
| 2026-11-02 | Added a HEAD re-measurement to the advisory |
| 2026-12-02 | Followed up in the advisory; noted that a CVE ID would be requested from VulnCheck, a CNA, with no public disclosure of details |
| 2026-12-14 | Re-measured the declared guards at `1.21.0` (released 2026-12-11) and on `main`; unchanged |
| 2026-12-15 | No vendor response, triage decision or comment in the advisory, 48 days after the report. Told the vendor in the advisory that this write-up was going up today, and that it would link to their advisory if they published one |
| 2026-12-15 | Tested at runtime on `1.21.0`; the agent-addressed file list, delete and add returned the same success statuses as on 1.18.0, and the agent-addressed manifest and download were tested on 1.21.0 only |
| 2026-12-15 | This write-up published |

The vendor's `SECURITY.md` asks reporters to avoid public disclosure until a report has been
reviewed. It sets no response time, and its one commitment — *"The maintainers will review reports
submitted through GitHub Security Advisories and coordinate follow-up there"* — has produced no
review or follow-up communicated in the advisory in 48 days; whether the report was reviewed
internally is not something I can see. This write-up exists because VulnCheck, the CNA handling the
identifier request, requires a public reference before it can publish the record, and it is kept to
what identifies the issue: supplier, product, vulnerability type, affected code path, and the
measurements behind them.

If the vendor publishes an advisory for this issue, this page will link to it.

**Credit:** soovwv (GitHub [@soovwv](https://github.com/soovwv))
