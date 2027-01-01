# AALAI Platform, Plan 3: authorization (PF-06) and tenancy (PF-05) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development
> (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps
> use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A business is an AALAI tenant whose data no other tenant can see. Its people hold
roles there, and every TENANT and PLATFORM route in every service gets a real allow or deny
from one authorization service. A removed role, an edited custom role or a removed platform
admin stops working on the next request, not 30 s later. A suspended tenant or a deactivated
application stops working on the next request after authorization applies the event. A
tenant has its own configuration, branch configuration and app configuration, and its
plan's quotas are counted. A platform admin can list and suspend tenants. A person's
guardian or chosen family delegate gets only the authority the rules give them.

**Architecture:** There are two new services, built with `aalai_common.app.create_service`
the way `services/user-profile` is.
- **`authorization` (8106, PF-06).**
  - It holds the system roles and permissions as policy data in
    `shared/security/authorization-policy.json`. It also holds tenants' custom roles, role
    assignments, platform-admin assignments, the decision logs, application states, a copy
    of dependent links, and delegate scopes.
  - It answers `POST /internal/v1/decide` for every service.
  - It learns about tenants from `tenant.created` and `tenant.status_changed`, about
    applications from `app.activated` and `app.deactivated`, and about links from
    `dependent.linked` and `dependent.unlinked`.
  - It calls only `events`.
- **`tenancy` (8105, PF-05).**
  - It holds tenants, tenant and branch configuration, tenant application configuration,
    each tenant's plan and its quota overrides. The plan tiers are data, in
    `shared/security/tenant-plans.json`.
  - It creates a tenant when business-profile calls it, or when `business.registered`
    arrives, whichever comes first.
  - It republishes every tenant's quota limits when it starts and every 300 s.
  - It calls `identity` (application lookups) and authorization (decisions).

Every other service gets real decisions through `aalai_common.access`. That library:
- caches decisions for at most 30 s, keyed by two generation counters it reads before each
  lookup;
- drops the cache the moment authorization bumps a generation in the shared KV, and never
  uses a cached decision when a generation cannot be read;
- denies on any failure, including an answer that does not strictly validate.

Plan 3 also hardens the shared library's row-level security (no NULL tenants, no extra
policies, a platform scope that cannot write), and adds the recent-sign-in check that
Plan 4a handed over.

**Tech Stack:** Plan 1's and Plan 2's stack. No new dependencies.

**Spec:** `documentation/design/2026-12-31-phase-1-platform-foundation-design.md`. These
sections apply: §4 (policies held as data, the PolicyEngine seam), §5.1, §5.2, §5.3, §5.4,
§5.5, §5.6, §5.7, §5.8, §6 (Dependents, agents), §7.1, §7.5, §7.6, §8.4, §10, §12, §13 and
§14. The source specs are PF-05 and PF-06 in `documentation/source-specs/`. This plan builds
on:
- Plan 1 and its rulings;
- Plan 2 (`documentation/plans/2026-12-31-plan-02-identity-authentication.md`) and its
  rulings;
- Plan 4a (`documentation/plans/2026-12-31-plan-04a-user-profile.md`) and its "Handed to
  later plans".

This plan is committed as `documentation/plans/2027-01-01-plan-03-authorization-tenancy.md`.

## Global Constraints

- Plan 1's, Plan 2's and Plan 4a's Global Constraints still apply:
  - Python 3.10. Databases are `aalaipf_*`, created and never dropped. Tests use
    throwaway Postgres and Redis only: a test that needs a KV passes a `MemoryKV`, or a
    `TempRedis` URL, never the shared server's.
  - `/v1` is public and `/internal/v1` is internal. The standard error envelope is used.
  - Events are CloudEvents and carry no personal values. Calls between services use
    service JWTs.
  - ID prefixes, and AALAI branding only. Odoo is never named in anything a person sees.
  - Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
  - Public URLs come from settings, never request headers.
  - Platform-wide reads happen only through `uow.platform_unit_of_work` (audited), and,
    for one listed background purpose, `uow.system_platform_read` (P52).
  - A database-rejected value (a NUL character, for example) is 422 `invalid_input`.
  - Request bodies use `extra="forbid"`.
- **Branch and versions (P38, the controller's ruling).**
  - Work happens on branch `phase1/plan-03-authorization-tenancy`. It is cut from `main`
    at def36cd, the release v0.3.0 that merged Plan 4a (roadmap: 4a first, then Plans 3
    to 8), so `VERSION` is `0.3.0` at the start. Tasks 10 to 12 need Plan 4a's Tasks 5
    and 6: `api_delegations.py`, the `dependent.*` events, the user-profile E2E fixture
    and the Versioning text.
  - Plan 3 is the fourth plan to merge, after Plan 4a (v0.3.0), so it merges as
    **v0.4.0**.
  - The component versions it starts from: `aalai-common` 0.3.1, `aalai-gateway` 0.3.0,
    `aalai-identity` 0.8.1, `aalai-authentication` 0.8.0, `aalai-user-profile` 0.5.1,
    `aalai-events` 0.1.0, `aalai-audit` 0.2.0 and `aalai-dev-console` 0.17.0.
  - After each reviewed task, the controller makes the release commit, tags it and pushes.
    The release commit covers `VERSION` `0.4.0-alpha.<n>`, where n is the task number,
    CHANGELOG, the FEATURES feature lines and the component version bumps. After the
    `VERSION` bump it reruns `.venv/bin/python scripts/build_api_collection.py` and
    commits `documentation/api/`, since `API.md`'s title and the collection's name and
    description name the version. Otherwise the next task's
    `test_the_endpoint_list_matches_the_code` and
    `test_the_collection_is_the_one_the_code_makes` fail.
  - Implementers never touch `VERSION`, `CHANGELOG.md`, feature lines or component
    versions. They touch `FEATURES.md` only where a task says so: Task 3's and Task 4's
    component rows, and Task 12's Versioning text.
- **The new components.**

  | Name | Directory | Package | `SERVICE_NAME` | Ports (dev / e2e) | Database |
  |---|---|---|---|---|---|
  | `aalai-authorization` **0.1.0** | `services/authorization` | `aalai_authorization` | `"authorization"` | **8106** / **9106** | `aalaipf_authorization` |
  | `aalai-tenancy` **0.1.0** | `services/tenancy` | `aalai_tenancy` | `"tenancy"` | **8105** / **9105** | `aalaipf_tenancy` |

  The ports are already in `shared/security/services*.json`. The gateway already routes
  `/v1/tenants` to tenancy, and `/v1/roles` and `/v1/permissions` to authorization.
- **Tenant isolation (§5.6).**
  - Every table with a `tenant_id` column:
    - declares that column `aalai_tenant_id not null`, with the domain of Task 1 (P42);
    - enables and FORCES row-level security;
    - carries the standard policy pair:
      `create policy <t>_read on <t> for select using (aalai_tenant_visible(tenant_id))`
      and `create policy <t>_write on <t> for all using (aalai_tenant_writable(tenant_id))
      with check (aalai_tenant_writable(tenant_id))`;
    - carries no other permissive policy, except a `for select` policy that calls only
      `aalai_self_visible(<column>)`. The census refuses anything else.
  - Three tables are exempt: `event_outbox`, `events.events` and `audit_events`. Their
    reasons are written in `aalai_common.testing.RLS_EXEMPT` and in the Deviations table.
  - A tenant ID reaches `app.tenant_id` only through `Database.transaction`,
    `unit_of_work` or `UoW.enter_tenant`. All of them validate it with a full match.
  - Cross-tenant reads happen only in `platform_unit_of_work` (PLATFORM routes) and in
    `system_platform_read` (listed system purposes, read only). The platform scope can read
    a tenant row but never write one.
- **Access.**
  - Every TENANT and PLATFORM route names a permission. That permission is in the policy
    file, with the matching class (Task 12's census).
  - For a TENANT route whose path has a `{tenant_id}`, `access()` compares it with
    `X-AALAI-Tenant` before deciding (P16).
  - A PLATFORM route whose path has a `{tenant_id}` validates it with `is_valid_id(…,
    "ten")` before it opens any unit of work, and answers 404 `unknown_tenant` otherwise.
  - SELF routes in the new services use `aalai_common.access.direct_user` (Task 1). No
    route opts in with `application_tokens=True`.
  - Exactly three TENANT routes are exempt from the API quota, with `quota=False` (P53).
- **Lists.** A list route reads `limit + 1` rows, as audit's `GET /v1/audit/events` does.
  `next` is the last returned row's key when more rows remain, and null otherwise.
- **Decisions never fail open.**
  - In `aalai_common.access`, any failure to get a decision is a deny. That covers an
    error, a timeout, a 4xx, a body that is not JSON, an answer that does not strictly
    validate, an unknown obligation and any other exception. A failed decision is never
    cached. A cached decision is never used when a generation cannot be read (P7, P39,
    P40).
  - In `authorization`, an unknown permission, principal, tenant or resource is a deny
    with a reason, never an allow and never a 500. A decide request with free text where
    an identifier belongs is 422, and nothing is logged (P41).
- **Audit.**
  - A person's AALAI ID goes only into `actor_id` or `on_behalf_of`, never into
    `resource_id` or `details`. Resource IDs are the services' own: `ras_`, `pra_`, `rol_`,
    `ten_`, `brn_`, `app_`, `dep_`, an event type or a subscriber name for replays, and
    the permission name for decisions.
  - Details carry codes and field names, never tenant text. No details key is a PII key
    name such as `name`, which the audit guard refuses with a 500.
  - Neither new service holds pseudonym secrets, so no record sets `subject_pseudonym`.
  - Action names start with `authorization.` or `tenancy.` (`events.replay.requested` in
    events).
  - Event handlers audit every state change they make (P55).
  - Each owning test asserts the audit record's action, `resource_type` and `resource_id`,
    and that its details hold no AALAI ID (§12). The conftest helpers are `audits(env,
    action)` and `no_aalai_ids(value)`.
- **Events.**
  - Events carry AALAI, tenant, branch and application IDs as identifiers, as Plan 2's and
    Plan 4a's events do, plus metadata. Each owning test asserts the exact data keys.
  - The envelope attribute is `tenantid`. Writers set it with `uow.emit(…,
    tenant_id=…)`, which defaults to `uow.tenant_id`. Handlers read `event.tenantid`.
  - Every event handler checks `event.source`, and answers 422 `source_mismatch` for the
    wrong source.
  - Every handler validates the whole event before any SQL, every ID with `is_valid_id`
    (a full match). A malformed event is 422 with the handler's code, never a 2xx.
    `subscriber_router` turns a `ValueError` or `IntegrityError` that still escapes into
    422 `invalid_event` (P43). Events dead-letters a refused event on its 8th attempt,
    about 254 s after the first, and later deliveries to that subscriber wait behind it
    until then. A 500 would hold them back for good.
  - Handlers are idempotent, and give the same end state whatever order their events
    arrive in. Ordered state carries a version, never a wall-clock time (P22, P49).
- **Calls (§5.3).**
  - `authorization` calls only `events`.
  - `tenancy` calls `identity`, for application lookups, and `authorization`, for
    decisions, through `access()`.
  - In internal request bodies, IDs go in the body, never the path (Plan 2 ruling 25).
  - No background path calls identity (Plan 2 ruling 36).
  - A 5xx or unreachable identity → 503 `identity_unavailable`, and nothing is written. So
    is any identity 4xx but a lookup's 404, as in user-profile since Plan 4a (F2, X-5):
    identity refusing the service is not the caller's error. It is logged with identity's
    status and code only.
  - `ServiceClient` never retries a POST. `POST /internal/v1/tenants` is idempotent, so
    business-profile may retry it itself.
  - No test checks the call directions, as in Plans 2 and 4a. The boundary test checks
    imports only.
- **Clocks.** `require_recent_sign_in` uses the wall clock, `time.time()`, which is the
  verifier's clock, never an app's test clock (P29). Decisions, expiries and replays use
  the authorization app's `clock`.
- **Caching.** Neither new service sets `Cache-Control`. `no-store` on every answer is
  Plan 10's, platform-wide (Plan 4a's hand-over), so authorization and tenancy do not copy
  user-profile's `NoStoreMiddleware` (`aalai_user_profile/main.py`, Plan 4a X-3), which
  user-profile keeps because its answers carry account data and codes shown once. No Plan
  3 answer carries either. Plan 10's hand-over line names both services.
- **Console.** Each task that adds something a person or a service can call adds its own
  dev-console section (Plan 2 ruling 23).
  - The person's calls go through the gateway with `mine(…)`, or with `ours(…)` (Task 4)
    when they carry the tenant header. `makeCall` forwards the tenant for gateway calls
    only.
  - Internal calls use the console's "Act as" select.
  - "What's built" gets live checks for the task's behaviour. Signed-in checks go in
    `checkSignedIn`, before the "Sign out" check, and `tests/test_features.py`'s
    `test_plan_3_checks_run_before_sign_out` lists each one.
- **API reference.** `scripts/build_api_collection.py` builds `documentation/api/` (the
  endpoint list `API.md`, a Postman collection and its dev environment) from each
  service's app, with throwaway keys and no running stack. `tests/test_api_collection.py`
  fails when `documentation/api/` falls behind the code: `API.md` and the environment as
  text, and the whole collection, its info, variables and every request with its scripts,
  notes and bodies, except the bodies sampled from schemas
  (`test_the_collection_is_the_one_the_code_makes`, Plan 4a A11). So:
  - every route this plan adds has a docstring, which `API.md` shows as what the route
    does (`test_every_operation_says_what_it_does`);
  - a new service gets a `SERVICES` entry (P37). Its `main.py` imports `SERVICE_NAME`,
    and its `build_app` annotates `settings` with its settings class, as the five
    existing services do. Its `subscriptions=[…]` is a literal list, as audit's,
    authentication's and user-profile's are. The generator reads all three. It reads the
    annotation with `typing.get_type_hints(build_app)`, so every name in `build_app`'s
    annotations is imported at run time;
  - a restricted internal route has a one-line `@router.<method>("/internal/…", …)`
    decorator, with no parentheses in its arguments and nothing after it on the line, not
    even a comment, directly above a plain, unindented `def` (never `async def`, and no
    return annotation) whose signature holds `access(AccessClass.INTERNAL,
    services=("…", …))` with the names in double quotes, as identity's routes do. The
    text `services=(` appears nowhere else in `services/*/aalai_*/*.py`, comments and
    docstrings included. The reason: `internal_callers()` reads callers only from that
    form, and `test_every_restricted_internal_route_is_called_as_a_service_it_allows`
    counts each `services=(` in those files as a route it must find, with the callers the
    app enforces, so that the collection calls each route as a service it allows (Plan 4a
    A12). A handler that would be `async`, or callers kept in a constant, is written as a
    plain `def` with the tuple in its signature instead;
  - an internal route open to every service needs a `DEFAULT_CALLER` entry for its
    service, the caller the collection uses for it;
  - every internal request in the collection is sent as a service the route answers and,
    when the route takes a body, with one written in `BODIES` that the route accepts. Its
    test script asserts a 2xx (`build_api_collection.py` line 519), so a body sampled from
    the schema, whose IDs are `"string"`, fails a Newman run of the collection (the
    controller's run at Plan 4a's final review had 0 failures, ruling 27). Tasks 3, 4 and
    11 say how their routes are sent, and Task 3's
    `test_no_internal_request_sends_a_sampled_body` pins the bodies;
  - each task regenerates `documentation/api/` (Step convention), and so does each
    release commit.
- **Running the dev stack.** Only the controller runs `scripts/dev.sh` (Plan 2 ruling 107).
  Steps that need it are marked "(controller)". A task that changes `aalai_common` restarts
  every running service in its Step 6 (Tasks 1 and 2 leave it to Task 3's Step 6). A task
  that changes the console's Python restarts the console, which `dev.sh` does not manage.

## Review Focus

1. **A cached decision outliving the change that should end it.** Each of these must take
   effect on the next request in every service, not after the 30 s cache:
   - a revoked role, an edited custom role and a removed platform admin, because
     authorization bumps a generation after its own commit;
   - a suspended tenant and a deactivated application, on the next request after
     authorization applies the event. Delivery takes seconds, and a stalled queue is
     Plan 10's alarm.

   An assignment that expires must stop working at its expiry, rounded down. A cached
   decision must never be used when a generation cannot be read. Three residuals are
   stated, not closed:
   - a bump that fails twice, logged at ERROR (P39), and a policy-file release (P56), each
     bounded at 30 s;
   - each malformed event ahead of a suspension, a deactivation or an unlink in
     authorization's queue, which holds it back by about 254 s, until events dead-letters
     the malformed event (P43).

   Pinned by:
   - Task 1: events' `test_a_refused_event_holds_back_its_subscriber_until_it_dead_letters`,
     which pins the 254 s;
   - Task 2: `test_generation_bump_invalidates_cached_decisions`,
     `test_a_bump_during_an_in_flight_decide_is_not_cached_over`,
     `test_unreadable_generation_never_serves_a_cached_allow` and
     `test_cached_allow_never_outlives_the_assignment_expiry`;
   - Task 3: `test_suspension_refuses_a_cached_allow_on_the_next_request`;
   - Task 5: `test_revoked_role_is_refused_on_the_next_request`;
   - Task 6: `test_custom_role_edit_is_refused_on_the_next_request`;
   - Task 7: `test_removed_platform_admin_is_refused_on_the_next_request`;
   - Task 8: `test_deactivated_application_is_refused_on_the_next_request`;
   - Task 12: `test_tenant_onboarding_owner_and_employee_through_the_gateway`, where the
     revoked employee is refused on the next request, and
     `test_platform_admin_suspends_a_tenant`, where the owner's allow is cached just before
     the suspension.
2. **Privilege escalation.** None of these may ever happen:
   - an admin making themselves owner, granting a role with more than they hold, editing
     or deleting a custom role whose permissions they do not hold, or removing an owner;
   - a scoped holder granting anything;
   - an actor whose role was revoked after the route's decision still granting or
     revoking;
   - an agent or application getting a person's role, or using `role.assign`,
     `role.manage` or `tenant.ownership.manage`;
   - two owners removing each other and leaving none, or a tenant left with only an
     expiring or branch-scoped owner;
   - two platform admins removing each other, or the bootstrap script quietly making a
     second admin;
   - an adult granting scopes to a delegate they cannot recognise: an accept by a person
     with no display name, or an invite accepted just as its maker cancels it, reported to
     the maker as gone (Plan 4a F8, X-4). A name the delegate changes or clears after the
     accept is P60's stated residual;
   - a service other than authentication, user-profile and tenancy learning which contact
     types a person has verified (Plan 4a X-2).

   Pinned by:
   - Task 5: `test_no_one_grants_more_than_they_hold`, `test_scoped_holders_cannot_grant`,
     `test_two_owners_removing_each_other_leave_one` and `test_the_last_owner_cannot_leave`;
   - Task 6: `test_custom_role_changes_need_the_old_and_new_permissions` and
     `test_agents_and_applications_get_only_agent_or_custom_roles`;
   - Task 7: `test_platform_admins_removing_each_other_leave_one` and
     `test_create_platform_admin_script`;
   - Task 8: identity's `test_internal_get_identity_is_for_the_listed_services_only`;
   - Task 10: user-profile's `test_accepting_needs_a_display_name` and
     `test_cancelling_an_accepted_invite_is_409_with_the_link`.

   The actor revoked after its decision, and both races, are tested twice. One run calls
   `assign_role`, `revoke_assignment` and `revoke_platform_assignment` directly, and one
   goes through the routes. Only a direct call reaches the re-read under the lock on
   demand, because a route's own decision is never cached (P58).
3. **One tenant seeing another's data.** None of these may leak:
   - a pooled connection whose `app.tenant_id` reverted to `''`;
   - a row with a NULL tenant, or an extra permissive policy;
   - a path naming tenant B under the header for tenant A;
   - a `ras_` or `rol_` ID of tenant B, or B's IDs in a body or a query;
   - the self scope combined with a tenant scope;
   - raw SQL with no tenant, a wrong tenant or an empty one.

   Pinned by:
   - Task 1: `test_pooled_connection_with_an_empty_tenant_sees_no_rows`,
     `test_null_tenant_rows_are_never_visible_or_writable`,
     `test_rls_census_reports_each_gap`, `test_path_tenant_must_match_the_header`,
     `test_self_scope_cannot_be_combined` and `test_every_tenant_table_forces_rls`;
   - Tasks 4, 5, 6, 8 and 9: `test_every_tenant_route_refuses_another_tenant`, a census of
     every TENANT route (tenancy's in `test_tenants.py`, authorization's in
     `test_roles.py`);
   - Task 12: `test_cross_tenant_matrix_has_no_successes` and
     `test_raw_sql_without_the_tenant_sees_no_rows` (§12).
4. **Failing open.** Each of these must be a deny, never an allow:
   - authorization down, slow, or answering a 4xx, a non-JSON body, or garbage that a lax
     parser would read as an allow;
   - a generation that cannot be read;
   - a permission missing from the catalog, or a decide request with free text where an ID
     belongs;
   - a route whose permission is misspelt.

   Pinned by:
   - Task 2: `test_authz_errors_fail_closed` and
     `test_unreadable_generation_never_serves_a_cached_allow`;
   - Task 3: `test_unknown_permission_is_denied` and `test_decide_route_validates_its_body`;
   - Task 12: `test_every_route_permission_is_in_the_catalog` and
     `test_authorization_down_means_denied`.
5. **Events that arrive late, twice, out of order or malformed.** Each case must give the
   right end state:
   - the internal tenant create racing `business.registered`;
   - a person asking before `tenant.created` arrives, and getting a cached denial;
   - a suspend and a reactivate delivered in the wrong order, or a status change delivered
     before `tenant.created`;
   - an activation and a deactivation delivered in the wrong order;
   - `dependent.unlinked` arriving before its `dependent.linked`, or with a reason this
     plan does not know;
   - links made before authorization subscribed, or published while it was subscribing;
   - a malformed event, which must never block the queue with a 500, and holds it back
     only until it dead-letters (Review Focus 1).

   Pinned by:
   - Task 1: `test_handler_value_errors_are_422_never_500`, and events'
     `test_a_refused_event_holds_back_its_subscriber_until_it_dead_letters`;
   - Task 3: `test_owner_bootstrap_clears_a_cached_denial`,
     `test_status_changes_apply_in_version_order` and
     `test_malformed_tenant_events_are_422_never_500`;
   - Task 4: `test_internal_create_and_business_registered_make_one_tenant` and
     `test_malformed_ids_are_422_on_routes_and_events`;
   - Task 8: `test_application_states_apply_in_version_order`;
   - Task 11: `test_unlinked_before_linked_stays_ended`,
     `test_unlink_with_an_unknown_reason_still_ends_the_link`,
     `test_links_made_before_authorization_subscribed_are_replayed`, and events'
     `test_replay_catches_an_event_published_while_subscribing`;
   - Task 12: `test_links_made_before_authorization_subscribed_are_replayed_end_to_end`.

## Decisions in this plan

Each is marked "(planner's call)" or "(controller's ruling)", and has a one-line reason. The
reviewer rules on the planner's calls. The controller's rulings are binding.

| # | Decision | Reason |
|---|---|---|
| P1 | (controller's ruling) System roles and permissions are policy data in `shared/security/authorization-policy.json`, validated when authorization starts. Tenants' custom roles are rows. `engine.decide` is §4's PolicyEngine seam: it takes the subject (the principal), the action (the permission), the resource and the context (the tenant and the decision time), so a policy engine such as OPA can replace it later | §4: "policies held as data", and §5.1 puts policy data in `shared/security/`. §7.1's requirements still hold: system roles, custom roles built from existing permissions, and assignments with scope, expiry and granted_by |
| P2 | (planner's call) Permissions have one of three classes. `tenant` needs a tenant. `platform` needs none, and a platform decision requires `mfa` in `amr` (P51). `person` needs a `{"type": "person"}` resource and no tenant | Each class has one decision rule, so a route cannot mix them up |
| P3 | (planner's call) `individual_user` is implicit: every direct user has it, and its only power is the `person` class rule `self`. `developer` is a tenant role. `ai_agent` has zero permissions | §6: agents have zero permissions by default. A developer works inside a business |
| P4 | (planner's call) Platform-admin assignments live in their own table, `platform_role_assignments`, not in `role_assignments` | `role_assignments.tenant_id` is NOT NULL under forced RLS. A platform grant is not tenant data |
| P5 | (controller's ruling) The tenant ID is derived from the business ID, `"ten_" + business_id[4:]`, only after `is_valid_id(business_id, "biz")` passes (a full match). Anything else is 422, on every route and event | The internal create and the `business.registered` handler meet without coordination, and Plan 4 can compute the ID. §5.5 holds: a prefix plus a ULID, one per business, never reused |
| P6 | (planner's call) Tenancy stores no owner. `tenant.created` carries `owner_id`, and authorization grants `business_owner` (`granted_by` `service:tenancy`) once per tenant, tenant-wide and without expiry | Ownership is a role assignment. One source of truth |
| P7 | (controller's ruling) Cache invalidation uses generation counters in the shared KV, `authz:gen:sub:<id>` and `authz:gen:ten:<id>`, each a `new_ulid()` with a TTL of 86400 s. Authorization bumps them after commit, and callers key their cache with both. A KV error while reading a generation means the cached decision is not used: the library asks authorization, and if that fails too it denies (P10). A cached allow is never served when a generation cannot be read | Every service drops its cache on its next request, with no subscription per service and no delivery lag. Role events are still emitted |
| P8 | (planner's call) A decision carries `obligations` and `ttl_s`. Callers cache for `min(30, ttl_s)` and never cache `ttl_s == 0`. Authorization sets `ttl_s` to the whole seconds left on the earliest expiry that granted the allow, rounded down | An expiring assignment cannot be outlived by a cached allow. Rounding up would add up to 1 s |
| P9 | (planner's call) Branch and department scope travels as the obligation `{"type": "scope", "branch_ids", "department_ids"}`, strictly typed (P40). Only routes declared `access(…, scoped=True)` accept it, and they call `require_in_scope` with the target's own IDs (P44). Others refuse it (`scoped_role_not_accepted`) | The rule "branch within scope" holds without a resource-specific, uncacheable call on every request |
| P10 | (planner's call) Any failure to get a decision is a deny: `authz_unavailable` for a 5xx or no answer, and `authz_error` for anything else (a 4xx, a non-JSON or empty body, a body that does not strictly validate, any other exception). Neither is cached. The person sees 403 `forbidden` with that reason | Fixes Plan 1's deferred minor ("an authz 4xx is forwarded as the end user's error"). §5.3: no reply means deny |
| P11 | (planner's call) Authorization logs every decide call: in `decision_log` (tenant-scoped, under RLS) when the request has a tenant, and in `global_decision_log` otherwise (P42). Its own routes' decisions are logged the same way, with caller `authorization` (P59). It audits each denial as `authorization.decision.denied`, with the decided principal as actor. A caller's cache hit is not logged again. That residual is a declared deviation in the Deviations table, accepted by the controller's ruling, which the owner confirms at merge | §7.1. Plan 2 keeps `login_events` the same way, in the service that decides |
| P12 | (planner's call) RLS helpers are rebuilt in common SQL `0002_tenant_scope.sql`: the domain `aalai_tenant_id`, `nullif` on the setting, `aalai_tenant_writable` (strict equality, and never in the platform scope) and `aalai_self_visible` | Fixes Plan 1's deferred minor (an empty `app.tenant_id` showed rows with tenant `''`), and stops cross-tenant and platform-scope writes |
| P13 | (planner's call) `Database.transaction` raises `ValueError` for any tenant ID that is not a valid `ten_` ID. `is_valid_id` uses a full match, so a trailing newline is refused too | `''` or junk can never reach `set_config` |
| P14 | (controller's ruling) There is a second guarded scope, for one's own rows: `self_unit_of_work` sets `app.self_id`. It is read-only, set only for a direct user in SELF routes, never combined with a tenant or the platform scope, and used by `GET /v1/roles/me`. The RLS policy grants SELECT only | A person must see their roles in every tenant (portals choose `X-AALAI-Tenant`, Plan 9) without platform scope |
| P15 | (planner's call) `direct_user` moves from user-profile to `aalai_common.access`. user-profile's `principal.py` re-exports it | Both new services have SELF routes, and the rule must be one |
| P16 | (planner's call) For a TENANT route whose path has a `{tenant_id}`, `access()` compares it with `X-AALAI-Tenant` before deciding, and answers 403 `tenant_mismatch`. When the path value is a valid `ten_` ID, it also emits `security.detected` `cross_tenant_attempt` with `"via": "path"` | Otherwise a decision for tenant A could serve a path for tenant B. In `access()`, a later route cannot forget the check, and the one attempt Plan 3's routes can see is detected (§10) |
| P17 | (planner's call) Anti-escalation. Granting or revoking role R needs tenant-wide `role.assign` plus every permission of R, so owner grants and revokes need `tenant.ownership.manage`. Custom roles may hold only permissions their creator holds, never `tenant.ownership.manage`. An edit needs the old and the new permissions, and a delete the old ones (P47). The actor's permissions are read in the transaction, under the tenant row lock | Nobody grants or strips more than they hold. An admin cannot remove an owner |
| P18 | (planner's call) The last owner of a tenant (409 `last_owner`) and the last platform admin (409 `last_platform_admin`) cannot be removed. Only a tenant-wide, non-expiring `business_owner` counts as an owner (P46). Both checks run under a lock that also re-reads the actor (P51) | A tenant or the platform can never be left with nobody in charge |
| P19 | (planner's call) Who holds what: users hold tenant system roles except `ai_agent`. Agents and applications hold only `ai_agent` or custom roles. Only users are platform admins. Decide counts a system role only when its holders include the principal's kind (P48) | §7.1: "agents only with an explicit grant" |
| P20 | (planner's call) Authorization checks only the shape of an assignee's ID (`usr_`, `agt_` or `app_`), not that the identity exists | §5.3: authorization calls no other domain service. An assignment for an ID nobody can sign in as grants nothing. Plan 4's employee flow checks first |
| P21 | (planner's call) Limits: 20 active assignments per identity per tenant, and 50 custom roles per tenant | Bounded rows and bounded decision cost |
| P22 | (planner's call) A tenant is `active` or `suspended`. Suspended means every tenant-class decision denies `tenant_suspended` to members. Every status change increments `tenants.status_version` under the row lock, and `tenant.status_changed` carries it. Authorization applies only a higher version; `tenant.created` means version 0. No route deletes a tenant | Two tenancy hosts' clocks can disagree, and a version cannot. Deletion and retention belong to Plans 6 and 10 |
| P23 | (planner's call) The first platform admin is made by `scripts/create_platform_admin.py`, which refuses when an active admin exists, unless `--force`. Later ones come through the API | §5.1 names the script. A bootstrap tool must not be a quiet second door |
| P24 | (planner's call) Tenant configuration has three closed keys: `locale` (Plan 4a's language-tag shape, default `en-IN`), `timezone` (`zoneinfo`, default `Asia/Kolkata`) and `currency` (`^[A-Z]{3}$`, default `INR`). Branch configuration overrides the same keys | PF-05 "tenant configuration". Closed keys cannot carry personal values or secrets |
| P25 | (controller's ruling) Tenant application configuration (`tenant_applications`) is held by tenancy. Activation emits `app.activated` and deactivation `app.deactivated`, each with a version. Config values are null, a bool, a number or a short code (P54), and key names that look like secrets are refused | §5.1: tenancy holds "app configuration"; PF-05: "tenant-scoped app configurations". Secrets belong with per-tenant keys (Plan 4) |
| P26 | (controller's ruling) Plan tiers are data, in `shared/security/tenant-plans.json`, validated when tenancy starts. The defaults are `free` (10k API calls a day, 1k notifications a month, 1 GiB), `standard` (100k, 10k, 10 GiB) and `enterprise` (1M, 100k, 100 GiB). Tier names are data too: the database checks their shape only. A platform admin can set overrides per tenant | §5.6: quotas come from the plan. The owner edits the numbers without a code change |
| P27 | (controller's ruling) Tenancy publishes quota limits to the shared KV after commit on every change. It also republishes every tenant's limits when it starts and every 300 s, as a background task. Counters live in the shared KV, by UTC day or month. `access()` counts `api_calls_per_day` once every access check has passed, and answers 429 `quota_exceeded` with Retry-After. A missing limit, or a KV error, is not enforced, with a warning that names the tenant and the quota and no other value | §5.6: "counted in Redis". Quotas are a fairness control: failing closed would turn a Redis flush into an outage for every tenant. The republish bounds the open window at 300 s |
| P28 | (planner's call) `notifications_per_month` and `storage_bytes` are defined and get `TenantQuotas.consume`, but they are counted and enforced by the services that send or store: Plan 8 for notifications, Plan 10 for storage | Only they know when a notification or a byte happens |
| P29 | (planner's call) Every access token carries `auth_time`, the moment its session signed in (`sessions.authenticated_at`). `require_recent_sign_in` allows 600 s on the wall clock, refuses QR-born sessions, and refuses anything but a direct user | Plan 4a's hand-off. Rulings 76 and 83 use the same freshness rule. Machine tokens carry `auth_time = iat`, so they would always look fresh |
| P30 | (planner's call) A recent sign-in is needed to: create a delegate invite (user-profile); change a delegate's scope; grant or revoke platform admin; grant or revoke an assignment of a role that holds `tenant.ownership.manage`, `role.assign` or `role.manage`; create a custom role that holds `role.assign` or `role.manage`, or edit one so that it gains either; and change a tenant's status, plan or quotas | These carry the most authority. A stolen refresh token could otherwise plant a lasting backdoor |
| P31 | (planner's call) In a validly signed token, each of these gives 401 `invalid_token`: a bad `aalai_kind`, `amr` or `auth_time`; an `act` that is not `{"sub": <AALAI ID>}`; and a `client_id`, `azp` or `sid` that is not a string | Plan 1's deferred minor (a 500) and Plan 2's final minor (a malformed `act` read as no `act`), in the code Task 10 already changes. Plan 3's decisions are the first to depend on `act` |
| P32 | (planner's call) `person` decisions:<br>- `self` when the subject is the person;<br>- `guardian` for an active guardian link, only for the permissions in `guardian_scope` (`outside_guardian_scope` otherwise);<br>- `delegated` only for the permissions the adult granted, none by default.<br>Agents are denied (`agent_needs_consent`). `act` tokens are denied | §6, §7.1. Plan 2 ruling 93: no `act` tokens yet. Agents reach a person's data only through consent (Plan 6) |
| P33 | (planner's call) Authorization learns links only from `dependent.linked` and `dependent.unlinked`. Once a link has ended it stays ended, and an unlink for an unknown link stores an ended record. An unlink applies whatever its reason or extra keys, once its source and IDs are valid | Plan 4a P26. Replays arrive out of order, and a refused unlink would dead-letter and leave the link active |
| P34 | (controller's ruling) `events` gains `POST /internal/v1/replays`, narrowed to an explicit allowlist: `dependent.linked` and `dependent.unlinked`. Any other type, or a pattern, is refused (403 `replay_not_allowed`), so Plan 1's no-backfill ruling stands for everything else. A subscriber may ask only for allowed types that its subscription matches, and deliveries it already has are skipped. A later plan widens the list only with a ruling | Plan 4a's hand-off: links made before authorization subscribed |
| P35 | (planner's call) New ID prefixes: `rol_` (custom role), `ras_` (role assignment), `pra_` (platform assignment), `dec_` (decision). Scopes accept `brn_` and `dpt_` IDs, which Plan 4 mints. Authorization checks only their shape, as P20 does for assignees, so a scope may name another tenant's branch, which grants nothing. Plan 4 makes it refuse a scope outside the tenant | Plan 4 owns branches and departments (§8.4), and authorization cannot know a branch's tenant before then |
| P36 | (planner's call) There is no "leave a tenant" route. An owner or admin removes the assignment | YAGNI for Phase 1 |
| P37 | (planner's call) Task 3 and Task 4 each add their component's FEATURES row, and their service's `SERVICES` entry in `scripts/build_api_collection.py` | `tests/test_versions.py` fails for a `pyproject.toml` without a row, and `tests/test_api_collection.py` for a `services/*/aalai_*/main.py` without an entry |
| P38 | (controller's ruling) Plan 3 merges as v0.4.0. Its reviewed tasks release as `0.4.0-alpha.<n>`, with n the task number. Its branch is `phase1/plan-03-authorization-tenancy`, cut from Plan 4a's final head. This plan is committed as `documentation/plans/2027-01-01-plan-03-authorization-tenancy.md` | Plan 3 is the fourth plan to merge |
| P39 | (planner's call) The generation protocol:<br>1. `ServiceAuthz` reads both generations once, before the cache lookup, and keys the fill with that same pair.<br>2. When `.current` returns None, the cache is neither read nor written.<br>3. A missing key gets `setnx(new_ulid(), 86400)`, and the stored value is used, never `"0"`.<br>4. A bump is retried once. A second failure is logged at ERROR on `aalai.authz`, naming only the key kind, and leaves at most 30 s | A re-read after the decide would store a pre-commit allow under the new generation, and a revived `"0"` would serve an evicted entry. The residual is stated, not hidden |
| P40 | (planner's call) `Decision` is strict: `allow` is a StrictBool, `reason` a StrictStr of 1–100 characters, `ttl_s` a StrictInt ≥ 0 or None, and `obligations` a list of objects with a StrictStr `type`. A `scope` obligation is exactly `{"type", "branch_ids", "department_ids"}`, each a list of at most 100 valid `brn_` or `dpt_` IDs. Anything else is `authz_error`. A cached value that does not parse is a miss | Pydantic's lax mode reads `{"allow": "yes", "reason": "role"}` as an allow, and a string `branch_ids` would turn `in` into a substring test |
| P41 | (planner's call) `DecideRequest` validates every identifier it stores: `principal.sub` an AALAI ID; `client_id` and `act` None or AALAI IDs; `tenant_id` None or a `ten_` ID; the permission `^[a-z]+(\.[a-z_]+)+$`, at most 100 characters; and `resource` `{"type": ^[a-z][a-z_]{0,39}$, "id": an AALAI ID, "tenant_id"?: ten_, "branch_id"?: brn_, "department_id"?: dpt_}`, with no other keys. Anything else is 422, and nothing is logged; the caller turns it into `authz_error` | A caller's bug must not write a phone number or an email into `decision_log`, the hash-chained audit or `security.detected`, where it cannot be erased |
| P42 | (planner's call) No tenant table has a NULL tenant: every `tenant_id` is `aalai_tenant_id not null`, and the census checks it. Decisions without a tenant go to `global_decision_log`, which has no `tenant_id` and so no RLS. The census refuses any policy on a tenant table other than the standard pair, a select-only `aalai_self_visible(<column>)` policy, or a restrictive policy | PostgreSQL applies a `for all` policy's USING to SELECT and ORs permissive policies together. A NULL-tenant row was visible with no tenant and writable in platform scope, and one extra `using (true)` policy would open a table |
| P43 | (planner's call) Handlers validate the whole event before any SQL. `subscriber_router` maps a `ValueError` or `IntegrityError` from a handler to 422 `invalid_event`, logged at ERROR and rolled back. A malformed event is refused, never acknowledged. Events retries a refusal with backoff and dead-letters it on the 8th attempt, about 254 s (2 + 4 + … + 128 s) after the first, keeping it with its error and auditing `events.dead_lettered`. Until then, later deliveries to that subscriber wait behind it, since each subscriber's queue is FIFO. Review Focus 1 states this residual | §5.8: failed deliveries retry with backoff and are dead-lettered after 8 attempts. Plan 1's rulings dead-letter a refusal (4xx), retry an outage (5xx) forever, and never let a later event overtake a retrying one. So a 500 would block every later suspension and unlink for good. An acknowledged event would leave no dead letter to alarm on or redrive, and its committed inbox row would make a redrive after a fix a no-op |
| P44 | (planner's call) An assignment's scope is one branch or one department, never both (422 `invalid_scope`). A holder's scope is the union of their scoped assignments. A target is in scope when its branch is listed in `branch_ids` or its department in `department_ids`. With no ID given, it is out of scope. The engine and `in_scope` use the same rule, and callers pass the target's own IDs | Without the rule, a department-only assignment could read as tenant-wide, and a check with no IDs as vacuously true |
| P45 | (planner's call) Scoped holders do not grant. `POST /v1/roles/assign` and `DELETE /v1/roles/assignments/{id}` are unscoped, so a holder whose `role.assign` is only scoped gets `scoped_role_not_accepted` | Scoped granting needs rules for scoped roles that no Phase 1 flow uses, and refusing it is the safe default. The draft's "in the same scope" was unreachable |
| P46 | (planner's call) `business_owner` is always tenant-wide and permanent: an `expires_at`, `branch_id` or `department_id` on it is 422 `invalid_owner_grant`. The last-owner rule counts distinct identities with an active, tenant-wide, non-expiring `business_owner` | An expiring or branch-scoped second owner could otherwise remove the first, and leave the tenant ownerless, recoverable only by SQL |
| P47 | (planner's call) Custom roles are addressed by their `rol_` ID only, in routes, assignments, events and audits. A custom role's name is 1–80 characters under Plan 4a's display-name rules, unique per tenant (409 `role_name_taken`), and never leaves authorization's tables and API. Create, edit and delete take the tenant row lock | A tenant-chosen code could collide with a later system role and race a delete, and would carry tenant text into events and audit |
| P48 | (planner's call) `role.assign`, `role.manage` and `tenant.ownership.manage` are `user_only` in the policy file. Decide denies them to agents and applications (`user_only_permission`), and skips system roles whose holders exclude the principal's kind | A leaked agent key with `role.assign` could otherwise plant a human backdoor |
| P49 | (planner's call) An application acts in a tenant only while tenancy says it is enabled there. Authorization keeps `application_states` from `app.activated` and `app.deactivated`, both versioned. Decide denies an `app_` principal `application_not_enabled` otherwise, and each change bumps the application's generation. Its assignments stay, so a re-activation restores them | A deactivated app must lose access at once, whatever order the events arrive in |
| P50 | (planner's call) Non-members always get `not_a_member`. Membership is checked before the tenant's status, so there is no `unknown_tenant` reason, and only members learn `tenant_suspended` | Business IDs are discoverable, and `ten_` is the business ULID (P5). A suspension must not become public |
| P51 | (planner's call) A platform-class decision requires `mfa` in `amr` (`mfa_required`) as well as an active platform assignment. Platform-admin assign and revoke take `pg_advisory_xact_lock(hashtext('authorization:platform_admin'))`, and re-read the actor's own active assignment under it (403 `cannot_grant`) | Defence in depth behind access()'s MFA check (§6), and two admins cannot revoke each other out |
| P52 | (controller's ruling) A second cross-tenant read: `aalai_common.uow.system_platform_read(db, ctx, *, purpose)`, for a system context with no principal and a purpose in `SYSTEM_READ_PURPOSES` (today only `"republish quota limits"`, widened only by a ruling). It writes `platform.scope.used` first, then opens a read-only platform-scope transaction. Only tenancy may call it (Task 12's census) | Ruling P27's republish must read every tenant under forced RLS, and `platform_unit_of_work` rightly refuses anything but a PLATFORM route. The alternative, an RLS-exempt registry table, would be a fourth exemption, open to every query that forgets its filter |
| P53 | (planner's call) Three TENANT routes take `access(…, quota=False)`, so they are neither counted nor refused: `GET /v1/roles/assignments`, `DELETE /v1/roles/assignments/{assignment_id}` and `GET /v1/tenants/{tenant_id}/usage`. Task 12's census pins the list | One member looping a read could burn the daily quota and lock the owner out of finding and removing them |
| P54 | (planner's call) Application config values are null, a bool, a number, or a code matching `^[a-z0-9][a-z0-9_.-]{0,63}$`. Free text and URLs are 422 `invalid_app_config` | §8.4 wants business data encrypted. Narrow values keep signed URLs and contact details out until Plan 4's tenant keys arrive. The residual is in the Deviations table, accepted until Plan 4 by the controller's ruling |
| P55 | (planner's call) Event handlers audit what they change: `authorization.tenant.recorded`, `authorization.tenant.status_applied`, `authorization.application.status_applied`, `authorization.link.recorded`, `authorization.link.ended` and `authorization.replay.requested` | §3 and §5.7: no write is silent, and these writes change what decisions allow |
| P56 | (planner's call) A policy-file release does not invalidate callers' caches. A permission removed from a system role can stay allowed for up to 30 s after the release | A third, policy-hash generation would add a KV read to every request, for a change that ships with a deploy. The bound is stated in Review Focus 1 |
| P57 | (planner's call) `ReplayOnce` asks twice per type: once at start, and once more at least 60 s after the first 202. A 403 is logged at ERROR, and that type is not asked again in that process | `store_events` reads subscriptions when its transaction starts, so a publish in flight while authorization subscribed would get neither a delivery nor the first replay |
| P58 | (planner's call) A grant is checked twice. First comes the route's decision, which `LocalAuthz` makes with no cache, in its own committed unit of work. Then the write's own transaction re-reads the actor under the lock (P17, P51), which catches a revoke that commits between the two. The tests of an actor revoked after its decision, and of the two-owner and two-admin races, call `assign_role`, `revoke_assignment` and `revoke_platform_assignment` directly. In the races, each thread has its own unit of work, and a `threading.Barrier(2)` releases both together. The same tests also run through the routes, where a race's loser may be refused by its decision instead (403 `forbidden`, reason `not_a_member` or `no_role`) | Through a route, the decision refuses a revoked actor before any lock, so only a direct call reaches the re-read on demand. A race tested only through the routes would flake on which refusal the loser gets. In every case exactly one change succeeds, and an owner or an admin remains |
| P59 | (planner's call) Authorization's own routes log their decisions as any caller's are logged, with caller `authorization` (P11). So a `GET /v1/roles/decisions` call logs its own `decision.read` row, committed before the route reads, and that row heads the call's first page. The listing never filters out authorization's own rows | §7.1: every decision on a protected resource is logged, and reading the decision log is one of them. Filtering would hide who read the log |
| P60 | (controller's ruling; Plan 4a's Final ruling 23 handed P21 to this plan) Plan 4a's P21 stands: any holder of an invite code may accept it, and an invite is not bound to a person. A new delegation carries no scopes (P32), so it gives no authority until the adult grants scopes with `PUT /v1/permissions/delegations/{link_id}`, after a recent sign-in (P30). An accept needs a display name (409 `display_name_required`, Task 10), so every new delegate first shows in the adult's list by a name, not by an AALAI ID only | Binding an invite to a person would need the adult to name them by an identifier, which Plan 4a's P21 ruled out: a lookup by mobile would enumerate accounts. Authority starts with the grant of scopes, not the accept (Plan 4a F8). The name is the delegate's own claim, and the adult sees it as it is when they look: after the accept the delegate may change it, or clear it to null (user-profile's `ACCOUNT_RULES`), and the grant cannot check it again, since authorization calls only events. So the name helps the adult recognise a delegate and proves nothing. The check on a wrong holder of the code is Plan 8's notice of each accept (handed on) |

## Deviations from the design and specs (confirm when reviewing)

| Source says | This plan | Why |
|---|---|---|
| §5.6: the tenant check is "cached for 30 s, and invalidated by role events" | Invalidated by generation counters that authorization bumps after commit (P7, P39). Role events are still emitted. A bump that fails twice leaves at most 30 s, logged at ERROR | A per-service subscription would leave each cache stale for as long as delivery lags, or for as long as a subscriber is down |
| §5.6: "the policy is tenant_id = current_setting('app.tenant_id')" | The helper functions of P12, split into read and write, and no NULL tenant (P42) | An empty setting on a pooled connection, NULL tenants, and writes in platform scope |
| §5.6: one guarded function opens a cross-tenant scope | Two more guarded scopes, both read-only: one for one's own rows (P14, the controller's ruling), and one for listed system purposes (P52, the controller's ruling) | `GET /v1/roles/me`, and ruling P27's republish |
| §5.6 and §12: every tenant table is under RLS, so a missed WHERE clause cannot leak | Three tables are exempt, each with its reason in `RLS_EXEMPT`: `event_outbox` (the relay reads it with no tenant and carries the tenant on to events), `events.events` (the broker's log; Plan 1's ruling: "add RLS when a tenant-facing event query API appears") and `audit_events` (the hash chain is verified across tenants) | Plan 10's tenant-facing audit query must add RLS to `audit_events`, or a census that every tenant audit query filters by tenant (handed on) |
| §7.1: tables `roles`, `permissions`, `role_permissions` | A policy file plus `custom_roles` (P1, the controller's ruling) | Policies held as data |
| §7.1: eight system roles | `individual_user` is implicit. `platform_admin` is held in its own table (P3, P4) | No tenant |
| §7.1: "every decision on a protected resource is logged"; §10 lists "the authorization decision log" among audit's logs | `decision_log` and `global_decision_log` live in authorization (P11). Every evaluation is logged. A caller's cache hit reuses a decision that was logged when it was made, and is not logged again. So an allowed read served from a caller's cache (a GET on a TENANT or PLATFORM route) leaves no record of its own for up to min(30, `ttl_s`) s, because the request audit records only mutations, sign-ins and denials. This is a declared deviation, accepted by the controller's ruling, and the owner confirms it at merge | As `login_events` lives in authentication. Logging every allowed read would add a database write to every request in every service, which is out of proportion for Phase 1. Plan 10 decides whether such reads get a per-access audit (handed on) |
| §5.8 catalog | Adds `tenant.created`, `tenant.status_changed`, `role.assigned`, `role.revoked` and `app.deactivated` | Authorization may not call tenancy (§5.3), and role changes must be visible to others |
| §8.4 puts `tenant_applications` (`app.activated`) under business-profile | Tenancy holds it (P25, the controller's ruling) | §5.1 and PF-05 give tenancy app configuration. One owner |
| §8.4: business data uses envelope encryption under a per-tenant key | Tenant, branch and app configuration are plain JSON. Tenant and branch keys are closed (P24). App keys refuse secret-like names, and app values are only null, bools, numbers and short codes (P54). A number or a short code could still hold an identifier that a tenant chose to type. Accepted until Plan 4, by the controller's ruling | They hold settings, not personal data or secrets. Per-tenant keys arrive with Plan 4, which encrypts these values under the tenant's key, or proves they cannot hold personal data (handed on) |
| Plan 1 ruling: no backfill for new subscriptions | A replay endpoint for `dependent.linked` and `dependent.unlinked` only (P34, the controller's ruling). Every other type is refused | Plan 4a's hand-off |
| PF-05 "Tenant registration" | There is no public create route. Tenants come only from business registration (P5) | §5.8: `business.registered` creates the tenant |
| PF-06 core API `POST /roles/assign` (§14) | `POST /v1/roles/assign` | The `/v1` prefix |
| §5.6: quotas "counted in Redis" | Limits are counted, and are also published to Redis, then republished at start and every 300 s. A missing limit is not enforced, with a warning (P27, the controller's ruling). `api_calls_per_day` is counted from this plan, `notifications_per_month` from Plan 8 and `storage_bytes` from Plan 10 (P28) | Every service enforces, and only tenancy knows the plan |
| §5.3: the list of what the shared framework may hold | `aalai_common.quotas` meters quotas in the request pipeline | Request-pipeline infrastructure, like rate limiting. It holds metric names and counters, never plan logic, which stays in tenancy |
| Plan 4a P22: a delegation records no scopes | Authorization records the adult's chosen scopes (P32) | Plan 4a handed scopes to Plan 3 |
| Plan 4a's hand-over (F12): authority derived from a link checks both identities' status at decision time | Decisions do not check either identity's status. Plan 6, and whichever plan adds an identity status other than `active`, ends or freezes the links of an identity that is `deletion_requested`, `deleted` or `suspended` (handed on) | Authorization calls only events (§5.3), so it cannot ask identity at decision time. Today no code sets an identity's status to anything but `active` (identity's schema allows the other three). Phase 1 has no suspended state, and its deletion states arrive with Plan 6, which ends or freezes the links (handed on) |

---

## File structure

```
shared/security/authorization-policy.json                          (Task 3; Task 11 uses guardian_scope)
shared/security/tenant-plans.json                                   (Task 4)
shared/python/aalai_common/aalai_common/
  sql/0002_tenant_scope.sql                                         (Task 1)
  db.py  ids.py  subscriber.py  testing.py                          (Task 1)
  uow.py      Tasks 1 (enter_tenant, after_commit, self scope), 9 (system_platform_read)
  access.py   Tasks 1 (direct_user, path tenant), 2 (decisions), 9 (quotas), 10 (recent sign-in)
  kv.py  quotas.py                                                  (Task 9)
  app.py                                                            (Tasks 2 and 9)
  tokens.py                                                         (Task 10)
  tests/  test_tenant_scope.py (1)  test_decisions.py (2)  test_quotas.py (9)  test_recent_sign_in.py (10)
          test_db.py  test_outbox.py (1)  test_basics.py (1, 9)  test_app.py (2)  test_tokens.py (10)
services/authorization/
  pyproject.toml
  migrations/  0001_authorization.sql (3)  0002_applications.sql (8)  0003_links.sql (11)
  aalai_authorization/
    __init__.py  settings.py  main.py
    policy.py         PolicyCatalog, RoleDef                                         (3)
    engine.py         DecideRequest, decide, record                 (3; 8 applications; 11 person class)
    local_authz.py    LocalAuthz, for authorization's own routes                     (3)
    assignments.py    assign_role (3); permissions, checks, revoke (5)
    custom_roles.py                                                       (6; 10 adds the sign-in check)
    platform_roles.py                                                                (7)
    handlers.py       tenant.* (3), app.* (8), dependent.* (11)
    links.py  replay.py                                                              (11)
    internal_api.py  api_permissions.py (3; 11)  api_roles.py (5, 6; 9, 10)  api_platform.py (7; 10)
  tests/  conftest.py (3; 5 adds actor_ctx; 10 auth_time)  test_policy.py  test_decide.py  test_routes.py (3)
          test_tenant_events.py (3; 8, 11)  test_roles.py (5; 6, 9, 10)  test_custom_roles.py (6; 10)
          test_platform_roles.py (7; 10)  test_application_events.py (8)
          test_links.py  test_delegation_scopes.py (11)
services/tenancy/
  pyproject.toml
  migrations/  0001_tenants.sql (4)  0002_configuration.sql (8)  0003_quota_overrides.sql (9)
  aalai_tenancy/
    __init__.py  settings.py  main.py
    plans.py  tenants.py  handlers.py  internal_api.py  api.py  api_platform.py       (Task 4; 8, 9, 10)
    configuration.py  applications.py  identity_client.py  api_configuration.py    (Task 8)
    republish.py  api_usage.py                                                      (Task 9)
  tests/  conftest.py (4; 8, 10)  test_plans.py (4)  test_tenants.py (4; Tasks 8, 9 and 10 extend it)
          tenancy_fake_identity.py  test_configuration.py  test_applications.py (8)  test_quotas.py (9)
services/events/aalai_events/{internal_api,repo}.py                                 (Task 11)
services/events/tests/{conftest.py (new: env and helpers moved here), test_events_service.py,
                       test_replays.py}         (Task 11; Task 1 adds one delivery test)
services/authentication/  migrations/0007_session_authenticated_at.sql,
                          aalai_authentication/{sessions,tokens,logins,api_sessions,api_oidc}.py,
                          tests/{conftest,test_sessions,test_otp,test_passkeys,test_qr,
                          test_oauth_clients}.py                                     (Task 10)
services/user-profile/aalai_user_profile/{principal.py (Task 1), api_delegations.py,
                     delegations.py (Task 10)}, tests/{conftest,test_delegations}.py (Task 10)
services/identity/aalai_identity/internal_api.py, tests/{conftest,test_identities}.py  (Task 8)
scripts/create_platform_admin.py                                    (Task 7)
scripts/build_api_collection.py   SERVICES (Tasks 3, 4), DEFAULT_CALLER (Task 3), internal
                                  bodies (Tasks 3, 4, 11), the tenant header, tenant_id and
                                  ACCESS_TEXT (Task 4), the delegate flow and its notes
                                  (Task 10), the replay's caller (Task 11)
documentation/api/                regenerated by Tasks 3–11 (10: the delegation DELETE's
                                  docstring, the delegate flow and its notes), and by each
                                  release commit
scripts/services.conf  tests/test_scripts.py  .github/workflows/ci.yml  FEATURES.md  README.md
tests/test_tenant_isolation.py (1)  tests/test_replay_allowlist.py (11)
tests/test_api_collection.py (3, 4, 10)
tests/test_permission_catalog.py (12)  tests/test_service_boundaries.py (12)
tests/e2e/{conftest.py, e2e_helpers.py, test_identity_auth.py, test_user_profile.py,
           test_tenancy_authorization.py}  (Task 12)
tools/dev-console/aalai_dev_console/{main.py, proxy.py, static/index.html, static/app.js, static/status.js}
tools/dev-console/tests/{test_dev_console.py, test_features.py}
```

**Step convention.** In every task, "Step 2–4: FAIL → implement → PASS" means:
1. Run the task's new tests. They are expected to FAIL, because the module, route or
   behaviour is missing.
2. Implement the task's Interfaces. Then run
   `.venv/bin/python scripts/build_api_collection.py`, which rewrites
   `documentation/api/` from the code, and put what it changed in the task's commit. It
   changes nothing unless the generator itself, a route, a route's docstring, body or
   access declaration (its `services=(…)`), or a `subscriptions` list changed.
3. Rerun the new tests. They are expected to PASS.
4. Run the whole suite, `.venv/bin/pytest -q`, before the commit step. Everything must
   pass, `tests/test_api_collection.py` included.

**Column shorthand.** In the table lists, `created_at …` and `updated_at …` mean
`timestamptz not null default now()`.

**Test fixtures.** Each new service's `tests/conftest.py` mirrors user-profile's. It
provides:
- `env`, which builds the app on `pg.create_database()` plus `apply_migrations`, with one
  `MemoryKV` store passed as `kv` (so it is both the service KV and the shared KV), a
  `TestIssuer` verifier and keys in `tmp_path`;
- `user_auth(sub, *, tenant=None, **claims)`, where `tenant` adds `X-AALAI-Tenant`. From
  Task 10 on, `auth_time` defaults to `int(time.time())`, and a stale sign-in is minted with
  `auth_time=int(time.time()) - 601`;
- `service_auth(caller)`;
- `deliver(event, caller="events")`, which POSTs to `/internal/v1/events`;
- `audits(env, action=None) -> list[dict]`: the `audit.recorded` records in the service's
  `event_outbox`, filtered by action when one is given;
- `no_aalai_ids(value) -> bool`: True when no string anywhere in `value` (dict keys and
  values, and list items, at any depth) contains an identity's ID, that is when
  `re.search(r"(usr|biz|agt|app)_[0-9A-HJKMNP-TV-Z]{26}", s)` finds nothing in each
  string `s`. The four prefixes are those of identity's `ID_PREFIXES`, written out, since
  no service's tests import another's package. So "no AALAI ID" in this plan means no
  identity's ID. Service-owned IDs pass: §5.5 also counts `ten_`, but `security.detected`
  carries two `ten_` IDs by design, and `authorization.role.assigned` may name a `rol_`.

Tenancy's `env` takes an `authz` argument, `StaticAuthz` by default. No service's tests
import another service's package.

Authorization's tests that need a caller's cache use a `probe_app` fixture:
- an app built with `create_service`, with four routes: `GET /probe/tenant` (TENANT
  `tenant.read`), `GET /probe/branch` (TENANT `branch.read`), `GET /probe/branch-scoped`
  (TENANT `branch.read`, `scoped=True`) and `GET /probe/platform` (PLATFORM
  `platform.tenants.read`);
- its `ServiceAuthz` posts in-process to the authorization app under test, counts its
  decide calls, and uses that app's `MemoryKV` as both its service KV and its shared KV.

From Task 5, authorization's conftest also has `actor_ctx(sub, *, tenant_id=None) ->
RequestContext`. It is a context for service `authorization` whose tenant is `tenant_id`
and whose principal is the direct user `sub`, with `amr ["passkey", "mfa"]`. The tests
that call the assignment functions directly use it, as `unit_of_work(env.db,
actor_ctx(…))` (P58).

---

### Task 1: Tenant isolation in `aalai_common`

**Files:**
- Create:
  - `shared/python/aalai_common/aalai_common/sql/0002_tenant_scope.sql`;
  - `shared/python/aalai_common/tests/test_tenant_scope.py`;
  - `tests/test_tenant_isolation.py`.
- Modify:
  - `aalai_common/{db,uow,access,testing,ids,subscriber}.py`;
  - `shared/python/aalai_common/tests/test_db.py`: valid tenant IDs, and the migration
    list gains `common:0002_tenant_scope`;
  - `shared/python/aalai_common/tests/test_outbox.py`: a valid tenant ID;
  - `shared/python/aalai_common/tests/test_basics.py`: the trailing-newline case;
  - `services/events/tests/test_events_service.py`: one test that pins how long a refused
    event holds back its subscriber (P43);
  - `services/user-profile/aalai_user_profile/principal.py`, which now re-exports
    `direct_user`.

**Interfaces:**
- Consumes: `Database`, `unit_of_work`, `platform_unit_of_work`, `subscriber_router`,
  `is_valid_id`, and Plan 4a's `direct_user` rule.
- Produces:
  - **`ids.py`.** `is_valid_id` matches with `fullmatch`, so `"ten_<ulid>\n"` is refused
    (P13).
  - **`0002_tenant_scope.sql`.**
    - `create domain aalai_tenant_id as text check (value ~ '^ten_[0-9A-HJKMNP-TV-Z]{26}$')`.
    - `create or replace function aalai_tenant_visible(row_tenant text)`:
      `row_tenant = nullif(current_setting('app.tenant_id', true), '')`, or
      `coalesce(current_setting('app.platform_scope', true), '') = 'on'`.
    - `aalai_tenant_writable(row_tenant text)`: `row_tenant = nullif(current_setting(
      'app.tenant_id', true), '') and coalesce(current_setting('app.platform_scope', true),
      '') <> 'on'`. A NULL tenant is never writable, and the platform scope never makes a
      row writable (P12, P42).
    - `aalai_self_visible(row_identity text)`: `row_identity = nullif(current_setting(
      'app.self_id', true), '')`.
  - **`db.py`.**
    - `Database.transaction(*, tenant_id=None)` raises `ValueError("invalid tenant id")`
      unless `tenant_id` is None or `is_valid_id(tenant_id, "ten")`. It does so before any
      connection is taken.
    - `_transaction(tenant_id, *, platform_scope, self_id=None, read_only=False)`:
      - a `self_id` together with a `tenant_id` or `platform_scope` raises
        `ValueError("the self scope stands alone")` before any connection is taken (P14);
      - with `self_id` it sets `app.self_id`, and with `self_id` or `read_only` it then
        runs `set transaction read only`.
  - **`uow.py`.**
    - `UoW.enter_tenant(tenant_id: str) -> None`:
      - validates as above;
      - sets `app.tenant_id` local to the transaction and sets `uow.tenant_id`;
      - is a no-op for the same tenant;
      - raises `RuntimeError` when another tenant is set, or inside platform or self scope.

      Event handlers use it, since `subscriber_router` opens their unit of work with no
      tenant.
    - `UoW.after_commit(fn: Callable[[], None]) -> None`:
      - `unit_of_work`, `platform_unit_of_work` and `self_unit_of_work` call each `fn` in
        order once the transaction has committed, and never after a rollback;
      - an exception from `fn` is logged on logger `aalai.uow` with its type, and
        swallowed.
    - `self_unit_of_work(db, ctx) -> Iterator[UoW]`:
      - only when `ctx.extra.get("access") == "self"` and `is_direct_user(ctx.principal)`,
        otherwise 403 `self_scope_denied`;
      - opens a read-only transaction with `app.self_id = ctx.principal.sub` and no tenant.
  - **`access.py`.**
    - `is_direct_user(principal: Principal | None) -> bool`: Plan 4a's rule (`kind ==
      "user"`, `sub` a `usr_` ID, `act` None, `client_id` None).
    - `direct_user(ctx: RequestContext = access(AccessClass.SELF)) -> RequestContext`
      answers 403 `user_required` ("Only a signed-in person may do this") unless the rule
      holds.
    - **The path tenant (P16).** For a TENANT route, after the header check and before
      deciding: when `request.path_params` has `tenant_id` and it differs from
      `ctx.tenant_id`, the answer is 403 `tenant_mismatch` ("The path names another tenant
      than X-AALAI-Tenant"), with no decision made.
      - When the path value is a valid `ten_` ID, `access()` first emits
        `security.detected` with data exactly `{"kind": "cross_tenant_attempt",
        "severity": "high", "tenant_id": <the header's>, "target_tenant_id": <the path's>,
        "via": "path"}`. It does so in its own `unit_of_work(db, ctx)`, so the envelope
        tenant is the header's.
      - A path value that is not an ID is client text, and is never emitted.
  - **`subscriber.py`.** `subscriber_router` turns a `ValueError` or a SQLAlchemy
    `IntegrityError` raised by a handler into 422 `invalid_event` ("The event could not be
    applied") (P43).
    - It logs at ERROR on `aalai.events`, with the event type and the handler name only.
    - The handler's transaction rolls back, and its inbox row with it.
  - **`testing.py`.**
    - `RLS_EXEMPT: dict[str, str]` names `event_outbox`, `events` and `audit_events`, each
      with the reason in the Deviations table.
    - `rls_census(conn, *, exempt=RLS_EXEMPT) -> list[str]` reports one line per problem,
      for every `public` table with a `tenant_id` column that is not in `exempt`:
      - RLS not enabled, or not forced;
      - the column's type is not `aalai_tenant_id`, or the column is nullable;
      - no `for select` policy calling `aalai_tenant_visible(tenant_id)`;
      - no `for all` policy whose `using` and `with check` call
        `aalai_tenant_writable(tenant_id)`;
      - any other permissive policy, unless it is `for select` and calls only
        `aalai_self_visible(<column>)`;
      - any policy that reads `current_setting` directly.

      Expressions are compared after removing PostgreSQL's deparse noise, that is
      parentheses and `::text` casts, so `aalai_tenant_visible((tenant_id)::text)` matches.
    - `tenant_routes(app) -> list[tuple[str, str, str]]` gives `(method, path, permission)`
      for every TENANT route, sorted.
  - **`tests/test_tenant_isolation.py` (repo).** For the common migrations alone, and for
    each `services/*/migrations` directory:
    - make a fresh database and apply common plus that service;
    - assert `rls_census(conn) == []`.

- [ ] **Step 1: Write failing tests** in `test_tenant_scope.py`:
  - `test_transaction_refuses_an_invalid_tenant_id`:
    - `''`, `"ten_X"`, `"usr_" + ulid`, `"ten_" + ulid + "\n"` and `"x'); drop table
      things; --"` each raise `ValueError`;
    - the pool's checked-out count is unchanged.
  - `test_pooled_connection_with_an_empty_tenant_sees_no_rows` (Review Focus 3):
    1. With `pool_size=1`, a probe table with a plain `text` tenant column gets a row whose
       tenant is `''` before RLS is enabled. Then RLS is forced, with the standard policy
       pair.
    2. One transaction for tenant A runs, then a transaction with no tenant runs on the
       same pooled connection. That second transaction sees 0 rows, and so does
       `set_config('app.tenant_id', '', true)`.
    3. Inserting `''` into an `aalai_tenant_id` column raises.
  - `test_platform_scope_reads_every_tenant_but_writes_none`: in `platform_unit_of_work`, a
    count sees A and B, and an insert, update or delete of either raises or touches 0 rows.
  - `test_null_tenant_rows_are_never_visible_or_writable` (Review Focus 3). A probe table
    has a nullable plain `text` tenant column, the standard pair, and a NULL-tenant row
    inserted before RLS is forced:
    - with no tenant, and with `''`: a count gives 0, an update or a delete touches 0
      rows, and an insert of a NULL-tenant row raises;
    - in `platform_unit_of_work`: the row is counted, but an update or a delete touches 0
      rows, and an insert raises.
  - `test_writes_need_the_rows_own_tenant`: under tenant A, inserting or updating a row of
    tenant B fails.
  - `test_self_scope_reads_only_the_persons_rows_and_cannot_write`:
    - a probe table with the standard pair plus `for select using
      (aalai_self_visible(identity_id))` holds rows for X and Y in two tenants;
    - `self_unit_of_work` as X sees exactly X's rows in both tenants, and an insert raises
      (read only);
    - with `ctx.extra["access"] = "tenant"`, or a principal that is not a direct user, it
      raises 403 `self_scope_denied`.
  - `test_self_scope_cannot_be_combined` (Review Focus 3): `_transaction(A,
    platform_scope=False, self_id=X)` and `_transaction(None, platform_scope=True,
    self_id=X)` raise `ValueError`, and the pool's checked-out count is unchanged.
  - `test_enter_tenant_once_per_transaction`:
    - entering A then A is fine;
    - entering A then B raises `RuntimeError`;
    - inside platform scope it raises;
    - after `enter_tenant(A)`, an insert of an A row succeeds.
  - `test_after_commit_runs_only_after_commit`:
    - the callbacks run in order, after a row is visible from another connection;
    - a raised exception rolls back, and they do not run;
    - a callback that raises is logged on `aalai.uow`, and the commit stands.
  - `test_path_tenant_must_match_the_header` (Review Focus 3). It runs on an app with the
    TENANT route `GET /t/{tenant_id}` and a `StaticAuthz` that counts its calls:
    - the header's own tenant in the path passes;
    - another valid `ten_` gives 403 `tenant_mismatch` with no decide call, and the outbox
      holds one `security.detected` whose data has exactly the five keys above;
    - `"abc"` gives 403 `tenant_mismatch`, and no event.
  - `test_handler_value_errors_are_422_never_500` (Review Focus 5): handlers that raise
    `ValueError` and `IntegrityError` give 422 `invalid_event`. The inbox has no row for
    the event, so a corrected redelivery is handled.
  - `test_direct_user_rule`: Plan 4a's cases, moved here. user-profile's
    `test_me_requires_a_direct_user` still passes unchanged.
  - `test_rls_census_reports_each_gap`:
    - seven probe tables each miss one requirement, and give seven lines: not forced; a
      nullable `aalai_tenant_id` column; a plain `text` column; no read policy; no write
      policy; an extra `for select using (true)` policy; an extra restrictive policy
      reading `current_setting` (a permissive one would also trip the extra-policy rule);
    - a compliant table, one with a select-only `aalai_self_visible(identity_id)` policy,
      and one with a restrictive policy give none.
  - `test_tenant_routes_lists_only_tenant_routes`: on an app with one route of each class,
    only `("GET", "/t/{tenant_id}", "tenant.read")` is listed.
  - In `test_basics.py`: `test_is_valid_id_refuses_a_trailing_newline`.
    `is_valid_id(new_id("ten") + "\n", "ten")` is False.
  - In `tests/test_tenant_isolation.py`: `test_every_tenant_table_forces_rls` (Review
    Focus 3).
  - In events' `test_events_service.py`:
    `test_a_refused_event_holds_back_its_subscriber_until_it_dead_letters` (Review Focus 1
    and 5). It pins the delay that P43 states, on Plan 1's deliverer, so it passes as soon
    as it is written:
    1. `authorization` subscribes, and two events reach it from one publish. Its stand-in
       answers the first with 422 `invalid_event` and the second with 200.
    2. On the test clock, the deliverer posts the first 8 times, at 0, 2, 6, 14, 30, 62,
       126 and 254 s from its first attempt, and posts nothing else meanwhile.
    3. The 8th attempt dead-letters the first, with one `events.dead_lettered` audit.
    4. The next run delivers the second.
- [ ] **Step 2–4:** FAIL → implement → PASS (`.venv/bin/pytest shared tests/test_tenant_isolation.py services/user-profile services/events -q`).
- [ ] **Step 5:** Commit `feat(common): tenant scope that cannot leak, a self scope, and an RLS census`.

No console change: nothing new can be called yet.

---

### Task 2: Decisions, the caller's side, in `aalai_common`

**Files:**
- Create: `shared/python/aalai_common/tests/test_decisions.py`.
- Modify:
  - `aalai_common/{access,app}.py`;
  - `shared/python/aalai_common/tests/test_app.py`:
    `test_service_authz_caches_decisions` passes `shared_kv=MemoryKV()`, since without a
    shared KV nothing is cached.

**Interfaces:**
- Consumes: `ServiceClient`, `KV` (`get`, `set`, `setnx`), `app.state.shared_kv`,
  `new_ulid`, `is_valid_id`, `Forbidden`.
- Produces:
  - **`Decision`** (P40):
    - `allow: StrictBool`, `reason: StrictStr` (1–100 characters), `obligations:
      list[Obligation] = []` and `ttl_s: StrictInt | None = None` (≥ 0);
    - an `Obligation` has `type: StrictStr`, and may carry other keys;
    - a `scope` obligation must be exactly `{"type", "branch_ids", "department_ids"}`,
      each a list of at most 100 IDs valid for `brn_` and `dpt_` respectively, or the
      decision does not validate;
    - other top-level keys are ignored.
  - **`AuthzGenerations(shared_kv: KV)`** (P39):
    - `.current(subject: str, tenant_id: str | None) -> tuple[str, str] | None` gives the
      values of `authz:gen:sub:<subject>` and `authz:gen:ten:<tenant>`, with `"-"` for no
      tenant.
      - A missing key gets `setnx(key, new_ulid(), 86400)`, and the stored value is read
        back.
      - Any KV error, or a value still missing, returns None.
    - `.bump_subject(identity_id: str) -> bool` and `.bump_tenant(tenant_id: str) -> bool`
      set `new_ulid()` with `ttl_s=86400`.
      - They retry once on a KV error.
      - On a second failure, they log ERROR on `aalai.authz` (`"generation bump failed:
        %s"`, with only `"subject"` or `"tenant"` as the argument) and return False.
      - They never raise.
  - **`ServiceAuthz(client, kv: KV, shared_kv: KV | None = None, ttl_s: int = 30)`.**
    - For a check without `resource`, it reads the generations once, before the lookup
      (P39, ruling P7):
      - with no shared KV, or when `.current` returns None, the cache is neither read nor
        written for that call, and authorization is asked;
      - otherwise the key is
        `f"authz:v2:{sub}:{act or '-'}:{client_id or '-'}:{tenant or '-'}:{permission}:{gen_sub}:{gen_ten}"`;
      - a hit that validates as `Decision` is returned, and a value that does not is a
        miss;
      - the fill uses that same key, so a bump between the read and the fill leaves the
        new entry unreachable.
    - A decision is stored only when it came from authorization and its `ttl_s` is not 0,
      for `min(self.ttl_s, decision.ttl_s)` s, or `self.ttl_s` when `ttl_s` is None.
    - A KV error on the lookup or the fill means no cache for that call, never a failure.
    - Errors become denials, and are never cached:
      - an `AalaiError` with status ≥ 500 (the client turns no answer into 503) gives
        `Decision(allow=False, reason="authz_unavailable")`;
      - any other `AalaiError` (a 4xx), a body that does not validate as `Decision`
        (including `None` for an empty body, and a JSON array), or any other exception
        (a `JSONDecodeError` from a non-JSON 2xx, for example) gives `authz_error`. It is
        logged at ERROR on `aalai.authz` with the status and code, or with the exception's
        type.
  - **`create_service`** builds the default `ServiceAuthz(…, service_kv,
    shared_kv=shared_kv)` and sets `app.state.authz_generations =
    AuthzGenerations(shared_kv)`.
  - **`access(cls, permission=None, *, services=(), application_tokens=False,
    scoped=False)`**:
    - `scoped=True` is allowed only for TENANT (else `ValueError`).
    - After an allow, for each obligation:
      - `{"type": "scope", …}` sets `ctx.extra["scope"] = {"branch_ids": [...],
        "department_ids": [...]}` on a scoped route, and gives 403 `forbidden` with reason
        `scoped_role_not_accepted` elsewhere;
      - any other type gives 403 `forbidden`, reason `unsupported_obligation`.
    - A tenant-wide allow sets `ctx.extra["scope"] = None`.
  - **`in_scope(ctx, *, branch_id=None, department_id=None) -> bool`** (P44):
    - True when `ctx.extra["scope"]` is None (tenant-wide);
    - otherwise True only when `branch_id` is listed in `branch_ids`, or `department_id`
      in `department_ids`;
    - False when neither ID is given.

    Callers pass the target record's own IDs, never values taken only from a request
    body.
  - **`require_in_scope(ctx, *, branch_id=None, department_id=None) -> None`**: 403
    `outside_scope` unless `in_scope`.
  - **`StaticAuthz(rules, *, scopes: dict[tuple[str, str], dict] | None = None)`** returns
    the scope obligation for a listed `(subject, tenant)`.

- [ ] **Step 1: Write failing tests** in `test_decisions.py`. They use a fake client that
  counts calls, and move the `MemoryKV` clock by monkeypatching `aalai_common.kv._now`, as
  `test_memory_kv_ttl_and_setnx` does:
  - `test_decisions_are_cached_per_principal_client_and_tenant`: each change of `sub`,
    `act`, `client_id`, tenant or permission is a new call; the same request again is not.
  - `test_generation_bump_invalidates_cached_decisions` (Review Focus 1): an allow is
    cached; after `bump_subject(sub)` the next check calls again, and likewise after
    `bump_tenant(t)`; another subject's and another tenant's entries are untouched.
  - `test_a_bump_during_an_in_flight_decide_is_not_cached_over` (Review Focus 1): the fake
    client bumps the subject's generation while it answers an allow. The next check calls
    again.
  - `test_unreadable_generation_never_serves_a_cached_allow` (Review Focus 1 and 4; ruling
    P7). It uses two KV objects. An allow is cached in the service KV, then only the shared
    KV's reads of `authz:gen:` keys raise:
    - with the client answering a deny, the next check makes one call and denies;
    - with the client down, the next check gives `authz_unavailable`;
    - nothing is written to the service KV while the shared KV fails.
  - `test_lost_generation_key_never_revives_an_old_entry`: an allow is cached, then the
    subject's generation key is deleted. The next check calls again, and the new
    generation is neither `"0"` nor the old value.
  - `test_failed_bump_is_retried_once_then_logged`:
    - a shared KV whose `set` raises once gives True, after one retry;
    - one that raises twice gives False, and one ERROR record on `aalai.authz` whose only
      argument is `"subject"`.
  - `test_cached_allow_never_outlives_the_assignment_expiry` (Review Focus 1):
    - a decision with `ttl_s=2` is stored with a 2 s TTL, and is gone after it;
    - `ttl_s=0` is not cached.
  - `test_authz_errors_fail_closed` (Review Focus 4). Each case below gives `allow False`
    with the reason shown, and is never cached. A route answers 403 `forbidden` with
    `details.reason`, never authorization's own status and never a 500:

    | Client behaviour | Reason |
    |---|---|
    | 503, or connection refused | `authz_unavailable` |
    | 401, 403, 404 or 422 | `authz_error` |
    | `{"allow": "yes", "reason": "role"}`, `{"allow": 1, "reason": "role"}`, `{"allow": true}`, or `[]` | `authz_error` |
    | `{"allow": true, "reason": "role", "ttl_s": -1}`, or `"ttl_s": "7"` | `authz_error` |
    | a scope obligation whose `branch_ids` is a string, or holds a `dpt_` ID | `authz_error` |
    | a 200 with a non-JSON body, or with an empty body | `authz_error` |
    | the client raising `RuntimeError` | `authz_error` |
  - `test_kv_errors_disable_the_cache_but_not_the_decision`:
    - a service KV that raises on every call, with a working shared KV, still lets an
      allow through, and nothing is cached;
    - so does a shared KV that raises on every call.
  - `test_scope_obligation`:
    - a scoped route gets `ctx.extra["scope"] == {"branch_ids": [B], "department_ids":
      []}`;
    - an unscoped route gets 403 `forbidden`, reason `scoped_role_not_accepted`;
    - an unknown obligation type gets `unsupported_obligation`;
    - `require_in_scope` refuses another branch, another department and a call with no ID,
      each with `outside_scope`;
    - an obligation with two empty lists puts nothing in scope.
  - `test_scoped_is_only_for_tenant_routes`: `access(AccessClass.SELF, scoped=True)` and
    `access(AccessClass.PLATFORM, "platform.tenants.read", scoped=True)` raise `ValueError`.
- [ ] **Step 2–4:** FAIL → implement → PASS (`.venv/bin/pytest shared -q`).
- [ ] **Step 5:** Commit `feat(common): decisions that drop their cache on change and never fail open`.

No console change: no decision service runs yet.

---

### Task 3: The authorization service and the decision API

**Files:**
- Create:
  - `shared/security/authorization-policy.json`;
  - `services/authorization/pyproject.toml`;
  - `migrations/0001_authorization.sql`;
  - `aalai_authorization/{__init__,settings,main,policy,engine,local_authz,assignments,handlers,internal_api,api_permissions}.py`;
  - `tests/{conftest,test_policy,test_decide,test_tenant_events,test_routes}.py`.
- Modify:
  - `scripts/services.conf` and `tests/test_scripts.py`;
  - `.github/workflows/ci.yml` (add `-e services/authorization` to the install line);
  - `FEATURES.md` (the component row only);
  - `scripts/build_api_collection.py` (`SERVICES`, `DEFAULT_CALLER`, and decide's body in
    `BODIES`), `tests/test_api_collection.py`, and `documentation/api/`, regenerated (Step
    convention);
  - the console: `static/index.html`, `static/app.js`, `static/status.js`,
    `tests/test_dev_console.py` and `tests/test_features.py`.

**Interfaces:**
- Consumes:
  - `create_service`, `serve`, `access` and `unit_of_work` (Plan 1, as Tasks 1 and 2
    extend them);
  - `UoW.enter_tenant`, `UoW.after_commit`, `direct_user` and `rls_census` (Task 1);
  - `AuthzGenerations` and `Decision` (Task 2).
- Produces:
  - **The package.** `__version__ = "0.1.0"`, `SERVICE_NAME = "authorization"`,
    `MIGRATIONS_DIR`. The pyproject name is `aalai-authorization`.
  - **`AuthorizationSettings(ServiceSettings)`** has:
    - `policy_path: Path = REPO_ROOT / "shared/security/authorization-policy.json"`;
    - `max_assignments_per_identity: int = 20` and `max_custom_roles: int = 50`.
  - **`build_app(settings: AuthorizationSettings, *, kv=None, verifier=None,
    clock=time.time) -> FastAPI`.** Later tasks add optional keyword arguments only.
    `settings` is annotated because `scripts/build_api_collection.py` reads the settings
    class from it (Global Constraints, API reference).
    - It loads the catalog first. A bad policy file raises `ValueError`, so the service
      never starts on one.
    - Its `event_handlers` are closures over the app, which read
      `app.state.authz_generations` when called, as user-profile's
      `user_registered_handler(accounts)` closure does. Its `subscriptions` are the same
      types, as a literal list.
    - After `create_service`, it sets `app.state.catalog`, `app.state.clock = clock` and
      `app.state.authz = LocalAuthz(app.state.db, catalog, clock)`, since the database only
      exists once `create_service` has made it.
  - **The policy file.**
    - Its shape is `{"version": 1, "permissions": {name: {"class", "description",
      "delegable"?, "user_only"?}}, "roles": {code: {"class", "name", "permissions",
      "holders"}}, "guardian_scope": [...]}`.
    - The permissions and roles are the two tables at the end of this task.
  - **`policy.py`.**
    - `RoleDef(code: str, role_class: str, name: str, permissions: frozenset[str],
      holders: frozenset[str])`, a frozen dataclass.
    - `PolicyCatalog.load(path) -> PolicyCatalog` raises `ValueError` with the first
      problem:
      - `version` is not 1;
      - a permission class other than `tenant`, `platform` and `person`, or a role class
        other than `tenant`, `platform` and `implicit`;
      - a role permission missing from `permissions`, or of another class than the role's
        (an `implicit` role holds none);
      - `holders` empty, or not a subset of `["user", "agent", "application"]`;
      - `delegable` on a permission that is not of the `person` class, or `user_only` on
        one that is not of the `tenant` class;
      - `guardian_scope` not a subset of the `person` permissions;
      - a name that does not match `^[a-z]+(\.[a-z_]+)+$`, or a code that does not match
        `^[a-z][a-z0-9_]{2,39}$`.
    - `.permission_class(name) -> str | None`, `.role(code) -> RoleDef | None`,
      `.tenant_permissions() -> frozenset[str]`, `.delegable() -> frozenset[str]`,
      `.user_only() -> frozenset[str]` and `.guardian_scope: frozenset[str]`.
  - **Tables (0001).** Every tenant table has the standard pair, and its `tenant_id` is
    `aalai_tenant_id not null`.
    - `tenant_states(tenant_id aalai_tenant_id primary key, status text not null check
      (status in ('active','suspended')), status_version integer not null,
      owner_bootstrapped_at timestamptz, created_at …, updated_at …)`.
    - `custom_roles(id text primary key, tenant_id aalai_tenant_id not null, name text not
      null, name_key text not null, permissions text[] not null, created_by text not null,
      created_at …, updated_at …, unique (tenant_id, name_key))`. `name_key` is the name in
      NFC, case-folded (Task 6 writes it).
    - `role_assignments(id text primary key, tenant_id aalai_tenant_id not null,
      identity_id text not null, role text not null, branch_id text, department_id text,
      expires_at timestamptz, granted_by text not null, created_at …, revoked_at
      timestamptz, revoked_by text, revoke_reason text, check (branch_id is null or
      department_id is null))`. `role` holds a system role code or a `rol_` ID.
      - A unique index on `(tenant_id, identity_id, role, coalesce(branch_id, ''),
        coalesce(department_id, '')) where revoked_at is null`.
      - The index `(tenant_id, identity_id) where revoked_at is null`.
      - Also the policy `role_assignments_self for select using
        (aalai_self_visible(identity_id))`.
    - `platform_role_assignments(id text primary key, identity_id text not null, role
      text not null check (role = 'platform_admin'), granted_by text not null, created_at
      …, revoked_at timestamptz, revoked_by text)`, with a unique index on `(identity_id)
      where revoked_at is null`.
    - `decision_log(id text primary key, tenant_id aalai_tenant_id not null, subject_id
      text not null, subject_kind text not null, client_id text, permission text not null,
      resource_type text, resource_id text, allow boolean not null, reason text not null,
      caller text not null, request_id text, decided_at timestamptz not null default
      now())`, with the index `(tenant_id, id desc)` for Task 6's newest-first pages. The
      `dec_` ID is minted after the transaction's `now()`, so `decided_at` order can differ
      from ID order. Nothing in this plan filters or orders by `decided_at`, so it has no
      index.
    - `global_decision_log`, with the same columns but no `tenant_id`, and no index but its
      primary key, since no route lists it. It has no tenant column, so it has no RLS
      (P42).
  - **`engine.py`.**
    - `Resource` and `DecideRequest` (both `extra="forbid"`): `principal: Principal`,
      `permission: str`, `tenant_id: str | None = None` and `resource: Resource | None =
      None`. Every identifier is validated as P41 says, and anything else is a 422.
    - `decide(conn, catalog, request, *, now: datetime) -> Decision` is §4's PolicyEngine
      seam (P1): the subject, the action, the resource, and the context (the tenant and
      `now`). It does pure reads, in this order:
      1. The permission is unknown → `unknown_permission`.
      2. The principal is application-bound → `application_bound`.
      3. `act` is set → `on_behalf_of_not_permitted`.
      4. The `sub` prefix does not match `kind` (`usr_` for user, `agt_` for agent, `app_`
         for application) → `invalid_principal`.
      5. A `user_only` permission for a kind other than user → `user_only_permission`
         (P48).
      6. **Tenant class.**
         - No tenant → `tenant_required`.
         - No active assignment for the subject in the tenant (one is active when it is not
           revoked and `expires_at` is null or later than `now`), or no `tenant_states`
           row → `not_a_member` (P50).
         - A suspended tenant → `tenant_suspended`.
         - `resource.tenant_id` is given and differs → `cross_tenant`.
         - Otherwise collect the permissions of every active assignment's role. System
           roles come from the catalog, and count only when their holders include the
           principal's kind. Custom roles come from `custom_roles`.
           - Granted by a tenant-wide assignment → allow, reason `role`.
           - Granted only by scoped ones:
             - with a `resource.branch_id` or `department_id`, allow when it is in scope
               (P44), else deny `outside_scope`;
             - without one, allow with the obligation `{"type": "scope", "branch_ids":
               [...], "department_ids": [...]}`, the sorted IDs of the granting
               assignments.
           - Not granted at all → `no_role`.
      7. **Platform class.**
         - A tenant is given → `tenant_not_expected`.
         - `"mfa"` is not in `amr` → `mfa_required` (P51).
         - An active platform assignment, for a user → allow, reason `platform_role`.
         - Otherwise → `no_role`.
      8. **Person class** → `invalid_resource` until Task 11.
    - `ttl_s` on an allow is `min(30, floor(seconds to the earliest expires_at among the
      granting assignments))`, and 30 when none expires (P8). On a denial it is 30.
    - `record(uow, request, decision, *, caller: str) -> None`:
      - inserts the log row (`dec_`): into `decision_log` when the request has a tenant
        (the unit of work is that tenant's), and into `global_decision_log` otherwise;
      - on a denial, audits `authorization.decision.denied` (resource
        `permission`/<name>, result `denied`, reason, details `{"caller"}`), with the
        decided principal as actor and its `act` as `on_behalf_of`, through a copy of the
        context so the request's own record keeps the calling service;
      - on `cross_tenant`, also emits `security.detected` with data exactly `{"kind":
        "cross_tenant_attempt", "severity": "high", "tenant_id", "target_tenant_id",
        "via": "resource"}`.
  - **`POST /internal/v1/decide`** (INTERNAL, any service).
    - It takes `DecideRequest` and answers `{"allow", "reason", "obligations", "ttl_s"}`.
    - It runs `decide` plus `record` in one `unit_of_work(…,
      tenant_id=request.tenant_id)`.
    - A body that does not validate → 422, and nothing is logged or audited. The caller
      turns that into `authz_error`.
  - **`LocalAuthz(db, catalog, clock)`.** `.check(principal, permission, tenant_id,
    resource=None) -> Decision` does the same as the route: `decide` plus `record`, in its
    own committed unit of work, with caller `authorization` and no cache.
    - So each of authorization's own TENANT and PLATFORM routes logs its decision before
      the route's body runs (P59).
    - A route that writes a grant re-checks the actor in the write's own transaction
      (P58).
    - A request that does not validate gives `Decision(allow=False, reason="authz_error")`.
    - Its unit of work runs in `RequestContext.system("authorization")`, since `access()`
      calls `check` with no context. So its log row and its denial audit carry a `sys-`
      request ID, and no IP or user agent. The request audit still records the route's 403
      with the request's own ID, IP and user agent.
  - **`assignments.py`, the part this task needs.**
    - `assign_role(uow, catalog, gens: AuthzGenerations, *, tenant_id, identity_id, role,
      granted_by, now, branch_id=None, department_id=None, expires_at=None) -> dict`:
      - `granted_by` is the actor's AALAI ID, or `"service:tenancy"`, which is allowed only
        when `uow.ctx.is_system` (otherwise `RuntimeError`);
      - it inserts the row (`ras_`), emits `role.assigned` with data exactly
        `{"assignment_id", "tenant_id", "identity_id", "role", "branch_id",
        "department_id", "expires_at"}`, and audits `authorization.role.assigned`
        (resource `role_assignment`/`ras_…`, details `{"role", "scoped"}`, where the role
        is a system code or a `rol_` ID);
      - it registers `after_commit` for `gens.bump_subject(identity_id)`;
      - an active duplicate → 409 `already_assigned`.

      Task 5 adds the checks around it. This task's callers already pass values that those
      checks accept: tenant-wide owners, `new_id("brn")` and `new_id("dpt")` scopes, and
      expiries at least 60 s ahead.
  - **Handlers.** Each checks `source == "tenancy"`, else 422 `source_mismatch`, and
    validates the whole event before any SQL (P43).
    - `tenant.created`, with data `{"tenant_id", "business_id", "owner_id", "plan"}`:
      - the rules: `tenant_id` a `ten_` ID equal to `event.tenantid`; `business_id` a
        `biz_` ID with `tenant_id == "ten_" + business_id[4:]`; `owner_id` a `usr_` ID; and
        `plan` matching `^[a-z][a-z0-9_]{1,31}$`. Otherwise 422 `invalid_tenant_event`.
      - It:
        1. calls `enter_tenant`, and inserts `tenant_states` (active, version 0) on
           conflict do nothing. When it inserts, it audits `authorization.tenant.recorded`
           (resource `tenant`/`ten_…`, details `{"status": "active"}`);
        2. if `owner_bootstrapped_at` is null, calls `assign_role(…, owner,
           "business_owner", granted_by="service:tenancy")` and sets it;
        3. after commit, calls `gens.bump_tenant`. `assign_role` already bumps the owner.
    - `tenant.status_changed`, with data `{"tenant_id", "status", "previous_status",
      "version"}`:
      - the rules: the tenant as above; both statuses `active` or `suspended`; and
        `version` an int of at least 1. Otherwise 422 `invalid_tenant_event`;
      - it applies only when `version` is higher than `status_version`, and inserts the row
        (with that status and version) when it is missing (P22);
      - a change audits `authorization.tenant.status_applied` (resource `tenant`/`ten_…`,
        details `{"status", "version"}`), and after commit calls `gens.bump_tenant`.
  - **`GET /v1/permissions`** (`direct_user`) → `{"permissions": [{"name", "class",
    "description", "delegable", "user_only"}], "roles": [{"code", "class", "name",
    "permissions", "holders"}]}` from the catalog.
  - **Wiring.**
    - `services.conf` gains `authorization|8106|aalai_authorization.main` after
      user-profile and before gateway.
    - FEATURES Components row: ``| `aalai-authorization` | PF-06 Authorization | 0.1.0 |
      In progress (Plan 3) | 0.4.0-alpha.3 |``. The `authorization` row leaves "Planned
      components".
    - `scripts/build_api_collection.py` (P37):
      - `SERVICES` gains `"authorization": (8106, "PF-06 Authorization")` after
        `user-profile`;
      - `DEFAULT_CALLER` gains `"authorization": "user-profile"`, the caller the
        collection uses for `POST /internal/v1/decide`, which is open to every service. The
        console and Task 12 decide as user-profile too. Without the entry, building the
        collection raises `KeyError`;
      - `BODIES` gains `("POST", "/internal/v1/decide")` with the body of the console's
        check "A decision without a tenant is denied" (below), so the collection's request
        answers 200 with `allow` false and reason `tenant_required`. A body sampled from
        `DecideRequest` is a 422, which fails the request's 2xx test (Global Constraints,
        API reference).
  - **Console.**
    - An "Authorization" tab with `CALLS.permissionCatalog: () => mine("GET",
      "/v1/permissions")`.
    - A "Decide" form, `CALLS.decide`: target `authorization`, "Act as", `POST
      /internal/v1/decide`, with the principal prefilled from the signed-in person.
    - What's built, in `checkSignedIn` with `needsSession`, before "Sign out": "Permission
      catalog (GET /v1/permissions)". It passes when the answer is 200 and `tenant.read`
      is listed.
    - What's built, outside sign-in: "A decision without a tenant is denied". As
      user-profile it posts `{"principal": {"sub": "usr_" + 26 zeros}, "permission":
      "tenant.read"}`, and passes when the answer is 200 with `allow` false and reason
      `tenant_required`.

**The permissions (policy file).**

| Class | Permissions |
|---|---|
| tenant | `tenant.read`, `tenant.configure`, `tenant.ownership.manage`, `tenant.apps.read`, `tenant.apps.manage`, `tenant.usage.read`, `branch.read`, `branch.configure`, `role.read`, `role.assign`, `role.manage`, `decision.read` |
| platform | `platform.tenants.read`, `platform.tenants.manage`, `platform.roles.read`, `platform.roles.assign` |
| person (all `delegable`) | `person.account.read`, `person.account.manage`, `person.consent.read`, `person.consent.decide`, `person.notifications.read` |

`user_only` is set on `role.assign`, `role.manage` and `tenant.ownership.manage` (P48).
`guardian_scope` lists all five person permissions.

**The system roles.**

| Code | Class | Holders | Permissions |
|---|---|---|---|
| `business_owner` | tenant | user | every tenant permission |
| `business_admin` | tenant | user | every tenant permission except `tenant.ownership.manage` |
| `branch_manager` | tenant | user | `branch.read`, `branch.configure`, `role.read` |
| `employee` | tenant | user | `tenant.read`, `branch.read` |
| `developer` | tenant | user | `tenant.read`, `tenant.apps.read`, `tenant.apps.manage` |
| `ai_agent` | tenant | agent, application | none |
| `platform_admin` | platform | user | every platform permission |
| `individual_user` | implicit | user | none (the person-class `self` rule) |

- [ ] **Step 0:** `.venv/bin/pip install -e services/authorization`.
- [ ] **Step 1: Write failing tests**:
  - In `test_policy.py`:
    - `test_policy_file_is_valid`: the shipped file loads.
      `tenant_permissions()` is exactly the twelve names above. Each role's permissions
      and holders equal the tables. `user_only()` is exactly the three names above, and
      `guardian_scope` the five person permissions.
    - `test_policy_problems_are_refused`: one bad file per loader rule above, each
      raising `ValueError` that names the problem.
    - `test_build_app_refuses_a_bad_policy_file`.
  - In `test_decide.py`, each tenant gets an active `tenant_states` row first, and
    assignments are made through `assign_role` in a system unit of work
    (`granted_by="service:tenancy"`), at `now = T`. So Task 5's checks, which lock that
    row, leave these tests unchanged:
    - `test_owner_employee_and_stranger`: the owner gets `role` for `tenant.configure`;
      the employee gets `no_role` for it; a stranger gets `not_a_member`; another tenant
      gets `not_a_member`.
    - `test_unknown_permission_is_denied` (Review Focus 4):
      - `tenant.raed` and `platform.everything` → `unknown_permission`;
      - a misspelt permission never allows, even for an owner.
    - `test_principal_rules`: an application-bound token → `application_bound`; an `act`
      token → `on_behalf_of_not_permitted`; `sub="biz_…"` and `kind="agent"` with a
      `usr_` sub → `invalid_principal`.
    - `test_user_only_permissions_need_a_user` (P48):
      - an `agt_` holding a custom role row with `role.assign` (inserted directly) gets
        `user_only_permission` for `role.assign`;
      - an `agt_` given `business_admin` by a direct insert gets `no_role` for
        `tenant.read`, because system roles whose holders exclude agents are skipped.
    - `test_tenant_rules`:
      - no tenant → `tenant_required`;
      - a valid `ten_` with no row → `not_a_member`;
      - a suspended tenant gives a member `tenant_suspended` and a stranger `not_a_member`
        (P50);
      - a differing `resource.tenant_id` → `cross_tenant`, which emits
        `security.detected` with data exactly the five keys above, and `no_aalai_ids` of
        that data is True: its two `ten_` IDs are not identity IDs.
    - `test_scoped_assignments` (P44):
      - a `branch_manager` for `brn_A` gets an allow with the obligation `{"type":
        "scope", "branch_ids": [brn_A], "department_ids": []}`;
      - with `resource.branch_id` `brn_B`, or with only a `resource.department_id` →
        `outside_scope`;
      - a second, tenant-wide assignment removes the obligation;
      - a department-only assignment for `dpt_X` gives the obligation with `branch_ids`
        `[]` and `department_ids` `[dpt_X]`;
      - for it, `resource.department_id` `dpt_Y` → `outside_scope`, a resource with only a
        `branch_id` → `outside_scope`, and `dpt_X` → allow, reason `role`.
    - `test_expired_assignments_grant_nothing`: assigned at T to expire at T+60, the
      decision at T+60 is `not_a_member`.
    - `test_decision_ttl_stops_at_the_earliest_expiry`: for that assignment, deciding at
      T+52.5 gives `ttl_s` 7, and at T+59.5 gives 0. With no expiry it is 30.
    - `test_platform_rules`:
      - a platform admin (a row inserted directly) with `amr ["passkey", "mfa"]` gets
        `platform_role`;
      - without `mfa` → `mfa_required`;
      - with a tenant → `tenant_not_expected`;
      - a non-admin → `no_role`.
    - `test_every_decision_is_logged_and_denials_audited`:
      - one log row per call: in `decision_log` for a tenant decision, visible under that
        tenant only, and in `global_decision_log` for a platform decision;
      - one `authorization.decision.denied` record per denial, whose `actor_id` is the
        principal, whose `resource_type` is `permission` and `resource_id` the permission,
        and whose details are exactly `{"caller"}`, with no AALAI ID.
    - `test_decide_route_validates_its_body` (Review Focus 4). Each of these → 422, with no
      log row and no audit record:
      - an extra field; a 101-character permission; `""` or `"Tenant Read"` as the
        permission;
      - `sub` `"+919800000000"` or `"a@example.test"`; `client_id` `"x y"`;
      - `tenant_id` `"ten_X"` or `"ten_" + ulid + "\n"`;
      - `resource.type` `"Person!"`, `resource.id` `"+919800000000"`,
        `resource.tenant_id` a `biz_` ID, `resource.branch_id` a `dpt_` ID, and an extra
        resource key.

      A body with no `tenant_id` and no `resource` is valid: both default to None.
  - In `test_tenant_events.py`:
    - `test_tenant_created_makes_the_owner`:
      - `role.assigned` is emitted with data exactly the seven keys, role
        `business_owner`, and `branch_id`, `department_id` and `expires_at` null;
      - `authorization.tenant.recorded` (resource `tenant`/`ten_…`) and
        `authorization.role.assigned` (resource `role_assignment`/`ras_…`) are audited,
        their details holding no AALAI ID;
      - the owner gets `role` for `tenant.read`.
    - `test_tenant_created_is_idempotent_and_grants_the_owner_once`:
      - the owner's assignment is revoked by setting `revoked_at` directly, since the
        revoke route arrives in Task 5;
      - a second, distinct `tenant.created` for the tenant then grants nothing;
      - the same event again → `{"handled": []}`.
    - `test_tenant_events_from_another_source_rejected`: source `user-profile` → 422
      `source_mismatch`, and nothing is written.
    - `test_malformed_tenant_events_are_422_never_500` (Review Focus 5). Each of these →
      422 `invalid_tenant_event`, with nothing written:
      - `tenant_id` `"ten_X"` or `"ten_" + ulid + "\n"`, or one that differs from
        `event.tenantid`;
      - a `business_id` that does not derive the `tenant_id`; an `agt_` `owner_id`;
      - status `"deleted"`; `version` `"2"` or 0; a missing key.
    - `test_owner_bootstrap_clears_a_cached_denial` (Review Focus 5):
      1. The owner's `probe_app` request gets 403 with reason `not_a_member`, and that
         denial is cached: a second request makes no decide call.
      2. `tenant.created` is delivered.
      3. The owner's next `probe_app` request is allowed, with no wait.
    - `test_suspension_refuses_a_cached_allow_on_the_next_request` (Review Focus 1):
      1. `probe_app` caches the owner's allow for `tenant.read`: a second request makes no
         decide call.
      2. `tenant.status_changed` to `suspended`, version 1, is delivered.
      3. The next request makes one decide call and gets 403 `tenant_suspended`.
      4. `active` at version 2 is delivered, and the next request is allowed.
    - `test_status_changes_apply_in_version_order` (Review Focus 5):
      - `suspended` at version 2, delivered before `active` at version 1, leaves the
        tenant suspended; `active` at version 3 reactivates it;
      - the same version delivered twice applies once, with one
        `authorization.tenant.status_applied` record;
      - `suspended` at version 1 delivered before `tenant.created` leaves the row
        suspended. `tenant.created` still grants the owner, who then gets
        `tenant_suspended`.
    - `test_subscriptions`: `app.state.subscriptions == ["tenant.created",
      "tenant.status_changed"]`.
    - `test_all_routes_classified`: `unclassified_routes(app) == []`.
  - In `test_routes.py`:
    - `test_permission_catalog_route`: 200. It lists 21 permissions: `tenant.read` has
      class `tenant`, `person.account.read` is `delegable`, and `role.assign` is
      `user_only`. It lists 8 roles, and `individual_user` has class `implicit`.
    - `test_every_self_route_refuses_non_direct_users`: for every SELF route in
      `app.routes`, with `{}` bodies, agent, application-bound and `act` tokens → 403
      `user_required`. The census fails if a new route is missed, so later tasks' SELF
      routes join it on their own.
    - `test_no_route_opts_in_to_application_tokens`.
  - In `tests/test_scripts.py`:
    - the start-order test becomes
      `test_services_conf_lists_events_audit_identity_authentication_user_profile_authorization_gateway_in_start_order`;
    - the migrate-all test also expects `aalaipf_authorization_test_unit` with table
      `role_assignments`.
  - `tests/test_tenant_isolation.py` now also covers authorization, with no change to it.
  - `tests/test_api_collection.py` now also covers authorization. Once the generator has
    run (Step convention), `API.md` has the section
    ``## PF-06 Authorization (`authorization`, port 8106, 2 endpoints)``, and its
    `POST /internal/v1/decide` row says "Internal: any platform service". It gains
    `test_no_internal_request_sends_a_sampled_body`: in the `marked` collection, where
    every body sampled from a schema is `SAMPLE`, no request sent through the console's
    proxy (`{{console}}/api/call`) has `SAMPLE` as its `body`. The fourteen internal
    requests of v0.3.0 pass, since each has a written body or none. Decide's request fails
    it until its `BODIES` entry exists, and Tasks 4 and 11's internal routes would fail it
    without theirs.
  - In the console:
    - `test_authorization_tab_reads_the_catalog_and_decides` (`test_dev_console.py`): the
      section `data-title="Authorization"` has exactly the calls `{permissionCatalog,
      decide}`; `app.js` holds `permissionCatalog: () => mine("GET", "/v1/permissions")`,
      and `decide` targets `authorization` with `POST /internal/v1/decide`.
    - `test_plan_3_checks_run_before_sign_out` (`test_features.py`): each listed check's
      `needsSession("<name>"` comes before `needsSession("Sign out`. This task lists
      "Permission catalog (GET /v1/permissions)", and later tasks add theirs.
- [ ] **Step 2–4:** FAIL → implement → PASS (`.venv/bin/pytest services/authorization tests tools -q`). Also check that `tests/test_versions.py` passes with the new row.
- [ ] **Step 5:** Commit `feat(authorization): the service, the policy catalog and the decision API`.
- [ ] **Step 6 (controller):**
  1. `scripts/dev.sh restart` the running services, since Tasks 1 and 2 changed the shared
     library.
  2. `scripts/dev.sh start authorization`, then `scripts/dev.sh status`.
  3. Expected: authorization is up, and the console's two new checks pass.

---

### Task 4: The tenancy service: tenants

**Files:**
- Create:
  - `shared/security/tenant-plans.json`;
  - `services/tenancy/pyproject.toml`;
  - `migrations/0001_tenants.sql`;
  - `aalai_tenancy/{__init__,settings,main,plans,tenants,handlers,internal_api,api,api_platform}.py`;
  - `tests/{conftest,test_plans,test_tenants}.py`.
- Modify:
  - `scripts/services.conf`, `tests/test_scripts.py` and `.github/workflows/ci.yml`;
  - `FEATURES.md` (the component row only);
  - `scripts/build_api_collection.py` (`SERVICES`; the tenant create's `BODIES`, `PRE`
    and `SAVE_INTERNAL` entries; the tenant header on TENANT requests, the `tenant_id`
    variable and two `ACCESS_TEXT` entries) and `tests/test_api_collection.py`, and
    `documentation/api/`, regenerated (Step convention);
  - the console: `aalai_dev_console/{main,proxy}.py`, `static/{index.html,app.js,status.js}`,
    `tests/test_dev_console.py` and `tests/test_features.py`.

**Interfaces:**
- Consumes:
  - `access` (Plan 1, with Task 1's path-tenant check and Task 2's decisions),
    `platform_unit_of_work` (Plan 1) and `enter_tenant` (Task 1);
  - `ServiceAuthz` (Task 2), the production default;
  - the `tenant.created` and `tenant.status_changed` contracts of Task 3.
- Produces:
  - **The package.** `__version__ = "0.1.0"`, `SERVICE_NAME = "tenancy"`,
    `MIGRATIONS_DIR` (which `scripts/migrate_all.py` needs). The pyproject name is
    `aalai-tenancy`.
  - **`TenancySettings(ServiceSettings)`** has `plans_path: Path = REPO_ROOT /
    "shared/security/tenant-plans.json"` and `quota_republish_interval_s: int = 300`
    (used from Task 9).
  - **`build_app(settings: TenancySettings, *, kv=None, verifier=None, authz=None,
    clock=time.time)`**, with `settings` annotated as Task 3's is.
    - It loads the plan catalog first, into `app.state.plans`. A bad plan file raises
      `ValueError`, so tenancy never starts on one (ruling P26).
    - It has the handler and subscription `business.registered`.
  - **The plan file (ruling P26).** `{"version": 1, "plans": {"free":
    {"api_calls_per_day": 10000, "notifications_per_month": 1000, "storage_bytes":
    1073741824}, "standard": {"api_calls_per_day": 100000, "notifications_per_month": 10000,
    "storage_bytes": 10737418240}, "enterprise": {"api_calls_per_day": 1000000,
    "notifications_per_month": 100000, "storage_bytes": 107374182400}}}`.
  - **`plans.py`.**
    - `PLAN_METRICS = ("api_calls_per_day", "notifications_per_month", "storage_bytes")`
      and the plan-name pattern `^[a-z][a-z0-9_]{1,31}$`.
    - `PlanCatalog.load(path) -> PlanCatalog` raises `ValueError` with the first problem:
      - `version` is not 1;
      - there are no plans, or a name does not match the pattern;
      - a plan's keys are not exactly `PLAN_METRICS`;
      - a value is not an int (bools refused) or is negative;
      - there is no `free` plan.
    - `.names() -> frozenset[str]`, and `.limits(plan) -> dict[str, int]`, which raises
      `KeyError` for an unknown plan.
  - **Table (0001).** `tenants(tenant_id aalai_tenant_id primary key, business_id text not
    null unique, status text not null default 'active' check (status in
    ('active','suspended')), status_version integer not null default 0, plan text not null
    default 'free' check (plan ~ '^[a-z][a-z0-9_]{1,31}$'), created_at …, updated_at …)`,
    with the standard pair. Whether a plan is in the plan file is checked in code (P26).
  - **`tenants.py`.**
    - `tenant_id_for(business_id: str) -> str` returns `"ten_" + business_id[4:]` once
      `is_valid_id(business_id, "biz")` passes. Anything else raises `ValueError` (ruling
      P5). Callers check first, and answer 422.
    - `ensure_tenant(uow, plans, *, business_id, owner_id, plan="free", trigger: str) ->
      tuple[dict, bool]`, where `trigger` is `"request"` or `"business.registered"`.
      Task 9 adds a `quotas` argument.
      1. It calls `enter_tenant(tenant_id_for(business_id))`.
      2. It runs `insert … on conflict (tenant_id) do nothing`.
      3. Only when it created the row, it emits `tenant.created` with data exactly
         `{"tenant_id", "business_id", "owner_id", "plan"}`, with the envelope tenant set
         by `uow.emit(…, tenant_id=…)`. It audits `tenancy.tenant.created` (resource
         `tenant`/`ten_…`, details `{"plan", "trigger"}`).
      4. It returns `(the tenant, created)`.
    - `read_tenant(conn, tenant_id) -> dict | None` gives `{"tenant_id", "business_id",
      "status", "plan", "created_at", "updated_at"}`.
    - `set_status(uow, tenant_id, status, reason_code) -> dict | None`:
      - it takes the row lock; the same status → no event and no audit;
      - otherwise it increments `status_version` (P22), emits `tenant.status_changed` with
        data exactly `{"tenant_id", "status", "previous_status", "version"}`, and audits
        `tenancy.tenant.status_changed` (resource `tenant`/`ten_…`, details `{"status",
        "reason_code", "version"}`).
  - **`POST /internal/v1/tenants`** (INTERNAL, `services=("business-profile",)`).
    - It follows the Global Constraints rule for a restricted internal route (API
      reference): `@router.post("/internal/v1/tenants", status_code=201)` directly above a
      plain, unindented `def` with no return annotation, whose signature holds
      `ctx: RequestContext = access(AccessClass.INTERNAL, services=("business-profile",))`,
      as identity's `POST /internal/v1/identities` does. So `internal_callers()` finds it,
      the generator lists business-profile as its caller, and tenancy needs no
      `DEFAULT_CALLER` entry.
    - It takes `{"business_id", "owner_id", "plan"?}`. `business_id` must pass
      `is_valid_id(…, "biz")`, `owner_id` must pass `is_valid_id(…, "usr")`, and `plan`
      must be in the plan file. Otherwise 422 `invalid_tenant_request`.
    - It answers 201 with the tenant when it creates one, and 200 with the same body when
      the tenant already exists. `ServiceClient` never retries a POST, so business-profile
      may retry this idempotent route itself.
    - The collection sends it as business-profile and gets 201, as the console's "Create
      a test tenant" check does (below). Its `PRE` script first makes a business identity
      with `pm.sendRequest`, the first `PRE` script that sends a request: identity's
      `POST /internal/v1/identities` with `{"kind": "business"}`, through the console's
      proxy (`{{console}}/api/call`) as business-profile. The proxy wraps the answer as
      `{status, body}`, so the script keeps `body.id`, as `SAVE_INTERNAL` does for
      identity's own create (`build_api_collection.py` lines 123–125), in `business_id`, a
      new collection variable (empty). Its `BODIES` entry is
      `{"business_id": "{{business_id}}", "owner_id": "{{identity_id}}"}`, so the signed-in
      person owns the tenant. A sampled body is 422 `invalid_tenant_request`, which fails
      the request's 2xx test (Global Constraints, API reference).
  - **The `business.registered` handler** (`source == "business-profile"`).
    - Data `{"business_id", "owner_id"}`, with the same ID rules, else 422
      `invalid_business_event`. Other keys are ignored, since a later producer may add
      metadata.
    - It calls `ensure_tenant(…, trigger="business.registered")`.
  - **`GET /v1/tenants/{tenant_id}`** (TENANT `tenant.read`). `access()` has already
    compared the path with the header; the route runs `read_tenant`.
  - **Platform routes** (PLATFORM).
    - `GET /v1/tenants?limit=50&after=` (`platform.tenants.read`):
      - it reads through `platform_unit_of_work(purpose="list tenants")`;
      - `limit` is 1–100 and `after` a `ten_` ID, else 422 `invalid_page`;
      - it is ordered by `tenant_id`, and answers `{"tenants": [...], "next": "ten_…" or
        null}`.
    - `PATCH /v1/tenants/{tenant_id}` (`platform.tenants.manage`):
      - it validates the path ID first: anything but a `ten_` ID → 404 `unknown_tenant`,
        with no unit of work opened;
      - it takes `{"status": "active"|"suspended", "reason_code":
        "billing"|"abuse"|"owner_request"|"other"}`, both required in this task (Task 9
        makes every field optional);
      - it writes in `unit_of_work(…, tenant_id=tenant_id)`, never in platform scope;
      - an unknown tenant → 404 `unknown_tenant`; otherwise 200 with the tenant.
  - **Wiring.**
    - `services.conf` gains `tenancy|8105|aalai_tenancy.main` after authorization.
    - FEATURES row: ``| `aalai-tenancy` | PF-05 Tenancy | 0.1.0 | In progress (Plan 3) |
      0.4.0-alpha.4 |``. The `tenancy` row leaves "Planned components".
    - `scripts/build_api_collection.py` (P37): `SERVICES` gains
      `"tenancy": (8105, "PF-05 Tenancy")` between `user-profile` and `authorization`, so
      the folders stay in port order.
    - The collection's TENANT and PLATFORM requests (the controller's ruling at the
      reconcile; Task 4 adds the first routes of either class):
      - `ACCESS_TEXT` gains `"tenant": "A member of the tenant with the permission (Bearer
        token and X-AALAI-Tenant)"` and `"platform": "A platform admin with the permission
        (Bearer token)"`, so "Who may call" never shows a bare class name;
      - `Catalog.request()` gives every gateway request for a TENANT route the header
        `X-AALAI-Tenant: {{tenant_id}}`, after any `Idempotency-Key`, and no other request
        carries it. Without it each one answers 400 `tenant_required` (`access.py` line
        136), and a Newman run shows nothing, since gateway requests have no status test;
      - `tenant_id` is a new collection variable (empty). The tenant create's
        `SAVE_INTERNAL` entry keeps `j.body.tenant_id` in it when the answer has one, so
        once the create has run, every TENANT request names the signed-in person's own
        test tenant.
  - **Console.**
    - `CallBody.tenant: str | None`. It is allowed only with target `gateway`, and must be
      a valid `ten_` ID, else 422 `invalid_tenant`. `proxy.send(…, tenant=None)` sets
      `X-AALAI-Tenant`.
    - `app.js`: `makeCall` copies `request.tenant` into the posted call when the target is
      the gateway, and never otherwise. A "Tenant" field sits beside sign-in, kept in page
      memory, and `ours = (method, path, body) => ({ ...mine(method, path, body), tenant:
      currentTenant() })`.
    - `status.js`: `signedTenantCall(token, tenant, method, path, body)` posts the call
      with its `tenant`.
    - A "Tenancy" tab:
      - `CALLS.createTestTenant` makes the business identity and then the tenant, both as
        business-profile, and fills the Tenant field. The owner is the signed-in person.
      - `CALLS.myTenant: () => ours("GET", `/v1/tenants/${currentTenant()}`)`.
      - `CALLS.listTenants: () => mine("GET", "/v1/tenants")`, a platform route.
      - `CALLS.setTenantStatus`: `mine("PATCH", `/v1/tenants/${…}`, {"status",
        "reason_code"})`, to suspend and reactivate.
    - What's built, in `checkSignedIn` with `needsSession`, before "Sign out":
      - "Create a test tenant and read it as its owner":
        1. As business-profile, `POST identity /internal/v1/identities {"kind":
           "business"}`.
        2. `POST tenancy /internal/v1/tenants` with the signed-in person as owner.
        3. Poll `GET /v1/tenants/{id}` with the tenant header, up to 5 s.

        It passes on a 200 whose `tenant_id` matches, and keeps that ID for later checks.
      - "Another tenant is refused": the same GET for a fresh random `ten_` ID gives 403.

- [ ] **Step 0:** `.venv/bin/pip install -e services/tenancy`.
- [ ] **Step 1: Write failing tests**:
  - In `test_plans.py`:
    - `test_plan_file_is_valid` (ruling P26): the shipped file loads; `names()` is
      `{"free", "standard", "enterprise"}`; `limits("free")` is `{"api_calls_per_day":
      10000, "notifications_per_month": 1000, "storage_bytes": 1073741824}`, and likewise
      for the other two plans.
    - `test_plan_file_problems_are_refused`: one bad file per rule (version 2; no plans; a
      plan named `Free`; a missing metric; an extra metric; the values `true`, `-1` and
      `"10"`; no `free` plan), each raising `ValueError` that names the problem.
    - `test_build_app_refuses_a_bad_plan_file`.
  - In `test_tenants.py`:
    - `test_internal_create_makes_the_tenant`:
      - 201 with the tenant shape;
      - the outbox has `tenant.created` with exactly the data keys above and the envelope
        tenant;
      - `tenancy.tenant.created` is audited with resource `tenant`/`ten_…` and details
        exactly `{"plan": "free", "trigger": "request"}`;
      - the owner's GET, under a `StaticAuthz` grant, gives 200.
    - `test_internal_create_and_business_registered_make_one_tenant` (Review Focus 5). In
      both orders, and with 5 threads racing each path:
      - one row;
      - one `tenant.created`;
      - one `tenancy.tenant.created` audit;
      - every internal call answers 201 or 200 with the same `tenant_id`.
    - `test_internal_create_is_for_business_profile_only`: `probe` → 403
      `service_not_allowed`.
    - `test_malformed_ids_are_422_on_routes_and_events` (ruling P5, Review Focus 5):
      - the internal create with a `usr_` ID as business, `"biz_X"`, `"biz_" + ulid +
        "\n"`, a `biz_` ID as owner, or the unknown plan `"gold"` → 422
        `invalid_tenant_request`, and with an extra field → 422 `validation_failed`, which
        `extra="forbid"` gives before the route runs;
      - `business.registered` with the same malformed IDs → 422 `invalid_business_event`,
        and from the wrong source → 422 `source_mismatch`;
      - nothing is written in any case.
    - `test_tenant_read_requires_a_member`: a stranger gets 403 `forbidden` (StaticAuthz's
      reason `no_matching_role`); an unknown but valid `ten_` gives 403, never 404, since
      the decision comes before the read.
    - `test_every_tenant_route_refuses_another_tenant` (Review Focus 3). For every
      `tenant_routes(app)` entry, an owner of tenant A (a `StaticAuthz` grant for A only)
      gets no 2xx:
      - with the header for A and the path for B → 403 `tenant_mismatch`, and one
        `security.detected`;
      - with the header for B → 403 `forbidden`.

      The test fails if a TENANT route is not exercised. Tasks 8 and 9 add their routes'
      path samples here.
    - `test_platform_list_and_suspend`:
      - a platform admin (`StaticAuthz`, with `amr ["passkey", "mfa"]`) lists both
        tenants. `limit=1` gives one tenant and a `next`, and `after=<next>` gives the
        other. Each list writes one `platform.scope.used` record, with details `{"purpose":
        "list tenants"}`;
      - `limit=0` → 422 `invalid_page`;
      - a suspend with reason `abuse` → 200. `tenant.status_changed` has data exactly the
        four keys, with version 1, and `tenancy.tenant.status_changed` is audited with
        resource `tenant`/`ten_…` and details `{"status": "suspended", "reason_code":
        "abuse", "version": 1}`;
      - a second identical PATCH → 200, with no event and no second
        `tenancy.tenant.status_changed`;
      - `PATCH /v1/tenants/abc`, `/v1/tenants/ten_X` and an unknown valid `ten_` → 404
        `unknown_tenant`, never a 500;
      - without `mfa` → 403 `mfa_required`.
    - `test_all_routes_classified`, `test_subscribes_to_business_registered`
      (`app.state.subscriptions == ["business.registered"]`) and
      `test_no_route_opts_in_to_application_tokens`.

    The suspended tenant's refusal is decided by authorization (Task 3,
    `test_tenant_rules` and `test_suspension_refuses_a_cached_allow_on_the_next_request`),
    and proved across services in Task 12.
  - In `tests/test_scripts.py`:
    - the start-order name gains `_tenancy` after `_authorization`;
    - the migrate-all test expects `aalaipf_tenancy_test_unit` with table `tenants`.
  - `tests/test_api_collection.py` now also covers tenancy, and gains two tests:
    - `test_every_tenant_request_sends_the_tenant_header`: in the rendered collection,
      every request whose route's `x-aalai-access` is `tenant` has exactly one
      `X-AALAI-Tenant` header, valued `{{tenant_id}}`; no other request has one; and the
      variables hold `tenant_id` with an empty value.
    - `test_who_may_call_names_every_access_class`: every access class that a route in
      the catalog declares, `internal` aside, has an `ACCESS_TEXT` entry, so no "Who may
      call" line is a bare class name.
    Once the generator has run, `API.md` has the section
    ``## PF-05 Tenancy (`tenancy`, port 8105, 4 endpoints)`` before authorization's, and
    its `POST /internal/v1/tenants` row says "Internal: business-profile".
    `test_every_restricted_internal_route_is_called_as_a_service_it_allows` counts the
    route's `services=(` and finds the route, and the collection calls it as
    business-profile. Task 3's `test_no_internal_request_sends_a_sampled_body` fails
    until the route's `BODIES` entry exists.
  - In the console:
    - `test_tenant_header_only_to_the_gateway_and_only_a_tenant_id`
      (`test_dev_console.py`): a gateway call with a valid `tenant` reaches the upstream
      with `X-AALAI-Tenant`; the same `tenant` with target `identity`, or `"ten_X"`, → 422
      `invalid_tenant`; a call without `tenant` sends no header.
    - `test_tenancy_tab_calls`: the section `data-title="Tenancy"` has exactly the calls
      `{createTestTenant, myTenant, listTenants, setTenantStatus}`, and `app.js` holds the
      `myTenant` and `listTenants` lines above.
    - `test_ours_calls_carry_the_tenant_to_the_gateway_only` (`test_features.py`, with the
      Node `PAGE` harness and a stub `fetch` that records `/api/call` bodies):
      `makeCall(CALLS.myTenant())` posts `tenant` equal to the Tenant field, and an
      internal call carrying a `tenant` key posts none.
    - `test_plan_3_checks_run_before_sign_out` gains this task's two check names.
- [ ] **Step 2–4:** FAIL → implement → PASS (`.venv/bin/pytest services/tenancy services/authorization tests tools -q`).
- [ ] **Step 5:** Commit `feat(tenancy): tenants from business registration, and platform administration`.
- [ ] **Step 6 (controller):**
  1. `scripts/dev.sh start tenancy`.
  2. Restart the dev console (`main.py` and `proxy.py` changed, and `dev.sh` does not
     manage it): stop it, then `.venv/bin/python -m aalai_dev_console.main`.
  3. `scripts/dev.sh status`. Expected: tenancy is up, and the two new checks pass.

---

### Task 5: Role assignments

**Files:**
- Create:
  - `aalai_authorization/api_roles.py`;
  - `tests/test_roles.py`.
- Modify:
  - `aalai_authorization/{assignments,main}.py`;
  - `tests/conftest.py`, which gains `actor_ctx` (P58);
  - `documentation/api/`, regenerated (Step convention);
  - the console: `static/{index.html,app.js,status.js}`, `tests/test_dev_console.py` and
    `tests/test_features.py`.

**Interfaces:**
- Consumes:
  - `assign_role`, `LocalAuthz` and `PolicyCatalog` (Task 3);
  - `AuthzGenerations`, through `app.state.authz_generations`, and `in_scope` (Task 2);
  - `self_unit_of_work` and `direct_user` (Task 1).
- Produces:
  - **`assignments.py`.**
    - `role_permissions(conn, catalog, role) -> frozenset[str] | None` gives a system
      tenant role's permissions, or a custom role's (a `rol_` ID of the unit of work's
      tenant). It returns None for an unknown role.
    - `tenant_wide_permissions(conn, catalog, identity_id, *, now) -> frozenset[str]` is
      the union of the permissions of the identity's active, tenant-wide assignments in the
      unit of work's tenant. System roles count only when their holders include the
      identity's kind.
    - `check_grant(actor_permissions: frozenset[str], required: frozenset[str]) -> None`
      raises 403 `cannot_grant` ("You cannot grant what you do not hold") with
      `details={"missing": sorted(required - actor_permissions)}`, unless every required
      permission is held.
    - Before an insert, `assign_role` now takes the tenant row lock (`select … from
      tenant_states … for update`; no row → 404 `unknown_tenant`) and checks, in this
      order:

      | Check | Error |
      |---|---|
      | `identity_id` is a `usr_`, `agt_` or `app_` ID | 422 `invalid_identity_id` |
      | the role is a system tenant role, or a `rol_` custom role of the tenant | 422 `unknown_role` |
      | the holder kind is allowed (P19) | 422 `role_not_assignable` |
      | `branch_id` is a `brn_` ID and `department_id` a `dpt_` ID, never both (P44) | 422 `invalid_scope` |
      | `business_owner` has no `expires_at`, `branch_id` or `department_id` (P46) | 422 `invalid_owner_grant` |
      | `expires_at` is at least 60 s ahead | 422 `invalid_expiry` |
      | the identity has fewer than 20 active assignments in the tenant | 409 `assignment_limit` |
      | an actor's `granted_by`: `check_grant(tenant_wide_permissions(actor), role_permissions(role) ∪ {"role.assign"})`, with the actor read in this transaction (P17) | 403 `cannot_grant` |

      `granted_by="service:tenancy"`, in a system context, skips only the last check.
    - `revoke_assignment(uow, catalog, gens, *, assignment_id, revoked_by, now,
      reason="revoked") -> dict | None`:
      - it locks the tenant's `tenant_states` row;
      - an unknown, revoked or expired assignment, or one of another tenant (hidden by
        RLS), → None, which the route turns into 404 `unknown_assignment`;
      - for an actor, `check_grant(tenant_wide_permissions(actor), role_permissions(role)
        ∪ {"role.assign"})`, with the actor re-read under the lock;
      - for `business_owner`, it counts the other distinct identities with an active,
        tenant-wide, non-expiring `business_owner`, and 0 → 409 `last_owner` (P46);
      - it sets `revoked_at`, `revoked_by` and `revoke_reason`, emits `role.revoked` with
        data exactly `{"assignment_id", "tenant_id", "identity_id", "role", "reason"}`,
        audits `authorization.role.revoked` (resource `role_assignment`/`ras_…`, details
        `{"role", "reason"}`), and bumps the subject after commit.
    - For both functions, the route decides first, through `LocalAuthz`, in its own
      committed unit of work. The actor checks above run later, in the write's
      transaction under the tenant row lock, so they refuse an actor whose assignment was
      revoked after that decision (P58).
  - **Routes.** Bodies use `extra="forbid"`. IDs of people go in bodies only, never in
    paths or query strings.

    | Route | Body or query → answer | Access | Permission |
    |---|---|---|---|
    | `GET /v1/roles` | → `{"system": [{"code", "name", "permissions", "holders"}], "custom": [custom role, …]}`, the system list holding the six tenant-class roles | TENANT | `role.read` |
    | `POST /v1/roles/assign` | `{"identity_id", "role", "branch_id"?, "department_id"?, "expires_at"?}` → 201 with the assignment | TENANT, unscoped (P45) | `role.assign` |
    | `GET /v1/roles/assignments?role=&limit=50&after=` | → `{"assignments": [assignment, …], "next": "ras_…" or null}`, ordered by ID. `limit` is 1–100 and `after` a `ras_` ID, else 422 `invalid_page`. A scoped holder sees only assignments in scope (P44), so never a tenant-wide one | TENANT, `scoped=True` | `role.read` |
    | `DELETE /v1/roles/assignments/{assignment_id}` | → 204; unknown → 404 `unknown_assignment` | TENANT, unscoped (P45) | `role.assign` |
    | `GET /v1/roles/me` | → `{"assignments": [{"tenant_id", "assignment_id", "role", "branch_id", "department_id", "expires_at", "granted_by", "created_at"}], "platform_roles": [{"assignment_id", "role", "created_at"}]}`, active ones only, read through `self_unit_of_work` | SELF, `direct_user` | — |

    The assignment shape is `{"assignment_id", "tenant_id", "identity_id", "role",
    "branch_id", "department_id", "expires_at", "granted_by", "created_at"}`. The custom
    role shape (Task 6) is `{"role_id", "name", "permissions", "created_by", "created_at",
    "updated_at"}`.
  - **Console.**
    - A "Roles" tab: `CALLS.listRoles`, `assignRole`, `listAssignments` and
      `revokeAssignment` (all `ours(…)`), and `myRoles: () => mine("GET", "/v1/roles/me")`.
    - What's built, with `needsSession`, after the tenant check and before "Sign out": "My
      roles include owner of the test tenant". `GET /v1/roles/me` lists `business_owner`
      for the kept tenant.

- [ ] **Step 1: Write failing tests** in `test_roles.py`:
  - `test_owner_assigns_and_lists_an_employee`:
    - 201 with the assignment shape, with `tenant_id` A and `granted_by` the owner;
    - `role.assigned` has exactly the seven data keys;
    - `authorization.role.assigned` is audited with `resource_id` the `ras_` ID and details
      exactly `{"role": "employee", "scoped": false}`, so the employee's AALAI ID appears
      nowhere in them;
    - the listing shows the assignment.
  - `test_revoked_role_is_refused_on_the_next_request` (Review Focus 1):
    1. `probe_app` caches the employee's allow for `tenant.read`, and a second request
       makes no decide call.
    2. The owner revokes the role → 204. `role.revoked` has exactly the five data keys,
       with reason `revoked`, and `authorization.role.revoked` is audited with resource
       `role_assignment`/`ras_…`.
    3. The very next `probe_app` request gives 403 `not_a_member`.
  - `test_no_one_grants_more_than_they_hold` (Review Focus 2):
    - through the route, each of these gives 403 `cannot_grant` with `missing` listed, and
      nothing is written:
      - an admin assigns `business_owner` (missing `["tenant.ownership.manage"]`);
      - an admin revokes an owner (missing `["tenant.ownership.manage"]`);
      - the holder of a custom role (a row inserted directly) with only `role.assign` and
        `tenant.read` assigns `developer` (missing `["tenant.apps.manage",
        "tenant.apps.read"]`);
    - an owner revoked after their decision (P58), in tenant A with owners O and O2, and a
      fresh `usr_` ID E:
      1. `app.state.authz.check` allows O `role.assign` in A.
      2. O2 revokes O's owner assignment through the route → 204.
      3. Below the route, `assign_role(…, identity_id=E, role="employee", granted_by=O)`,
         called directly in `unit_of_work(env.db, actor_ctx(O, tenant_id=A))`, raises
         403 `cannot_grant` with missing `["branch.read", "role.assign", "tenant.read"]`,
         because the actor is re-read in the transaction. E gets no assignment.
      4. Through the route, O's `POST /v1/roles/assign` is refused by its decision: 403
         `forbidden`, reason `not_a_member`.
  - `test_scoped_holders_cannot_grant` (Review Focus 2, P45): a holder whose `role.assign`
    comes only from a `brn_A`-scoped custom role calls `POST /v1/roles/assign` and `DELETE
    /v1/roles/assignments/{id}`. Both give 403 `forbidden`, reason
    `scoped_role_not_accepted`, and nothing is written.
  - `test_two_owners_removing_each_other_leave_one` (Review Focus 2, P58). There are 5
    rounds. In each round, each of the two ways below runs on a fresh tenant whose only
    owners are O1 and O2. They revoke each other in two threads, which a
    `threading.Barrier(2)` releases together:
    - below the route, each thread calls `revoke_assignment` on the other's assignment, in
      its own `unit_of_work(env.db, actor_ctx(…, tenant_id=…))`. Exactly one returns the
      revoked assignment. The other raises 403 `cannot_grant` or 409 `last_owner`;
    - through the route, each thread sends `DELETE /v1/roles/assignments/{id}`. Exactly
      one gives 204. The other gives 403 `forbidden` with reason `not_a_member` (when its
      decision ran after the winner's commit), 403 `cannot_grant` or 409 `last_owner`;
    - either way, exactly one active owner remains.
  - `test_the_last_owner_cannot_leave` (Review Focus 2, P46):
    - the only owner revoking their own assignment → 409 `last_owner`;
    - `business_owner` with an `expires_at`, a `branch_id` or a `department_id` → 422
      `invalid_owner_grant`, so neither scenario that could leave a tenant ownerless can
      start;
    - with a second tenant-wide, permanent owner, the first may leave.
  - `test_assignment_rules`, one case per row of the table:
    - a `biz_` identity → 422 `invalid_identity_id`;
    - the role `auditor`, and a `rol_` ID of tenant B → 422 `unknown_role`;
    - `agt_` with `employee`, and `usr_` with `ai_agent` → 422 `role_not_assignable`;
    - a `dpt_` ID as `branch_id`, or both scopes → 422 `invalid_scope`;
    - `expires_at` 59 s ahead → 422 `invalid_expiry`;
    - the 21st active assignment → 409 `assignment_limit`;
    - an active duplicate → 409 `already_assigned`.
  - `test_branch_manager_sees_only_their_branch_assignments` (P44):
    - a `branch_manager` for `brn_A` lists assignments, and sees the `brn_A`-scoped
      employee assignment, but never the tenant-wide owner assignment and never a `brn_B`
      one;
    - `probe_app`'s unscoped `branch.read` route refuses them with
      `scoped_role_not_accepted`, and its scoped `branch.read` route allows them.
  - `test_my_roles_span_tenants_and_hide_others`: X sees their assignments in A and B,
    each with its `tenant_id`, and a platform assignment (a row inserted directly) in
    `platform_roles`. X never sees Y's.
  - `test_every_tenant_route_refuses_another_tenant` (Review Focus 3), over this app's
    `tenant_routes`:
    - with the header for B → 403 `forbidden`;
    - a `ras_` of B with the header for A → 404 `unknown_assignment`;
    - `GET /v1/roles/assignments?role=<B's rol_>` with the header for A → 200 with no row
      of B;
    - `POST /v1/roles/assign` with B's `rol_` and the header for A → 422 `unknown_role`.

    The test fails if a TENANT route is not exercised. Task 6 adds its routes here.
  - In the console: `test_roles_tab_calls_carry_the_tenant`. The section
    `data-title="Roles"` has exactly the calls `{listRoles, assignRole, listAssignments,
    revokeAssignment, myRoles}`, and `app.js` holds `listRoles: () => ours("GET",
    "/v1/roles")` and `myRoles: () => mine("GET", "/v1/roles/me")`.
    `test_plan_3_checks_run_before_sign_out` gains this task's check.
- [ ] **Step 2–4:** FAIL → implement → PASS (`.venv/bin/pytest services/authorization tools -q`).
- [ ] **Step 5:** Commit `feat(authorization): role assignments without escalation`.
- [ ] **Step 6 (controller):** `scripts/dev.sh restart authorization`. Expected: the Roles
  check passes.

---

### Task 6: Custom roles and the decision list

**Files:**
- Create:
  - `aalai_authorization/custom_roles.py`;
  - `tests/test_custom_roles.py`.
- Modify:
  - `aalai_authorization/{api_roles,main}.py`;
  - `tests/test_roles.py` (the census gains the new routes);
  - `documentation/api/`, regenerated (Step convention);
  - the console: `static/{index.html,app.js,status.js}`, `tests/test_dev_console.py` and
    `tests/test_features.py`.

**Interfaces:**
- Consumes: `role_permissions`, `tenant_wide_permissions` and `check_grant` (Task 5);
  `AuthzGenerations` (Task 2); the custom role shape (Task 5).
- Produces:
  - **`custom_roles.py`.**
    - `create_custom_role(uow, catalog, gens, *, name, permissions, actor_id, now) ->
      dict`;
    - `update_custom_role(uow, catalog, gens, *, role_id, actor_id, now, name=None,
      permissions=None) -> dict | None`;
    - `delete_custom_role(uow, catalog, gens, *, role_id, actor_id, now) -> bool`.

    Each takes the tenant row lock, and reads the actor's tenant-wide permissions in the
    transaction (P47). Their rules:

    | Rule | Error |
    |---|---|
    | `name`, after strip and NFC, is 1–80 characters with at least one letter or digit (L* or N*). It has no character in category Cc, Cs, Co, Zl or Zp, no Cf character but ZWNJ (U+200C) and ZWJ (U+200D), no Hangul filler (U+115F, U+1160, U+3164, U+FFA0) and none of the 66 noncharacters (U+FDD0–U+FDEF, and U+xFFFE and U+xFFFF in each plane). Other unassigned code points (Cn) are kept (Plan 4a's P6 rule, as amended at its final review, written out because user-profile's `rules.py` cannot be imported) | 422 `invalid_role_name` |
    | no other custom role of the tenant has the same name in NFC, case-folded | 409 `role_name_taken` |
    | `permissions` are 1–30 unique tenant permissions, without `tenant.ownership.manage` | 422 `invalid_permissions` |
    | create: the actor holds `role.manage` and every new permission | 403 `cannot_grant` |
    | edit: the actor holds `role.manage` and every old and new permission (P17) | 403 `cannot_grant` |
    | delete: the actor holds `role.manage` and every old permission (P17) | 403 `cannot_grant` |
    | fewer than 50 custom roles in the tenant | 409 `custom_role_limit` |
    | the path does not name a system role code (on edit or delete) | 409 `system_role` |
    | the role is not held by an active assignment (on delete) | 409 `role_in_use` |

    Each change audits `authorization.custom_role.created`, `.updated` or `.deleted`
    (resource `role`/`rol_…`, details `{"fields": [...]}` with field names only, so the
    name never reaches the audit), and bumps the tenant after commit.
  - **Routes.**

    | Route | Body or query → answer | Access | Permission |
    |---|---|---|---|
    | `POST /v1/roles` | `{"name", "permissions"}` → 201 with the custom role | TENANT | `role.manage` |
    | `PATCH /v1/roles/{role_id}` | `{"name"?, "permissions"?}`, at least one, else 422 `invalid_role_change` → 200 with the custom role. A path that is neither a system code nor a `rol_` ID of the tenant → 404 `unknown_role` | TENANT | `role.manage` |
    | `DELETE /v1/roles/{role_id}` | → 204; unknown → 404 `unknown_role` | TENANT | `role.manage` |
    | `GET /v1/roles/decisions?limit=50&before=` | → `{"decisions": [{"decision_id", "subject_id", "subject_kind", "client_id", "permission", "resource_type", "resource_id", "allow", "reason", "caller", "decided_at"}], "next": "dec_…" or null}`, from this tenant's `decision_log` only, ordered by `id` descending (newest first). The query filters by `tenant_id` explicitly as well as under RLS, so the index `(tenant_id, id desc)` serves it. Authorization's own rows are included, this call's own `decision.read` row among them (P59). `limit` is 1–100, and `before` a `dec_` ID (rows with a smaller ID), else 422 `invalid_page` | TENANT | `decision.read` |
  - **Console.** The "Roles" tab gains `createRole`, `editRole`, `deleteRole` and
    `listDecisions`, all `ours(…)`. What's built, before "Sign out": "Create, rename and
    delete a custom role", which passes on 201, then 200, then 204.

- [ ] **Step 1: Write failing tests** in `test_custom_roles.py`:
  - `test_custom_role_lifecycle`:
    - a create → 201 with the custom role shape and a `rol_` ID, and
      `authorization.custom_role.created` is audited with resource `role`/`rol_…` and
      details `{"fields": ["name", "permissions"]}`;
    - a rename → 200, audited with details `{"fields": ["name"]}`;
    - assigning it (`role` the `rol_` ID) → 201, and `role.assigned` carries the `rol_`
      ID;
    - a delete while it is held → 409 `role_in_use`; after the revoke, a delete → 204,
      audited as `.deleted`.
  - `test_custom_role_rules`, one case per row of the table:
    - the names `""`, 81 characters, `"!!!"`, `"\u202Eadmin"`, `"a\u0000b"`,
      `"a\u200bb"`, `"a\u2028b"`, `"\u3164"` (a Hangul filler), `"a\ue000"` (private use),
      `"a\ufdd0"` and `"a\U0010ffff"` (noncharacters), and `"a\ud800"` (a lone surrogate,
      sent as JSON text) → 422 `invalid_role_name`, never a 500; a name with a ZWJ
      (`"க்\u200dஷ"`), and `"Priya \U0001fae0"` (an emoji newer than Python 3.10's
      Unicode, so Cn), are accepted;
    - a name that differs from another only in case → 409 `role_name_taken`;
    - `permissions` `[]`, 31 entries, `["tenant.raed"]`, `["platform.tenants.read"]`,
      `["person.account.read"]`, `["tenant.ownership.manage"]`, and a duplicate entry →
      422 `invalid_permissions`;
    - the 51st role → 409 `custom_role_limit`;
    - `PATCH` and `DELETE /v1/roles/business_owner` → 409 `system_role`;
    - `PATCH` with `{}` → 422 `invalid_role_change`;
    - a malformed or unknown `role_id` → 404 `unknown_role`.
  - `test_custom_role_changes_need_the_old_and_new_permissions` (Review Focus 2, P17), for
    a holder of `role.manage` and `tenant.read`:
    - a create with `tenant.configure` → 403 `cannot_grant`, missing
      `["tenant.configure"]`;
    - a PATCH of a role holding `tenant.configure`, `tenant.usage.read` and `tenant.read`
      down to `["tenant.read"]` → 403 `cannot_grant`, missing `["tenant.configure",
      "tenant.usage.read"]`, and nothing changes;
    - a DELETE of that role → 403 `cannot_grant`.
  - `test_custom_role_edit_is_refused_on_the_next_request` (Review Focus 1): `probe_app`
    caches an employee's allow of `tenant.read`, granted only by custom role R, which holds
    `tenant.read` and `tenant.usage.read`. The owner edits R's permissions to
    `["tenant.usage.read"]` (a custom role keeps at least one), which bumps the tenant. The
    next `probe_app` request gives 403 `no_role`.
  - `test_agents_and_applications_get_only_agent_or_custom_roles` (Review Focus 2):
    - `agt_` and `app_` with `employee` → 422 `role_not_assignable`;
    - `ai_agent` for `agt_` works, and still gives `no_role` for `tenant.read`;
    - a custom role granting `tenant.read` to `agt_` allows it;
    - a custom role holding `role.assign`, assigned to `agt_`, gives
      `user_only_permission` for `role.assign` (P48);
    - `usr_` with `ai_agent` → 422 `role_not_assignable`.
  - `test_decisions_are_listed_for_the_tenant_only` (P59). Nothing is logged before the
    seeds: tenants A and B are made by `tenant.created` alone, and A's employee is assigned
    by `assign_role` in a system unit of work. Pages are compared as lists of
    `(permission, caller)` pairs:
    1. As `probe`, `POST /internal/v1/decide` decides, one request each: A's owner for
       `tenant.read`, then `tenant.configure`, then `branch.read`, in A; and B's owner for
       `tenant.read` twice, in B.
    2. A's owner lists with `limit=2`. The listing's own access check logs a
       `decision.read` row before the route reads, with caller `authorization`,
       `subject_id` the owner, `allow` true and reason `role`. So the page is
       `[("decision.read", "authorization"), ("branch.read", "probe")]`, and `next` is the
       `branch.read` row's `decision_id`.
    3. `before=<next>&limit=2` gives `[("tenant.configure", "probe"), ("tenant.read",
       "probe")]`, with `next` null. That call's own row is newer than `before`, so it is
       not on the page.
    4. No row on either page has B's owner as `subject_id`.
    5. `limit=101` → 422 `invalid_page`.
    6. The employee, who lacks `decision.read`, → 403 `forbidden`, reason `no_role`. Its
       `authorization.decision.denied` record has details exactly `{"caller":
       "authorization"}`.
  - In `test_roles.py`, the census gains `PATCH` and `DELETE /v1/roles/{role_id}` with
    B's `rol_` and the header for A → 404 `unknown_role`.
  - In the console: `test_roles_tab_manages_custom_roles`. The Roles section's calls gain
    `{createRole, editRole, deleteRole, listDecisions}`, and `app.js` holds `ours("POST",
    "/v1/roles", body)`. `test_plan_3_checks_run_before_sign_out` gains the check.
- [ ] **Step 2–4:** FAIL → implement → PASS (`.venv/bin/pytest services/authorization tools -q`).
- [ ] **Step 5:** Commit `feat(authorization): custom roles and the decision list`.
- [ ] **Step 6 (controller):** `scripts/dev.sh restart authorization`. Expected: the custom
  role check passes.

---

### Task 7: Platform admins and the bootstrap script

**Files:**
- Create:
  - `aalai_authorization/{platform_roles,api_platform}.py`;
  - `scripts/create_platform_admin.py`;
  - `tests/test_platform_roles.py`.
- Modify:
  - `aalai_authorization/main.py`;
  - `documentation/api/`, regenerated (Step convention);
  - the console: `static/{index.html,app.js}` and `tests/test_dev_console.py`.

**Interfaces:**
- Consumes: `AuthzGenerations` (Task 2); `RedisKV`, `load_settings`, `Database`,
  `unit_of_work` and `RequestContext.system` (Plan 1); `LocalAuthz` and the platform
  decision rules of Task 3; the `actor_ctx` fixture (Task 5).
- Produces:
  - **`platform_roles.py`.**
    - `PLATFORM_LOCK = "authorization:platform_admin"`. Both functions below take
      `pg_advisory_xact_lock(hashtext(PLATFORM_LOCK))` first (P51).
    - `assign_platform_admin(uow, gens, *, identity_id, granted_by, now) -> tuple[dict,
      bool]`, where the bool says whether it created the assignment:
      - a `usr_` ID is required, else 422 `invalid_identity_id`;
      - an actor's `granted_by` must still hold an active platform assignment, re-read
        under the lock, else 403 `cannot_grant`;
      - `"script:create-platform-admin"` is allowed only in a system context;
      - an active assignment for the person already → `(it, False)`.
    - `revoke_platform_assignment(uow, gens, *, assignment_id, revoked_by, now) -> dict |
      None`:
      - the actor is re-read under the lock (403 `cannot_grant`);
      - the last active one → 409 `last_platform_admin`;
      - unknown or already revoked → None.
    - The routes decide first, through `LocalAuthz`, in its own committed unit of work.
      The re-read under the lock refuses an actor whose assignment was revoked after that
      decision (P58).
    - Events and audits: `role.assigned` with data exactly `{"assignment_id", "tenant_id":
      null, "identity_id", "role": "platform_admin", "branch_id": null, "department_id":
      null, "expires_at": null}`, and `role.revoked` with `{"assignment_id", "tenant_id":
      null, "identity_id", "role": "platform_admin", "reason": "revoked"}`. They audit
      `authorization.platform_role.assigned` or `.revoked` (resource
      `platform_role_assignment`/`pra_…`, details `{"role": "platform_admin"}`), and bump
      the subject after commit.
    - `active_platform_admins(conn) -> list[dict]`.
  - **Routes** (PLATFORM; `access()` already requires `mfa`, and so does the decision).

    | Route | Body → answer | Permission |
    |---|---|---|
    | `GET /v1/roles/platform` | → `{"admins": [{"assignment_id", "identity_id", "granted_by", "created_at"}]}` | `platform.roles.read` |
    | `POST /v1/roles/platform/assign` | `{"identity_id"}` → 201 `{"assignment_id", "identity_id", "granted_by", "created_at"}`; an active one already → 409 `already_assigned` | `platform.roles.assign` |
    | `DELETE /v1/roles/platform/assignments/{assignment_id}` | → 204; unknown → 404 `unknown_assignment`; the last one → 409 `last_platform_admin` | `platform.roles.assign` |
  - **`scripts/create_platform_admin.py --identity usr_… [--database-url URL --redis-url
    URL] [--force]`.**
    - `main(argv: list[str] | None = None, *, kv: KV | None = None) -> int`.
    - `--database-url` without `--redis-url` is a usage error (exit 2). With neither, it
      uses `load_settings("authorization")`, that is the dev database and `redis_url`.
    - It calls `assign_platform_admin(…, granted_by="script:create-platform-admin")` in
      `unit_of_work(db, RequestContext.system("authorization"))`. The running
      authorization relay publishes its outbox.
    - It refuses when another active admin exists, unless `--force` (P23): exit 1, printing
      `{"error": "platform_admin_exists"}`.
    - The person already an admin → exit 0, printing `{"assignment_id", "already": true}`.
      Created → exit 0, printing `{"assignment_id"}`. A non-`usr_` ID → exit 1, printing
      `{"error": "invalid_identity_id"}`.
    - It bumps the subject through `AuthzGenerations(kv or RedisKV(redis_url,
      prefix="aalai:shared:"))`. A failed bump prints a warning to stderr, and the exit
      stays 0: the person's earlier platform denial is cached for at most 30 s.
  - **Console.** A "Platform admins" section: `CALLS.platformAdmins: () => mine("GET",
    "/v1/roles/platform")`, `assignPlatformAdmin` and `removePlatformAdmin` (both `mine`).

- [ ] **Step 1: Write failing tests** in `test_platform_roles.py`:
  - `test_platform_admin_lifecycle_and_the_last_admin`:
    - admin A1, with `amr ["passkey", "mfa"]`, assigns X → 201 with the shape above.
      `role.assigned` has exactly the seven data keys with the nulls shown, and
      `authorization.platform_role.assigned` is audited with resource `pra_…`;
    - assigning X again → 409 `already_assigned`; the GET lists A1 and X;
    - A1 removes X → 204. `role.revoked` has exactly the five data keys, and `.revoked` is
      audited;
    - A1 removing their own, the last one → 409 `last_platform_admin`; an unknown `pra_`
      → 404 `unknown_assignment`; a `biz_` ID → 422 `invalid_identity_id`.
  - `test_platform_routes_need_mfa_and_the_role`: for each of the three routes, a token
    without `mfa` → 403 `mfa_required`, and a non-admin with `mfa` → 403 `forbidden`,
    reason `no_role`.
  - `test_removed_platform_admin_is_refused_on_the_next_request` (Review Focus 1):
    `probe_app`'s platform route caches X's allow; A1 removes X; the next `probe_app`
    request gives 403 `no_role`.
  - `test_platform_admins_removing_each_other_leave_one` (Review Focus 2, P51, P58):
    - an admin revoked after their decision, with admins A1, A2 and A3:
      1. `app.state.authz.check` allows A2 (with `mfa`) `platform.roles.assign`.
      2. A1 removes A2 through the route → 204.
      3. Below the route, `revoke_platform_assignment(…, assignment_id=<A3's>,
         revoked_by=A2)`, called directly in `unit_of_work(env.db, actor_ctx(A2))`,
         raises 403 `cannot_grant`, and A1 and A3 stay.
      4. Through the route, A2's `DELETE` of A3 is refused by its decision: 403
         `forbidden`, reason `no_role`.
    - the race: there are 5 rounds, and in each round, each of the two ways below runs
      once. Before each run, the only active admins are two fresh ones, N1 and N2: their
      rows are inserted directly, after every other active row is revoked by setting
      `revoked_at`. N1 and N2 revoke each other in two threads, which a
      `threading.Barrier(2)` releases together:
      - below the route, each thread calls `revoke_platform_assignment` on the other's,
        in its own `unit_of_work(env.db, actor_ctx(…))`. Exactly one returns the revoked
        assignment. The other raises 403 `cannot_grant` or 409 `last_platform_admin`;
      - through the route, each thread sends `DELETE
        /v1/roles/platform/assignments/{id}` with an `mfa` token. Exactly one gives 204.
        The other gives 403 `forbidden` with reason `no_role` (when its decision ran
        after the winner's commit), 403 `cannot_grant` or 409 `last_platform_admin`;
      - either way, exactly one active admin remains.
  - `test_create_platform_admin_script` (Review Focus 2). It loads
    `scripts/create_platform_admin.py` with `importlib.util.spec_from_file_location`, and
    runs `main([...], kv=MemoryKV())` on the test database, with `--redis-url
    redis://127.0.0.1:1/0`:
    - the first admin: exit 0, printing `{"assignment_id": "pra_…"}`, and the MemoryKV's
      `authz:gen:sub:<usr>` has changed;
    - the same person again → exit 0, with `"already": true`;
    - a second person → exit 1, `{"error": "platform_admin_exists"}`; with `--force` →
      exit 0;
    - a `biz_` ID → exit 1, `{"error": "invalid_identity_id"}`;
    - `--database-url` without `--redis-url` → exit 2;
    - without `kv`, against the closed Redis port: a warning on stderr, exit 0, and the
      assignment is written;
    - with a recording stand-in for `RedisKV`, the prefix is `"aalai:shared:"`;
    - the outbox holds `role.assigned` and the `authorization.platform_role.assigned`
      audit, whose actor is the service (`actor_id` `authorization`, `actor_type`
      `service`) and whose details are exactly `{"role": "platform_admin"}`. The
      assignment row's `granted_by` is `script:create-platform-admin`.

    No test reaches the shared Redis.
  - In the console: `test_platform_admins_section_calls`. The section has exactly the
    calls `{platformAdmins, assignPlatformAdmin, removePlatformAdmin}`, and `app.js` holds
    the `platformAdmins` line above.
- [ ] **Step 2–4:** FAIL → implement → PASS (`.venv/bin/pytest services/authorization tools -q`).
- [ ] **Step 5:** Commit `feat(authorization): platform admins and the bootstrap script`.
- [ ] **Step 6 (controller):**
  1. `scripts/dev.sh restart authorization`.
  2. Make the dev platform admin: `.venv/bin/python scripts/create_platform_admin.py
     --identity <the console's AALAI ID>`.
  3. Expected: after a passkey sign-in, the console's "Platform admins" call returns that
     person.

---

### Task 8: Tenant, branch and application configuration, and application states

**Files:**
- Create:
  - `services/tenancy/migrations/0002_configuration.sql`;
  - `aalai_tenancy/{configuration,applications,identity_client,api_configuration}.py`;
  - `services/tenancy/tests/{tenancy_fake_identity,test_configuration,test_applications}.py`;
  - `services/authorization/migrations/0002_applications.sql`;
  - `services/authorization/tests/test_application_events.py`.
- Modify:
  - `aalai_tenancy/{main,handlers}.py` and `services/tenancy/tests/{conftest,test_tenants}.py`
    (the census gains this task's routes);
  - `aalai_authorization/{engine,handlers,main}.py` and
    `services/authorization/tests/test_tenant_events.py` (`test_subscriptions`);
  - in identity: `aalai_identity/internal_api.py` and
    `services/identity/tests/{conftest,test_identities}.py` (Plan 4a X-2);
  - `documentation/api/`, regenerated (Step convention): new routes, both services'
    `subscriptions` lists, and the callers of identity's GET;
  - the console: `static/{index.html,app.js,status.js}`, `tests/test_dev_console.py` and
    `tests/test_features.py`.

**Interfaces:**
- Consumes:
  - `access`, `in_scope` and `require_in_scope` (Task 2), `enter_tenant` (Task 1) and
    `tenant_id_for` (Task 4);
  - identity's `GET /internal/v1/identities/{identity_id}` (Plan 2; Plan 4a added
    `verified`), which answers `{"id", "kind", "did", "status", "verified"}`. It is open to
    every service at the start, and this task narrows it (Produces, in identity);
  - in authorization, `AuthzGenerations` (Task 2) and the engine's tenant class (Task 3).
- Produces, in tenancy:
  - **Tables (0002)**, each with the standard pair:
    - `tenant_configurations(tenant_id aalai_tenant_id primary key references tenants,
      config jsonb not null default '{}', updated_at …)`. A tenant with no row has the
      defaults, and the first PATCH inserts the row. So tenants made before this migration
      need no backfill;
    - `branch_configurations(tenant_id aalai_tenant_id not null, branch_id text not null,
      overrides jsonb not null default '{}', created_at …, updated_at …, primary key
      (tenant_id, branch_id))`, with no foreign key to `tenants`, since `branch.created`
      may arrive first;
    - `tenant_applications(tenant_id aalai_tenant_id not null, application_id text not
      null, enabled boolean not null, config jsonb not null default '{}', version integer
      not null default 0, activated_at timestamptz, updated_at …, primary key (tenant_id,
      application_id))`.
  - **`configuration.py`** (P24).
    - `DEFAULTS = {"locale": "en-IN", "timezone": "Asia/Kolkata", "currency": "INR"}`.
    - `validate(changes: dict, *, allow_null: bool = False) -> dict` returns the
      normalised changes. Each rule below is written out here, because user-profile's
      `rules.py` cannot be imported:
      - `locale` must match `^[A-Za-z]{2,3}(-[A-Za-z]{4})?(-([A-Za-z]{2}|[0-9]{3}))?$`. It
        is normalised with the language in lower case, the script in title case and the
        region in upper case, so `"ta-in"` becomes `"ta-IN"` and `"zh-hant-tw"` becomes
        `"zh-Hant-TW"`;
      - `timezone` must be in `zoneinfo.available_timezones()`, case and all, less
        `localtime` and `Factory`, which are no place's time. When that leaves no zone (no
        time-zone database), the module refuses to load with a `RuntimeError` naming
        tzdata, as user-profile's `rules.py` does since Plan 4a's final review;
      - `currency` must match `^[A-Z]{3}$`, with no normalisation;
      - a null is allowed only with `allow_null` (branch overrides);
      - any other key, a wrong type or an empty change → 422 `invalid_configuration`, with
        the offending key in details. Through the PATCH routes, an unknown key or a value
        that is neither a string nor null never gets here: the body model refuses it first
        (below).
    - `effective(tenant_config: dict, branch_overrides: dict | None = None) -> dict` is
      `DEFAULTS`, then the tenant's values, then the branch's.
  - **Configuration routes.**

    | Route | Body → answer | Permission | Scoped |
    |---|---|---|---|
    | `GET /v1/tenants/{tenant_id}/configuration` | → `{"configuration": {…}}`, the effective values | `tenant.read` | no |
    | `PATCH /v1/tenants/{tenant_id}/configuration` | some of the three keys → 200 with the effective values | `tenant.configure` | no |
    | `GET /v1/tenants/{tenant_id}/branches/{branch_id}/configuration` | → `{"branch_id", "overrides", "configuration"}` | `branch.read` | yes |
    | `PATCH /v1/tenants/{tenant_id}/branches/{branch_id}/configuration` | some keys; a null drops that override → 200 with the shape of the GET | `branch.configure` | yes |

    - Both PATCH bodies are `extra="forbid"` models whose three fields are each
      `str | None = None`, as user-profile's `AccountChanges` is. So an unknown key, or a
      value that is neither a string nor null, is 422 `validation_failed` before the route
      runs. The route passes `validate` only the keys sent (`model_fields_set`), as
      user-profile's `PATCH /v1/users/me/dependents/{link_id}` does, so `{}` and a sent
      null reach it.
    - A PATCH takes the `tenants` row lock, merges only the fields sent, and answers the
      effective configuration. A change audits `tenancy.configuration.updated` (resource
      `tenant`/`ten_…`), or `tenancy.branch_configuration.updated` (resource
      `branch`/`brn_…`), with details `{"fields": [...]}`. A PATCH that changes nothing
      writes no audit.
    - The branch routes, in this order:
      1. a `branch_id` that is not a `brn_` ID → 404 `unknown_branch`;
      2. `require_in_scope(ctx, branch_id=branch_id)`, before any read, so a scoped holder
         cannot probe which branches exist outside their scope;
      3. no `branch_configurations` row → 404 `unknown_branch`.
  - **The `branch.created` handler** (`source == "business-profile"`, else 422
    `source_mismatch`).
    - Data `{"business_id", "branch_id"}`: `business_id` a `biz_` ID, `branch_id` a `brn_`
      ID, and `event.tenantid` equal to `tenant_id_for(business_id)`, else 422
      `invalid_branch_event`. Other keys are ignored.
    - It calls `enter_tenant` and inserts the row on conflict do nothing. When it inserts,
      it audits `tenancy.branch.initialized` (resource `branch`/`brn_…`, details `{}`).
    - `subscriptions` becomes `["business.registered", "branch.created"]`.
  - **`identity_client.py`.**
    - `IdentityClient(client).get(identity_id) -> dict | None`. A 404 → None. Any other
      4xx, a 5xx or no answer → 503 `identity_unavailable`, as user-profile's
      `HttpIdentityClient._call` answers since Plan 4a (F2, X-5): identity refusing tenancy
      is not the caller's error. Another 4xx is logged at WARNING on
      `aalai.tenancy.identity` with the method, identity's status and its code only, never
      the path or identity's message.
    - `build_app(…, identity=None)` defaults to `IdentityClient(app.state.client("identity"))`.
    - Tenancy's `env` passes `TenancyFakeIdentity` (`tenancy_fake_identity.py`). It answers
      from a dict, and its `down` switch makes it raise 503 `identity_unavailable`.
  - **`applications.py` and its routes.**
    - `GET /v1/tenants/{tenant_id}/applications` (`tenant.apps.read`) →
      `{"applications": [{"application_id", "enabled", "config", "version",
      "activated_at", "updated_at"}]}`.
    - `PUT /v1/tenants/{tenant_id}/applications/{application_id}` (`tenant.apps.manage`)
      takes `{"enabled": bool, "config": {…}}` and answers 200 with the item shape. Its
      rules, in this order:
      1. `application_id` is an `app_` ID, else 422 `unknown_application`.
      2. When the row is new, or `enabled` turns true, identity must answer kind
         `application` and status `active`, else 422 `unknown_application`. Identity down
         → 503 `identity_unavailable`, and nothing is written. Disabling an existing row
         asks identity nothing, so a tenant can always switch off an application that
         identity has suspended.
      3. A config key containing `secret`, `password`, `token`, `apikey`, `api_key` or
         `private_key` → 422 `secrets_not_allowed`.
      4. `config` has at most 32 keys matching `^[a-z][a-z0-9_]{0,39}$`. Each value is
         null, a bool, a finite number, or a code matching `^[a-z0-9][a-z0-9_.-]{0,63}$`
         (P54). The whole is at most 4 KiB as JSON. Otherwise 422 `invalid_app_config`.
      - It takes the row lock (`select … for update`, or the insert).
      - When `enabled` changes, or a new row is enabled, `version` increments by 1 (P49).
        Disabled to enabled, or new and enabled, emits `app.activated`, and enabled to
        disabled emits `app.deactivated`. Both have data exactly `{"tenant_id",
        "application_id", "version"}`. No change of `enabled` emits nothing.
      - It audits `tenancy.application.updated` (resource `application`/`app_…`, details
        `{"enabled", "config_changed"}`), so no tenant-chosen key or value reaches the
        audit.
- Produces, in identity (Plan 4a X-2), since the route answers which contact types a
  person has verified:
  - **`GET /internal/v1/identities/{identity_id}`** takes `access(AccessClass.INTERNAL,
    services=("authentication", "user-profile", "tenancy"))` in place of
    `access(AccessClass.INTERNAL)` (`internal_api.py` lines 192–193). These are all its
    callers: authentication (its `identity_client.py` line 104), user-profile (its
    `identity_client.py` line 55) and tenancy, from this task. No other Plan 3 service
    calls it. The decorator stays one line above a plain `def` (Global Constraints, API
    reference).
  - identity's `tests/conftest.py` `SERVICES` gains `"tenancy"`.
  - The console's `getIdentity` acts as the "Act as" choice, `authentication` by default,
    so it needs no change.
  - `documentation/api/`: the route's "Who may call" becomes "Internal: authentication,
    user-profile, tenancy", and the collection calls it as authentication, no longer as
    `DEFAULT_CALLER["identity"]` (user-profile).
  - The release commit bumps identity's component version (0.8.1 at the start).
- Produces, in authorization:
  - **Table (0002).** `application_states(tenant_id aalai_tenant_id not null,
    application_id text not null, enabled boolean not null, version integer not null,
    updated_at …, primary key (tenant_id, application_id))`, with the standard pair.
  - **Handlers for `app.activated` and `app.deactivated`** (`source == "tenancy"`, else 422
    `source_mismatch`).
    - Data `{"tenant_id", "application_id", "version"}`: `tenant_id` a `ten_` ID equal to
      `event.tenantid`, `application_id` an `app_` ID, and `version` an int of at least 1.
      Otherwise 422 `invalid_application_event`.
    - It calls `enter_tenant`. It applies only a version higher than the stored one, and
      inserts the row when it is missing, so the end state is the same in any delivery
      order (P49).
    - A change audits `authorization.application.status_applied` (resource
      `application`/`app_…`, details `{"enabled", "version"}`), and after commit calls
      `gens.bump_subject(application_id)`.
    - `subscriptions` becomes `["tenant.created", "tenant.status_changed",
      "app.activated", "app.deactivated"]`.
  - **The engine.** In the tenant class, after `tenant_suspended`: an `application`
    principal with no `application_states` row whose `enabled` is true →
    `application_not_enabled` (P49). The application's assignments stay, so a
    re-activation restores them.
  - **Console.**
    - A "Configuration" tab: `CALLS.tenantConfig`, `editTenantConfig`, `branchConfig`,
      `editBranchConfig`, `listApps` and `setApp`, all `ours(…)`.
    - `CALLS.createTestBranch`: as business-profile, through "Act as", `POST events
      /internal/v1/events:publish` with one `branch.created` for the current tenant. It
      uses a fresh `brn_` ID and `evt_` ID made in the page (26 random Crockford base-32
      characters). Its data's `business_id` is `"biz_"` plus the current tenant's 26
      characters, and its envelope `tenantid` is that tenant, as the handler requires (P5).
    - What's built, before "Sign out":
      - "Tenant configuration defaults": the test tenant's GET gives `en-IN`,
        `Asia/Kolkata` and `INR`;
      - "Change the tenant time zone": PATCH `{"timezone": "Asia/Dubai"}` gives 200 with
        that zone, then a PATCH back gives 200.

- [ ] **Step 1: Write failing tests**:
  - In tenancy's `test_configuration.py`:
    - `test_new_tenants_get_the_defaults`: a new tenant's GET gives exactly `DEFAULTS`,
      with no row written.
    - `test_configuration_rules`:
      - `{"locale": null}`, `{}`, `{"timezone": "Mars/Base"}`,
        `{"timezone": "asia/kolkata"}`, `{"timezone": "localtime"}`,
        `{"timezone": "Factory"}`, `{"currency": "inr"}` and `{"locale": "en_IN"}` → 422
        `invalid_configuration`;
      - `{"color": "red"}` → 422 `validation_failed`, which the body model gives before the
        route runs;
      - `{"locale": "ta-in"}` is stored as `"ta-IN"`, and `{"locale": "zh-hant-tw"}` as
        `"zh-Hant-TW"`;
      - a change audits `tenancy.configuration.updated` with resource `tenant`/`ten_…` and
        details exactly `{"fields": ["locale"]}`, and a repeat of the same value audits
        nothing.
    - `test_without_a_time_zone_database_configuration_does_not_load`, for the listed zones
      `set()` and `{"localtime", "Factory"}`: a subprocess that sets
      `zoneinfo.available_timezones` to return them, then imports
      `aalai_tenancy.configuration`, exits non-zero, with "tzdata" in the last line of its
      stderr (as user-profile's `test_without_a_time_zone_database_the_rules_do_not_load`).
    - `test_concurrent_patches_of_different_keys_both_survive`: in each of 5 rounds, two
      threads PATCH `locale` and `timezone` at once, and both values are in the GET.
    - `test_branch_created_initializes_branch_configuration`:
      - in both orders against `ensure_tenant`, one row and one `tenancy.branch.initialized`
        audit (resource `branch`/`brn_…`);
      - the same event again changes nothing;
      - the GET then gives empty overrides and the tenant's effective values.
    - `test_branch_events_rejected`, each → 422 with nothing written:
      - source `user-profile` → `source_mismatch`;
      - `business_id` `"biz_X"` or `"biz_" + ulid + "\n"`, an envelope tenant that does not
        derive from `business_id`, `branch_id` `"brn_X"`, a `dpt_` ID as `branch_id`, or a
        missing key → `invalid_branch_event`, never `invalid_event`, so the ID is checked
        before `tenant_id_for` runs.
    - `test_branch_overrides_merge_and_drop`: `{"currency": "AED"}` overrides the tenant's
      value, `{"currency": null}` drops it, and the change audits
      `tenancy.branch_configuration.updated` with resource `branch`/`brn_…` and details
      `{"fields": ["currency"]}`.
    - `test_branch_manager_configures_only_their_branch` (P44). The holder has a
      `StaticAuthz` grant of `branch.read` and `branch.configure` for A, with the scope
      `{"branch_ids": [brn_A], "department_ids": []}`:
      - PATCH on `brn_A` → 200;
      - on `brn_B`, which exists, → 403 `outside_scope`;
      - on an unknown `brn_C` → 403 `outside_scope`, never 404;
      - `PATCH /v1/tenants/{A}/configuration` → 403 `forbidden`;
      - `GET …/branches/abc/configuration` → 404 `unknown_branch`.
  - In tenancy's `test_applications.py`, using `TenancyFakeIdentity`:
    - `test_activate_and_deactivate_emit_once_each`:
      - enabling a new active application → 200 with `version` 1, and `app.activated`
        with data exactly `{"tenant_id", "application_id", "version": 1}`;
      - the same PUT again → 200, with no event and the same version;
      - disabling → `version` 2, and `app.deactivated` with the same three keys;
      - each change audits `tenancy.application.updated` with resource
        `application`/`app_…` and details exactly `{"enabled", "config_changed"}`.
    - `test_unknown_or_inactive_application_refused`: a `usr_` ID, `"app_X"`, an unknown
      `app_`, kind `agent`, and status `suspended` → 422 `unknown_application`.
      Disabling an existing row whose application identity has since suspended → 200.
    - `test_identity_down_writes_nothing`: enabling with identity down → 503
      `identity_unavailable`, with no row, no event and no audit. Disabling an existing
      row with identity down → 200.
    - `test_an_identity_refusal_is_503_identity_unavailable` (Plan 4a F2), with the real
      `IdentityClient` over a `ServiceClient` whose `httpx.MockTransport` answers identity's
      error envelope with 401, 403, 422 or 429: enabling a new application → 503
      `identity_unavailable` with details `{}`, and neither identity's code nor its message
      nor a service name in the body; no row, no event and no audit; and one WARNING on
      `aalai.tenancy.identity` holding the status and identity's code, and no `app_` ID.
    - `test_app_config_rules_and_secrets_refused`:
      - the keys `client_secret`, `db_password`, `access_token`, `apikey`, `api_key` and
        `private_key_pem` → 422 `secrets_not_allowed`;
      - the values `"https://example.test/hook?sig=abc"`, `"Priya Raman"`,
        `"+919800000000"` and `"a@example.test"`, a 33rd key, a key `Theme`, and 5 KiB of
        JSON → 422 `invalid_app_config`;
      - `{"theme": "dark", "max_items": 20, "beta": true, "region": "ap-south-1",
        "logo": null}` → 200.
    - `test_developer_manages_apps_but_not_configuration`: `StaticAuthz` rules equal to
      the `developer` role's permissions, read from `shared/security/authorization-policy.json`
      as JSON (no package import). The PUT → 200, the app GET → 200, and `PATCH
      …/configuration` → 403 `forbidden`.
  - In tenancy's `test_tenants.py`, the census gains the six routes, with path samples
    `brn_` and `app_` IDs.
  - In authorization's `test_application_events.py`:
    - `test_application_states_apply_in_version_order` (Review Focus 5):
      - `app.deactivated` at version 2, delivered before `app.activated` at version 1,
        leaves the application disabled; `app.activated` at version 3 enables it;
      - the same version twice applies once, with one
        `authorization.application.status_applied` record (resource
        `application`/`app_…`, details exactly `{"enabled": true, "version": 3}`);
      - `app.activated` delivered before `tenant.created` is stored, and counts once the
        tenant exists;
      - source `identity` → 422 `source_mismatch`; `"app_X"`, a `usr_` ID, version 0 or
        `"2"`, and a tenant differing from the envelope → 422 `invalid_application_event`.
        Nothing is written in either case.
    - `test_deactivated_application_is_refused_on_the_next_request` (Review Focus 1):
      1. An `app_` principal (its own client-credentials token, `client_id` equal to
         `sub`) holds a custom role granting `tenant.read`, in an enabled tenant
         application.
      2. `probe_app` caches its allow: a second request makes no decide call.
      3. `app.deactivated` at version 2 is delivered. The next request makes one decide
         call and gets 403 `application_not_enabled`.
      4. `app.activated` at version 3 is delivered, and the next request is allowed, with
         the same assignment.
    - `test_applications_must_be_enabled` (P49): an `app_` member with no
      `application_states` row → `application_not_enabled`. An `agt_` member with the
      same role is allowed, since agents are not applications. A non-member `app_` →
      `not_a_member` (P50).
  - In authorization's `test_tenant_events.py`, `test_subscriptions` becomes the four types
    above.
  - In identity's `test_identities.py`:
    - `test_internal_get_identity` signs as `authentication` in place of `probe`, which the
      route no longer allows;
    - `test_internal_get_identity_is_for_the_listed_services_only` (Review Focus 2):
      authentication, user-profile and tenancy get 200; `probe`, `events`, `audit`,
      `authorization` and `business-profile` get 403 `service_not_allowed`, with no
      identity data in the body.
  - `tests/test_api_collection.py` needs no change:
    `test_every_restricted_internal_route_is_called_as_a_service_it_allows` now also finds
    identity's GET, with its three callers.
  - In the console: `test_configuration_tab_calls`. The section
    `data-title="Configuration"` has exactly the calls `{tenantConfig, editTenantConfig,
    branchConfig, editBranchConfig, listApps, setApp, createTestBranch}`, and
    `createTestBranch` targets `events` with `POST /internal/v1/events:publish`.
    `test_plan_3_checks_run_before_sign_out` gains the two checks.
- [ ] **Step 2–4:** FAIL → implement → PASS (`.venv/bin/pytest services/tenancy services/authorization services/identity tools -q`).
- [ ] **Step 5:** Commit `feat: tenant, branch and application configuration, and application states`.
- [ ] **Step 6 (controller):** `scripts/dev.sh restart identity tenancy authorization`.
  Expected: the configuration checks pass.

---

### Task 9: Plans and quotas

**Files:**
- Create:
  - `shared/python/aalai_common/aalai_common/quotas.py`;
  - `shared/python/aalai_common/tests/test_quotas.py`;
  - `services/tenancy/migrations/0003_quota_overrides.sql`;
  - `aalai_tenancy/{republish,api_usage}.py`;
  - `services/tenancy/tests/test_quotas.py`.
- Modify:
  - `aalai_common/{kv,uow,access,app}.py` and `shared/python/aalai_common/tests/test_basics.py`;
  - `aalai_tenancy/{plans,tenants,handlers,internal_api,api_platform,main}.py` and
    `services/tenancy/tests/test_tenants.py` (the census gains the usage route, and the
    platform PATCH grows);
  - `aalai_authorization/api_roles.py` and `services/authorization/tests/test_roles.py`;
  - `documentation/api/`, regenerated (Step convention);
  - the console: `static/{index.html,app.js,status.js}`, `tests/test_dev_console.py` and
    `tests/test_features.py`.

**Interfaces:**
- Consumes: the shared KV; `access()` (Task 2); `PlanCatalog`, `ensure_tenant` and the
  platform PATCH (Task 4); `Database._transaction(…, read_only=True)` (Task 1).
- Produces:
  - **`KV.incr(key, ttl_s=None, amount=1) -> int`**, which extends the existing `incr`. In
    Redis, the Lua script checks `EXISTS` before `INCRBY`, and sets the TTL only when the
    key was new. So a first increment by 5 gets a TTL too, unlike the current `v == 1`
    test. `MemoryKV` does the same.
  - **`uow.system_platform_read(db, ctx, *, purpose) -> Iterator[UoW]`** (P52).
    - `SYSTEM_READ_PURPOSES = frozenset({"republish quota limits"})`, widened only by a
      ruling.
    - It requires `ctx.is_system`, no principal, and a listed purpose. Otherwise it raises
      403 `platform_scope_denied` before any connection is taken.
    - It writes the `platform.scope.used` audit (details `{"purpose"}`) first, in its own
      committed transaction.
    - It then yields a unit of work on `_transaction(None, platform_scope=True,
      read_only=True)`. Any write in it raises.
  - **`quotas.py`.**
    - `METRICS = {"api_calls_per_day": "day", "notifications_per_month": "month",
      "storage_bytes": "total"}`.
    - `QuotaResult(allowed: bool, used: int | None, limit: int | None, retry_after: int |
      None)`.
    - `TenantQuotas(shared_kv: KV, *, clock: Callable[[], float] = time.time)`:
      - `.publish_limits(tenant_id, limits: dict[str, int]) -> bool` writes
        `quota:limits:<tenant>` as JSON, with no TTL. A KV error logs a warning and
        returns False. It never raises.
      - `.limits(tenant_id) -> dict | None`.
      - `.consume(tenant_id, metric, amount=1) -> QuotaResult`:
        - the counter key is `quota:<metric>:<tenant>:<YYYYMMDD | YYYYMM | total>`, from
          the clock in UTC, incremented with a TTL of 172800 s for days and 3024000 s for
          months, and none for totals;
        - it allows when `used ≤ limit`;
        - `retry_after` is the whole seconds, rounded up, to the next UTC midnight or
          month start;
        - a missing limit, or a KV error, is allowed with `limit` None (ruling P27). It
          logs `log.warning("quota not enforced: tenant %s, quota %s", tenant_id, metric)`
          on `aalai.quotas`, with no other value, at most once per tenant and quota per
          300 s.
      - `.usage(tenant_id) -> dict` gives `{metric: {"used", "limit", "resets_at"}}`
        without counting. `resets_at` is null for totals, and `used` is null on a KV
        error.
  - **`create_service`** sets `app.state.quotas = TenantQuotas(shared_kv)`. Tests replace
    it with one on a fake clock.
  - **`access(cls, permission=None, *, services=(), application_tokens=False,
    scoped=False, quota=True)`.**
    - For a TENANT route with `quota=True`, once every access check has passed (the
      header, the path tenant, the decision and its obligations), it calls
      `consume(ctx.tenant_id, "api_calls_per_day")`.
    - Not allowed → `RateLimited("quota_exceeded", "This tenant's daily API quota is used
      up", details={"quota": "api_calls_per_day", "retry_after": n})`, which is a 429
      with `Retry-After`. A request refused earlier is not counted.
    - `quota=False` is allowed only for TENANT (else `ValueError`), and only on the three
      routes of P53. Task 12's census pins the list.
  - **Tenancy.**
    - `plans.py` gains `PlanCatalog.limits_for(plan, overrides: dict) -> dict[str, int]`:
      the plan's limits, with each override replacing its metric.
    - Migration 0003: `alter table tenants add column quota_overrides jsonb not null
      default '{}'`.
    - `ensure_tenant(uow, plans, quotas, *, business_id, owner_id, plan="free", trigger)`
      publishes the new tenant's limits through `after_commit`.
    - **`republish.py`.** `QuotaRepublisher(db, quotas, plans, *, batch_size=500)`.
      - `.run_once() -> int` reads every tenant's `(tenant_id, plan, quota_overrides)` in
        one `system_platform_read(db, RequestContext.system("tenancy"), purpose="republish
        quota limits")`, by `tenant_id`, `batch_size` at a time.
      - It publishes `limits_for(plan, overrides)` for each, and returns the count.
      - A plan that is not in the plan file is logged at ERROR on `aalai.tenancy`, with
        the tenant and the plan name only, and nothing is published for it, so its quotas
        warn as not enforced.
      - `main.py` defines `quota_limits_loop(app) -> BackgroundLoop`, as authentication
        defines `sweeper_loop(app)`. It gives `BackgroundLoop("quota-limits",
        QuotaRepublisher(app.state.db, app.state.quotas, app.state.plans).run_once,
        app.state.settings.quota_republish_interval_s)`, and `build_app` passes
        `background=[quota_limits_loop]`. `BackgroundLoop` runs once at start, then every
        300 s (ruling P27). `create_service` keeps no list of its loops, and a
        `TestClient` without `with` runs no lifespan, so tests call the factory and
        `run_once()` themselves.
    - **The platform `PATCH /v1/tenants/{tenant_id}`** takes `{"status"?, "reason_code"?,
      "plan"?, "quota_overrides"?: {metric: int ≥ 0 | null}}`, where a null drops an
      override. Its rules:
      - an empty body, or `status` without `reason_code` (or the reverse) → 422
        `invalid_tenant_change`;
      - a plan that is not in the plan file → 422 `unknown_plan`;
      - an override key outside `PLAN_METRICS`, or a value that is not an int of at least
        0 or null (bools refused) → 422 `invalid_quota_overrides`.
      - A plan change audits `tenancy.tenant.plan_changed` (details `{"plan"}`), and an
        override change audits `tenancy.tenant.quotas_changed` (details `{"metrics":
        [...]}`, the metric names). Both publish the limits through `after_commit`.
    - **`GET /v1/tenants/{tenant_id}/usage`** (TENANT `tenant.usage.read`, `quota=False`)
      → `{"plan", "usage": {metric: {"used", "limit", "resets_at"}}}`.
  - **Authorization.** `GET /v1/roles/assignments` and `DELETE
    /v1/roles/assignments/{assignment_id}` take `quota=False` (P53).
  - **Console.**
    - A "Usage" tab: `CALLS.usage` (`ours`), and a platform "Set plan" form,
      `CALLS.setTenantPlan` (`mine`, a PATCH with `{"plan"}`).
    - What's built, before "Sign out": "Usage counts this tenant's calls". It calls usage
      (which is not counted), then `GET /v1/tenants/{id}` (which is), then usage again. It
      passes when the second `api_calls_per_day.used` is greater than the first.

- [ ] **Step 1: Write failing tests**:
  - In `shared/…/test_quotas.py`, on an app with TENANT routes, a `StaticAuthz` and a
    `TenantQuotas` on a fake clock:
    - `test_api_calls_are_counted_after_every_check_only`: a denied request, a
      `scoped_role_not_accepted` refusal and a `tenant_mismatch` each leave the counter
      unchanged, and an allowed request adds 1.
    - `test_over_the_limit_is_429_with_retry_after`: with the limit 3 published and the
      clock at 23:59:00 UTC, the 4th call gives 429 `quota_exceeded`, with `Retry-After:
      60` and details exactly `{"quota": "api_calls_per_day", "retry_after": 60}`.
    - `test_windows_roll_over_at_utc_midnight_and_month_start`:
      - a call at 23:59:59 and one at 00:00:00 the next day use two keys, each with
        `used` 1 and a TTL of 172800 s;
      - `notifications_per_month` on the last second of a month and the first second of
        the next uses two keys, with a TTL of 3024000 s.
    - `test_missing_limits_or_kv_errors_do_not_block`:
      - with no limits published, and with a shared KV that raises on every call, a call
        is allowed with `limit` None;
      - within 300 s, `caplog` holds exactly one WARNING on `aalai.quotas` per tenant and
        quota, whose args are exactly `(tenant_id, "api_calls_per_day")`;
      - after 300 s on the clock, a second one is logged.
    - `test_quota_exempt_routes_are_neither_counted_nor_refused`: with the quota used up,
      a `quota=False` route gives 200 and leaves the counter unchanged.
      `access(AccessClass.PLATFORM, "platform.tenants.read", quota=False)` raises
      `ValueError`.
    - `test_system_platform_read_is_only_for_listed_system_purposes` (P52):
      - a request context (a platform admin's included), a system context with the
        purpose `"list tenants"`, and a system context carrying a principal each raise 403
        `platform_scope_denied`, with the pool's checked-out count unchanged and no audit
        record;
      - the listed purpose reads the rows of tenants A and B; an insert in it raises;
      - one `platform.scope.used` record, with details `{"purpose": "republish quota
        limits"}`, is committed before the read.
  - In `test_basics.py`: `test_incr_sets_ttl_only_when_new`, for both `MemoryKV` and
    `RedisKV` on a `TempRedis`:
    - `incr(k, 100, amount=5)` gives 5, with a TTL of at most 100 s;
    - a second `incr(k, 1000, amount=5)` gives 10, and the TTL stays at most 100 s.
  - In tenancy's `test_quotas.py`:
    - `test_new_tenant_publishes_its_plan_limits`:
      - after the internal create commits, `quota:limits:<t>` holds exactly the `free`
        plan's limits;
      - a create whose transaction rolls back publishes nothing.
    - `test_plan_and_override_changes_republish`:
      - PATCH `{"plan": "standard"}` publishes the `standard` limits, and audits
        `tenancy.tenant.plan_changed` with resource `tenant`/`ten_…` and details exactly
        `{"plan": "standard"}`;
      - `{"quota_overrides": {"api_calls_per_day": 5}}` publishes 5, and audits
        `tenancy.tenant.quotas_changed` with details exactly `{"metrics":
        ["api_calls_per_day"]}`;
      - `{"quota_overrides": {"api_calls_per_day": null}}` reverts it to 100000.
    - `test_limits_are_republished_on_start_and_every_300_s` (ruling P27):
      - with three tenants, the shared KV wiped and `batch_size=2`, one `run_once()`
        restores all three tenants' limits and returns 3;
      - it writes one `platform.scope.used` record;
      - a tenant whose plan was removed from a temporary plan file is logged at ERROR,
        and only the other two are published;
      - `quota_limits_loop(app)` gives a loop whose `(name, interval_s)` is
        `("quota-limits", 300)`, and whose `fn()` restores all three tenants' limits after
        another wipe.
    - `test_usage_reports_this_tenant_only`: after 3 counted calls in A and 2 in B, A's
      usage shows `used` 3 for `api_calls_per_day`, with the next UTC midnight as
      `resets_at`. B's calls never appear in it.
    - `test_usage_is_readable_when_the_quota_is_used_up`: with A's limit used up, `GET
      /v1/tenants/{A}` gives 429, and `GET /v1/tenants/{A}/usage` gives 200.
    - `test_platform_patch_rules`, each → 422 with nothing written:
      - `{}` and `{"status": "suspended"}` → `invalid_tenant_change`;
      - `{"plan": "gold"}` → `unknown_plan`;
      - `{"quota_overrides": {"api_calls_per_day": -1}}`,
        `{"quota_overrides": {"bogus": 1}}` and
        `{"quota_overrides": {"api_calls_per_day": true}}` → `invalid_quota_overrides`;
      - an extra field → 422.
    - `test_plan_metrics_match_the_quota_metrics`: `set(PLAN_METRICS) == set(METRICS)`.
  - In authorization's `test_roles.py`: `test_owner_can_find_and_revoke_when_the_quota_is_used_up`
    (P53). With A's daily quota used up:
    - the owner's `GET /v1/roles` gives 429;
    - `GET /v1/roles/assignments` gives 200;
    - `DELETE /v1/roles/assignments/{id}` of the abusing member gives 204;
    - the counter is unchanged by the last two.
  - In the console: `test_usage_tab_calls`. The section `data-title="Usage"` has exactly
    the calls `{usage, setTenantPlan}`, and `app.js` holds `usage: () => ours("GET",
    `/v1/tenants/${currentTenant()}/usage`)`. `test_plan_3_checks_run_before_sign_out`
    gains the usage check.
- [ ] **Step 2–4:** FAIL → implement → PASS (`.venv/bin/pytest shared services/tenancy services/authorization tools -q`).
- [ ] **Step 5:** Commit `feat: tenant plans and quotas counted in Redis`.
- [ ] **Step 6 (controller):** restart every running service with `scripts/dev.sh
  restart`, since the shared library changed. Expected: tenancy logs one
  `platform.scope.used` at start, the usage check passes, and every earlier check still
  passes.

---

### Task 10: Recent sign-in, and delegates the adult can recognise

**Files:**
- Create:
  - `shared/python/aalai_common/tests/test_recent_sign_in.py`;
  - `services/authentication/migrations/0007_session_authenticated_at.sql`.
- Modify:
  - `aalai_common/{tokens,access}.py`;
  - `shared/python/aalai_common/tests/test_tokens.py`, whose `act` test the claim checks
    break (below);
  - in authentication: `aalai_authentication/{sessions,tokens,logins,api_sessions,api_oidc}.py`,
    and `tests/{conftest,test_sessions,test_otp,test_passkeys,test_qr,test_oauth_clients}.py`;
  - in user-profile: `aalai_user_profile/{api_delegations,delegations}.py` and
    `tests/{conftest,test_delegations}.py`;
  - in authorization: `aalai_authorization/{api_roles,custom_roles,api_platform}.py` and
    `tests/{conftest,test_roles,test_custom_roles,test_platform_roles}.py`;
  - in tenancy: `aalai_tenancy/api_platform.py` and `tests/{conftest,test_tenants}.py`;
  - `scripts/build_api_collection.py` (the "Family delegates (two people)" flow and three
    notes, below) and `tests/test_api_collection.py`;
  - `documentation/api/`, regenerated (Step convention): the delegation DELETE's docstring
    names its new 409, the delegate flow and its notes change, and so does any other
    route whose docstring changes;
  - the console: `static/{index.html,app.js,status.js}`, `tests/test_dev_console.py` and
    `tests/test_features.py`.

**Interfaces:**
- Consumes: Plan 2's sessions, token issuer and verifier; Plan 4a's invite routes
  (`POST /v1/users/me/delegations`, its `:accept` and its `DELETE`) and `AccountStore.read`;
  `is_direct_user` (Task 1).
- Produces:
  - **`Principal.auth_time: int | None = None`.**
  - **Verifier claim checks** (P31). In a validly signed token, each of these → 401
    `invalid_token`, never a 500 and never a quiet default:
    - `auth_time` is present and is not an int (bools refused), or is later than `iat +
      5`;
    - `aalai_kind` is not one of the token kinds;
    - `amr` is not a list of strings;
    - `act` is present and is not an object whose `sub` is an AALAI ID (`is_valid_id` for
      `usr_`, `agt_` or `app_`). Plan 2's final minor read a malformed `act` as no `act`,
      which made the token look direct;
    - `client_id`, `azp` or `sid` is present and is not a string.

    This breaks one test: `test_tokens.py`'s `test_act_claim_maps_on_behalf_of` mints
    `act={"sub": "usr_CHILD"}`, which is not an ID. It mints `act={"sub": new_id("usr")}`
    instead, and asserts that `.act` equals that ID, so the check is never loosened for it.
    Every other test token's `act` is already a valid ID.
  - **`RECENT_SIGN_IN_S = 600`**, and `require_recent_sign_in(principal, *, max_age_s: int =
    RECENT_SIGN_IN_S, message: str = "Sign in again to do this") -> None`.
    - Anything but a direct user (`is_direct_user`) → 403 `user_required`. Machine tokens
      carry `auth_time = iat`, so they would otherwise always look fresh (P29).
    - `auth_time` None, `"qr"` in `amr`, or `time.time() - auth_time > max_age_s` → 403
      `reauthentication_required` with `message`.
    - It reads the wall clock, `time.time()`, which is the verifier's clock, never an
      app's test clock. So user-profile's tests, which set their app clock days ahead,
      keep working.
  - **Authentication.**
    - Migration 0007: `alter table sessions add column authenticated_at timestamptz`;
      `update sessions set authenticated_at = created_at`; then `set not null`.
    - `start_session(…, authenticated_at: datetime | None = None)` defaults to `now`.
    - The OIDC code grant passes `authenticated_at=datetime.fromtimestamp(grant.auth_time,
      timezone.utc)`. `api_oidc.py` reads `authenticated_at`, not `created_at`, where it
      fixes the grant's `auth_time` (lines 131 and 164).
    - `rotate`'s session select (`sessions.py` line 157) adds `authenticated_at`, and
      `Rotation.auth_time: int` carries it.
    - `TokenIssuer.access_token(…, auth_time: int)` sets the claim. The keyword is
      required, so every mint site must pass one:
      - `logins.signed_in`: now;
      - the refresh in `api_sessions`: the rotation's;
      - the OIDC code grant: the grant's; the OIDC refresh grant: the rotation's;
      - client credentials: `iat`.
    - The tests this breaks, and the change each needs:
      - `tests/conftest.py` line 97 (`sign_in`, used by most tests), `test_otp.py` lines
        655 and 773, `test_passkeys.py` line 432, `test_qr.py` line 625,
        `test_oauth_clients.py` line 316, and `test_sessions.py` lines 208 and 234 pass
        `auth_time`;
      - `test_sessions.py` lines 215–216 pass `auth_time`, so the `pytest.raises(ValueError)`
        still meets the missing session ID and not a `TypeError`;
      - the exact claim sets, `ACCESS_TOKEN_CLAIMS` at `test_sessions.py` lines 42–43 (used
        at 238) and line 227, and `test_oauth_clients.py` line 214, gain `auth_time`;
      - the expected `Principal`s at `test_sessions.py` lines 202–203 and
        `test_oauth_clients.py` line 217 gain `auth_time`.
  - **user-profile.**
    - `POST /v1/users/me/delegations` calls `require_recent_sign_in(…, message="Sign in
      again to invite a family delegate")` before anything else. Its conftest's
      `user_auth` defaults `auth_time` to `int(time.time())`.
    - **Before a delegation carries any authority** (Plan 4a's hand-over; Task 11 gives
      delegations scopes), two more rules:
      - `POST /v1/users/me/delegations:accept` by a person with no account, or whose
        `display_name` is null, → 409 `display_name_required` ("Add a display name first,
        so the person who invited you can recognise you"), so the adult's list shows each
        new delegate by a name (Plan 4a F8; P60 says what a name does not prove). The
        route reads the caller's account with
        `AccountStore.read`, which writes nothing and reads the stored JSON over
        `DEFAULT_ACCOUNT` (`accounts.py` lines 44–54), in place of `create_if_missing`
        (`api_delegations.py` line 73): a person with a name has an account.
        `delegations.accept_invite(…, has_display_name: bool)` raises it once the code opens
        an invite that is not the caller's own (`delegations.py` lines 84–89), before the
        adult's lock and any write. So the invite stays open, and a closed code is still the
        one 404 `invite_not_found` for everyone.
      - `DELETE /v1/users/me/delegations/{id}` with the `dli_` ID of the caller's own
        invite that was accepted → 409 `invite_already_used` ("This invite was already
        accepted", true whether or not the link has ended since), details `{"link_id":
        <its accepted_link_id>}`, with nothing written (Plan 4a X-4). Anyone else's
        invite, open or used, and the caller's cancelled or expired ones, are the same 404
        `not_found` as an unknown ID.
        `delegations.py` gains `accepted_link(conn, invite_id, maker_id) -> str | None`,
        read only when `cancel_invite` (line 108) matched nothing. The route's docstring
        says so.
      - Existing tests that accept as a person with no name give that person one first.
        Two people must still have no account, and keep `_person(env)`:
        `test_listing_creates_no_account`'s stranger, and the caller of
        `test_unknown_used_cancelled_or_expired_code_is_one_404`, whose closed codes still
        answer 404 (line 266). `test_invite_accept_and_both_sides_list_it` no longer expects
        accepting to create the delegate's account, or a null name in the adult's list
        (lines 112 and 133). `test_concurrent_accepts_make_one_link` checks that the race
        added no `users` row (line 288). `test_cancel_an_open_invite` expects the used
        invite's 409 with its link in place of 404 (line 440).
  - **The API reference** (`scripts/build_api_collection.py`). The collection's flow
    "Family delegates (two people)" (lines 589–611) registers the second person at step
    5 with no name: `RegisterBody` has no name field, and `user.registered` makes their
    account with `DEFAULT_ACCOUNT`. So its accept would now answer 409
    `display_name_required`, `SAVE_DELEGATION` would keep no `link_id`, and the next
    three steps would list no link and end none. Public requests carry no status test,
    so no test would catch it. The changes:
    - a new step 6, "They set a display name": `PATCH /v1/users/me` with
      `auth="delegate_access_token"`, the body `{"display_name": "Arjun Iyer"}` and
      `move=False`. The steps after it become 7 to 12;
    - the accept's note adds 409 `display_name_required`, so that the person who invited
      them can recognise them;
    - the `DELETE` note says that the maker's own invite that was already accepted
      answers 409 `invite_already_used`, with its link in `details.link_id`, and that any
      other ID answers 404. A request's description is its docstring, "Who may call" and
      its note (`describe()`, lines 492–498), so the note agrees with the new docstring;
    - the invite's note adds that it needs a sign-in within the last 10 minutes, and not
      one approved by QR (403 `reauthentication_required`).
  - **Authorization.** These call `require_recent_sign_in` after the decision and before
    any write (P30), so a refusal writes nothing:
    - `POST /v1/roles/platform/assign` and `DELETE /v1/roles/platform/assignments/{id}`;
    - `POST /v1/roles/assign` and `DELETE /v1/roles/assignments/{id}`, when the role holds
      `tenant.ownership.manage`, `role.assign` or `role.manage`. The DELETE reads the
      assignment's role first, in the same unit of work;
    - `POST /v1/roles` with `role.assign` or `role.manage`, and a `PATCH
      /v1/roles/{role_id}` that adds either.
  - **Tenancy.** The platform `PATCH /v1/tenants/{tenant_id}` calls it for every change:
    status, plan or quotas.
  - **Conftests.** Authorization's and tenancy's `user_auth` default `auth_time` to
    `int(time.time())`. A stale sign-in is minted with `auth_time=int(time.time()) - 601`,
    and a QR-born one with `amr=["qr"]`.
  - **Console.**
    - `app.js`: the hint for `reauthentication_required` becomes "This session is more
      than 10 minutes old, or was approved by QR: sign in again to do this", since it now
      shows for invites, roles, scopes and platform changes, not only for adding a factor.
    - `index.html`, in the Dependents tab: the accept hint adds "With no display name it
      is 409 display_name_required: set one on the User profile tab first", and the
      end-or-cancel hint adds "Your own invite that was already accepted is 409
      invite_already_used, with its link_id".
    - What's built, in `checkSignedIn` before "Sign out": "My access token says when I
      signed in". It decodes the access token's payload in page memory, and passes when
      `auth_time` is within 600 s of now and not after `iat`.

- [ ] **Step 1: Write failing tests**:
  - In `test_recent_sign_in.py`:
    - `test_recent_sign_in_rules`:
      - `auth_time` now passes;
      - now − 601, None, and `amr ["qr"]` each give 403 `reauthentication_required`;
      - a custom `message` is the error's message;
      - an agent, an application's own token, an application-bound token and an `act`
        token each give 403 `user_required`.
    - `test_bad_claims_are_401_not_500`. Each of these, in a validly signed token, gives
      401 `invalid_token`:
      - `aalai_kind` `"robot"`; `amr` `"otp"`, and `amr` `[1]`;
      - `auth_time` `"1700000000"`, `true`, and `iat + 6`;
      - `act` `"usr_…"` (a string), `{"sub": "x"}` and `{}`;
      - `client_id` 7, `azp` `["a"]` and `sid` 5.

      A token with `auth_time = iat`, and one with `act {"sub": <agt_…>}`, verify.
  - In authentication's `test_sessions.py`:
    - `test_every_access_token_says_when_its_session_signed_in`:
      - an OTP sign-in gives the sign-in time;
      - after two refreshes 10 s apart on the test clock, it is still the sign-in time;
      - a passkey sign-in gives its own time;
      - an OIDC code exchange, and its refresh, give the grant's `auth_time`, equal to the
        id_token's;
      - client credentials give `iat`.
    - `test_existing_sessions_get_authenticated_at_from_created_at`: migrations 0001–0006,
      copied into `tmp_path/authentication/migrations`, are applied, and a session is
      inserted. Applying the real directory then runs only 0007, and the session's
      `authenticated_at` equals its `created_at`. The column is NOT NULL.
  - In user-profile's `test_delegations.py`:
    - `test_inviting_a_delegate_needs_a_recent_sign_in`. A stale `auth_time`, and a
      QR-born session, each give 403 `reauthentication_required` with the message "Sign in
      again to invite a family delegate", and no invite is written. A fresh sign-in gives
      201.
    - `test_accepting_needs_a_display_name` (Review Focus 2, Plan 4a F8):
      - a person with no account, and one who cleared their name with `PATCH
        /v1/users/me {"display_name": null}`, each accepting an open invite → 409
        `display_name_required`;
      - the invite is still open and listed, with no link, no `dependent.linked` and no
        `user_profile.delegation.accepted` audit, and the first person still has no
        account;
      - the person with no name gets 404 `invite_not_found` for a used code, as anyone
        does;
      - once they set a name, the same open code → 201, and the adult's list shows that
        name.
    - `test_cancelling_an_accepted_invite_is_409_with_the_link` (Review Focus 2, Plan 4a
      X-4):
      - after an accept, the adult's `DELETE` of that `dli_` → 409 `invite_already_used`
        with details exactly `{"link_id": <the link>}`; the link stays active, the invite
        row is unchanged, and no `user_profile.delegation.invite_cancelled` is audited;
      - the delegate's and a stranger's `DELETE` of the same `dli_` → 404 `not_found`,
        with the code and message of an unknown ID's;
      - after the adult ends the link, their `DELETE` of the `dli_` is still 409, with
        that `link_id`.
  - In authorization:
    - `test_roles.py`: `test_powerful_grants_need_a_recent_sign_in`. With a stale or
      QR-born session, assigning or revoking `business_owner`, `business_admin`, or a
      custom role holding `role.assign`, gives 403 `reauthentication_required`, and
      nothing is written. Assigning `employee` with a stale session gives 201.
    - `test_custom_roles.py`: `test_custom_roles_gaining_assign_or_manage_need_a_recent_sign_in`.
      With a stale session, creating a role holding `role.assign`, or a PATCH adding
      `role.manage`, gives 403, and nothing changes. A rename of a role that already holds
      `role.assign` gives 200, since it adds neither (P30).
    - `test_platform_roles.py`: `test_platform_admin_changes_need_a_recent_sign_in`. A
      platform assign and revoke with a stale or QR-born session (with `mfa`) give 403
      `reauthentication_required`, and nothing is written.
  - In tenancy's `test_tenants.py`: `test_tenant_changes_need_a_recent_sign_in`. A stale
    platform admin's PATCH of the status, the plan or the overrides gives 403, with no
    change and no event.
  - In `tests/test_api_collection.py`:
    `test_the_delegate_flow_names_the_delegate_before_accepting`. In the committed
    collection's folder "Family delegates (two people)", a `PATCH {{gateway}}/v1/users/me`
    sent with `{{delegate_access_token}}`, whose body has a non-empty `display_name`, comes
    after "5. Register them" and before the accept.
  - In the console:
    - `test_reauthentication_hint_is_generic` (`test_dev_console.py`): `app.js` holds the
      new hint, and no longer "add a first factor". The existing
      `test_mfa_tab_enrols_totp_and_sign_in_answers_the_mfa_step` looks for the new hint in
      place of "sign in again to add a first factor".
    - `test_dependents_tab_invites_and_accepts_family_delegates` (`test_dev_console.py`):
      the Dependents section also says `display_name_required` and
      `invite_already_used`.
    - `test_auth_time_check_is_listed` (`test_features.py`): `status.js` has the check,
      and `test_plan_3_checks_run_before_sign_out` lists it.
- [ ] **Step 2–4:** FAIL → implement → PASS (`.venv/bin/pytest shared services tests tools -q`).
- [ ] **Step 5:** Commit `feat: access tokens carry auth_time, powerful changes need a recent sign-in, and delegates need a name`.
- [ ] **Step 6 (controller):** restart every running service with `scripts/dev.sh
  restart`, since the shared library and authentication's tokens changed. Then sign in to
  the console again. Expected: the new check, and every earlier one, passes.

---

### Task 11: Dependents, delegate scopes and the link replay

**Files:**
- Create:
  - `services/authorization/migrations/0003_links.sql`;
  - `aalai_authorization/{links,replay}.py`;
  - `services/authorization/tests/{test_links,test_delegation_scopes}.py`;
  - `services/events/tests/{conftest,test_replays}.py`;
  - `tests/test_replay_allowlist.py`.
- Modify:
  - `aalai_authorization/{engine,handlers,api_permissions,main}.py` and
    `services/authorization/tests/test_tenant_events.py` (`test_subscriptions`);
  - `services/events/aalai_events/{internal_api,repo}.py`;
  - `services/events/tests/test_events_service.py`: `env`, `Clock` and the helpers
    (`_svc`, `_subscribe`, `_publish`, `_rows`, `_deliverer`) move to the new conftest,
    and its tests stay as they are;
  - `scripts/build_api_collection.py` (the replay's body in `BODIES`, and its caller);
  - `documentation/api/`, regenerated (Step convention): the new routes in events and
    authorization, and authorization's `subscriptions` list;
  - the console: `static/{index.html,app.js,status.js}`, `tests/test_dev_console.py` and
    `tests/test_features.py`.

**Interfaces:**
- Consumes:
  - Plan 4a's `dependent.linked` (`{"link_id", "type", "holder_id", "dependent_id"}`) and
    `dependent.unlinked` (the same, plus `"reason"`), both from `user-profile`.
    `holder_id` is the guardian or the delegate. `dependent_id` is the minor, or the adult
    who chose the delegate;
  - `require_recent_sign_in` (Task 10); `type_matches` (Plan 1); `BackgroundLoop` and
    `app.state.client` (Plan 1).
- Produces, in events:
  - **`REPLAYABLE_TYPES = frozenset({"dependent.linked", "dependent.unlinked"})`** in
    `aalai_events.internal_api`, widened only by a ruling (ruling P34).
  - **`POST /internal/v1/replays`** (INTERNAL, any service; the caller is the
    subscriber). It takes `{"types": [1–2 names], "after_seq": int ≥ 0 = 0}`, with
    `extra="forbid"`. Its checks, in this order:
    1. A type outside `REPLAYABLE_TYPES`, a pattern such as `"*"` or `"dependent.*"`
       included → 403 `replay_not_allowed`, and nothing is queued. The request audit
       records the 403.
    2. No subscription for the caller → 404 `unknown_subscriber`.
    3. A type that none of the caller's patterns matches, by `type_matches` → 422
       `not_subscribed`.
  - **`repo.replay(conn, subscriber, types, after_seq) -> int`** inserts a pending delivery
    for each stored event with `type = any(:types)` and `seq > :after_seq`, using the
    event's own `seq`, on conflict `(event_id, subscriber)` do nothing. It returns the
    count. Deliveries the subscriber already has are skipped.
  - It answers 202 `{"queued": n}`, and audits `events.replay.requested` (resource
    `subscription`/<the subscriber>, details `{"types", "queued"}`).
  - **In the collection** it is sent as authorization, the subscriber, with the `BODIES`
    entry `{"types": ["dependent.linked", "dependent.unlinked"]}`, and answers 202.
    `DEFAULT_CALLER["events"]` is identity (`build_api_collection.py` line 44), which
    subscribes to nothing and would get 404 `unknown_subscriber`, and a sampled `types`
    gets 403 `replay_not_allowed`: either fails the request's 2xx test (Global
    Constraints, API reference). So `build()` passes `caller="authorization"` for it, as
    it passes `caller="user-profile"` for the subscription PUT (line 623). A run queues
    only deliveries authorization does not have yet.
- Produces, in authorization:
  - **Tables (0003).** None has a `tenant_id`, so none has RLS.
    - `dependent_links(link_id text primary key, type text not null check (type in
      ('guardian','family_delegate')), holder_id text not null, dependent_id text not
      null, status text not null check (status in ('active','ended')), linked_at
      timestamptz, ended_at timestamptz, end_reason text, updated_at …)`, with the index
      `(holder_id, dependent_id) where status = 'active'`.
    - `delegation_scopes(link_id text primary key references dependent_links, permissions
      text[] not null default '{}', updated_at timestamptz not null, updated_by text not
      null)`.
    - `event_replays(event_type text primary key, first_requested_at timestamptz not
      null, done_at timestamptz)`.
  - **Handlers** (`source == "user-profile"`, else 422 `source_mismatch`). Each validates
    first: `link_id` a `dep_` ID, `type` `guardian` or `family_delegate`, and `holder_id`
    and `dependent_id` `usr_` IDs, else 422 `invalid_link_event`. Other keys are ignored
    (P33).
    - `dependent.linked` inserts an active row on conflict do nothing, so an ended row
      stays ended. When it inserts, it audits `authorization.link.recorded` (resource
      `dependent_link`/`dep_…`, details `{"type"}`).
    - `dependent.unlinked` applies whatever its reason. It ends an active row (the first
      `ended_at` is kept), or inserts an ended row for an unknown link, and deletes the
      link's `delegation_scopes` row. When it ends or inserts, it audits
      `authorization.link.ended` (resource `dependent_link`/`dep_…`, details `{"type",
      "reason"}`). The reason is the event's when it is `revoked`, `resigned`, `claimed`
      or `deleted`, and `other` otherwise, so free text never reaches the audit.
  - **`replay.py`.**
    - `REPLAY_TYPES = ("dependent.linked", "dependent.unlinked")`.
    - `ReplayOnce(db, events_client, *, clock, types=REPLAY_TYPES)`. `.run_once()` does
      this for each type (P57):
      - With no `event_replays` row, it asks events, `POST /internal/v1/replays
        {"types": [type], "after_seq": 0}`. On a 202, it inserts the row with
        `first_requested_at` = now.
      - With a row whose `done_at` is null, and at least 60 s after
        `first_requested_at`, it asks once more. On a 202, it sets `done_at`.
      - Each 202 audits `authorization.replay.requested` (resource
        `event_type`/<the type>, details `{"queued", "attempt"}`, with `attempt` 1 or 2),
        in a system unit of work.
      - A 404, a 422, a 5xx or no answer is tried again on the next tick, since the
        subscription may not be registered yet.
      - A 403 is logged at ERROR on `aalai.authorization`, naming the type, and that type
        is not asked again in this process.
    - `build_app` adds `background=[lambda app: BackgroundLoop("link-replay",
      ReplayOnce(app.state.db, app.state.client("events"), clock=app.state.clock).run_once,
      5)]`.
  - **The engine's person class**, replacing Task 3's step 8 (P32):
    - `resource` must be `{"type": "person", "id": usr_…}`, else `invalid_resource`;
    - a tenant given → `tenant_not_expected`;
    - an agent or application principal → `agent_needs_consent`;
    - `sub == resource.id` → allow, reason `self`;
    - an active guardian link from `sub` to the person: the permission is in
      `guardian_scope` → allow, reason `guardian`; otherwise → `outside_guardian_scope`;
    - an active `family_delegate` link from `sub` to the person: the permission is in its
      `delegation_scopes` → allow, reason `delegated`; otherwise →
      `outside_delegation_scope`;
    - otherwise → `no_relationship`.

    `act` tokens are already denied at step 3. Person decisions always carry a resource,
    so `ServiceAuthz` never caches them. `record` logs them in `global_decision_log`,
    except one that names a tenant: it is denied `tenant_not_expected`, and logged in that
    tenant's `decision_log`, as for any request with a tenant.
  - **Routes** (SELF, `direct_user`):
    - `GET /v1/permissions/delegations` → `{"granted": [{"link_id", "delegate_id",
      "permissions", "updated_at"}], "received": [{"link_id", "grantor_id",
      "permissions", "updated_at"}]}`, for active `family_delegate` links only.
    - `PUT /v1/permissions/delegations/{link_id}` takes `{"permissions": [...]}`:
      1. `require_recent_sign_in` first (P30);
      2. the permissions are a unique subset of `catalog.delegable()`, else 422
         `invalid_permissions`;
      3. `link_id` is a `dep_` ID, the caller is the link's adult (`dependent_id`), and the
         link is active, else 404 `unknown_link`;
      4. it answers 200 `{"link_id", "permissions"}`, and audits
         `authorization.delegation.scope_changed` (resource `dependent_link`/`dep_…`,
         details `{"permissions"}`, the permission names).
  - **Wiring.** `event_handlers` and `subscriptions` gain both `dependent.*` types.
  - **Console.**
    - In the "Authorization" tab: `CALLS.myDelegationScopes: () => mine("GET",
      "/v1/permissions/delegations")` and `setDelegationScope` (`mine`), and
      `CALLS.replayLinks`, which acts as authorization: `POST events /internal/v1/replays`
      with both types.
    - What's built, before "Sign out":
      - "I may read my own account (self)": as user-profile, `POST /internal/v1/decide`
        with the signed-in principal and `{"type": "person", "id": <me>}`, which passes on
        an allow with reason `self`;
      - "My delegate scopes": the GET gives 200.

- [ ] **Step 1: Write failing tests**:
  - In `test_links.py`:
    - `test_person_decisions`:
      - self allows; a stranger gets `no_relationship`;
      - a guardian is allowed `person.account.read` with reason `guardian`, and after the
        unlink gets `no_relationship`;
      - with a policy-file variant in `tmp_path` whose `guardian_scope` lacks
        `person.consent.decide`, the guardian gets `outside_guardian_scope` for it and
        `guardian` for `person.account.read`;
      - a delegate gets `outside_delegation_scope`, then `delegated` once the scope is
        granted;
      - an agent gets `agent_needs_consent`; an `act` token gets
        `on_behalf_of_not_permitted`;
      - a tenant given → `tenant_not_expected`; no resource, a resource of type
        `account`, or one whose id is a `biz_` ID → `invalid_resource`;
      - each decision without a tenant is a row in `global_decision_log`, and the one with
        a tenant is a row in that tenant's `decision_log`.
    - `test_unlinked_before_linked_stays_ended` (Review Focus 5): an unlink, then the
      link, then the same link again leave the link ended, with `no_relationship`, one
      `authorization.link.ended` record and no `link.recorded`.
    - `test_unlink_with_an_unknown_reason_still_ends_the_link` (Review Focus 5): reason
      `"transferred"`, with an extra key `"note"`, ends the link and deletes its scopes.
      The audit's reason is `other`.
    - `test_link_events_are_validated_and_idempotent`:
      - source `identity` → 422 `source_mismatch`;
      - `link_id` `"dep_X"`, a `biz_` holder, type `"friend"`, and a missing
        `dependent_id` → 422 `invalid_link_event`;
      - nothing is written in either case;
      - the same `dependent.linked` twice gives one row and one `authorization.link.recorded`
        record (resource `dependent_link`/`dep_…`, details exactly `{"type": "guardian"}`).
    - `test_links_made_before_authorization_subscribed_are_replayed` (Review Focus 5), with
      a fake events client and the app clock at T:
      1. The first ask answers 422 `not_subscribed`, and no row is written. The next tick
         gets 202 `{"queued": 2}`, writes the row with `first_requested_at` T, and audits
         `authorization.replay.requested` with resource `event_type`/`dependent.linked`
         and details exactly `{"queued": 2, "attempt": 1}`.
      2. At T+59 nothing is asked. At T+60 each type is asked once more, `done_at` is set,
         and `attempt` 2 is audited.
      3. A new `ReplayOnce`, as after a restart, asks nothing.
      4. A fake answering 403 `replay_not_allowed` gives one ERROR record naming the type,
         and no further ask for it.
      5. Delivering the replayed events in reverse `seq` order gives the same links as in
         order.
  - In `test_delegation_scopes.py`:
    - `test_only_the_adult_sets_scopes_with_a_recent_sign_in`:
      - the adult, freshly signed in, sets `["person.account.read"]` → 200 `{"link_id",
        "permissions": ["person.account.read"]}`, and
        `authorization.delegation.scope_changed` is audited with resource
        `dependent_link`/`dep_…` and details exactly `{"permissions":
        ["person.account.read"]}`;
      - the delegate, a stranger, an ended link and `"abc"` → 404 `unknown_link`;
      - a stale `auth_time` → 403 `reauthentication_required`, and nothing is written.
    - `test_scope_rules`: `["tenant.read"]`, a duplicate, `["person.unknown"]` and six
      entries → 422 `invalid_permissions`; `[]` → 200, and clears the scopes.
    - `test_unlink_drops_the_scopes`: after `dependent.unlinked`, the GET lists nothing
      and the delegate's decision is `no_relationship`.
    - `test_both_sides_list_the_delegation`: the adult's `granted` lists the link with
      `delegate_id` and the permissions; the delegate's `received` lists it with
      `grantor_id`; a guardian link is in neither.
  - In events' `test_replays.py`:
    - `test_replay_queues_only_missing_deliveries_of_allowed_types`: three
      `dependent.linked` events and one `tenant.created` are stored before authorization
      subscribes to `dependent.*`, and one of the three already has a delivery to it. A
      replay queues 2, in `seq` order with the events' own `seq`, and never the
      `tenant.created`. A second replay queues 0. `events.replay.requested` is audited
      with details exactly `{"types": ["dependent.linked"], "queued": 2}`.
    - `test_replay_refuses_types_outside_the_allowlist` (ruling P34): `tenant.created`,
      `user.registered`, `"*"` and `"dependent.*"` → 403 `replay_not_allowed`, with the
      deliveries unchanged, even for a subscriber whose subscription matches them.
    - `test_replay_refuses_unknown_subscribers_and_unsubscribed_types`: a caller with no
      subscription → 404 `unknown_subscriber`; a subscriber to `dependent.linked` only,
      asking for `dependent.unlinked` → 422 `not_subscribed`; a subscriber to
      `dependent.*` is accepted for both.
    - `test_replay_catches_an_event_published_while_subscribing` (Review Focus 5), with
      two connections:
      1. Connection 1 starts `store_events` for a `dependent.linked`, which reads the
         subscriptions before authorization's, and holds its transaction open.
      2. Authorization's subscription commits on connection 2.
      3. The first replay queues 0 for that event.
      4. Connection 1 commits, and a second replay queues 1.
  - In authorization's `test_tenant_events.py`, `test_subscriptions` becomes the six types:
    Task 8's four, then `dependent.linked` and `dependent.unlinked`.
  - In `tests/test_replay_allowlist.py`: `test_replay_types_equal_the_events_allowlist`.
    `set(aalai_authorization.replay.REPLAY_TYPES) == aalai_events.internal_api.REPLAYABLE_TYPES
    == {"dependent.linked", "dependent.unlinked"}`.
  - In `tests/test_api_collection.py`, with no change to it: Task 3's
    `test_no_internal_request_sends_a_sampled_body` fails until the replay's `BODIES`
    entry exists.
  - In the console: `test_delegation_scope_calls`. The Authorization section's calls gain
    `{myDelegationScopes, setDelegationScope, replayLinks}`; `app.js` holds the
    `myDelegationScopes` line above, and `replayLinks` targets `events` with `POST
    /internal/v1/replays`. `test_plan_3_checks_run_before_sign_out` gains the two checks.
- [ ] **Step 2–4:** FAIL → implement → PASS (`.venv/bin/pytest services/authorization services/events tests tools -q`).
- [ ] **Step 5:** Commit `feat(authorization): guardians and delegates in decisions, with link replay`.
- [ ] **Step 6 (controller):** `scripts/dev.sh restart events authorization`. Expected:
  - after 60 s, authorization's `event_replays` holds both types, each with `done_at`
    set;
  - links made in the console before this task are in `dependent_links`;
  - the new checks pass.

---

### Task 12: Wiring, the security matrix, cross-service E2E, versioning text

**Files:**
- Create:
  - `tests/test_permission_catalog.py`;
  - `tests/e2e/e2e_helpers.py`;
  - `tests/e2e/test_tenancy_authorization.py`.
- Modify:
  - `tests/e2e/conftest.py`, `tests/e2e/test_identity_auth.py` and
    `tests/e2e/test_user_profile.py`;
  - `tests/test_service_boundaries.py`;
  - `README.md` and `FEATURES.md` (the Versioning text only).
- Check (earlier tasks already changed them): `scripts/services.conf` and
  `.github/workflows/ci.yml`.

**Interfaces:**
- Consumes: everything above, plus OTP registration, passkey sign-in (`SoftAuthenticator`),
  the dev inbox, and Plan 4a's delegate invite.
- Produces:
  - **The e2e fixture** (`tests/e2e/conftest.py`).
    - `COMMANDS["authorization"]` and `COMMANDS["tenancy"]`.
    - Add `"authorization"` and `"tenancy"` to the names in the `DATABASES` comprehension.
      Neither has a hyphen, so it gives `aalaipf_authorization_test` and
      `aalaipf_tenancy_test`. Without them, `Platform.start` sets no `AALAI_DATABASE_URL`,
      and both services would fall back to the shared server's socket database.
    - The start order keeps every existing wait: events, audit (and its wait), identity,
      authentication (and its wait), user-profile and `p.wait_for_subscription(
      "user-profile")`, then **authorization** and `p.wait_for_subscription(
      "authorization")`, then **tenancy** and `p.wait_for_subscription("tenancy")`, then
      probe and gateway.
    - The `gateway` fixture moves here from each e2e module that still defines it:
      `test_identity_auth.py`, and `test_user_profile.py`, whose copy Plan 4a's Task 6
      made.
    - The `platform` fixture's `env` keeps Plan 4a's two gateway overrides,
      `"AALAI_GATEWAY_RATE_LIMIT_OTP": "1000"` and `"AALAI_GATEWAY_RATE_LIMIT_ALL": "10000"`
      (line 135). Every E2E request comes from 127.0.0.1, so this module's registrations
      would otherwise meet the gateway's per-IP limits, 20 OTP requests and 300 requests a
      minute (Plan 4a A1, T1). They are raised for the E2E gateway only: the defaults stay
      everywhere else, and prod refuses a changed value at start-up.
  - **`tests/e2e/e2e_helpers.py`** holds `_load` (and through it `SoftAuthenticator` and
    `pkce`), `_poll`, `_ok`, `_bearer`, `_claims` and `_register`, moved from
    `test_identity_auth.py`. `test_user_profile.py` drops its own copies of `_poll` and
    `_ok`, and keeps its `_register(gateway, channel, destination)`, which takes a channel.
    The tests run in importlib mode, so the three modules load it with
    `importlib.util.spec_from_file_location`, as `_load` loads authentication's helpers.
  - **`tests/test_permission_catalog.py`**, an AST scan of every `services/*/aalai_*`
    package, the gateway included:
    - `test_every_route_permission_is_in_the_catalog` (Review Focus 4). Every
      `access(AccessClass.TENANT | PLATFORM, <permission>)` call uses a string literal
      naming a policy-file permission whose class matches (`tenant` for TENANT, `platform`
      for PLATFORM). Every tenant and platform permission is used by some route, or is in
      `NOT_A_ROUTE_PERMISSION = {"tenant.ownership.manage": "assignments.check_grant"}`.
    - `test_quota_exempt_routes_are_exactly_the_recovery_routes` (P53). The scan pairs
      each `access(…)` default with its function's route decorator. The routes with
      `quota=False` are exactly `GET /v1/roles/assignments` and `DELETE
      /v1/roles/assignments/{assignment_id}` in authorization, and `GET
      /v1/tenants/{tenant_id}/usage` in tenancy.
    - `test_only_tenancy_uses_the_system_read` (P52). `system_platform_read` is called
      only in `aalai_tenancy/republish.py`. No service module calls `_transaction(` or
      names `app.platform_scope`, so no service can open the unguarded platform scope.
  - **The boundary test.** The expected package set adds `aalai_authorization` and
    `aalai_tenancy`.
  - **FEATURES.md, Versioning.** The first platform bullet's list becomes "(Plan 1 →
    `0.1.0`, Plan 2 → `0.2.0`, Plan 4a → `0.3.0`, Plan 3 → `0.4.0`)".
  - **README.md.**
    - The stack table gets two rows: authorization (8106) for roles, decisions, platform
      admins and delegate scopes; tenancy (8105) for tenants, configuration, app
      configuration, plans and quotas.
    - `tenancy` and `authorization` leave the not-built list (line 27).
    - The install line adds `-e services/authorization -e services/tenancy`, and the
      `dev.sh start` comment (line 63) lists both services.
    - The e2e coverage sentence names the new tests.
    - `scripts/create_platform_admin.py` is described: when to run it, `--force`, and that
      `--database-url` needs `--redis-url`.
    - The §5.6 production note: in production the services connect as a role that does
      not own the tables. In dev and test the owner connects, and FORCE ROW LEVEL SECURITY
      still applies to it.

- [ ] **Step 1: Write failing tests**:
  - `test_services_import_no_other_service_package`, with the new packages.
  - The three tests of `test_permission_catalog.py`.
  - In `test_tenancy_authorization.py` (marker `e2e`), through the gateway except where a
    service is named:
    - `test_tenant_onboarding_owner_and_employee_through_the_gateway` (Review Focus 1):
      1. Register the owner and the employee by OTP.
      2. As business-profile (`p.service_headers`), mint a `biz_` identity and `POST
         /internal/v1/tenants`.
      3. Within 5 s, the owner's `GET /v1/tenants/{t}` gives 200.
      4. The owner assigns `employee`. The employee's GET gives 200, and their `PATCH
         …/configuration` gives 403.
      5. The owner revokes the role. The employee's **next** GET gives 403 `not_a_member`.
      6. The events DB has `tenant.created`, `role.assigned` and `role.revoked`, with
         exactly 4, 7 and 5 data keys.
      7. The audit DB has `tenancy.tenant.created`, `authorization.role.assigned` and
         `authorization.role.revoked`, whose details hold no AALAI ID, and
         `/internal/v1/audit/verify` reports both checks ok.
    - `test_business_registered_alone_makes_the_tenant`: as business-profile, publish one
      `business.registered` through `POST events /internal/v1/events:publish`, for a fresh
      `biz_` identity and the owner. Within 5 s, the owner's GET of the derived tenant
      gives 200.
    - `test_cross_tenant_matrix_has_no_successes` (Review Focus 3, §12).
      - Set up tenants A and B with owners, a custom role, an assignment, a branch (a
        `branch.created` published as business-profile) and an enabled application. Each
        owner registers the application with `POST /v1/applications`, as
        `test_two_applications_get_same_aalai_id_and_did` does, and enables its
        `client_id` with `PUT /v1/tenants/{t}/applications/{application_id}`.
      - Take every operation whose `x-aalai-access` is `tenant` in tenancy's and
        authorization's `/openapi.json`. Send each with A's owner token:
        - with the header for B, every operation gives no 2xx;
        - with the header for A, an operation whose path names the tenant gets B's
          `ten_` → no 2xx;
        - with the header for A and A's tenant in the path, an operation whose path has
          another tenant-owned ID gets B's (`ras_`, `rol_`, `brn_`) → no 2xx;
        - with the header for A, an operation with no path ID gets B's IDs where its body
          or query names a resource. `POST /v1/roles/assign` with B's `rol_` gives 422
          `unknown_role`. `GET /v1/roles/assignments?role=<B's rol_>` gives 200 with no B
          row.
      - No 2xx body anywhere contains one of B's IDs.
      - People, applications and agents are platform identities, not B's data, so an
        `app_` ID is never a B sample, and an `application_id` in a path takes A's
        application.
      - The scope fields `branch_id` and `department_id` of `POST /v1/roles/assign` are not
        body samples. Authorization checks only their shape (P35), since it cannot know a
        branch's tenant, and a scope naming B's branch grants nothing in A.
      - The test fails if a path parameter other than `application_id` has no B sample, so
        a later route's new parameter cannot be skipped. Today these are `tenant_id`,
        `assignment_id`, `role_id` and `branch_id`.
    - `test_raw_sql_without_the_tenant_sees_no_rows` (Review Focus 3, §12):
      - It first makes tenant A, an assignment, a configuration PATCH, and platform and
        person decisions, so a NULL-tenant row would show.
      - For every database in `DATABASES`, connected as the non-superuser app role, it
        takes every table with a `tenant_id` column except those in `RLS_EXEMPT`.
      - With no tenant, with `set_config('app.tenant_id', '', true)` and with a random
        `ten_`, each count is 0.
      - With A, `tenants`, `tenant_configurations`, `role_assignments` and `decision_log`
        count more than 0.
    - `test_platform_admin_suspends_a_tenant` (Review Focus 1):
      1. A person registers a passkey within 600 s, then signs in with it (`amr` includes
         `mfa`).
      2. `scripts/create_platform_admin.py --identity <them> --database-url
         <p.db_urls["authorization"]> --redis-url <p.env["AALAI_REDIS_URL"]>` runs as a
         subprocess with `env=p.env`, and exits 0.
      3. A's owner makes a GET just before the PATCH, so their allow is cached.
      4. `PATCH /v1/tenants/{A}` suspends A → 200. Within 3 s, A's owner gets 403
         `tenant_suspended`.
      5. Reactivating A allows them again within 3 s.
    - `test_delegate_scope_through_the_gateway`:
      1. An adult and a delegate link by invite (Plan 4a). The delegate sets a display name
         first, since an accept needs one (Task 10).
      2. The adult calls `PUT /v1/permissions/delegations/{link}` with
         `["person.account.read"]`. It is retried for up to 5 s, until it stops answering
         404 `unknown_link`, while `dependent.linked` is delivered.
      3. Decide, as user-profile, gives `delegated` for that permission and
         `outside_delegation_scope` for `person.consent.decide`.
    - `test_links_made_before_authorization_subscribed_are_replayed_end_to_end` (Review
      Focus 5):
      1. `p.stop("authorization")`. As authorization, `PUT
         /internal/v1/subscriptions/authorization` with its types minus `dependent.*`, and
         delete authorization's `event_replays` rows.
      2. An adult and a delegate, who has set a display name, link by invite.
         `dependent.linked` is in the events log, with no delivery to authorization.
      3. `p.start("authorization")`. `p.wait_for_subscription` would return at once, since
         step 1's PUT left the row, so step 4's window covers the re-registration and the
         next `ReplayOnce` tick.
      4. Within 15 s, the link is active in authorization's `dependent_links`, and the
         adult's scope PUT gives 200.
    - `test_authorization_down_means_denied` (Review Focus 4), last in the module:
      1. A tenant made in this test, whose owner has made no TENANT call, so nothing is
         cached for them.
      2. `p.stop("authorization")`.
      3. The owner's first `GET /v1/tenants/{t}/usage` gives 403, reason
         `authz_unavailable`.
      4. `p.start("authorization")`, which waits for its health check. Its subscription
         row is still there, so `p.wait_for_subscription` would add nothing.
  - In `test_identity_auth.py`: `test_logout_denies_next_request_everywhere` appends
    `/v1/roles/me` to its `paths`: 200 before sign-out, and 401 `session_revoked` on its
    next request after it, with no retry. Only the first path is timed against 1 s; the
    others are checked without a clock (Plan 4a A14).
- [ ] **Step 2:** `.venv/bin/pytest -m e2e -v`. Expected: the new tests FAIL.
- [ ] **Step 3:** Wire up the conftest and the helpers, then update the README and the
  FEATURES Versioning text.
- [ ] **Step 4:** `.venv/bin/pytest -q` and `.venv/bin/pytest -m e2e -v`. Expected: all
  PASS.
- [ ] **Step 5:** Commit `feat: authorization and tenancy wired end to end`.
- [ ] **Step 6 (controller):** `scripts/dev.sh status` and `curl -s
  localhost:8100/readyz`, against the running dev stack. Expected: authorization and
  tenancy are up. Then "Run all checks", on the console's "What's built" page, passes
  every check.

---

## Handed to later plans

- **Plan 4 (business-profile).**
  - It calls `POST /internal/v1/tenants` at registration. The route is idempotent, and
    `ServiceClient` never retries a POST, so business-profile retries it itself.
  - It emits `business.registered` with `{"business_id", "owner_id"}`, and
    `branch.created` with `{"business_id", "branch_id"}`. Both set the envelope
    `tenantid` to `"ten_" + business_id[4:]` through `uow.emit(…, tenant_id=…)`.
  - Branch and department IDs use `brn_` and `dpt_` (P35, P44). Authorization checks a
    scope's ID for its shape only, so an assignment may name another tenant's branch,
    which grants nothing. Plan 4 makes authorization refuse a scope outside the tenant
    (422 `invalid_scope`), learning the tenant's branches and departments from
    business-profile's events, as it learns tenants from tenancy's.
  - Employee onboarding checks the person with identity. The owner or an admin then
    assigns the role through `POST /v1/roles/assign`. An internal assign route for
    business-profile would need a ruling. The onboarding E2E ends with "role assigned"
    (§12).
  - identity's `GET /internal/v1/identities/{identity_id}` allows only authentication,
    user-profile and tenancy from Task 8. If onboarding reads it, Plan 4 adds
    business-profile to its `services`, with a test.
  - Its TENANT routes pass the record's own `tenant_id`, `branch_id` and `department_id`
    as resource attributes, never values taken only from a request body. Its permissions
    are added to the policy file.
  - `tenant_applications` belongs to tenancy (P25), not to business-profile.
  - Per-tenant keys and envelope encryption arrive here. Plan 4 encrypts tenant, branch and
    application configuration values under the tenant's key, or proves they cannot hold
    personal data. Until then the §8.4 deviation stands, accepted by the controller's
    ruling, and any secret or free-text application setting waits for the keys (P54).
  - Agents are registered through Plan 2's `POST /v1/agents`, by a developer or a business
    owner (§6), and get roles here through custom roles or `ai_agent`.
- **Plan 5 (data-vault) and Plan 6 (consent and deletion).**
  - They decide person-class permissions with `{"type": "person", "id"}`. A permission
    only the adult may use is left out of `guardian_scope`. The guardian approves consent
    for a minor through `person.consent.decide`.
  - Plan 5, answering Plan 4a's line "with Plan 3, decide how a guardian acts for a
    minor's vault": the guardian acts with their own token, never an `act` token, which
    decisions deny (P32). A vault route takes the minor's AALAI ID as its resource and
    decides `{"type": "person", "id": <the minor>}`, which allows with reason `guardian`
    only for the permissions in `guardian_scope`. Plan 5 adds its `person.vault.*`
    permissions to the policy file, and decides which are `delegable` and which go in
    `guardian_scope`. The minor's vault keys stay Plan 5's (design §6).
  - Plan 6's `identity.deleted` handler in authorization deletes the person's role and
    platform assignments, links and delegate scopes, and the decision rows whose
    `subject_id` or `resource_id` is the person, in both logs. It must never leave a
    tenant ownerless or the platform without an admin, so such a deletion waits until
    ownership is handed over.
  - The unlink reasons `claimed` and `deleted` already end links (P33).
  - Plan 6, and whichever plan adds an identity status other than `active`, ends or
    freezes the links of an identity that is `deletion_requested`, `deleted` or
    `suspended`. Plan 3's decisions do not check either identity's status. Today no code
    sets an identity's status to anything but `active` (identity's schema allows the
    other three), and Phase 1 has no suspended state (Plan 4a F12, and the Deviations
    table).
  - Plan 6 builds consent for agents, which today get `agent_needs_consent`.
- **Plan 7.** Token `scope` claims and application tokens in decisions. Today an
  application-bound token is always `application_bound`. When scopes enter decisions, the
  decision cache key gains them (Plan 1's deferred minor).
- **Plan 8 (notifications).**
  - It enforces `notifications_per_month` with `TenantQuotas.consume`.
  - It notifies the adult when someone accepts their delegate invite, so that an invite
    accepted by the wrong holder of its code is noticed before any scope is granted (Plan
    4a's hand-over, with Plan 3).
- **Plan 9 (portals).** Portals choose `X-AALAI-Tenant` from `GET /v1/roles/me`, whose
  items carry `tenant_id`, and show business names from business-profile.
- **Plan 10.**
  - Storing and working `security.detected` (`cross_tenant_attempt`, via `path` and
    `resource`). A high-severity detection notifies the platform admins, through Plan 8's
    notifications.
  - Retention for `decision_log` and `global_decision_log`, with any index it needs:
    neither log has an index on `decided_at` (Task 3).
  - Whether TENANT and PLATFORM reads get a per-access audit, sampled or batched. Until
    then, an allowed read served from a caller's cache has no record of its own for up to
    min(30, `ttl_s`) s (the decision-log deviation, accepted by the controller's ruling).
  - Alarms: a tenant's limits still missing after one 300 s republish, and deliveries to
    authorization that dead-letter or stay pending (they delay suspensions and unlinks).
  - `storage_bytes` metering, and API usage per application and per route (§10).
  - A tenant permission such as `tenant.audit.read` for the tenant scope of `GET
    /v1/audit/events`, with RLS on `audit_events` or a census that every tenant audit
    query filters by tenant.
  - The production non-owner database role (§5.6's production note, which the README
    states from Task 12).
  - The access-log exposure of `app_`, `ten_`, `rol_` and `ras_` IDs in paths.
  - `Cache-Control: no-store` platform-wide (Plan 4a's hand-over) covers authorization's
    and tenancy's answers too: roles, memberships, decisions, delegate scopes, and tenants
    with their status and configuration. Until then they set none (Global Constraints,
    Caching).
