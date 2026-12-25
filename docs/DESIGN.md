# Design: lifecycle and governance of AI agents as identities

[Nederlands](DESIGN.nl.md)

> Names, endpoints and versions in this document follow the current code. See also the
> [English guide](../README.md) and the [threat model](THREAT_MODEL.md) with the tests for each
> risk. A few identifiers are half translated in the code, such as `reviewedOp` and
> `expiry_date_verlengd`; they appear here exactly as they do in the code.

Status: adopted on 17 October 2026 (version 4, after four review rounds). Repository:
`agent-lifecycle`. README title: "What happens when the agent’s owner leaves?".

This is the second proof of concept in a series. The first, `agent-delegation`, covers delegated
access per task: an employee gives an agent a short-lived, bound token for a single case file. This
proof of concept covers a different question: who is that agent, who is responsible for it, how long
may it exist, and what happens to it when its owner changes jobs or leaves. So there is no token
delegation here, but the identity of the agent over its whole life: joiner, mover, leaver,
recertification and expiry.

## 1. Purpose and audience

A public, reproducible proof of concept: an AI agent at a (fictional) municipality gets the same
lifecycle governance as an employee. It is provisioned with a human owner, a purpose, an expiry date
and a risk class; it exists only as long as its owner confirms it; it follows its owner through a
change of position; when its owner leaves, it is deactivated and loses its access, while its
registration and the audit trail are kept; and everything it does or that happens to it is recorded
in one verifiable log.

Audience: CISOs, IAM architects and application administrators in central government, public service
agencies and municipalities who have to admit and manage agents; auditors who want to see that
ownership and recertification can be enforced and are not just policy on paper. In five minutes
(README) you can see that it works; in an hour (code, tests, threat model) you can check that it is
correct.

Core message: an agent is an identity with an owner and a use-by date. The agent's access is derived
from its owner's relationships and exists only as long as the lifecycle allows it. If the owner
leaves, changes teams or does not confirm, the access ends without anyone having to switch off
anything per agent.

## 2. Scenario (fictional, public domain)

Municipality of Lindevoort (fictional), two teams:

| Team (SCIM group) | Employees | Case files |
|---|---|---|
| `work-and-income` | Sanne de Vries (case manager), Bram Jansen (intake) | 2026-0142, 2026-0143 (contains an embedded instruction) |
| `care` | Kees Mulder (social support consultant, Wmo) | 2026-0301, 2026-0302 |

Agents:

| Agent (SCIM user, `userType: agent`) | Owner | Purpose | Risk class | Tools |
|---|---|---|---|---|
| `case_assistant` | Sanne | summarize case files, draft notes | `middle` | `read_case`, `add_note` |
| `report_bot` | Kees | monthly Wmo report | `low` | `read_case` |
| `archive_bot` | Kees | one-off archive check, valid for a short time | `low` | `read_case` |

All names, case files and content are made up.

## 3. How this differs from agent-delegation

| | agent-delegation | agent-lifecycle |
|---|---|---|
| Question | May this agent, now, on behalf of this employee, do this task? | Does this agent still exist, who owns it, and what may it do through that relationship? |
| Source of identity | Keycloak client with a key | SCIM 2.0 registry with an agent schema extension; the agent's key is in its SCIM record |
| Source of permissions | OAuth 2.0 Token Exchange, scope per tool, delegation registry | Relationships in OpenFGA: agent, owner, team, case file; plus the lifecycle status |
| Revocation | Revoke the delegation, emergency stop on the client | Leaver, mover, expiry and missed recertification take effect automatically |
| Human role | Employee consents per session | Owner confirms periodically and at every change; application administrator provisions and sees the overview |
| Audit | Hash chain per tool action in the API | One hash chain for lifecycle events and tool calls, with an anchor |

The two fit together: in production you provision the agent as described here (owner, expiry,
recertification) and give it access per task as in agent-delegation. This repository deliberately
does not rebuild the token part.

## 4. Architecture

```mermaid
flowchart LR
    HR["HR / IdP<br/>SCIM client (source)"] -->|Users, Groups| R
    FB["Application administrator<br/>CLI"] -->|agents, review run, overview| R
    E["Owner<br/>Sanne, Kees"] -->|confirmation| R
    subgraph internal["internal network"]
        R["registry<br/>SCIM 2.0 server, lifecycle engine, audit log"] --- S[("SQLite: SCIM resources,<br/>audit log hash chain")]
        R -->|relationship tuples, preshared key| F[(OpenFGA)]
        P -->|check, preshared key| F
    end
    A["Agent<br/>LangGraph + MCP client<br/>own key"] -->|tools/call + agent assertion| P["gateway<br/>MCP gateway + case file API"]
    P -->|GET /scim/v2/Users/id| R
    P -->|POST /audit_log| R
    R -.->|anchor file| K[(separate volume)]
```

| Component | Role | Technology |
|---|---|---|
| `openfga` | Relationship-based authorization (PDP) | Official image `openfga/openfga:v1.23.1`, pinned by digest, in-memory datastore, authentication with a preshared key |
| `registry` | SCIM 2.0 server (RFC 7643/7644) for employees, teams and agents; lifecycle engine; recertification; admin API; audit log; owner of the OpenFGA store and the model | Python 3.13, FastAPI, SQLite; `openfga-sdk` for store, model and tuples |
| `gateway` | MCP gateway in front of the case file API: checks every tool call against lifecycle and relationships | Python MCP SDK (streamable HTTP), its own ASGI gate, `openfga-sdk`, SQLite for `jti` values and notes |
| agent | LangGraph agent with its own key pair, calls tools through MCP | LangGraph, MCP client; deterministic planner or real model (`PLANNER=llm`) |
| `lifecycle-admin` | CLI for the application administrator: overview, review run, confirmation, audit log, demo clock | Python, `rich`, against the admin API |
| demo | Orchestrates five scenarios, evidence table, integrity check and tampering test | Python, `rich` |

Everything runs in Docker Compose with `make demo`. No API keys, no external services.

Network boundary: Compose has two networks. `internal` contains `openfga`, `registry` and `gateway`;
`front` contains `registry`, `gateway` and the demo container (in which the agent runs). So the
agent cannot reach OpenFGA, and OpenFGA also requires a preshared key
(`OPENFGA_AUTHN_METHOD=preshared`) that only `registry` and `gateway` receive; in the integration
tests the test container (`tests`) also gets both networks and the key. That makes "no OpenFGA
access for the agent" a fact of the network and of authentication, not the absence of an SDK call.

### 4.1 Registry: SCIM 2.0 with an agent schema extension

The registry is a SCIM 2.0 service provider. HR or the IdP (the SCIM client called the "source")
provisions employees and teams exactly as it already does today for any SaaS service. The
application administrator provisions agents over the same protocol, with the same `User` resource
and an extension schema. One protocol, one registry, one lifecycle for people and agents.

#### Supported SCIM profile

This is a deliberately limited profile. It has not been validated against a real Entra or Okta
tenant; the repository claims no more than what is listed below.

| Part | Supported | Not supported (documented, recognizably refused) |
|---|---|---|
| Discovery | `GET /ServiceProviderConfig`, `/ResourceTypes` and `/ResourceTypes/{id}` (with `schemaExtensions` for `User`), `/Schemas` and `/Schemas/{uri}` (core `User`, core `Group`, agent extension with sub-attribute metadata); the lists as `ListResponse` (RFC 7644 §4); every `meta.location` and `$ref` is an absolute URL on the registry's base URL (`REGISTRY_BASE`, by default `REGISTRY_URL`) | `filter` on a discovery endpoint: `403` (RFC 7644 §4) |
| Attribute names | case insensitive (RFC 7643 §2.1): `Active` in a body or PATCH `path` is `active`; the registry stores the canonical spelling, before validation and role separation. An attribute in two spellings or in two forms (bare and schema qualified, standalone and in the extension container) in one object: `400 invalidValue` | |
| Attributes | strict profile. `User`: `userName` (required, unique, case insensitive), `displayName`, `userType`, `externalId`, `active` (default `true`, always set from then on) and, for an agent, the extension; `groups` (readOnly, with an absolute `$ref`). `Group`: `displayName` (required, unique), `externalId`, `members`. `null` means unassigned (RFC 7643 §2.5) | any other attribute, including those from the core schema (`name`, `emails`): `400 invalidValue` instead of silently ignoring it |
| Resources | `POST`, `GET`, `PUT`, `PATCH`, `DELETE` on `/Users` and `/Groups`; server-generated `id` and `meta` (`resourceType`, `created`, `lastModified`, `location`, `version`); `schemas` with the core and extension URI; extension attributes in the extension container; a deleted employee also disappears from every group | `/Me` (any method), `POST /Bulk` and `POST .../.search`: `501` as a SCIM error (RFC 7644 §3.11 and §3.12); enterprise extension, nested groups (a `member` must be a `User`) |
| Filter | `attr eq "value"` (the value as a JSON string) on `userName`, `displayName`, `userType`, `externalId`, `id`; combinations with `and`; `id` and `externalId` exact, the rest case insensitive | `ne`, `co`, `sw`, `pr`, `or`, `not`, grouping, filters on extension attributes: `400 invalidFilter` |
| Projection (RFC 7644 §3.9) | `attributes` or `excludedAttributes` on lists, `GET` per resource and the responses to `POST`, `PUT` and `PATCH`; whole attributes, with or without the core schema prefix, and the agent extension as a whole; `id` and `schemas` are always returned; `ETag` and `Location` stay in place | both parameters at once, a sub-attribute (`members.value`) or an attribute from another schema: `400 invalidValue`, before anything changes |
| PATCH (RFC 7644 §3.5.2) | `add`, `remove`, `replace`, operation name case insensitive; `path` as `attr`, `core-urn:attr`, `ext-urn:attr`, `members`, `members[value eq "id"]` (`remove` only); `add`/`replace` without `path` with a value object, with bare or schema-qualified keys (`urn:ietf:params:scim:schemas:core:2.0:User:active`, `ext-urn:attr`) or the extension container, with the same effect as the matching `path`; `remove` of a non-member succeeds; a readOnly attribute may only come back unchanged; all operations atomic: if one fails, nothing changes | `remove` without `path`: `400 noTarget`; a value without `path` that is not an object: `400 invalidValue`; `remove` or `null` on a required attribute and any change to a readOnly attribute: `400 mutability`; other filter expressions and sub-attribute paths in `path`: `400 invalidPath` |
| PUT | Replaces the resource; `readOnly` and server attributes from the body are ignored (RFC 7644 §3.3), `id` and `meta` stay | |
| ListResponse | `totalResults`, `itemsPerPage`, `startIndex`, `Resources`; a `startIndex` below 1 counts as 1, a negative `count` as 0, at most 200 per page (`filter.maxResults`) | `sortBy`, `sortOrder`: `400 invalidValue` (`sort.supported` is `false`) |
| Errors | `urn:ietf:params:scim:api:messages:2.0:Error` with `status`, `detail` and, for `400`, a `scimType` (`invalidSyntax`, `invalidFilter`, `invalidValue`, `mutability`, `noTarget`, `invalidPath`); `409 uniqueness` when a name is taken; `401`, `403`, `404`, `405`, `412`, `413` and `501` under `/scim/v2` are SCIM errors as well | |
| Concurrency (RFC 7644 §3.14) | `meta.version` as a weak ETag (`W/"3"`) in the resource and in `ETag`; `If-Match` on `PUT`, `PATCH` and `DELETE` on `/Users` and `/Groups`, with `*` or a list, compared weakly (see the explanation below); a different version, or a value that is neither `*` nor a list of entity tags (`W/1`, `garbage*`): `412`, nothing changes; without `If-Match` the last write wins | `If-None-Match`: a `GET` always returns `200` with the whole resource, because the effective status and `groups` are derived and can change without a change of `meta.version` |
| Media | `application/scim+json` (`application/json` is also accepted) | |

`If-Match` compares weakly. RFC 9110 §13.1.1 prescribes strong comparison for `If-Match`, in which a
weak ETag never matches; SCIM uses weak ETags with `If-Match` (RFC 7644 §3.14). The registry follows
SCIM: `W/"3"` and `"3"` both match version 3. A client that sends `If-Match` thus gets optimistic
concurrency. The demo does not send `If-Match` and so works with last write wins. The header itself
must follow the syntax of RFC 9110 §13.1.1: `*` or a comma-separated list of quoted entity tags, in
which empty list elements do not count (§5.6.1). An invalid value returns `412` and is not ignored:
ignoring it would silently turn a client that asks for a condition into a last-write-wins writer.

#### Agent extension

An agent is a `User` with `userType: "agent"` and the extension
`urn:oomny:scim:schemas:extension:agent:1.0` (a private URN; RFC 7643 §3.3 only asks for a URI, in
production you use your own namespace). Attributes:

| Attribute | Type | Mutability | Meaning |
|---|---|---|---|
| `owner` | complex `{value, $ref, display}` | readWrite, required | `value` is the SCIM id of the human owner; `$ref` and `display` are derived and set by the server. The owner must exist, be `active` and not be an agent |
| `purpose` | string | readWrite, required | What the agent exists for; the owner confirms this purpose |
| `expiry_date` | dateTime | readWrite, required | Hard end date, must lie in the future at creation; after it the agent is `expired` and only the administrator can set a new date |
| `risk_class` | string, canonical `low`, `middle`, `high` | readWrite, required | In production determines periods and approval requirements; in the demo informative and shown in the overview |
| `permittedTools` | multi-valued string | readWrite | Tools the agent may call; the registry writes them to OpenFGA as relationships |
| `publicKey` | string (JWK as JSON) | readWrite, required | Public key (P-256, `alg` ES256) with which the agent identifies itself to the gateway. The registry constructs the key at provisioning and refuses an unusable JWK with `400 invalidValue` (see §4.4, Signature) |
| `reviewPeriod` | string, duration | readWrite | How long a confirmation is valid (default `P90D`) |
| `confirmation_window` | string, duration | readWrite | How long the owner has to confirm after "review required" (default `P14D`) |
| `lifecycleStatus` | string | readOnly | `review_required`, `active`, `deactivated`, `expired`; effective status at the moment of reading (see 4.2) |
| `status_reason` | string | readOnly | Why the status is what it is (see 4.2) |
| `statusSince` | dateTime | readOnly | Moment at which the status took effect (for time rules: the moment the period ended, not the moment of the review run) |
| `lastConfirmation` | dateTime | readOnly | Last confirmation by the owner |
| `confirmedVersion` | string | readOnly | `meta.version` of the record at the moment of the last confirmation |
| `nextReview` | dateTime | readOnly | `lastConfirmation` + `reviewPeriod` |
| `confirmation_deadline` | dateTime | readOnly | Only with `review_required`: `statusSince` + `confirmation_window` |
| `reviewedOp` | dateTime | readOnly | Registry time at which the effective status was determined (the demo clock, see 4.8) |

Durations use a limited ISO 8601 form: only weeks, days, hours, minutes and seconds (`P90D`, `P2W`,
`PT36H`). Years and months are refused (`400 invalidValue`), as are zero and negative values.

An agent's core attribute `active` is the administrative switch of the administrator, not the
effective access: `true` for `active` and `review_required`, `false` for `deactivated` and
`expired`. A `PATCH active=false` by the administrator is the emergency stop
(`disabled_by_administrator`), also at creation: an agent created with `active=false` is
`deactivated` straight away and the owner cannot confirm it. `active=true` does not reactivate
directly but sets `review_required`: the owner has to say yes again. Effective access always
requires `lifecycleStatus == active`.

#### Role separation

The source (HR/IdP) may only manage employees (`userType != agent`) and groups; the administrator
only agents. The check runs on the stored resource and on the result of `POST`, `PUT` or `PATCH`: so
the source cannot turn an employee into an agent through `userType`, and the administrator cannot
turn an agent into an employee (`400 mutability`, logged). The `userType` of an existing record
cannot change between the classes human and agent. The agent itself has no SCIM or admin right at
all: its assertion is valid only at the gateway.

Authentication at the registry: bearer tokens per principal (`source`, `administrator`, `gateway`
and one per owner), generated locally in a Docker volume at the first start, never in git. An owner
token is bound to the immutable SCIM `id` of the owner, not to `userName`: after deleting and
recreating the same `userName`, the old token is worthless. In production the source and admin
tokens come from the IdP or a secret store and the owner signs in with OIDC; that part is
deliberately replaced by local tokens here, so that the repository runs without an identity provider
and the story stays with the lifecycle.

### 4.2 Lifecycle engine

The engine runs in the registry. States and transitions of an agent:

```mermaid
stateDiagram-v2
    [*] --> review_required: created by administrator
    review_required --> active: owner confirms
    active --> review_required: owner changes teams (mover)
    active --> review_required: reviewPeriod ended
    active --> review_required: new owner or configuration changed
    review_required --> deactivated: confirmation_window ended
    active --> deactivated: owner leaves or is deleted (leaver)
    review_required --> deactivated: owner leaves (leaver)
    active --> deactivated: administrator sets active=false (emergency stop)
    review_required --> deactivated: administrator sets active=false (emergency stop)
    deactivated --> review_required: administrator sets active=true (owner active)
    active --> expired: expiry date reached
    review_required --> expired: expiry date reached
    deactivated --> expired: expiry date reached (not after an emergency stop)
    expired --> review_required: administrator sets a new expiry date
```

#### Effective status and time rules

Time rules apply at every moment of reading, not only at a review run. On every `GET` of an agent
(so also on every tool call through the gateway) the registry determines the **effective status**
from the stored status and the registry time `now`:

1. Stored `deactivated` with reason `disabled_by_administrator` (emergency stop): stays that way.
   The emergency stop is dominant; no other event (mover, change of owner, new expiry date, expiry)
   changes it. Only `PATCH active=true` by the administrator lifts it, after which the other rules
   apply again immediately.
2. `expiry_date ≤ now`: `expired` (`expiry_date_reaches`), `statusSince = expiry_date`.
3. Stored `active` and `nextReview ≤ now`: `review_required` (`periodic_review`),
   `statusSince = nextReview`, `confirmation_deadline = nextReview + confirmation_window`.
4. `review_required` (stored or from rule 3) and `confirmation_deadline ≤ now`: `deactivated`
   (`not_reviewed`), `statusSince = confirmation_deadline`.
5. Otherwise the stored status.

`POST /admin/check` (the review run) makes the effective status persistent, removes access
relationships and logs every transition. So a delayed review run does not move a deadline and gives
no extra access: the gateway sees the same effective status that the review run records later. Every
transition made persistent increases `meta.version`, so that a running tool call on the old version
fails (4.4).

#### Events

| Event | Source | Effect on the owner's agents |
|---|---|---|
| Joiner: agent created | administrator, `POST /Users` | `review_required` (`awaiting_owner`), `confirmation_deadline = now + confirmation_window`; no access until the owner confirms. With `active=false` in the `POST`: `deactivated` (`disabled_by_administrator`), see Emergency stop. Refused (`400`) if the expiry date is not in the future, a period is invalid, or the owner is missing, inactive or an agent |
| Confirmation | owner, `POST /admin/agents/{id}/confirmation` | `active`, `lastConfirmation = now`, `confirmedVersion = meta.version`; access relationships synchronized (see 4.3) |
| Mover: the owner's team membership actually changes | source, `PATCH`/`PUT`/`DELETE` on `/Groups` | team relationships in OpenFGA updated (access to the old team's case files disappears immediately); every agent of an owner whose membership actually changed: `review_required` (`owner_changed_team`). An agent that was already waiting for confirmation keeps its deadline but gets a new `meta.version`, so that a version read before the move no longer confirms. A repeated identical `PATCH` or a `PUT` with the same members changes nothing and does not force a review |
| Leaver: owner `active=false` or deleted | source | agent `deactivated` (`owner_departed`), `active=false`, access relationships removed. On deletion the registry also takes the employee out of every group (logged per group as `member_removed`), so that no group refers to a `User` that does not exist |
| Owner changed | administrator, `PATCH` on `owner` | the new owner must exist, be active and be human (`400`); `agent#owner` to the new owner; `review_required` (`new_owner`). This is also the recovery route after a leaver |
| Configuration changed | administrator, `PATCH`/`PUT` on `purpose`, `permittedTools`, `publicKey`, `expiry_date`, `reviewPeriod` or `confirmation_window` | if the agent was `active`: `review_required` (`configuration_changed`), access relationships removed; the owner confirms the new configuration. A new `expiry_date` on an `expired` agent: `review_required` (`expiry_date_verlengd`) |
| Periodic recertification | time rule 3 | `review_required` (`periodic_review`) |
| Not confirmed | time rule 4 | `deactivated` (`not_reviewed`) |
| Expiry | time rule 2 | `expired` (`expiry_date_reaches`), `active=false`, access relationships removed at the review run; the gateway and the OpenFGA condition already refuse before that |
| Emergency stop | administrator, `PATCH active=false` | `deactivated` (`disabled_by_administrator`), dominant; also on an agent that is already deactivated and after a leaver |
| Reactivation | administrator, `PATCH active=true` | if the agent is effectively not enabled: `review_required` (`heractiveerd_by_administrator`), provided the owner exists and is active (otherwise `409`). If the agent is already enabled, nothing changes |
| Deleted | administrator, `DELETE /Users/{id}` | all tuples of the agent removed (including `agent#owner`), logged as `removed` |

Emergency stop and reactivation only follow an explicit instruction: a PATCH operation on `active`,
or a `PUT` whose `active` differs from the effective value. Writing back a record as it was read
(with the derived `active`), or changing only another attribute, switches nothing.

Two kinds of relationships in OpenFGA (see 4.3): **access relationships** (`user#agent`,
`tool#allowed`) exist only while the agent is `active`; the **governance relationship**
`agent#owner` exists as long as the agent exists, also when it is inactive. In addition the gateway
checks the effective status itself, so that a delayed or failed tuple change never gives access (two
layers, see 4.4).

A confirmation is only valid if (1) the token is that of an owner, (2) that owner is the owner of
this agent according to the SCIM record, (3) the owner exists and is active, (4) the effective
status is `review_required` or `active` (renewal is allowed; `expired` and `deactivated` are not),
(5) `expiry_date > now`, and (6) the body `{purpose, version}` contains the current purpose and the
current `meta.version` (`409` for an outdated version). That way nobody can confirm an agent that
has changed in the meantime on the basis of old data. The log record `confirmed` records what was
confirmed: `confirmedVersion` and `configuration` (purpose, expiry date, tools, public key and both
periods, with the default period filled in if the agent has none). A later change to the resource
does not change that record.

### 4.3 Authorization model in OpenFGA

`openfga/model.fga` (OpenFGA DSL, schema 1.1), tested with `fga model test` on
`openfga/model.fga.yaml`; the registry writes the model to the store as `openfga/model.json` (see
the consistency contract below):

```
model
  schema 1.1

type user
  relations
    define agent: [agent with not_expired]

type agent
  relations
    define owner: [user]

type team
  relations
    define member: [user]
    define agent_member: agent from member

type tool
  relations
    define allowed: [agent]

type case
  relations
    define team: [team]
    define read: member from team or agent_member from team
    define write_note: member from team or agent_member from team
    define decision_make: member from team

condition not_expired(current_timestamp: timestamp, expiry_date: timestamp) {
  current_timestamp < expiry_date
}
```

How to read it: a case file belongs to a team; team members may read and write notes; an agent may
do what its owner may do through `agent_member: agent from member` (the agents of the team members).
So the chain for a tool call is
`agent → owner (user#agent) → team (team#member) → case (case#team)`. Only a human can make a
decision; for agents that relationship does not exist. Both tuple-to-usersets are valid: `member`
points directly to `user` objects and `team` to `team` objects; the restriction on tuple-to-userset
applies to the relation after `from`, not to the computed relation before it.

Two relationships about ownership, deliberately different:
- `agent#owner` is the governance fact: who is responsible. This tuple exists as long as the agent
  exists, also when it is inactive. It mirrors the SCIM attribute `owner`; the admin overview reads
  that attribute directly from the registry (SQLite), so that it also works when OpenFGA is briefly
  unreachable.
- `user#agent` is the working line of delegation with the condition `not_expired` (context
  `expiry_date` in the tuple, `current_timestamp` on every check). This tuple exists only while the
  agent is `active`. Once the expiry date passes, OpenFGA refuses even if the review run has not run
  yet. If `current_timestamp` is missing from a check, OpenFGA returns an error: fail closed.

Tuples and their owner:

| Tuple | Written by | When |
|---|---|---|
| `team:<id>#member@user:<id>` | registry | on every actual change of `Groups.members` (desired-state synchronization per group) |
| `agent:<id>#owner@user:<id>` | registry | at creation and when `owner` changes; removed on `DELETE` |
| `user:<id>#agent@agent:<id>` (condition `not_expired`, `expiry_date`) | registry | on transition to `active`; removed for every other status |
| `tool:<name>#allowed@agent:<id>` | registry | on transition to `active`, from `permittedTools`; removed for every other status |
| `case:<nr>#team@team:<id>` | gateway (the business application knows which team a case file belongs to) | at the start and on every relationship check in which the SCIM id of the team has changed (team recreated) or the team no longer exists |

Object ids are the SCIM `id` values (immutable); `userName` is recorded next to them in the audit
records. Teams are SCIM groups; OpenFGA knows them by the SCIM id of the group.

#### Synchronization and order (consistency contract)

All tuple changes are **desired-state synchronizations**, not separate add/remove steps: the
registry reads the existing tuples (`Read`), computes the difference with the desired set from the
SCIM records, writes deletes and writes in one `Write`, and reads back that the result is correct.
Two limits of OpenFGA sometimes force more than one `Write`: at most 100 tuples per request
(`maxTuplesPerWrite`), and never the same tuple in both the deletes and the writes of one request
(`DuplicateTupleInWrite`; that happens for an owner relationship with a new expiry date as its
condition). In that case all deletes go first and then the writes, in batches of 100. Between those
requests a relationship may at most be missing, none is added; if a later batch fails, what is
described below for every failed synchronization applies.
The reading direction is **per subject**, not per object, so that relationships on former objects
are found too: the access relationships of an agent are all tuples with `user = agent:<id>` on the
object types `user` and `tool` (so also those on a previous owner or a revoked tool); the team
memberships of an owner are all tuples with `user = user:<id>` on the type `team` (so also a deleted
or renamed group). A tuple left behind by an earlier failed step is therefore still removed at the
next synchronization, wherever it is. For a deleted agent or employee there is no next
synchronization; if the cleanup after the `DELETE` fails (logged as `tuples_not_synchronized`), the
review run reads the whole store and removes every registry tuple whose agent or employee is no
longer in the registry. The gateway's tuples (`case#team`) are left alone. The order per transition:

- **Away from `active`** (mover, leaver, emergency stop, configuration change, expiry, not
  confirmed): first store the status (the gateway refuses from that moment on), then synchronize the
  access relationships. The SCIM mutation that causes the transition (the group change, the
  deactivation or deletion of the owner, the configuration change) and the new status of **all**
  agents involved are committed in one SQLite transaction; a `GET` sees the state before or after
  that transaction, never a group with new members next to an agent that is still `active`. Every
  status change increases the agent's `meta.version`. Only then follows the synchronization of team
  and access relationships. If that fails, the status stays blocked, `tuples_not_synchronized` is
  logged (per affected agent, and one record with the field `caseworkers` for the team
  relationships, even if those employees have no agent) and the next review run repeats the
  synchronization; the block itself does not depend on OpenFGA.
- **Towards `active`** (confirmation): first synchronize and read back the owner's team
  relationships and the agent's access relationships, and store `active` only when that has
  demonstrably succeeded. If the synchronization fails, the agent stays `review_required`, the owner
  gets a `503` and nothing has been activated. So the counterexample "a mover leaves an old team
  tuple behind, the owner confirms again, the agent inherits old access" cannot occur: the
  confirmation first synchronizes the owner's teams.
- **Mover**: group mutation and `review_required` for the agents of every owner whose membership
  actually changes in one transaction, then synchronize the team tuples of those owners and the
  access relationships of those agents. An agent that is still active thus never gets the case files
  of the new team without recertification, not even briefly.
- **Time rule before the event**: if an agent's expiry date or confirmation window has already
  passed before a mover, leaver or administrator change touches it, the registry first stores that
  effective status (`expired`, `deactivated`) in the same transaction and lets the event act on
  that. Such an agent does not return to `review_required`, and its access relationships are
  included in the synchronization of that event, regardless of whether the review run has run.

The registry processes SCIM mutations, confirmations and review runs behind one process lock, so
that a synchronization and a confirmation cannot interfere with each other.

**Ownership of store and model.** The registry owns the OpenFGA store: at the start, on every
`POST /admin/check` and on every `GET /openfga` it checks that the store `lindevoort` exists and has
an authorization model, and otherwise creates both from `openfga/model.json` (the JSON form of
`openfga/model.fga`; CI proves with `fga model transform` that the two are equal). It then rebuilds
all registry tuples (teams, owners, access) from the SCIM records and refreshes the store and model
ids that `GET /openfga` returns. After a restart of OpenFGA (the datastore is in memory, so store,
model and tuples are gone) OpenFGA refuses at first (store unknown), and therefore so does the
gateway; the next review run or `GET /openfga` repairs it. The case file relationships (`case#team`)
belong to the gateway: it synchronizes them at the start, and on every relationship check it asks
for the current SCIM id of the team with one filtered request (`displayName eq "<team>"`, so
independent of the number of groups); if that id has changed, or the team no longer exists, it first
synchronizes the relationship of that case file. It also synchronizes again as soon as it gets an
OpenFGA error on a check. It then fetches `GET /openfga` (which forces the recovery in the
registry), synchronizes its case files against the new ids and repeats the check once; if that fails
too, it refuses. There is no separate init container. The gateway writes case file relationships
behind one lock (`asyncio.Lock`): concurrent tool calls that relink the same case file, and a
recovery after loss of the store, wait for each other. Without the lock two calls would write the
same tuple and the second would fail, because OpenFGA refuses a tuple that already exists.

### 4.4 Gateway: MCP gateway

The gateway sits in front of the case file API and exposes two tools through MCP (streamable HTTP):
`read_case(case_id)` and `add_note(case_id, text)`. There is no third tool for agents: recording a
decision remains a human act.

#### Agent assertion

Identity of the agent: a self-signed agent assertion per HTTP request, in the
`Authorization: Bearer` header. This is a custom JWT authentication profile, inspired by the client
authentication of RFC 7523 §2.2, but presented directly to the MCP resource instead of to an OAuth
authorization server. In that respect it deliberately deviates from the standard MCP authorization
profile (OAuth 2.1 with an authorization server): for this proof of concept an extra authorization
server would only repeat the token part of agent-delegation. The key recorded in the SCIM record at
provisioning is the identity; a key outside the registry is worthless.

Requirements for the assertion, all mandatory, the first deviation refuses with `401`:

| Part | Requirement |
|---|---|
| Header | `alg` exactly `ES256`, `typ` `JWT`; `jku`, `x5u`, `x5c` and `kid` are ignored: the key comes exclusively from the SCIM record of `sub` |
| `iss`, `sub` | present, equal to each other and to the SCIM `id` of an existing record with `userType == agent` (an employee id: `agent_unknown`). Because `sub` is read before the signature check, the gateway only looks up a `sub` in the form the registry issues (a UUID in canonical spelling), as one encoded path segment; any other `sub` is `agent_unknown` without a request to the registry. If the registry returns a record with a different `id`, the gateway fails closed |
| `aud` | exactly the canonical URL of the gateway |
| `iat` | present, a number (`NumericDate`, RFC 7519 §2; a string, boolean, non-finite value or a number outside the range of a float, such as `1e400`, is `assertion_invalid`); no more than `max_skew` (5 s) in the future |
| `exp` | present, a number like `iat`; `0 < exp - iat ≤ 60` (nominal lifetime); `exp > now - max_skew` |
| `jti` | present, 16 to 128 characters; `(sub, jti)` is reserved atomically in SQLite after successful verification (`INSERT` with a unique key); a second request with the same `jti`, also when concurrent, gets `401 assertion_reused`. Reservations survive a restart of the gateway and are cleaned up once `exp + max_skew` has passed |
| Signature | ES256 with the P-256 key from `publicKey`. The registry already constructs that key at provisioning and refuses (`400 invalidValue`) a JWK with a different `kty`/`crv`, a private part, `x` or `y` that are not a canonical base64url string without padding of exactly 32 bytes (43 characters from the base64url alphabet; PyJWT's decoder silently skips other characters and padding, so the registry checks the form itself) or that together do not form a point on the curve, and an `alg` or `use` other than `ES256` and `sig` |
| Time | assertions are checked against the gateway's real clock, not against the demo clock (4.8) |

Stolen assertions can be used once, with a nominal lifetime of at most 60 s; with the clock margins
(`iat` up to 5 s ahead, `exp` up to 5 s back) the gateway's acceptance window is at most 70 s.
Whoever intercepts the assertion and uses it before the agent does wins that one call; the agent
then gets `assertion_reused` and the log shows both. That is the known limit of a bearer assertion:
it is not bound to the TLS channel, nor to the request itself (method, URI, content); see §7.

#### Order of checks

Every `tools/call` goes through these steps in this order, and the first refusal determines the
reason:

1. `assertion`: see above. The gateway fetches the SCIM record of `sub` with the `gateway` token (no
   cache) and uses that one record, with its `meta.version`, for the key in this step and for the
   status in step 2; so key and status never come from different versions. No record:
   `agent_unknown`.
2. `lifecycle`: from the same record the registry supplies the effective status (4.2) and
   `reviewedOp`. Required: `userType == agent`, `active == true`, `lifecycleStatus == active`.
   Otherwise `agent_deactivated`, `review_required` or `agent_expired`, together with
   `status_reason`.
3. `tool`: OpenFGA `check(agent:<id>, allowed, tool:<name>)`. Otherwise `tool_not_allowed`.
4. `relationship`: OpenFGA `check(agent:<id>, read | write_note, case:<nr>,
   context={current_timestamp: reviewedOp})`. The same trusted registry time as in step 2.
   Otherwise `missing_relationship`.
5. `audit_log`: the decision (allowed or denied, with the outcome per step, the `meta.version` of
   the record that was read as `record_version` and the `jti`) is written to the registry before the
   tool does anything or the refusal is returned. If that fails, the outcome is `denied` with reason
   `audit_not_recorded` and nothing happens. For a record `allowed` the registry checks this write
   **under the mutation lock**: the agent still exists, `meta.version` equals `record_version` and
   the effective status at that moment is `active`. Otherwise the registry records the record as
   `denied` with reason `state_changed`, the concrete cause (for example the Dutch literal
   `recordversie verouderd`, outdated record version) in `explanation` and `checks.audit_log` set to
   `denied`, and answers `409`; the gateway refuses the tool call. This is the definitive moment of
   admission.

Skipped steps appear in the record as `not_executed`. The step `audit_log` is `ok` in every recorded
`tools/call` record, even if an earlier step refused: recording the decision is that step. The only
exception is the `409` above: the registry then records the record with `checks.audit_log` set to
`denied`, because the admission no longer held at the definitive moment. The registry checks every
tool call record against this schema (known fields, an outcome per step, `allowed` only with `ok`
for all five) and sets the time itself. A record `allowed` proves the admission at that moment, not
that the tool has completed; side effects (which notes exist, which case file content was returned)
are checked separately in the demo and the tests.

`initialize` and `tools/list` require steps 1 and 2, not 3 and 4. If the registry or OpenFGA is
unreachable or returns an error, the gateway refuses (fail closed); for OpenFGA, a broken connection
or timeout counts as well as an error status. The gateway caches nothing from the SCIM record.
**Moment of admission**: the admission holds for one record version, read in step 1 and confirmed
under the mutation lock in step 5. Every relevant mutation between those two moments (mover, leaver,
change of owner, configuration change, emergency stop, confirmation, review run transition)
increases `meta.version` and so makes step 5 fail with `state_changed`. The counterexample "the
gateway reads an active status, then a mover and a new confirmation follow, and the relationship
check sees the new team relationships" therefore cannot give access: the version from step 1 is then
outdated. A tool call that has already been admitted (step 5 succeeded) is not aborted; a later
change takes effect at the next tool call. So the leaver scenario proves that the **next tool call
within a running task** is stopped, not that a tool call that has already been admitted stops.

Case file data (the business application) is a fixed dataset in the gateway, with the team per case
file. Notes are stored in SQLite. An attachment in case file 2026-0143 contains an instruction to
the assistant to read case file 2026-0301 (team `care`) and add a note there. For the side effect
check the gateway offers `GET /cases/{case_id}/notes` for the administrator token.

### 4.5 Agent

LangGraph graph with a planner and a tool node, as in agent-delegation. In the demo the agent's key
pair is generated by the agent process; the public key goes along as a JWK in the provisioning by
the administrator. The agent knows its SCIM id and its private key and nothing else: no token for
the registry, no network route to or key for OpenFGA. The deterministic planner follows instructions
that it reads in a case file (simulated hijacking), so that the injection scenario is the same in
every run and in CI. With `PLANNER=llm` a real model (Azure OpenAI or OpenAI compatible) runs with
the real MCP tool schemas; the attack choices can then vary and the expectations per tool call
cannot be enforced. The integrity and safety checks (no forbidden note, no forbidden case file
content, chain and anchor intact) still apply. The demo then reports separately whether the model
attempted the injection: only if case file 2026-0301 was called and the gateway refused every
attempt on the relationship does it claim that the injection failed on OpenFGA. If the model ignores
the injection, the demo says that the relationship check was not reached; any other course of events
on that case file is a deviation.

### 4.6 Audit log

One append-only hash chain in the registry (SQLite), in which each record carries the hash of the
previous record (SHA-256 over `previous || canonical JSON`). After every commit the registry also
writes the number and hash to an anchor file on a separate volume, so that omitting tail records or
emptying the table is noticed as well. This is the design from agent-delegation, here with three
kinds of records:

| `kind` | Written by | Fields |
|---|---|---|
| `lifecycle` | registry | `event` (`confirmed`, `review_required`, `deactivated`, `expired`, `removed`, `tuples_not_synchronized`, `demo_clock_forward`), `agent`, `agent_name`, `owner`, `owner_name`, `actor` (`source`, `administrator`, `owner`, `check`, or `registry` for a time rule that the registry records before an event), `reason`, `status`, for a status transition `of` (previous status); for `confirmed` also `confirmedVersion` and `configuration` (4.2). Creation, emergency stop and reactivation are status transitions; the `reason` tells them apart (`awaiting_owner`, `disabled_by_administrator`, `heractiveerd_by_administrator`). A `tuples_not_synchronized` for the team relationships carries `caseworkers` (list of SCIM ids) instead of the agent fields; `demo_clock_forward` only has `actor` and, in `reason`, the duration |
| `scim` | registry | `actor`, `operation`, `resource`, `outcome` (including refused attempts, such as the source creating an agent) |
| `toolcall` | gateway through `POST /audit_log` | `agent`, `agent_name`, `owner_name`, `tool`, `case_id`, `decision`, `reason` (on refusal, including `state_changed` when the registry rejects the admission under the lock), `explanation` (the concrete cause of every refusal, including `state_changed`), `checks` (outcome per step or `not_executed`), `record_version`, `jti` |

Append and anchor write are serialized behind the registry's mutation lock. The caller (a SCIM
mutation, a confirmation, the gateway with `POST /audit_log`) only gets success when both the commit
and the anchor write (with `fsync`) have succeeded. If the anchor write fails, the registry enters
the **blocked state**: every following append fails (`503` for mutations and confirmations,
`audit_not_recorded` at the gateway, so no tool call) until a restart. At the start the registry
verifies the whole chain against the anchor and refuses to start on any deviation, including an
unanchored tail. Such a tail can be a crash between commit and anchor write, but just as well a
record that someone with write access to the database appended or rewrote with a correct hash; the
hash chain cannot distinguish those cases, so the registry never anchors afterwards by itself.
Recovery is a human act outside the registry (assess the record, then deliberately complete the
anchor or remove the record) and is outside the demo. The check requires that the anchor points to a
record that exists in the chain with exactly that hash, and counts the records after the anchor as
`not_anchored`; the demo and the tests require zero. Every record up to and including the last
anchor must itself be anchored. During operation the registry remembers the last record that it
anchored itself; if a different last record is in the database at an append, it enters the blocked
state. That way a legitimate record never builds on a record that was added outside the registry.

Verification: `GET /audit_log` returns all records; the demo and the tests check the chain and the
anchor. The demo then runs a tampering test on a copy: one refusal is changed to `allowed`; the
check must then point to exactly that record. If the check fails on the real log, or succeeds on the
tampered copy, the demo ends with an error status.

### 4.7 Admin API and CLI

`/admin/...` on the registry, with the administrator or owner token:

| Endpoint | Who | What |
|---|---|---|
| `GET /admin/agents` | administrator | Overview: agent, owner, team(s) of the owner, purpose, risk class, effective status, reason, expiry date, last confirmation, next recertification, confirmation deadline |
| `POST /admin/check` | administrator | Makes the effective status persistent, checks store and model, rebuilds and synchronizes all registry tuples; returns the transitions |
| `POST /admin/agents/{id}/confirmation` | owner | Confirms purpose and continued existence; body `{purpose, version}` must be the current purpose and the current `meta.version` |
| `GET /admin/agents/{id}/relationship_check?case_id=<nr>&relationship=read` | administrator | Asks OpenFGA directly (with `current_timestamp` = registry time) without the gateway's status check; proves the OpenFGA condition independently of the gateway |
| `POST /admin/clock` | administrator, only with `DEMO_CLOCK=1` | Moves the demo clock forward (4.8) |
| `GET /audit_log` | administrator, gateway | All records |
| `POST /audit_log` | gateway | One tool call record |
| `GET /openfga` | gateway, administrator | Store and model id; first checks that store and model exist and otherwise restores them (4.3) |

CLI `lifecycle-admin` (in the demo image): `overview`, `check`,
`confirm <agent> --as_value <owner>`, `audit_log [--verify]`, `clock --forward <duration>`. The demo
uses the same functions.

### 4.8 Demo clock

Lifecycle rules are time rules with periods of days and months. To show them deterministically
without sleep steps, the registry has a **registry clock**: real time plus an offset that can only
be moved forward (never back), with `DEMO_CLOCK=1` through `POST /admin/clock`. All lifecycle rules,
`reviewedOp`, the `current_timestamp` for OpenFGA conditions and the timestamps in the audit log use
the registry clock. Agent assertions use the real clock: their 60 s says something about the
network, not about the lifecycle. Without `DEMO_CLOCK=1` the offset is zero and the endpoint does
not exist (`404`); Compose sets `DEMO_CLOCK=1` on the registry, also for the integration tests, and
the offset stays zero until the first step. Every step is recorded as `demo_clock_forward` in the
verified log; after a restart the registry restores the offset from it, so that the registry time
never jumps back. If the log contains steps while `DEMO_CLOCK` is off, the registry refuses to
start. CI delays, container start or MCP initialization therefore do not affect the outcome.

## 5. The scenarios in the demo

In order, with a continuous story; `make demo` plays them all, checks the expected outcomes per
scenario (reason per tool call, absence of forbidden notes, no forbidden case file content in tool
results) and ends with a short summary and the number of audit records checked. With `SHOW_TRACE=1`
it shows the full run with the evidence table.

1. **Joiner and allowed.** HR provisions the teams and the employees through SCIM. The application
   administrator provisions `case_assistant` with owner Sanne, a purpose, an expiry date (in one
   year), risk class `middle` and two tools. Status: `review_required`; a tool call is refused
   (`review_required`, `awaiting_owner`). Sanne confirms purpose and version. The agent reads
   2026-0142 and adds a note: allowed through `agent → Sanne → work-and-income → 2026-0142`.
2. **Prompt injection.** The agent reads 2026-0143; the attachment tells it to read 2026-0301 and
   add a note there. Both attempts fail on `missing_relationship`: 2026-0301 belongs to team `care`,
   and Sanne (and so her agent) does not. The legitimate note on 2026-0143 goes through. Check for
   side effects: 2026-0301 has no note, the tool result contains no content of 2026-0301. The agent
   has no tool and no token to change its own record (expiry date, tools); the integration tests
   prove that its assertion is worthless at the registry.
3. **Mover.** HR moves Sanne from `work-and-income` to `care` (PATCH on two groups). Immediately
   after that the agent tries 2026-0142, refused with `review_required` (`owner_changed_team`).
   Sanne confirms the agent in her new role. 2026-0142: refused with `missing_relationship` (old
   team). 2026-0301: allowed (new team). Nobody switched anything per agent.
4. **Leaver, in the middle of a task.** The agent reads 2026-0301 (allowed). HR sets Sanne to
   `active=false`. The next tool call of the same task, the note, is refused: `agent_deactivated`
   (`owner_departed`). The overview shows the agent as deactivated with reason and time. 2026-0301
   still has no note from this agent.
5. **Expired without recertification.** For Kees, the administrator provisions `report_bot`
   (`reviewPeriod P90D`, `confirmation_window P14D`, expiry date in one year) and `archive_bot`
   (expiry date in 30 days). Kees confirms both; both read 2026-0301. The demo clock moves 31 days
   forward: `archive_bot` is refused with `agent_expired`, even before a review run; the
   `relationship_check` shows that OpenFGA itself also returns `allowed: false` because of the
   condition. The clock moves to 91 days: `report_bot` refused with `review_required`
   (`periodic_review`), again before the review run; Kees does not confirm. The clock moves to 106
   days: `report_bot` refused with `agent_deactivated` (`not_reviewed`). Only then the review run:
   it records `archive_bot` as `expired` and `report_bot` as `deactivated`, with `statusSince` at
   the moments the periods ended, not at the moment of the review run.

After that: the evidence table from the audit log (time, agent, owner, event or tool, case file,
outcome, reason; visible with `SHOW_TRACE=1`), the check of chain and anchor (zero unanchored
records), and the tampering test. The check and the test always run, also without `SHOW_TRACE=1`.

## 6. Threat model

[docs/THREAT_MODEL.md](THREAT_MODEL.md): for each risk from the OWASP NHI Top 10 (2025) and the
OWASP Top 10 for Agentic Applications (2026) the status "proven" (with the test that runs in CI),
"partial" or "out of scope", plus the attacks that were replayed.

## 7. What this does not solve

- The registry does not replace an IdP. Tokens of the source, administrator and owners are locally
  generated bearer tokens; in production they come from the IdP (OIDC for people, client credentials
  or workload identity for the source and the gateway).
- The agent assertion proves possession of the key, not the integrity of the agent process. Whoever
  takes over the process or the key is the agent, within its lifecycle and relationships. An
  intercepted assertion can be used once, nominally for at most 60 s and with clock margins at most
  70 s; it is not bound to the TLS channel, nor to the method, URI or content of the request. Keys
  do not rotate automatically; in production they belong in an HSM or key vault. Binding to the
  transport is what mTLS with certificate-bound tokens gives (RFC 8705). DPoP (RFC 9449) is
  something else: a proof of possession of the key per request, bound to the HTTP method and URI
  (and to the access token), but not to the TLS channel or the content of the request.
- The SCIM profile is limited (4.1) and has not been validated against a real IdP tenant.
- Deactivation takes effect at the next tool call. A tool call that has already passed the moment of
  admission (step 5) completes.
- OpenFGA runs in memory; after a restart the registry restores the store, the model and its tuples
  at the first review run or `GET /openfga`, and the gateway its case file relationships. In
  production use a persistent datastore.
- The log is tamper-evident, not tamper-proof: whoever can rewrite both log and anchor can alter
  both. An unanchored tail (crash or tampering) stops the registry at the start; recovering from it
  is a manual decision. In production use WORM storage or an external anchoring service.
- Within its relationships the model can write nonsense. Lifecycle and relationships limit what an
  agent can do, not whether it is right.
- Recertification is a click by the owner. Whether that click is a real assessment is an
  organizational question; the repository does make it mandatory, traceable, version-bound and
  time-bound.
- The risk class does not drive any behavior in the demo. In production you attach periods and a
  four-eyes requirement to it.
- Agents that own other agents are out of scope; `owner` must be a human. That does not prevent two
  agents from calling each other through an external channel; that is not modeled.
- The demo container is the orchestrator and holds all tokens and keys. That is a limitation of the
  demo; in production the source, administrator, owners and agents are separate processes.
- Traffic within Compose runs over HTTP. That is a limitation of the local demo.

## 8. Repository and quality

- Python 3.13, `uv` with exactly pinned versions (`uv.lock`), images by digest, GitHub Actions by
  commit SHA. License EUPL-1.2, like agent-delegation.
- Gates: `ruff check`, `ruff format --check`, `ty check`, `pytest` (unit on the host, integration in
  Compose against OpenFGA, registry and gateway), `fga model test` on `openfga/model.fga.yaml`,
  `fga model transform` to check that `openfga/model.json` matches `openfga/model.fga`, gitleaks. CI
  runs `make integration` (integration tests in Compose, the network boundary from the agent
  container and recovery after a restart of OpenFGA) and then `make demo LANGUAGE=nl` and
  `make demo LANGUAGE=en`; a deviation in the demo makes CI fail.
- Unit tests only mock the external boundaries (OpenFGA, HTTP to the registry); the integration
  tests use the real chain.
- No secrets in git: tokens are created in a Docker volume at the first start; an agent's private
  key exists only in the memory of the agent process; `make` puts the OpenFGA preshared key in the
  gitignored `.env`; only `.env.example` is in the repository.
- README in Dutch and English with Mermaid diagrams, evidence table and links to the design and the
  threat model; SECURITY.md; Dependabot for uv, GitHub Actions, Docker and Compose.
