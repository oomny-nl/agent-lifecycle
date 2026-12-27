"""SCIM 2.0 profile of the registry: schemas, filter, PATCH and validation (RFC 7643/7644).

A deliberately limited profile, see docs/DESIGN.md section 4.1. Everything outside the profile is
recognizably refused with a SCIM error resource.
"""

from __future__ import annotations

import copy
import json
import re
from dataclasses import dataclass
from typing import Any

from lifecycle.assertion import verify_jwk
from lifecycle.clock import parse_timestamp
from lifecycle.duration import parse_duration

URN_USER = "urn:ietf:params:scim:schemas:core:2.0:User"
URN_GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"
URN_AGENT = "urn:oomny:scim:schemas:extension:agent:1.0"
URN_LIST = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
URN_PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
URN_ERROR = "urn:ietf:params:scim:api:messages:2.0:Error"
URN_SPC = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
URN_RT = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
URN_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Schema"
MEDIA = "application/scim+json"

RISK_CLASSES = ("low", "middle", "high")
FILTERABLE = ("userName", "displayName", "userType", "externalId", "id")
# `caseExact` (RFC 7643 sections 2.2 and 3.1): these values are compared exactly, the rest is not.
CASE_EXACT = ("id", "externalId")
# Extension attributes the administrator writes; the rest is readOnly and set by the server.
AGENT_WRITABLE = (
    "owner",
    "purpose",
    "expiry_date",
    "risk_class",
    "permittedTools",
    "publicKey",
    "reviewPeriod",
    "confirmation_window",
)
AGENT_REQUIRED = ("owner", "purpose", "expiry_date", "risk_class", "publicKey")
AGENT_CONFIGURATION = (
    "purpose",
    "expiry_date",
    "permittedTools",
    "publicKey",
    "reviewPeriod",
    "confirmation_window",
)
AGENT_READONLY = (
    "lifecycleStatus",
    "status_reason",
    "statusSince",
    "lastConfirmation",
    "confirmedVersion",
    "nextReview",
    "confirmation_deadline",
    "reviewedAt",
)
AGENT_ATTRIBUTES = AGENT_WRITABLE + AGENT_READONLY
# Canonical names of the core attributes; SCIM attribute names are case insensitive (RFC 7643
# section 2.1), so `Active` and `active` are the same attribute.
CORE = (
    "id",
    "meta",
    "schemas",
    "externalId",
    "userName",
    "displayName",
    "userType",
    "active",
    "groups",
    "members",
    URN_AGENT,
)
# What a client may write; anything else is a server attribute or outside the profile.
USER_ATTRIBUTES = ("externalId", "userName", "displayName", "userType", "active", URN_AGENT)
GROUP_ATTRIBUTES = ("externalId", "displayName", "members")
USER_SERVER = ("id", "meta", "schemas", "groups")
GROUP_SERVER = ("id", "meta", "schemas")
# Set by the server and ignored on writes: `meta` (RFC 7643 section 3.1) and `schemas`, which
# follows from `userType`.
IGNORED = ("meta", "schemas")
SUB_ATTRIBUTES = ("value", "display", "$ref", "type")

_COMPARISON = re.compile(
    r'\s*(?P<attr>[A-Za-z][A-Za-z0-9_.:-]*)\s+(?P<op>[A-Za-z]+)\s+(?P<value>"(?:[^"\\]|\\.)*")\s*'
)
_AND = re.compile(r"and\s+", re.IGNORECASE)
_MEMBERS_PATH = re.compile(r'^members\[value eq ("(?:[^"\\]|\\.)*")\]$', re.IGNORECASE)


class ScimError(Exception):
    """Error in SCIM format (RFC 7644 section 3.12)."""

    def __init__(self, status: int, detail: str, scim_type: str | None = None) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.scim_type = scim_type

    def resource(self) -> dict[str, Any]:
        """The error resource."""
        error: dict[str, Any] = {"schemas": [URN_ERROR], "status": str(self.status)}
        if self.scim_type:
            error["scimType"] = self.scim_type
        error["detail"] = self.detail
        return error


@dataclass(frozen=True)
class Profile:
    """What a resource type has in this profile.

    Attributes:
        urn: Core schema; `<urn>:attr` is the same as `attr`.
        writable: Core attributes a client may set.
        readonly: Core attributes a client may not change (RFC 7644 section 3.5.2).
        required: Core attributes that may not become unassigned.
        extension: Whether the agent extension belongs to this type.
    """

    urn: str
    writable: tuple[str, ...]
    readonly: tuple[str, ...]
    required: tuple[str, ...]
    extension: bool


# `active` always has a value in this profile: true by default at creation, after that settable.
PROFILES = {
    "User": Profile(URN_USER, USER_ATTRIBUTES, ("id", "groups"), ("userName", "active"), True),
    "Group": Profile(URN_GROUP, GROUP_ATTRIBUTES, ("id",), ("displayName",), False),
}


# Filter --------------------------------------------------------------------------------------


def parse_filter(text: str) -> list[tuple[str, str]]:
    """Parse `attr eq "value"`, optionally combined with `and`, into (attribute, value) pairs.

    Operator and `and` are case insensitive; the value is a JSON string (RFC 7644 section 3.4.2.2)
    and may itself contain spaces, `and` or escapes.

    Raises:
        ScimError: `400 invalidFilter` for anything outside the profile.
    """
    pairs = []
    position = 0
    while True:
        found = _COMPARISON.match(text, position)
        if found is None:
            raise _filter_error(text[position:])
        pairs.append(_comparison(found))
        position = found.end()
        if position == len(text):
            return pairs
        conjunction = _AND.match(text, position)
        if conjunction is None:
            raise _filter_error(text[position:])
        position = conjunction.end()


def _filter_error(rest: str) -> ScimError:
    return ScimError(
        400,
        f'filter is outside the profile at {rest!r}: only attr eq "value", combined with and',
        "invalidFilter",
    )


def _comparison(found: re.Match[str]) -> tuple[str, str]:
    attribute, op = found.group("attr"), found.group("op")
    if op.lower() != "eq":
        raise ScimError(400, f"operator {op!r} is not supported; only eq", "invalidFilter")
    name = canonical_name(without_core_prefix(attribute), FILTERABLE)
    if name not in FILTERABLE:
        raise ScimError(400, f"filtering on {attribute!r} is not supported", "invalidFilter")
    try:
        value = json.loads(found.group("value"))
    except ValueError as error:
        raise ScimError(400, f"invalid string in filter: {error}", "invalidFilter") from error
    return name, value


def meets(resource: dict[str, Any], pairs: list[tuple[str, str]]) -> bool:
    """Whether a resource meets all filter pairs; `caseExact` attributes are compared exactly.

    Case-insensitive comparison uses `lower()`, like the uniqueness key of `userName` and
    `displayName` in the storage.
    """
    return all(_equal(attribute, resource.get(attribute), value) for attribute, value in pairs)


def _equal(attribute: str, current: Any, value: str) -> bool:
    if not isinstance(current, str):
        return False
    if attribute in CASE_EXACT:
        return current == value
    return current.lower() == value.lower()


# Attribute names -----------------------------------------------------------------------------


def canonical_name(name: str, known: tuple[str, ...]) -> str:
    """The canonical spelling of a known attribute; an unknown name stays as it is."""
    for candidate in known:
        if candidate.lower() == name.lower():
            return candidate
    return name


def normalize_names(values: dict[str, Any], known: tuple[str, ...]) -> dict[str, Any]:
    """Put the keys of an object in canonical spelling.

    Raises:
        ScimError: `400 invalidValue` if an attribute occurs in two spellings.
    """
    result: dict[str, Any] = {}
    for key, value in values.items():
        name = canonical_name(key, known)
        if name in result:
            raise ScimError(400, f"attribute {name!r} occurs twice", "invalidValue")
        result[name] = value
    return result


def without_core_prefix(name: str) -> str:
    """`urn:ietf:params:scim:schemas:core:2.0:User:userName` becomes `userName`."""
    for urn in (URN_USER, URN_GROUP):
        if name.lower().startswith(urn.lower() + ":"):
            return name[len(urn) + 1 :]
    return name


# PATCH ---------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Operation:
    """One structurally valid PATCH operation (RFC 7644 section 3.5.2)."""

    op: str
    path: str | None
    value: Any


def patch_operations(body: dict[str, Any]) -> list[Operation]:
    """Check the structure of a PatchOp message and return the operations.

    Raises:
        ScimError: `400 invalidSyntax` for an invalid message structure, `400 invalidPath` for a
            `path` that is not text, `400 invalidValue` for `add` without a value.
    """
    message = normalize_names(body, ("schemas", "Operations"))
    schemas = message.get("schemas")
    if not isinstance(schemas, list) or URN_PATCH.lower() not in {
        s.lower() for s in schemas if isinstance(s, str)
    }:
        raise ScimError(400, f"schemas must be a list with {URN_PATCH}", "invalidSyntax")
    operations = message.get("Operations")
    if not isinstance(operations, list) or not operations:
        raise ScimError(400, "Operations must be a non-empty list", "invalidSyntax")
    return [_operation(raw) for raw in operations]


def _operation(raw: Any) -> Operation:
    if not isinstance(raw, dict):
        raise ScimError(400, "each operation must be an object", "invalidSyntax")
    operation = normalize_names(raw, ("op", "path", "value"))
    op = operation.get("op")
    if not isinstance(op, str) or op.lower() not in ("add", "remove", "replace"):
        raise ScimError(400, f"op must be add, remove or replace, not {op!r}", "invalidSyntax")
    op = op.lower()
    if op != "remove" and "value" not in operation:
        raise ScimError(400, f"{op} requires value", "invalidSyntax")
    if op == "add" and operation["value"] is None:
        raise ScimError(400, "add requires a value, not null", "invalidValue")
    path = operation.get("path")
    if path is not None and (not isinstance(path, str) or not path.strip()):
        raise ScimError(400, "path must be a non-empty string", "invalidPath")
    return Operation(op, path.strip() if path is not None else None, operation.get("value"))


@dataclass(frozen=True)
class Target:
    """One attribute that an operation touches: in the extension or in the core schema."""

    in_extension: bool
    attr: str
    value: Any


def switch_from_patch(body: dict[str, Any]) -> bool | None:
    """The `active` value that a PatchOp on a User sets explicitly, or None.

    Reads the targets in the same way as `apply_patch`, so that every spelling the patch applies
    (`active`, `ACTIVE`, `<core schema>:active`) also sets the switch.
    """
    profile = PROFILES["User"]
    assigned: bool | None = None
    for operation in patch_operations(body):
        for target in _targets(operation, profile):
            if not target.in_extension and target.attr.lower() == "active":
                assigned = target.value if isinstance(target.value, bool) else assigned
    return assigned


def apply_patch(resource: dict[str, Any], body: dict[str, Any], kind: str) -> dict[str, Any]:
    """Apply a PatchOp to a copy; if one operation fails, nothing changes.

    Args:
        resource: The current resource.
        body: The PatchOp message.
        kind: `User` or `Group`.

    Raises:
        ScimError: For an invalid message (`invalidSyntax`), a path outside the profile
            (`invalidPath`) or a readOnly or required target (`mutability`).
    """
    profile = PROFILES[kind]
    new = copy.deepcopy(resource)
    for operation in patch_operations(body):
        for target in _targets(operation, profile):
            _patch_target(new, operation.op, target, profile)
    return new


def _targets(operation: Operation, profile: Profile) -> list[Target]:
    """The attributes that one operation touches, with or without `path`."""
    if operation.path is not None:
        return [Target(*_split_path(operation.path, profile), operation.value)]
    if operation.op == "remove":
        raise ScimError(400, "remove requires a path", "noTarget")
    if not isinstance(operation.value, dict):
        raise ScimError(400, "add/replace without path expects an object", "invalidValue")
    return _targets_without_path(operation.value, profile)


def _targets_without_path(value: dict[str, Any], profile: Profile) -> list[Target]:
    """Targets of a value object (RFC 7644 sections 3.5.2.1 and 3.5.2.3).

    A key is an attribute (`active`), a schema-qualified attribute (`<core schema>:active`,
    `<extension>:purpose`) or the extension as an object.

    Raises:
        ScimError: `400 invalidValue` if one attribute occurs in two spellings.
    """
    targets: dict[tuple[bool, str], Target] = {}
    for key, content in normalize_names(value, CORE).items():
        for target in _targets_of_key(key, content, profile):
            index = (target.in_extension, target.attr.lower())
            if index in targets:
                raise ScimError(400, f"attribute {target.attr!r} occurs twice", "invalidValue")
            targets[index] = target
    return list(targets.values())


def _targets_of_key(key: str, content: Any, profile: Profile) -> list[Target]:
    if not (profile.extension and key == URN_AGENT):
        return [Target(*_split_path(key, profile), content)]
    if not isinstance(content, dict):
        raise ScimError(400, f"{URN_AGENT} expects an object", "invalidValue")
    return [Target(True, sub, sub_value) for sub, sub_value in content.items()]


def _split_path(path: str, profile: Profile) -> tuple[bool, str]:
    """(in the extension, attribute) for `attr`, `<core schema>:attr` or `<extension>:attr`."""
    lower = path.lower()
    if profile.extension and lower.startswith(URN_AGENT.lower() + ":"):
        return True, path[len(URN_AGENT) + 1 :]
    if lower.startswith(profile.urn.lower() + ":"):
        return False, path[len(profile.urn) + 1 :]
    if lower.startswith("urn:"):
        raise ScimError(400, f"unknown schema in path: {path}", "invalidPath")
    return False, path


def _patch_target(resource: dict[str, Any], op: str, target: Target, profile: Profile) -> None:
    attr = target.attr
    if target.in_extension:
        _patch_extension(resource, op, attr, target.value)
    elif "members" in profile.writable and (attr.lower() == "members" or _MEMBERS_PATH.match(attr)):
        _patch_members(resource, op, attr, target.value)
    else:
        _patch_core(resource, Operation(op, attr, target.value), attr, profile)


def _only_top_level(attr: str) -> None:
    if "[" in attr or "." in attr:
        raise ScimError(
            400, f"path {attr!r} is outside the profile: only whole attributes", "invalidPath"
        )


def _patch_core(
    resource: dict[str, Any], operation: Operation, attr: str, profile: Profile
) -> None:
    _only_top_level(attr)
    name = canonical_name(attr, (*profile.writable, *profile.readonly, *IGNORED))
    if name in IGNORED:
        return
    if name in profile.readonly:
        _require_unchanged(resource, operation.op, name, operation.value)
    elif name in profile.writable and name != URN_AGENT:
        _apply_value(resource, operation.op, name, operation.value, profile.required)
    else:
        raise ScimError(400, f"attribute {attr!r} does not exist in this profile", "invalidPath")


def _patch_extension(resource: dict[str, Any], op: str, attr: str, value: Any) -> None:
    _only_top_level(attr)
    if not is_agent(resource):
        raise ScimError(400, "the agent extension requires userType agent", "invalidPath")
    ext = resource.setdefault(URN_AGENT, {})
    name = canonical_name(attr, AGENT_ATTRIBUTES)
    if name in AGENT_READONLY:
        _require_unchanged(ext, op, name, value)
    elif name in AGENT_WRITABLE:
        _apply_value(ext, op, name, value, AGENT_REQUIRED)
    else:
        raise ScimError(400, f"extension attribute {attr!r} does not exist", "invalidPath")


def _require_unchanged(target: dict[str, Any], op: str, name: str, value: Any) -> None:
    """ReadOnly: only the current value may come back (RFC 7644 sections 3.5.2 and 3.5.2.2)."""
    if op == "remove" or value is None or target.get(name) != value:
        raise ScimError(400, f"{name} is readOnly and cannot be changed", "mutability")


def _apply_value(
    target: dict[str, Any], op: str, name: str, value: Any, required: tuple[str, ...]
) -> None:
    """Apply one operation; null means unassigned (RFC 7643 section 2.5), also for `replace`."""
    if op == "remove" or value is None:
        if name in required:
            raise ScimError(400, f"{name} is required and cannot be removed", "mutability")
        target.pop(name, None)
    elif op == "add" and isinstance(target.get(name), list) and isinstance(value, list):
        target[name] = target[name] + [v for v in value if v not in target[name]]
    else:
        target[name] = value


def _patch_members(resource: dict[str, Any], op: str, path: str, value: Any) -> None:
    """`members` and `members[value eq "id"]`; removing a non-member succeeds."""
    members: list[dict[str, Any]] = list(resource.get("members") or [])
    filtered = _MEMBERS_PATH.match(path)
    if filtered:
        if op != "remove":
            raise ScimError(400, "only remove on members[value eq ...]", "invalidPath")
        try:
            removed = {json.loads(filtered.group(1))}
        except ValueError as error:
            raise ScimError(400, f"invalid string in path: {error}", "invalidPath") from error
    elif op == "remove" or value is None:
        removed = None if value is None else set(_members_ids(value))
    else:
        new = list(dict.fromkeys(_members_ids(value)))
        existing = [] if op == "replace" else [m["value"] for m in members]
        resource["members"] = [{"value": v} for v in dict.fromkeys(existing + new)]
        return
    resource["members"] = (
        [] if removed is None else [m for m in members if m.get("value") not in removed]
    )


def _members_ids(value: Any) -> list[str]:
    """The `value` of each member object; sub-attribute names are case insensitive."""
    if not isinstance(value, list) or not all(isinstance(m, dict) for m in value):
        raise ScimError(400, "members expects a list of {value} objects", "invalidValue")
    ids = [normalize_names(member, SUB_ATTRIBUTES).get("value") for member in value]
    if not all(isinstance(i, str) and i for i in ids):
        raise ScimError(400, "each member requires a value", "invalidValue")
    return [str(i) for i in ids]


# Validation ----------------------------------------------------------------------------------


def is_agent(resource: dict[str, Any]) -> bool:
    """Whether a User resource is an agent (`userType` is `agent`, case insensitive)."""
    kind = resource.get("userType")
    return isinstance(kind, str) and kind.lower() == "agent"


def strip_server(resource: dict[str, Any], readonly: tuple[str, ...]) -> dict[str, Any]:
    """Remove server and readOnly attributes from a client body (RFC 7644 sections 3.3, 3.5.1)."""
    clean = {k: v for k, v in normalize_names(resource, CORE).items() if k not in readonly}
    ext = clean.get(URN_AGENT)
    if isinstance(ext, dict):
        ext = normalize_names(ext, AGENT_ATTRIBUTES)
        clean[URN_AGENT] = {k: v for k, v in ext.items() if k not in AGENT_READONLY}
    return clean


def _without_null(values: dict[str, Any]) -> dict[str, Any]:
    """Null equals unassigned (RFC 7643 section 2.5)."""
    return {k: v for k, v in values.items() if v is not None}


def _require_known(values: dict[str, Any], known: tuple[str, ...], what: str) -> None:
    unknown = sorted(set(values) - set(known))
    if unknown:
        raise ScimError(400, f"{what} outside the profile: {unknown}", "invalidValue")


def _require_text(values: dict[str, Any], *names: str) -> None:
    for name in names:
        if name in values and not isinstance(values[name], str):
            raise ScimError(400, f"{name} must be a string", "invalidValue")


def _required_text(values: dict[str, Any], name: str) -> str:
    value = values.get(name)
    if not isinstance(value, str) or not value.strip():
        raise ScimError(400, f"{name} is required", "invalidValue")
    return value.strip()


def validate_user(resource: dict[str, Any]) -> dict[str, Any]:
    """Check a User (human or agent) and normalize it; returns the normalized resource.

    Expects the result of `strip_server`: canonical names, without server attributes.

    Raises:
        ScimError: `400 invalidValue` for missing, unknown or invalid attributes.
    """
    resource = _without_null(resource)
    _require_known(resource, USER_ATTRIBUTES, "attributes")
    _require_text(resource, "displayName", "userType", "externalId")
    resource["userName"] = _required_text(resource, "userName")
    resource.setdefault("active", True)
    if not isinstance(resource["active"], bool):
        raise ScimError(400, "active must be a boolean", "invalidValue")
    if is_agent(resource):
        resource["userType"] = "agent"
        resource[URN_AGENT] = _validate_agent_extension(resource.get(URN_AGENT))
        resource["schemas"] = [URN_USER, URN_AGENT]
    elif URN_AGENT in resource:
        raise ScimError(400, "the agent extension requires userType agent", "invalidValue")
    else:
        resource["schemas"] = [URN_USER]
    return resource


def _validate_agent_extension(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ScimError(400, f"an agent requires the extension {URN_AGENT}", "invalidValue")
    ext = _without_null(raw)
    _require_known(ext, AGENT_ATTRIBUTES, "extension attributes")
    ext["owner"] = {"value": _owner_id(ext.get("owner"))}
    for required in ("purpose", "expiry_date", "publicKey"):
        _required_text(ext, required)
    _require_text(ext, "reviewPeriod", "confirmation_window")
    if ext.get("risk_class") not in RISK_CLASSES:
        raise ScimError(400, f"risk_class must be one of {RISK_CLASSES}", "invalidValue")
    try:
        parse_timestamp(ext["expiry_date"])
        verify_jwk(ext["publicKey"])
        for period in ("reviewPeriod", "confirmation_window"):
            if period in ext:
                parse_duration(ext[period])
    except ValueError as error:
        raise ScimError(400, str(error), "invalidValue") from error
    tools = ext.get("permittedTools", [])
    if not isinstance(tools, list) or not all(isinstance(t, str) and t for t in tools):
        raise ScimError(400, "permittedTools must be a list of names", "invalidValue")
    ext["permittedTools"] = sorted(set(tools))
    return ext


def _owner_id(owner: Any) -> str:
    if isinstance(owner, dict):
        value = normalize_names(owner, SUB_ATTRIBUTES).get("value")
        if isinstance(value, str) and value:
            return value
    raise ScimError(400, "owner.value (SCIM id of the owner) is required", "invalidValue")


def validate_group(resource: dict[str, Any]) -> dict[str, Any]:
    """Check a Group and normalize the members to `{value}`.

    Raises:
        ScimError: `400 invalidValue` for missing, unknown or invalid attributes.
    """
    resource = _without_null(resource)
    _require_known(resource, GROUP_ATTRIBUTES, "attributes")
    _require_text(resource, "externalId")
    resource["displayName"] = _required_text(resource, "displayName")
    members = dict.fromkeys(_members_ids(resource.get("members", [])))
    resource["members"] = [{"value": v} for v in members]
    resource["schemas"] = [URN_GROUP]
    return resource


def members_of(group: dict[str, Any]) -> set[str]:
    """Ids of the members of a group."""
    return {str(m.get("value")) for m in group.get("members") or []}


# Discovery -----------------------------------------------------------------------------------


def _attr(name: str, typ: str = "string", **extra: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "name": name,
        "type": typ,
        "multiValued": False,
        "required": False,
        "caseExact": False,
        "mutability": "readWrite",
        "returned": "default",
        "uniqueness": "none",
    }
    base.update(extra)
    return base


def _ref(kind: str) -> dict[str, Any]:
    return _attr("$ref", "reference", mutability="readOnly", referenceTypes=[kind])


def _schema_meta(base: str, urn: str) -> dict[str, str]:
    return {"resourceType": "Schema", "location": f"{base}/scim/v2/Schemas/{urn}"}


def agent_schema(base: str) -> dict[str, Any]:
    """The extension schema as a SCIM Schema resource; `base` is the external base URL."""
    readonly = {"mutability": "readOnly"}
    return {
        "schemas": [URN_SCHEMA],
        "id": URN_AGENT,
        "name": "Agent",
        "description": "Lifecycle and ownership of an AI agent as an identity",
        "attributes": [
            _attr(
                "owner",
                "complex",
                required=True,
                subAttributes=[
                    _attr("value", required=True, caseExact=True),
                    _ref("User"),
                    _attr("display", mutability="readOnly"),
                ],
            ),
            _attr("purpose", required=True),
            _attr("expiry_date", "dateTime", required=True),
            _attr("risk_class", required=True, canonicalValues=list(RISK_CLASSES)),
            _attr("permittedTools", multiValued=True),
            _attr("publicKey", required=True, caseExact=True),
            _attr("reviewPeriod"),
            _attr("confirmation_window"),
            *[
                _attr(name, "dateTime", **readonly)
                for name in AGENT_READONLY
                if name.endswith(("At", "Since", "Confirmation", "Review", "deadline"))
            ],
            _attr("lifecycleStatus", **readonly),
            _attr("status_reason", **readonly),
            _attr("confirmedVersion", **readonly),
        ],
        "meta": _schema_meta(base, URN_AGENT),
    }


def core_schemas(base: str) -> list[dict[str, Any]]:
    """Core User and Group, limited to the attributes this profile uses."""
    user = {
        "schemas": [URN_SCHEMA],
        "id": URN_USER,
        "name": "User",
        "attributes": [
            _attr("userName", required=True, uniqueness="server"),
            _attr("displayName"),
            _attr("userType"),
            _attr("externalId", caseExact=True),
            _attr("active", "boolean"),
            _attr(
                "groups",
                "complex",
                multiValued=True,
                mutability="readOnly",
                subAttributes=[
                    _attr("value", mutability="readOnly", caseExact=True),
                    _ref("Group"),
                    _attr("display", mutability="readOnly"),
                ],
            ),
        ],
        "meta": _schema_meta(base, URN_USER),
    }
    group = {
        "schemas": [URN_SCHEMA],
        "id": URN_GROUP,
        "name": "Group",
        "attributes": [
            _attr("displayName", required=True, uniqueness="server"),
            _attr("externalId", caseExact=True),
            _attr(
                "members",
                "complex",
                multiValued=True,
                subAttributes=[_attr("value", caseExact=True, mutability="immutable")],
            ),
        ],
        "meta": _schema_meta(base, URN_GROUP),
    }
    return [user, group]


def list_response(resources: list[dict[str, Any]]) -> dict[str, Any]:
    """A complete ListResponse without pagination (RFC 7644 sections 3.4.2 and 4)."""
    return {
        "schemas": [URN_LIST],
        "totalResults": len(resources),
        "itemsPerPage": len(resources),
        "startIndex": 1,
        "Resources": resources,
    }


def resource_types(base: str) -> list[dict[str, Any]]:
    """ResourceTypes with the extension on User; `base` is the external base URL."""
    location = f"{base}/scim/v2/ResourceTypes"
    return [
        {
            "schemas": [URN_RT],
            "id": "User",
            "name": "User",
            "endpoint": "/Users",
            "schema": URN_USER,
            "schemaExtensions": [{"schema": URN_AGENT, "required": False}],
            "meta": {"resourceType": "ResourceType", "location": f"{location}/User"},
        },
        {
            "schemas": [URN_RT],
            "id": "Group",
            "name": "Group",
            "endpoint": "/Groups",
            "schema": URN_GROUP,
            "meta": {"resourceType": "ResourceType", "location": f"{location}/Group"},
        },
    ]


def service_provider_config(base: str) -> dict[str, Any]:
    """ServiceProviderConfig of this profile; `base` is the external base URL."""
    return {
        "schemas": [URN_SPC],
        "documentationUri": "https://github.com/oomny-nl/agent-lifecycle",
        "patch": {"supported": True},
        "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
        "filter": {"supported": True, "maxResults": 200},
        "changePassword": {"supported": False},
        "sort": {"supported": False},
        "etag": {"supported": True},
        "authenticationSchemes": [
            {
                "type": "oauthbearertoken",
                "name": "Bearer token",
                "description": (
                    "Locally generated token per principal (source, administrator, gateway, owner)"
                ),
            }
        ],
        "meta": {
            "resourceType": "ServiceProviderConfig",
            "location": f"{base}/scim/v2/ServiceProviderConfig",
        },
    }
