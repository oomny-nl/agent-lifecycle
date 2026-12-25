"""Thin layer around the official OpenFGA SDK: checks and desired-state synchronization of tuples.

The registry and gateway processes use this module; the agent has no route and no key.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import aiohttp
import httpx2
from openfga_sdk import (
    ClientConfiguration,
    CreateStoreRequest,
    OpenFgaClient,
    ReadRequestTupleKey,
    RelationshipCondition,
)
from openfga_sdk.client.models import (
    ClientCheckRequest,
    ClientTuple,
    ClientWriteRequest,
)
from openfga_sdk.credentials import CredentialConfiguration, Credentials
from openfga_sdk.exceptions import ApiException

CONDITION = "not_expired"
# The SDK turns an HTTP error status into `ApiException`, but lets connection errors and timeouts of
# aiohttp through unchanged (`openfga_sdk/rest.py`, `pool_manager.request`). All three mean: OpenFGA
# gave no usable answer.
SDK_ERRORS = (ApiException, aiohttp.ClientError, TimeoutError)
# By default OpenFGA rejects a write with more than 100 tuples (`maxTuplesPerWrite`).
MAX_PER_WRITE = 100


class FgaError(Exception):
    """OpenFGA returned an error or is unreachable; the caller fails closed."""


@dataclass(frozen=True, order=True)
class Tuple:
    """One relationship tuple, with an optional condition.

    Attributes:
        user: For example `user:<id>`.
        relation: Name of the relation.
        object: For example `team:<id>`.
        expiry_date: Only for `user#agent`: context value of the condition (ISO 8601).
    """

    user: str
    relation: str
    object: str
    expiry_date: str | None = None

    @property
    def key(self) -> tuple[str, str, str]:
        """What OpenFGA identifies a tuple by: without the condition."""
        return self.user, self.relation, self.object

    def client_tuple(self) -> ClientTuple:
        """Convert to the SDK type."""
        condition = None
        if self.expiry_date is not None:
            condition = RelationshipCondition(
                name=CONDITION, context={"expiry_date": self.expiry_date}
            )
        return ClientTuple(
            user=self.user, relation=self.relation, object=self.object, condition=condition
        )


@dataclass(frozen=True)
class FgaIds:
    """Store and model id, as created or found by the registry."""

    store_id: str
    model_id: str


def _configuration(url: str, api_token: str, ids: FgaIds | None) -> ClientConfiguration:
    return ClientConfiguration(
        api_url=url,
        store_id=ids.store_id if ids else None,
        authorization_model_id=ids.model_id if ids else None,
        credentials=Credentials(
            method="api_token", configuration=CredentialConfiguration(api_token=api_token)
        ),
    )


async def ensure_store(url: str, api_token: str, store_name: str, model: dict[str, Any]) -> FgaIds:
    """Ensure that the store with this name exists and has an authorization model; return the ids.

    The registry owns store and model (DESIGN section 4.3). If the store does not exist (first
    start, or OpenFGA was restarted with its in-memory datastore), it is created and the model from
    `openfga/model.json` is written. An existing store without a model gets the model.

    Raises:
        FgaError: If OpenFGA is unreachable or returns an error.
    """
    try:
        async with OpenFgaClient(_configuration(url, api_token, None)) as client:
            stores = await client.list_stores()
            candidates = [s for s in stores.stores or [] if s.name == store_name]
            if candidates:
                store_id = max(candidates, key=lambda s: s.created_at).id
            else:
                created = await client.create_store(CreateStoreRequest(name=store_name))
                store_id = created.id
            client.set_store_id(store_id)
            existing = await client.read_latest_authorization_model()
            if existing.authorization_model is not None:
                return FgaIds(store_id, existing.authorization_model.id)
    except SDK_ERRORS as error:
        raise FgaError(f"OpenFGA unreachable or error on store or model: {error}") from error
    return FgaIds(store_id, await _write_model(url, api_token, store_id, model))


async def _write_model(url: str, api_token: str, store_id: str, model: dict[str, Any]) -> str:
    """Write the model in JSON form (as produced by `fga model transform`) to the store.

    The SDK model classes have no JSON constructor; the HTTP API takes the JSON directly.
    """
    try:
        async with httpx2.AsyncClient(timeout=10) as http:
            reply = await http.post(
                f"{url}/stores/{store_id}/authorization-models",
                json=model,
                headers={"Authorization": f"Bearer {api_token}"},
            )
            reply.raise_for_status()
    except httpx2.HTTPError as error:
        raise FgaError(f"writing the authorization model failed: {error}") from error
    return str(reply.json()["authorization_model_id"])


class Fga:
    """OpenFGA access for registry and gateway.

    Args:
        url: HTTP API of OpenFGA.
        api_token: Preshared key.
        ids: Store and model id.
    """

    def __init__(self, url: str, api_token: str, ids: FgaIds) -> None:
        self._url = url
        self._api_token = api_token
        self.ids = ids
        self._configuration = _configuration(url, api_token, ids)

    def update_ids(self, ids: FgaIds) -> bool:
        """Use new store and model ids (after a restore); True if they changed."""
        changed = ids != self.ids
        self.ids = ids
        self._configuration = _configuration(self._url, self._api_token, ids)
        return changed

    async def check(
        self, user: str, relation: str, obj: str, context: dict[str, Any] | None = None
    ) -> bool:
        """One relationship question; fails closed with `FgaError` on an error."""
        request = ClientCheckRequest(user=user, relation=relation, object=obj, context=context)
        try:
            async with OpenFgaClient(self._configuration) as client:
                reply = await client.check(request)
        except SDK_ERRORS as error:
            raise FgaError(f"OpenFGA check failed: {error}") from error
        return bool(reply.allowed)

    async def read(self, obj: str, relation: str | None = None) -> set[Tuple]:
        """All tuples on an object (and optionally one relation)."""
        return await self._read(ReadRequestTupleKey(object=obj, relation=relation))

    async def _read(self, key: ReadRequestTupleKey) -> set[Tuple]:
        found: set[Tuple] = set()
        try:
            async with OpenFgaClient(self._configuration) as client:
                continuation: str | None = None
                while True:
                    options: dict[str, Any] = {"page_size": 100}
                    if continuation:
                        options["continuation_token"] = continuation
                    reply = await client.read(key, options)
                    for t in reply.tuples or []:
                        found.add(_from_sdk(t.key))
                    continuation = reply.continuation_token or None
                    if not continuation:
                        return found
        except SDK_ERRORS as error:
            raise FgaError(f"OpenFGA read failed: {error}") from error

    async def read_by_subject(self, user: str, object_type: str) -> set[Tuple]:
        """All tuples with this subject on an object type, whatever the object is."""
        return await self._read(ReadRequestTupleKey(user=user, object=f"{object_type}:"))

    async def read_all(self) -> set[Tuple]:
        """All tuples in the store (a read without a tuple key)."""
        return await self._read(ReadRequestTupleKey())

    async def synchronize(self, obj: str, relation: str, desired: set[Tuple]) -> bool:
        """Bring the tuples on `obj#relation` to the desired state and read them back.

        Returns:
            True if anything changed.

        Raises:
            FgaError: If writing fails or reading back does not show the desired state.
        """
        current = await self.read(obj, relation)
        remove = current - desired
        add = desired - current
        if remove or add:
            await self._apply_changes(add, remove)
        if await self.read(obj, relation) != desired:
            raise FgaError(f"tuples on {obj}#{relation} are wrong after synchronization")
        return bool(remove or add)

    async def synchronize_subject(self, user: str, object_type: str, desired: set[Tuple]) -> bool:
        """Bring all tuples of `user` on `object_type` to the desired state.

        Reads per subject, so that relations on former objects (old owner, revoked tool, removed
        group) are found and removed too (DESIGN section 4.3).
        """
        current = await self.read_by_subject(user, object_type)
        remove = current - desired
        add = desired - current
        if remove or add:
            await self._apply_changes(add, remove)
        if await self.read_by_subject(user, object_type) != desired:
            raise FgaError(f"tuples of {user} on {object_type} are wrong after synchronization")
        return bool(remove or add)

    async def remove(self, tuples: set[Tuple]) -> None:
        """Remove these tuples, in batches that OpenFGA accepts in one write."""
        for part in _batches(tuples):
            await self._write(set(), part)

    async def remove_object(self, obj: str) -> None:
        """Remove all tuples on an object (on `DELETE` of an agent)."""
        await self.remove(await self.read(obj))

    async def _apply_changes(self, add: set[Tuple], remove: set[Tuple]) -> None:
        """Write a difference, in one write if OpenFGA accepts it that way.

        OpenFGA rejects a write with more than `MAX_PER_WRITE` tuples, and a write with the same key
        in deletes and writes (`DuplicateTupleInWrite`), also if only the condition differs, as with
        a new expiry date. In that case the deletes go first and then the writes, in batches: in
        between there is less access, never more.
        """
        duplicate = {t.key for t in add} & {t.key for t in remove}
        if not duplicate and len(add) + len(remove) <= MAX_PER_WRITE:
            await self._write(add, remove)
            return
        await self.remove(remove)
        for part in _batches(add):
            await self._write(part, set())

    async def _write(self, add: set[Tuple], remove: set[Tuple]) -> None:
        request = ClientWriteRequest(
            writes=[t.client_tuple() for t in sorted(add)] or None,
            deletes=[t.client_tuple() for t in sorted(remove)] or None,
        )
        try:
            async with OpenFgaClient(self._configuration) as client:
                await client.write(request)
        except SDK_ERRORS as error:
            raise FgaError(f"OpenFGA write failed: {error}") from error


def _batches(tuples: set[Tuple]) -> list[set[Tuple]]:
    ordered = sorted(tuples)
    return [
        set(ordered[start : start + MAX_PER_WRITE])
        for start in range(0, len(ordered), MAX_PER_WRITE)
    ]


def _from_sdk(key: Any) -> Tuple:
    expiry_date = None
    condition = getattr(key, "condition", None)
    if condition is not None and condition.context:
        expiry_date = str(condition.context.get("expiry_date"))
    return Tuple(key.user, key.relation, key.object, expiry_date)
