#
# Copyright (c) 2023 Airbyte, Inc., all rights reserved.
#

"""Custom low-code components for source-github.

Everything here exists because the GitHub GraphQL responses cannot be reshaped into the
connector's long-standing REST-compatible record shape with declarative transformations
alone. Pagination, page-size reduction, error handling and incremental behavior are all
handled by the manifest.
"""

import base64
import binascii
import logging
import struct
import threading
import time
from dataclasses import InitVar, dataclass
from datetime import datetime, timedelta
from itertools import groupby
from os import getenv
from typing import Any, Callable, Dict, Iterable, List, Mapping, MutableMapping, Optional, Tuple, Union
from urllib.parse import urlparse

import jwt
import requests

from airbyte_cdk.models import FailureType
from airbyte_cdk.sources.declarative.auth.declarative_authenticator import DeclarativeAuthenticator
from airbyte_cdk.sources.declarative.extractors.record_extractor import RecordExtractor
from airbyte_cdk.sources.declarative.interpolation.interpolated_string import InterpolatedString
from airbyte_cdk.sources.declarative.migrations.state_migration import StateMigration
from airbyte_cdk.sources.declarative.partition_routers.substream_partition_router import SubstreamPartitionRouter
from airbyte_cdk.sources.declarative.requesters.paginators.strategies.pagination_strategy import (
    PaginationStrategy,
)
from airbyte_cdk.sources.declarative.requesters.requester import HttpMethod, Requester
from airbyte_cdk.sources.declarative.transformations import RecordTransformation
from airbyte_cdk.sources.declarative.transformations.config_transformations.config_transformation import (
    ConfigTransformation,
)
from airbyte_cdk.sources.declarative.validators.validation_strategy import ValidationStrategy
from airbyte_cdk.sources.streams.http.error_handlers import BackoffStrategy
from airbyte_cdk.sources.streams.http.page_size_reduction_exception import PageSizeReductionRequiredException
from airbyte_cdk.sources.types import Config, StreamSlice, StreamState
from airbyte_cdk.utils.datetime_helpers import ab_datetime_parse
from airbyte_cdk.utils.traced_exception import AirbyteTracedException


LOGGER = logging.getLogger("airbyte")

# GitHub's GraphQL reaction content enum, mapped to the field names the REST API used and
# therefore to the names already present in the `releases` schema and in user warehouses.
GRAPHQL_REACTION_TO_REST = {
    "THUMBS_UP": "plus_one",
    "THUMBS_DOWN": "minus_one",
    "LAUGH": "laugh",
    "HOORAY": "hooray",
    "CONFUSED": "confused",
    "HEART": "heart",
    "ROCKET": "rocket",
    "EYES": "eyes",
}


def _extract_database_id_from_node_id(node_id: Optional[str]) -> Optional[int]:
    """Extract the numeric database ID from a GitHub GraphQL Node ID.

    GitHub Node IDs with type prefixes (e.g. 'RA_...') are URL-safe base64 encodings of a
    msgpack array: [type_flag, repo_database_id, entity_database_id]. The last 4 bytes encode
    the entity's numeric database ID as a big-endian uint32.

    Release assets are the only place this is needed: the GraphQL `ReleaseAsset` type exposes
    no `databaseId`, but the REST-shaped schema has always carried a numeric `id`.
    """
    if not node_id or "_" not in node_id:
        return None
    try:
        encoded = node_id.split("_", 1)[1]
        decoded = base64.urlsafe_b64decode(encoded + "==")
        if len(decoded) >= 4:
            return struct.unpack(">I", decoded[-4:])[0]
    except (ValueError, struct.error, binascii.Error):
        return None
    return None


def _resolve_page_size(page_size: Any, config: Config) -> Optional[int]:
    """Interpolate and coerce a page size supplied to a custom component.

    A custom component's fields are handed over uninterpolated, so a manifest value written as
    an interpolated string arrives as that literal string rather than as a number. The CDK
    reduces the page size arithmetically, so it has to be an int by the time it is returned
    from `get_page_size`.

    Every page size in this manifest is a literal today, so the coercion below is a guard
    rather than a path a user's configuration can reach. It is kept because these strategies
    are where a future page size expression would arrive, and coercing with a bare `int()`
    would surface as a `ValueError` from the middle of a sync rather than as a stated failure.
    """
    if page_size is None:
        return None
    if isinstance(page_size, str):
        page_size = InterpolatedString.create(page_size, parameters={}).eval(config)
    try:
        if isinstance(page_size, bool) or (isinstance(page_size, float) and not page_size.is_integer()):
            raise ValueError(page_size)
        resolved = int(page_size)
    except (TypeError, ValueError):
        raise AirbyteTracedException(
            internal_message=f"page size resolved to {page_size!r}, which is not a whole number",
            message=f"The page size this stream requests must be a whole number. Got {page_size!r}.",
            failure_type=FailureType.config_error,
        )
    if resolved < 1:
        raise AirbyteTracedException(
            internal_message=f"page size resolved to {resolved}, which is not strictly positive",
            message=f"The page size this stream requests must be at least 1. Got {resolved}.",
            failure_type=FailureType.config_error,
        )
    return resolved


# GitHub sends `X-RateLimit-Reset` on every response, errors included, so without this the header
# strategies wait out the whole rate-limit window on a transient error while quota is left.
_TRANSIENT_ERROR_BACKOFF_BASE_SECONDS = 10
# The CDK stops retrying a request after 10 minutes whatever `max_retries` says; a short cap
# spends that window on attempts rather than on one long wait.
_TRANSIENT_ERROR_BACKOFF_MAX_SECONDS = 60
# RATE_LIMIT (code `graphql_rate_limit`) is what GitHub answers once the installation is already over.
_GRAPHQL_RATE_LIMIT_TYPES = ("RATE_LIMITED", "RATE_LIMIT")


def _is_transient_graphql_failure(response: requests.Response) -> bool:
    """A body that does not parse (a response cut off in transit) or GraphQL errors other than a rate limit."""
    try:
        body = response.json()
    except ValueError:
        return True
    errors = body.get("errors") if isinstance(body, dict) else None
    if not isinstance(errors, list) or not errors:
        return False
    return not any(isinstance(error, dict) and error.get("type") in _GRAPHQL_RATE_LIMIT_TYPES for error in errors)


@dataclass
class TransientErrorBackoffStrategy(BackoffStrategy):
    """Exponential backoff for a 5xx without `Retry-After`, or a retried 200 that is a transient GraphQL
    failure; `None` defers to the next strategy."""

    config: Config
    parameters: InitVar[Mapping[str, Any]]

    def backoff_time(
        self,
        response_or_exception: Optional[Any],
        attempt_count: int,
    ) -> Optional[float]:
        if not isinstance(response_or_exception, requests.Response):
            return None
        if "Retry-After" in response_or_exception.headers:
            return None
        status = response_or_exception.status_code
        if status < 500 and not (status == 200 and _is_transient_graphql_failure(response_or_exception)):
            return None
        return min(_TRANSIENT_ERROR_BACKOFF_BASE_SECONDS * 2 ** max(attempt_count - 1, 0), _TRANSIENT_ERROR_BACKOFF_MAX_SECONDS)


_OMIT_MERGE_STATE_STATUS_VARIABLE = "omitMergeStateStatus"
_MERGE_STATE_STATUS_RETRY_SECONDS = 10


@dataclass
class MergeStateStatusFallbackRequester(Requester):
    """Delegates to `requester`. A page already reduced to one pull request that GitHub still
    rejects is re-sent once unchanged, in case the failure was passing, then with
    `mergeStateStatus` skipped, so that pull request is synced with `merge_state_status` null."""

    requester: Requester
    config: Config
    parameters: InitVar[Mapping[str, Any]]

    def get_authenticator(self) -> DeclarativeAuthenticator:
        return self.requester.get_authenticator()

    def get_url(self, **kwargs: Any) -> str:
        return self.requester.get_url(**kwargs)

    def get_url_base(self, **kwargs: Any) -> str:
        return self.requester.get_url_base(**kwargs)

    def get_path(self, **kwargs: Any) -> str:
        return self.requester.get_path(**kwargs)

    def get_method(self) -> HttpMethod:
        return self.requester.get_method()

    def get_request_params(self, **kwargs: Any) -> MutableMapping[str, Any]:
        return self.requester.get_request_params(**kwargs)

    def get_request_headers(self, **kwargs: Any) -> Mapping[str, Any]:
        return self.requester.get_request_headers(**kwargs)

    def get_request_body_data(self, **kwargs: Any) -> Union[Mapping[str, Any], str]:
        return self.requester.get_request_body_data(**kwargs)

    def get_request_body_json(self, **kwargs: Any) -> Mapping[str, Any]:
        return self.requester.get_request_body_json(**kwargs)

    def send_request(
        self,
        stream_state: Optional[StreamState] = None,
        stream_slice: Optional[StreamSlice] = None,
        next_page_token: Optional[Mapping[str, Any]] = None,
        path: Optional[str] = None,
        request_headers: Optional[Mapping[str, Any]] = None,
        request_params: Optional[Mapping[str, Any]] = None,
        request_body_data: Optional[Union[Mapping[str, Any], str]] = None,
        request_body_json: Optional[Mapping[str, Any]] = None,
        log_formatter: Optional[Callable[[requests.Response], Any]] = None,
    ) -> Optional[requests.Response]:
        kwargs = dict(
            stream_state=stream_state,
            stream_slice=stream_slice,
            next_page_token=next_page_token,
            path=path,
            request_headers=request_headers,
            request_params=request_params,
            request_body_data=request_body_data,
            request_body_json=request_body_json,
            log_formatter=log_formatter,
        )
        try:
            return self.requester.send_request(**kwargs)
        except PageSizeReductionRequiredException:
            variables = (request_body_json or {}).get("variables") or {}
            if variables.get("first") != 1:
                raise
        time.sleep(_MERGE_STATE_STATUS_RETRY_SECONDS)
        try:
            return self.requester.send_request(**kwargs)
        except PageSizeReductionRequiredException:
            pass
        LOGGER.warning(
            "GitHub keeps rejecting a single pull request of %s; retrying it without mergeStateStatus, "
            "so its merge_state_status is synced as null.",
            (stream_slice or {}).get("repository"),
        )
        fallback_body = {**request_body_json, "variables": {**variables, _OMIT_MERGE_STATE_STATUS_VARIABLE: True}}
        return self.requester.send_request(**{**kwargs, "request_body_json": fallback_body})


@dataclass
class ReleasesRecordTransformation(RecordTransformation):
    """Reshape a GraphQL `Release` node into the REST-compatible `releases` record.

    Ported verbatim from the legacy `streams.Releases.parse_response`. Five separate
    concerns, none of them expressible as AddFields/RemoveFields:

    - `assets`: unwrap the connection, join `uploader_id` from `asset_uploaders`, and recover
      each asset's numeric `id` from its node ID.
    - `reactions`: collapse `reactionGroups` into the REST reaction-count object, including
      the zero entries for reactions nobody used and the `total_count` sum.
    - `mentions_count`: unwrap a `totalCount`-only connection.
    - `target_commitish`: unwrap `tagCommit.oid`.
    - `url`/`assets_url`/`upload_url`/`tarball_url`/`zipball_url`: GraphQL does not return
      these, so they are synthesized from the repository, release ID and tag, exactly as the
      REST payload had them.
    """

    def transform(
        self,
        record: MutableMapping[str, Any],
        config: Optional[Config] = None,
        stream_state: Optional[StreamState] = None,
        stream_slice: Optional[StreamSlice] = None,
    ) -> None:
        repository = (stream_slice or {}).get("repository")
        record["repository"] = repository

        if record.get("author"):
            record["author"]["type"] = record["author"].pop("__typename", "User")

        record["assets"] = self._assets(record)
        record["reactions"] = self._reactions(record)

        mentions_connection = record.pop("mentions_connection", None)
        if mentions_connection is not None:
            record["mentions_count"] = mentions_connection.get("totalCount", 0)

        tag_commit = record.pop("tagCommit", None)
        record["target_commitish"] = tag_commit.get("target_commitish") if tag_commit else None

        api_url = (config or {}).get("api_url") or "https://api.github.com"
        record.update(
            self._rest_urls(
                api_url=api_url.rstrip("/"),
                repository=repository,
                release_id=record.get("id"),
                tag_name=record.get("tag_name"),
            )
        )

    def _assets(self, record: Mapping[str, Any]) -> list:
        assets_data = record.get("assets") or {}
        if (assets_data.get("pageInfo") or {}).get("hasNextPage"):
            # The query asks for `releaseAssets(first: 100)` and the manifest paginates the
            # releases connection only, so a release with more than 100 assets is truncated.
            # Warn rather than fail, which is what the Python stream did.
            LOGGER.warning(
                "Release %s in %s has >100 assets; only the first 100 were synced. "
                "Sub-pagination for release assets is not yet implemented.",
                record.get("id"),
                record.get("repository"),
            )
        uploaders = {
            node["node_id"]: node.get("uploader") for node in ((record.pop("asset_uploaders", None) or {}).get("nodes") or []) if node
        }
        assets = assets_data.get("nodes", [])
        for asset in assets:
            uploader = uploaders.get(asset.get("node_id"))
            asset["uploader_id"] = uploader.get("id") if uploader else None
            asset["id"] = _extract_database_id_from_node_id(asset.get("node_id"))
        return assets

    def _reactions(self, record: MutableMapping[str, Any]) -> Optional[Mapping[str, Any]]:
        reaction_groups = record.pop("reaction_groups", None)
        if reaction_groups is None:
            return None
        reactions: MutableMapping[str, Any] = {key: 0 for key in GRAPHQL_REACTION_TO_REST.values()}
        total = 0
        for group in reaction_groups:
            rest_key = GRAPHQL_REACTION_TO_REST.get(group.get("content"))
            if rest_key:
                count = (group.get("reactors") or {}).get("totalCount", 0)
                reactions[rest_key] = count
                total += count
        reactions["total_count"] = total
        return reactions

    @staticmethod
    def _rest_urls(api_url: str, repository: Optional[str], release_id: Optional[int], tag_name: Optional[str]) -> Mapping[str, Any]:
        upload_url = api_url.replace("api.github.com", "uploads.github.com")
        return {
            "url": f"{api_url}/repos/{repository}/releases/{release_id}",
            "assets_url": f"{api_url}/repos/{repository}/releases/{release_id}/assets",
            "upload_url": f"{upload_url}/repos/{repository}/releases/{release_id}/assets{{?name,label}}",
            "tarball_url": f"{api_url}/repos/{repository}/tarball/{tag_name}" if tag_name else None,
            "zipball_url": f"{api_url}/repos/{repository}/zipball/{tag_name}" if tag_name else None,
        }


@dataclass
class UpdatedWindowLinkPaginationStrategy(PaginationStrategy):
    """Follows GitHub's `rel="next"` link, and stops once the page's last record, in `updated_at`
    order, is past the window's end: `since` has no upper bound. A declarative `stop_condition`
    cannot do it, since the decoder hands it the first record of a list body, not the last."""

    config: Config
    parameters: InitVar[Mapping[str, Any]]

    @property
    def initial_token(self) -> Optional[Any]:
        return None

    def get_page_size(self) -> Optional[int]:
        return None

    def next_page_token(
        self,
        response: requests.Response,
        last_page_size: int,
        last_record: Optional[Any],
        last_page_token_value: Optional[Any] = None,
        stream_slice: Optional[StreamSlice] = None,
    ) -> Optional[Any]:
        next_url = response.links.get("next", {}).get("url")
        if not next_url:
            return None
        window_end = (stream_slice or {}).get("end_time")
        try:
            page = response.json()
        except ValueError:
            return next_url
        if window_end and isinstance(page, list) and page and isinstance(page[-1], Mapping):
            if (page[-1].get("updated_at") or "") > window_end:
                return None
        return next_url


@dataclass
class NestedGraphQLPaginationStrategy(PaginationStrategy):
    """Two-level cursor traversal for `reviews` and `issue_reactions`.

    Both streams walk a repository-level connection (`pullRequests` / `issues`) whose nodes
    each carry a child connection (`reviews` / `reactions`). A child connection that has more
    pages cannot be paginated in place, so the legacy streams switched the query to a
    drill-down rooted at that single parent (`repository.pullRequest(number:)`) and came back
    to the parent listing afterwards.

    All traversal state lives in the page token rather than on this object. That is not a
    stylistic choice: one `PaginationStrategy` instance is shared by every partition of a
    stream, and the partitions are read concurrently, so the legacy `self.reviews_cursors` /
    `self.pull_requests_cursor` dicts were keyed by repository precisely to work around state
    that should never have been shared. A self-contained token removes the sharing instead.

    The token is `{document, after, number, pending, list_after}`:

    - `document` is the query to send next, so the retriever's `request_body` only has to
      choose between "the token's document" and the root listing document.
    - `pending` is the queue of `(parent_number, child_cursor)` pairs still to drill into,
      popped LIFO to match the legacy `dict.popitem()`.
    - `list_after` is where to resume the parent listing once `pending` drains.

    `first` stays a GraphQL variable in both documents so `REDUCE_PAGE_SIZE` still works; only
    the parent's `number` is inlined into the drill-down document, since it is not a page size.
    """

    config: Config
    parameters: InitVar[Mapping[str, Any]]
    list_connection: str = ""
    drilldown_field: str = ""
    child_connection: str = ""
    page_size: Optional[int] = None

    # The drill-down document carries the parent's number inline. A literal marker rather than
    # `str.format`, because the GraphQL body is full of braces.
    NUMBER_PLACEHOLDER = "__NUMBER__"

    def __post_init__(self, parameters: Mapping[str, Any]) -> None:
        for field in ("list_connection", "drilldown_field", "child_connection"):
            if not getattr(self, field):
                raise ValueError(f"NestedGraphQLPaginationStrategy requires `{field}`")
        # Read from `$parameters` rather than from a manifest field: a custom component's
        # string fields are not interpolated, so a `{{ parameters[...] }}` reference would
        # arrive verbatim. The stream declares each document once and both the requester's
        # `request_body` and this strategy read that one declaration.
        for field in ("list_document", "drilldown_document"):
            value = parameters.get(field)
            if not value:
                raise ValueError(f"NestedGraphQLPaginationStrategy requires `{field}` in $parameters")
            setattr(self, field, value)

    @property
    def initial_token(self) -> Optional[Any]:
        return None

    def get_page_size(self) -> Optional[int]:
        return _resolve_page_size(self.page_size, self.config)

    def next_page_token(
        self,
        response: requests.Response,
        last_page_size: int,
        last_record: Optional[Any],
        last_page_token_value: Optional[Any] = None,
        page_size_override: Optional[int] = None,
    ) -> Optional[Mapping[str, Any]]:
        previous = last_page_token_value if isinstance(last_page_token_value, Mapping) else {}
        pending = [list(item) for item in previous.get("pending", [])]
        list_after = previous.get("list_after")

        repository = (response.json().get("data") or {}).get("repository")
        if repository:
            if self.list_connection in repository:
                connection = repository[self.list_connection] or {}
                page_info = connection.get("pageInfo") or {}
                if page_info.get("hasNextPage"):
                    list_after = page_info.get("endCursor")
                for node in connection.get("nodes") or []:
                    self._queue_child(node, pending)
            elif self.drilldown_field in repository:
                self._queue_child(repository[self.drilldown_field] or {}, pending)

        if pending:
            number, after = pending.pop()
            return {
                "document": self.drilldown_document.replace(self.NUMBER_PLACEHOLDER, str(number)),
                "after": after,
                "number": number,
                "pending": pending,
                "list_after": list_after,
            }
        if list_after:
            return {
                "document": self.list_document,
                "after": list_after,
                "number": None,
                "pending": [],
                "list_after": None,
            }
        return None

    def _queue_child(self, node: Mapping[str, Any], pending: list) -> None:
        child = node.get(self.child_connection) or {}
        if (child.get("pageInfo") or {}).get("hasNextPage"):
            pending.append([node.get("number"), child["pageInfo"]["endCursor"]])


# Depth-first order for the reaction traversal: the deepest pending connection is always drilled
# into first, so a comment's reactions are finished before the next review is opened. Ported
# from `graphql.CursorStorage`, which built the same ordering out of a heap keyed on this list
# reversed.
_REACTION_TRAVERSAL_PRIORITY = {
    "Reaction": 0,
    "PullRequestReviewComment": 1,
    "PullRequestReview": 2,
}

# Which child connection each queued object type needs paginated; every document roots at
# `node(id:)`.
_REACTION_CONNECTION_OF = {
    "PullRequestReview": "reviews",
    "PullRequestReviewComment": "comments",
    "Reaction": "reactions",
}


@dataclass
class DeepNestedGraphQLPaginationStrategy(PaginationStrategy):
    """Depth-first traversal for `pull_request_comment_reactions`.

    Each partition is one pull request: `pullRequest -> reviews -> comments -> reactions`. Every
    level can have more pages than the query asked for, and none of them can be paginated in
    place, so each overflowing connection is queued and later re-rooted with its own document:

    - `PullRequestReview`-> `node(id: <pull request>)`, paginated by `reviews`
    - `PullRequestReviewComment` -> `node(id: <review>)`, paginated by `comments`
    - `Reaction`         -> `node(id: <comment>)`, paginated by `reactions`

    The queue is ordered deepest-first, which is what makes the traversal depth-first: the
    reactions of a comment are drained before the next review is opened.

    Like `NestedGraphQLPaginationStrategy`, the queue lives in the page token rather than on
    this object, because one strategy instance is shared by every partition of the stream and
    the partitions are read concurrently.

    One legacy behavior is deliberately not carried over: the legacy `request_body_json` used to send
    `first = min(page_size, total_count)` to avoid paying for pages larger than what remained.
    `first` has to stay a GraphQL variable for `REDUCE_PAGE_SIZE` to be able to shrink it, and
    a variable cannot be per-token, so the connector may now over-ask on the last page of a
    connection. GitHub returns fewer records; the cost is a slightly higher query score.
    """

    config: Config
    parameters: InitVar[Mapping[str, Any]]
    documents: Optional[Mapping[str, str]] = None
    page_size: Optional[int] = None

    NODE_PLACEHOLDER = "__NODE_ID__"

    # $parameters key holding the document that re-roots at each object type.
    DOCUMENT_PARAMETERS = {
        "PullRequestReview": "root_pull_request_document",
        "PullRequestReviewComment": "root_review_document",
        "Reaction": "root_comment_document",
    }

    def __post_init__(self, parameters: Mapping[str, Any]) -> None:
        if self.documents is None:
            # Same reason as NestedGraphQLPaginationStrategy: a custom component's fields are
            # not interpolated, so the documents are read from $parameters.
            self.documents = {typename: parameters[key] for typename, key in self.DOCUMENT_PARAMETERS.items() if parameters.get(key)}
        missing = set(_REACTION_TRAVERSAL_PRIORITY) - set(self.documents or {})
        if missing:
            raise ValueError(f"DeepNestedGraphQLPaginationStrategy requires a document for every object type; missing {sorted(missing)}")

    @property
    def initial_token(self) -> Optional[Any]:
        return None

    def get_page_size(self) -> Optional[int]:
        return _resolve_page_size(self.page_size, self.config)

    def next_page_token(
        self,
        response: requests.Response,
        last_page_size: int,
        last_record: Optional[Any],
        last_page_token_value: Optional[Any] = None,
        page_size_override: Optional[int] = None,
    ) -> Optional[Mapping[str, Any]]:
        previous = last_page_token_value if isinstance(last_page_token_value, Mapping) else {}
        pending = [list(item) for item in previous.get("pending", [])]
        sequence = previous.get("sequence", 0)

        data = response.json().get("data") or {}

        node = data.get("node")
        if node:
            typename = node.get("__typename")
            if typename == "PullRequest":
                sequence = self._walk_pull_request(node, pending, sequence)
            elif typename == "PullRequestReview":
                sequence = self._walk_review(node, pending, sequence)
            elif typename == "PullRequestReviewComment":
                sequence = self._queue(node, "Reaction", pending, sequence)

        if not pending:
            return None

        # Deepest first, and first-queued first within a depth -- the ordering the heap gave.
        pending.sort(key=lambda item: (item[0], item[1]))
        _, _, typename, cursor, node_id = pending.pop(0)
        document = self.documents[typename].replace(self.NODE_PLACEHOLDER, str(node_id))  # type: ignore[index]
        return {"document": document, "after": cursor, "typename": typename, "pending": pending, "sequence": sequence}

    def _walk_pull_request(self, pull_request: Mapping[str, Any], pending: list, sequence: int) -> int:
        sequence = self._queue(pull_request, "PullRequestReview", pending, sequence)
        for review in self._nodes(pull_request, "reviews"):
            sequence = self._walk_review(review, pending, sequence)
        return sequence

    def _walk_review(self, review: Mapping[str, Any], pending: list, sequence: int) -> int:
        sequence = self._queue(review, "PullRequestReviewComment", pending, sequence)
        for comment in self._nodes(review, "comments"):
            sequence = self._queue(comment, "Reaction", pending, sequence)
        return sequence

    def _queue(self, node: Mapping[str, Any], typename: str, pending: list, sequence: int) -> int:
        """Queue `node`'s child connection if it has another page."""
        connection = node.get(_REACTION_CONNECTION_OF[typename]) or {}
        page_info = connection.get("pageInfo") or {}
        if not page_info.get("hasNextPage"):
            return sequence
        pending.append([_REACTION_TRAVERSAL_PRIORITY[typename], sequence, typename, page_info.get("endCursor"), node.get("node_id")])
        return sequence + 1

    @staticmethod
    def _nodes(node: Mapping[str, Any], connection: str) -> Iterable[Mapping[str, Any]]:
        return ((node.get(connection) or {}).get("nodes")) or []


@dataclass
class PullRequestCommentReactionsStateMigration(StateMigration):
    """Seed the `pull_requests` parent state from the per-repository state of the full-scan version.

    That version re-read every pull request on each sync, so its state proves every pull request
    was scanned up to about the newest reaction it saw. Starting the parent there, minus a margin
    for the length of a scan, avoids one query per pull request ever opened on the first sync.
    Without any reaction seen, the parent reads from `start_date`.
    """

    config: Config
    parameters: Mapping[str, Any]

    MARGIN = timedelta(days=2)
    FORMAT = "%Y-%m-%dT%H:%M:%SZ"

    def should_migrate(self, stream_state: Mapping[str, Any]) -> bool:
        return bool(stream_state) and "pull_requests" not in (stream_state.get("parent_state") or {})

    def migrate(self, stream_state: Mapping[str, Any]) -> Mapping[str, Any]:
        if "states" in stream_state:
            cursors = {
                (entry.get("partition") or {}).get("repository"): (entry.get("cursor") or {}).get("created_at")
                for entry in stream_state.get("states") or []
            }
        else:
            cursors = {repository: value.get("created_at") for repository, value in stream_state.items() if isinstance(value, Mapping)}
        repositories = [repository for repository in cursors if repository]
        values = [datetime.strptime(value, self.FORMAT) for value in cursors.values() if value]
        newest = max(values, default=None)
        if not repositories or newest is None or newest.year <= 1970:
            return {"use_global_cursor": True}
        seed = (newest - self.MARGIN).strftime(self.FORMAT)
        return {
            "use_global_cursor": True,
            "state": {"created_at": newest.strftime(self.FORMAT)},
            "parent_state": {
                "pull_requests": {
                    "use_global_cursor": False,
                    "state": {"updated_at": seed},
                    "states": [{"partition": {"repository": repository}, "cursor": {"updated_at": seed}} for repository in repositories],
                }
            },
        }


@dataclass
class DropGlobalCursorStateMigration(StateMigration):
    """Drop the global cursor of a per-partition state, so a partition without state starts from
    `start_date`.

    The CDK starts a new partition from the global cursor, the newest record of all partitions.
    For `commits`, a branch or repository added later would then skip its whole history.
    """

    config: Config
    parameters: Mapping[str, Any]

    def should_migrate(self, stream_state: Mapping[str, Any]) -> bool:
        return bool(stream_state) and "state" in stream_state and "states" in stream_state and not stream_state.get("use_global_cursor")

    def migrate(self, stream_state: Mapping[str, Any]) -> Mapping[str, Any]:
        return {key: value for key, value in stream_state.items() if key not in ("state", "lookback_window")}


@dataclass
class PerPartitionToGlobalCursorStateMigration(StateMigration):
    """Collapse a per-partition substream state into the global-cursor shape.

    A global substream cursor cannot parse `{"states": [...]}` without a top-level `state`. The
    cursor value is only informational here (the parent state decides what is read), so the
    newest partition cursor is kept and the parent state, if any, is preserved.
    """

    config: Config
    parameters: Mapping[str, Any]
    cursor_field: str

    def should_migrate(self, stream_state: Mapping[str, Any]) -> bool:
        return bool(stream_state) and "states" in stream_state and "state" not in stream_state

    def migrate(self, stream_state: Mapping[str, Any]) -> Mapping[str, Any]:
        values = [entry.get("cursor", {}).get(self.cursor_field) for entry in stream_state.get("states") or []]
        values = [value for value in values if value]
        migrated: MutableMapping[str, Any] = {"use_global_cursor": True}
        if values:
            migrated["state"] = {self.cursor_field: max(values)}
        if stream_state.get("parent_state"):
            migrated["parent_state"] = stream_state["parent_state"]
        return migrated


@dataclass
class IssueTimelineEventsExtractor(RecordExtractor):
    """Collapse an issue's timeline page into one record keyed by event type.

    The legacy `IssueTimelineEvents.parse_response` yielded `{<event type>: <event>, ...}` per page,
    the last event of each type winning, and a bare record when the body was not a list.
    `repository` and `issue_number` are added by the stream's transformations.
    """

    config: Config
    parameters: Mapping[str, Any]

    def extract_records(self, response: requests.Response) -> Iterable[Mapping[str, Any]]:
        try:
            body = response.json()
        except ValueError:
            body = None
        record: MutableMapping[str, Any] = {}
        if isinstance(body, list):
            for event in body:
                if isinstance(event, Mapping) and "event" in event:
                    record[event["event"]] = event
        yield record


@dataclass
class NestedLegacyToPerPartitionStateMigration(StateMigration):
    """Migrate the nested state the Python parent-child streams wrote to per-partition state.

    Legacy shape: `{repository: {<parent id>: {cursor_field: value}}}`, one more level of ids per
    parent (`project_cards` nests `project_id` then `column_id`). `partition_fields` lists those id
    levels, outermost first. Ids were stored as strings; the declarative partitions carry them as
    the integers GitHub returns.
    """

    config: Config
    parameters: Mapping[str, Any]
    cursor_field: str
    partition_fields: List[str]
    # GitHub ids were stored as strings and the routers carry them as integers; branch names stay strings.
    integer_ids: bool = True

    def should_migrate(self, stream_state: Mapping[str, Any]) -> bool:
        if not stream_state or "states" in stream_state or "state" in stream_state:
            return False
        return all(self._is_legacy_repository_state(value) for value in stream_state.values())

    def _is_legacy_repository_state(self, node: Any, depth: int = 0) -> bool:
        if not isinstance(node, Mapping) or not node:
            return False
        if depth == len(self.partition_fields):
            return set(node) == {self.cursor_field}
        return all(self._is_legacy_repository_state(child, depth + 1) for child in node.values())

    def migrate(self, stream_state: Mapping[str, Any]) -> Mapping[str, Any]:
        states = []
        for repository, node in stream_state.items():
            self._collect(node, {"repository": repository}, 0, states)
        return {"states": states}

    def _collect(self, node: Mapping[str, Any], partition: Mapping[str, Any], depth: int, states: List[Mapping[str, Any]]) -> None:
        if depth == len(self.partition_fields):
            states.append({"partition": partition, "cursor": {self.cursor_field: node[self.cursor_field]}})
            return
        for key, child in node.items():
            child_partition = {self.partition_fields[depth]: self._to_id(key), "parent_slice": partition}
            self._collect(child, child_partition, depth + 1, states)

    def _to_id(self, key: str) -> Any:
        return int(key) if self.integer_ids and isinstance(key, str) and key.isdigit() else key


@dataclass
class WorkflowJobsLegacyStateMigration(StateMigration):
    """Migrate the legacy `{repository: {completed_at: value}}` state of `workflow_jobs`.

    The declarative stream keeps one global `completed_at` cursor and lets its parent
    (`workflow_runs`) resume per repository, which is what the Python class did by handing its own
    cursor to the parent as `updated_at`. The lowest repository cursor becomes the global one so no
    repository skips jobs; the parent state keeps the per-repository values.
    """

    config: Config
    parameters: Mapping[str, Any]

    def should_migrate(self, stream_state: Mapping[str, Any]) -> bool:
        if not stream_state or "state" in stream_state or "states" in stream_state or "parent_state" in stream_state:
            return False
        return all(isinstance(value, Mapping) and set(value) == {"completed_at"} for value in stream_state.values())

    def migrate(self, stream_state: Mapping[str, Any]) -> Mapping[str, Any]:
        cursors = {repository: value["completed_at"] for repository, value in stream_state.items()}
        return {
            "use_global_cursor": True,
            "state": {"completed_at": min(cursors.values(), key=ab_datetime_parse)},
            "parent_state": {"workflow_runs": {repository: {"updated_at": cursor} for repository, cursor in cursors.items()}},
        }


@dataclass
class CommitsBranchPartitionRouter(SubstreamPartitionRouter):
    """One partition per branch to pull commits from, resolved the way `Commits.stream_slices` did.

    The parent lists every branch of every repository. For a repository, the configured `branches`
    entries (`owner/repo/branch`) that exist are used; when none is configured, or none of the
    configured ones exists, the repository's default branch is used instead. Branches named in
    `additional_branches` are added in every repository where they exist.
    """

    def stream_slices(self) -> Iterable[StreamSlice]:
        configured = set(self.config.get("branches") or [])
        additional = set(self.config.get("additional_branches") or [])
        # groupby groups only adjacent items. Branch slices arrive repo-by-repo because
        # SubstreamPartitionRouter iterates parent partitions outer / parent records inner, and
        # repository_partition_router emits each repository once -- UnionPartitionRouter dedupes
        # partition values (union_partition_router.py:55-70), so a repository matched by both an
        # explicit entry and a wildcard is not visited twice. Without that, each duplicate group
        # would re-emit the same branch partitions.
        for repository, branch_slices in groupby(super().stream_slices(), key=lambda s: s.partition["parent_slice"]["repository"]):
            branch_slices = list(branch_slices)
            wanted = [s for s in branch_slices if f"{repository}/{s.partition['branch']}" in configured]
            if not wanted:
                default_branch = next((s.extra_fields.get("default_branch") for s in branch_slices), None)
                wanted = [s for s in branch_slices if s.partition["branch"] == default_branch]
                if not wanted and default_branch:
                    wanted = [
                        StreamSlice(partition={"branch": default_branch, "parent_slice": {"repository": repository}}, cursor_slice={})
                    ]
            selected = {s.partition["branch"] for s in wanted}
            wanted += [s for s in branch_slices if s.partition["branch"] in additional and s.partition["branch"] not in selected]
            yield from wanted


class CommitFilesPartitionRouter(SubstreamPartitionRouter):
    """One partition per commit to expand into its files.

    Merge commits are skipped: their diff against the first parent repeats changes already
    listed for the merged commits. Commits older than `commit_files_start_date` are skipped to
    bound the one-request-per-commit backfill.
    """

    def stream_slices(self) -> Iterable[StreamSlice]:
        floor = self.config.get("commit_files_start_date")
        for stream_slice in super().stream_slices():
            if len(stream_slice.extra_fields.get("parents") or []) > 1:
                continue
            created_at = stream_slice.extra_fields.get("created_at")
            if floor and created_at and ab_datetime_parse(created_at) < ab_datetime_parse(floor):
                continue
            yield stream_slice


@dataclass
class ConfigNormalization(ConfigTransformation):
    """Default/normalize `api_url`, convert the legacy `repository`/`branch` strings to
    collections, and derive `credentials.auth_mode`."""

    def __init__(self, **kwargs: Any) -> None:
        pass

    def transform(self, config: MutableMapping[str, Any]) -> None:
        # `not config.get(...)` rather than `setdefault`: the key can be present and null or
        # empty — null via the API or Terraform, empty because the spec tells users to "leave it
        # empty to use GitHub" — and both used to reach `urlparse` as a non-string, crashing with
        # an unhandled TypeError/AttributeError where every other bad `api_url` gets an
        # actionable config error.
        if not config.get("api_url"):
            config["api_url"] = "https://api.github.com"
        if not config["api_url"].endswith("/"):
            config["api_url"] = config["api_url"] + "/"
        if not config.get("repositories") and config.get("repository"):
            config["repositories"] = set(filter(None, config["repository"].split(" ")))
        if not config.get("branches") and config.get("branch"):
            config["branches"] = set(filter(None, config["branch"].split(" ")))
        # One stable key for the manifest's SelectiveAuthenticator. `or {}`, not `setdefault`:
        # `credentials` can be present and null, like `api_url` above.
        credentials = config.get("credentials") or {}
        config["credentials"] = credentials
        credentials["auth_mode"] = "github_apps" if credentials.get("github_apps") else "token"


class MigrateStringToArray(ConfigTransformation):
    """Legacy (<1.4.6) `repository`/`branch` were space-separated strings; the CDK writes the
    migrated config back and emits a CONNECTOR_CONFIG control message when this changes it.
    The legacy key is kept so a downgrade still finds it."""

    migrate_from_key: str
    migrate_to_key: str

    def __init__(self, **kwargs: Any) -> None:
        pass

    def transform(self, config: MutableMapping[str, Any]) -> None:
        if self.migrate_from_key in config and self.migrate_to_key not in config:
            config[self.migrate_to_key] = sorted(set(filter(None, config[self.migrate_from_key].split(" "))))


class MigrateRepository(MigrateStringToArray):
    migrate_from_key = "repository"
    migrate_to_key = "repositories"


class MigrateBranch(MigrateStringToArray):
    migrate_from_key = "branch"
    migrate_to_key = "branches"


class ApiUrlValidationStrategy(ValidationStrategy):
    """Validate `api_url` scheme and host, rejecting plain `http` on Cloud."""

    def __init__(self, **kwargs: Any) -> None:
        pass

    def validate(self, value: Any) -> None:
        api_url_parsed = urlparse(value)
        if not api_url_parsed.scheme.startswith("http"):
            message = "Please enter a full url for `API URL` field starting with `http`"
        elif api_url_parsed.scheme == "http" and getenv("DEPLOYMENT_MODE", "").upper() == "CLOUD":
            message = "HTTP connection is insecure and is not allowed in this environment. Please use `https` instead."
        elif not api_url_parsed.netloc:
            message = "Please provide a correct API URL."
        else:
            return
        raise AirbyteTracedException(message=message, failure_type=FailureType.config_error)


# Installation tokens live exactly 1 hour; refresh early so an in-flight request never holds one
# at the edge of expiry.
_REFRESH_MARGIN_SECONDS = 120
_INSTALLATION_TOKEN_LIFETIME_SECONDS = 3600

# Same values as RateLimitedMultipleTokenAuthenticator's reserve and MIN_EXHAUSTION_WAIT.
_BUDGET_MIN_RESERVE = 50
_MIN_EXHAUSTION_WAIT_SECONDS = 5.0
_QUOTA_LOG_EVERY_CALLS = 500


class _InstallationTokenCache:
    """One installation's access token, minted lazily and refreshed before expiry, plus a local
    REST-quota estimate and its GraphQL quota. The REST estimate is seeded from `/rate_limit` and
    never reconciled against response headers: a shared installation can drift it, at worst
    costing a real 403. The GraphQL quota is taken from each GraphQL response's headers."""

    def __init__(self, app_id: str, installation_id: str, private_key: str, api_url: str) -> None:
        self._app_id = app_id
        self._installation_id = installation_id
        self._private_key = private_key
        self._api_url = api_url.rstrip("/")
        self._token: Optional[str] = None
        self._expires_at: float = 0.0
        self.remaining: Optional[int] = None
        self.reset_at: Optional[float] = None
        self.graphql_remaining: Optional[int] = None
        self.graphql_reset_at: Optional[float] = None
        self._token_lock = threading.Lock()

    def describe_quota(self) -> str:
        label = f"app_id={self._app_id} installation_id={self._installation_id}"
        if self.remaining is None:
            return f"{label} remaining=untracked"
        reset = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.reset_at))
        description = f"{label} remaining={self.remaining} reset_at={reset}"
        if self.graphql_remaining is not None:
            graphql_reset = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.graphql_reset_at))
            description += f" graphql_remaining={self.graphql_remaining} graphql_reset_at={graphql_reset}"
        return description

    def has_graphql_budget(self) -> bool:
        if self.graphql_remaining is None or self.graphql_remaining > _BUDGET_MIN_RESERVE:
            return True
        return self.graphql_reset_at is not None and self.graphql_reset_at <= time.time()

    def signed(self, request: requests.PreparedRequest) -> bool:
        return self._token is not None and request.headers.get("Authorization") == f"token {self._token}"

    def _mint_app_jwt(self) -> str:
        now = int(time.time())
        payload = {"iat": now - 60, "exp": now + 540, "iss": self._app_id}
        try:
            return jwt.encode(payload, self._private_key, algorithm="RS256")
        except Exception as e:
            # Neither the library error nor this message includes the key material.
            raise AirbyteTracedException(
                message=f"GitHub App authentication failed. The private key for app_id '{self._app_id}' could not be used to "
                "sign a JWT — please verify it is a valid, unencrypted PEM-formatted RSA private key.",
                internal_message=f"Failed to sign the GitHub App JWT for app_id={self._app_id}: {e}",
                failure_type=FailureType.config_error,
            ) from e

    def _refresh_token(self) -> None:
        response = requests.post(
            f"{self._api_url}/app/installations/{self._installation_id}/access_tokens",
            headers={
                "Authorization": f"Bearer {self._mint_app_jwt()}",
                "Accept": "application/vnd.github+json",
            },
            timeout=30,
        )
        _check_response(response, f"installation token exchange for app_id={self._app_id}", config_error_statuses=(401, 403, 404))
        self._token = response.json()["token"]
        self._expires_at = time.time() + _INSTALLATION_TOKEN_LIFETIME_SECONDS - _REFRESH_MARGIN_SECONDS
        LOGGER.info(
            "github_app_auth: minted installation token (app_id=%s, installation_id=%s, expires_at=%s)",
            self._app_id,
            self._installation_id,
            time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self._expires_at)),
        )

    def get_token(self) -> str:
        with self._token_lock:
            if self._token is None or time.time() >= self._expires_at:
                self._refresh_token()
            return self._token  # type: ignore[return-value]

    def refresh_quota(self) -> None:
        response = requests.get(
            f"{self._api_url}/rate_limit",
            headers={"Authorization": f"token {self.get_token()}", "Accept": "application/vnd.github+json"},
            timeout=30,
        )
        if response.status_code == 404:
            # GHES with rate limiting disabled; same as the token path's `unavailable_status_codes`.
            self.remaining = None
            self.reset_at = None
        else:
            # 401/403 is a revoked token, never "quota tracking unavailable" (same rule as the token path).
            _check_response(response, f"rate_limit seeding for app_id={self._app_id}", config_error_statuses=(401, 403))
            core = response.json()["resources"]["core"]
            self.remaining = core["remaining"]
            self.reset_at = core["reset"]
        LOGGER.info("github_app_auth: quota seeded from /rate_limit: %s", self.describe_quota())


def _is_graphql(request: requests.PreparedRequest) -> bool:
    return bool(request.url) and urlparse(request.url).path.endswith("/graphql")


def _raise_config_error(message: str) -> None:
    raise AirbyteTracedException(message=message, internal_message=message, failure_type=FailureType.config_error)


def _check_response(response: requests.Response, context: str, config_error_statuses: Tuple[int, ...]) -> None:
    """`raise_for_status()`, classified: `config_error_statuses` are credential problems, anything
    else unexpected (a GitHub/GHES 5xx) is `transient_error` rather than a raw `HTTPError`."""
    internal_message = f"Unexpected status during {context}: {response.status_code} {response.text}"
    if response.status_code in config_error_statuses:
        raise AirbyteTracedException(
            message="GitHub App authentication failed. Please verify the app_id, installation_id and private key are correct.",
            internal_message=internal_message,
            failure_type=FailureType.config_error,
        )
    try:
        response.raise_for_status()
    except requests.exceptions.HTTPError as e:
        raise AirbyteTracedException(
            message="GitHub App authentication failed due to a temporary GitHub error. This is usually transient; please retry.",
            internal_message=internal_message,
            failure_type=FailureType.transient_error,
        ) from e


def _parse_entries(github_apps: str) -> List[Tuple[str, str, str]]:
    """Parses repeated app_id / installation_id / PEM groups. Blank lines and surrounding
    whitespace are ignored, so a .pem file can be pasted as-is."""
    lines = [line.strip() for line in github_apps.splitlines() if line.strip()]
    entries: List[Tuple[str, str, str]] = []
    i = 0
    while i < len(lines):
        app_id = lines[i]
        if i + 1 >= len(lines):
            _raise_config_error(f"credentials.github_apps: missing installation_id after app_id '{app_id}'")
        installation_id = lines[i + 1]
        i += 2
        if i >= len(lines) or not lines[i].startswith("-----BEGIN"):
            _raise_config_error(f"credentials.github_apps: expected a '-----BEGIN...' PEM block after installation_id '{installation_id}'")
        end = next((j for j in range(i, len(lines)) if lines[j].startswith("-----END")), None)
        if end is None:
            _raise_config_error(f"credentials.github_apps: PEM block for app_id '{app_id}' never reached a '-----END...' line")
        entries.append((app_id, installation_id, "\n".join(lines[i : end + 1])))
        i = end + 1
    return entries


class _SharedGithubAppState:
    """State shared by every authenticator for the same credentials: `create_custom_component`
    doesn't cache, so each stream's requester gets its own authenticator object."""

    def __init__(self) -> None:
        self.caches: Optional[List[_InstallationTokenCache]] = None
        self.active_index = 0
        self.graphql_active_index = 0
        self.charged_calls = 0
        self.lock = threading.Lock()


# Keyed by credentials, not by source: GitHub counts quota per installation.
_shared_state_by_credentials: Dict[Tuple[str, str], _SharedGithubAppState] = {}
_shared_state_registry_lock = threading.Lock()


def _get_shared_state(github_apps_value: str, api_url: str) -> _SharedGithubAppState:
    with _shared_state_registry_lock:
        return _shared_state_by_credentials.setdefault((github_apps_value, api_url), _SharedGithubAppState())


@dataclass
class GithubAppMultiPemAuthenticator(DeclarativeAuthenticator):
    """Authenticates as one or more GitHub App installations from `credentials.github_apps`, with
    `RateLimitedMultipleTokenAuthenticator`'s sticky-until-exhausted rotation across them."""

    config: Mapping[str, Any]
    parameters: InitVar[Mapping[str, Any]]

    def __post_init__(self, parameters: Mapping[str, Any]) -> None:
        # Also built (and discarded) in token mode, so nothing here may parse, validate or call out.
        self._github_apps_value = (self.config.get("credentials") or {}).get("github_apps") or ""
        self._api_url = self.config.get("api_url") or "https://api.github.com"
        # Same null-guard as the token path, so `check`'s `max_waiting_time: 1` override applies.
        max_waiting_time = self.config.get("max_waiting_time")
        self._max_wait_seconds = (max_waiting_time if max_waiting_time is not None else 120) * 60
        self._state = _get_shared_state(self._github_apps_value, self._api_url)

    def _ensure_ready(self) -> None:
        with self._state.lock:
            if self._state.caches is not None:
                return
            entries = _parse_entries(self._github_apps_value)
            if not entries:
                _raise_config_error("credentials.github_apps must have at least one app_id/installation_id/PEM group")
            caches = [
                _InstallationTokenCache(app_id, installation_id, private_key, self._api_url)
                for app_id, installation_id, private_key in entries
            ]
            for cache in caches:
                cache.refresh_quota()
            self._state.caches = caches

    def _select_cache_locked(self) -> Optional[_InstallationTokenCache]:
        """Caller holds `self._state.lock`. Returns the active cache, already charged one call, or
        `None` if every cache is exhausted."""
        state = self._state
        n = len(state.caches)
        for _ in range(n):
            cache = state.caches[state.active_index]
            if cache.remaining is not None and cache.remaining <= _BUDGET_MIN_RESERVE and cache.reset_at <= time.time():
                # Its window has reset since it was last seen; otherwise it stays parked at the reserve
                # until every installation is exhausted.
                cache.refresh_quota()
            if cache.remaining is None or cache.remaining > _BUDGET_MIN_RESERVE:
                if cache.remaining is not None:
                    cache.remaining -= 1
                state.charged_calls += 1
                if state.charged_calls % _QUOTA_LOG_EVERY_CALLS == 0:
                    LOGGER.info(
                        "github_app_auth: quota after %d calls: %s",
                        state.charged_calls,
                        "; ".join(c.describe_quota() for c in state.caches),
                    )
                return cache
            LOGGER.info("github_app_auth: %s is at its reserve, rotating to the next installation", cache.describe_quota())
            state.active_index = (state.active_index + 1) % n
        return None

    def _next_available_cache(self) -> _InstallationTokenCache:
        self._ensure_ready()
        state = self._state
        while True:
            with state.lock:
                cache = self._select_cache_locked()
                if cache is not None:
                    return cache
                wait_seconds = max(min(c.reset_at for c in state.caches) - time.time(), _MIN_EXHAUSTION_WAIT_SECONDS)

                if wait_seconds > self._max_wait_seconds:
                    raise AirbyteTracedException(
                        message="Rate limit exceeded for all configured GitHub App installations.",
                        failure_type=FailureType.transient_error,
                    )
                LOGGER.info("github_app_auth: all installations exhausted, sleeping %.0fs until the earliest reset", wait_seconds)

            time.sleep(wait_seconds)
            with state.lock:
                for cache in state.caches:
                    cache.refresh_quota()

    def _graphql_cache(self) -> _InstallationTokenCache:
        """Sticky like the REST selection, but on the GraphQL budget. With none left anywhere it
        moves to the installation that resets first, so the rate-limit wait is that reset's."""
        self._ensure_ready()
        state = self._state
        with state.lock:
            n = len(state.caches)
            for _ in range(n):
                cache = state.caches[state.graphql_active_index]
                if cache.has_graphql_budget():
                    return cache
                state.graphql_active_index = (state.graphql_active_index + 1) % n
                LOGGER.info("github_app_auth: %s is out of GraphQL budget, rotating to the next installation", cache.describe_quota())
            earliest = min(range(n), key=lambda index: state.caches[index].graphql_reset_at or 0.0)
            state.graphql_active_index = earliest
            return state.caches[earliest]

    def update_from_response(self, request: requests.PreparedRequest, response: requests.Response) -> None:
        if response.headers.get("X-RateLimit-Resource") != "graphql" or self._state.caches is None:
            return
        remaining, reset = response.headers.get("X-RateLimit-Remaining"), response.headers.get("X-RateLimit-Reset")
        if remaining is None or reset is None:
            return
        with self._state.lock:
            for cache in self._state.caches:
                if cache.signed(request):
                    cache.graphql_remaining, cache.graphql_reset_at = int(remaining), float(reset)

    def has_alternative_token(self, request: requests.PreparedRequest) -> bool:
        if not _is_graphql(request) or self._state.caches is None:
            return False
        with self._state.lock:
            senders = [cache for cache in self._state.caches if cache.signed(request)]
            for cache in senders:
                # The rate limit spends the sender even when the headers did not say so.
                cache.graphql_remaining = 0
                if cache.graphql_reset_at is None or cache.graphql_reset_at <= time.time():
                    cache.graphql_reset_at = time.time() + _INSTALLATION_TOKEN_LIFETIME_SECONDS
            others = [cache for cache in self._state.caches if cache not in senders]
            if any(cache.has_graphql_budget() for cache in others):
                return True
            # Every budget is spent: one retry on the installation that resets first makes the
            # wait computed from its response that earlier reset rather than the sender's.
            sender_reset = min((cache.graphql_reset_at for cache in senders), default=None)
            return sender_reset is not None and any(cache.graphql_reset_at < sender_reset for cache in others)

    def __call__(self, request: requests.PreparedRequest) -> Any:
        # Charge here, once per real attempt: `HttpRequester` also reads the header preview. GraphQL
        # has its own point budget, so it must not draw down the REST estimate.
        if _is_graphql(request):
            cache = self._graphql_cache()
        else:
            cache = self._next_available_cache()
        request.headers["Authorization"] = f"token {cache.get_token()}"
        return request

    @property
    def auth_header(self) -> str:
        # Empty, so the inherited `get_auth_header()` preview is `{}`; `__call__` sets the header.
        return ""

    @property
    def token(self) -> str:
        return ""
