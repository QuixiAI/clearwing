"""Standalone recording MITM proxy, traffic store, rewrite engine, and egress governor."""

from __future__ import annotations

from clearwing.traffic.ca import CAError, LeafCertificate, LocalCA
from clearwing.traffic.checkpoint import BotCheckpoint, detect_bot_checkpoint
from clearwing.traffic.fts_queue import MAX_DECOMPRESS_BYTES, FTSQueue, decode_body_for_search
from clearwing.traffic.governor import (
    PACE_MARKER_HEADER,
    PACE_MARKER_TOKEN,
    PROFILE_POLICIES,
    EgressGovernor,
    NoiseProfile,
    ProfilePolicy,
    has_pace_marker,
    parse_retry_after,
    render_noise_prompt_block,
    strip_pace_marker,
)
from clearwing.traffic.har import export_har, import_har, strip_url_userinfo
from clearwing.traffic.hook_vm import (
    HookExecutionError,
    HookResult,
    HookRevision,
    HookRevisionStore,
    HookValidationError,
    TamperHookVM,
    validate_hook_ast,
)
from clearwing.traffic.ingest import ingest_external_exchanges
from clearwing.traffic.proxy import RecordingProxy
from clearwing.traffic.replay import REPLAY_NONCE_HEADER, ReplayNonceRegistry
from clearwing.traffic.rewrite import (
    FORBIDDEN_HEADERS,
    RewriteAction,
    RewriteActionType,
    RewriteEngine,
    RewriteMessage,
    RewriteRule,
    RewriteTrace,
    RewriteTraceEntry,
    is_forbidden_header,
)
from clearwing.traffic.socks5 import (
    Socks5RecordingProxy,
    build_socks5_udp_packet,
    parse_socks5_udp_packet,
)
from clearwing.traffic.store import (
    INLINE_BODY_LIMIT,
    MAX_STREAM_MESSAGES,
    MAX_STREAM_MSG_BYTES,
    MAX_STREAM_TOTAL_BYTES,
    PREVIEW_BYTES,
    TrafficStore,
)
from clearwing.traffic.transparent import (
    SO_ORIGINAL_DST,
    SOL_IP,
    TransparentProxyError,
    get_original_dst,
    is_self_redirect,
    parse_original_dst,
)

__all__ = [
    "BotCheckpoint",
    "CAError",
    "EgressGovernor",
    "FORBIDDEN_HEADERS",
    "FTSQueue",
    "HookExecutionError",
    "HookResult",
    "HookRevision",
    "HookRevisionStore",
    "HookValidationError",
    "INLINE_BODY_LIMIT",
    "LeafCertificate",
    "LocalCA",
    "MAX_DECOMPRESS_BYTES",
    "MAX_STREAM_MESSAGES",
    "MAX_STREAM_MSG_BYTES",
    "MAX_STREAM_TOTAL_BYTES",
    "NoiseProfile",
    "PACE_MARKER_HEADER",
    "PACE_MARKER_TOKEN",
    "PREVIEW_BYTES",
    "PROFILE_POLICIES",
    "ProfilePolicy",
    "REPLAY_NONCE_HEADER",
    "RecordingProxy",
    "ReplayNonceRegistry",
    "RewriteAction",
    "RewriteActionType",
    "RewriteEngine",
    "RewriteMessage",
    "RewriteRule",
    "RewriteTrace",
    "RewriteTraceEntry",
    "SO_ORIGINAL_DST",
    "SOL_IP",
    "Socks5RecordingProxy",
    "TamperHookVM",
    "TrafficStore",
    "TransparentProxyError",
    "build_socks5_udp_packet",
    "decode_body_for_search",
    "detect_bot_checkpoint",
    "export_har",
    "get_original_dst",
    "has_pace_marker",
    "import_har",
    "ingest_external_exchanges",
    "is_forbidden_header",
    "is_self_redirect",
    "parse_original_dst",
    "parse_retry_after",
    "parse_socks5_udp_packet",
    "render_noise_prompt_block",
    "strip_pace_marker",
    "strip_url_userinfo",
    "validate_hook_ast",
]
