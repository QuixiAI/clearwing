"""Main Textual TUI application for Clearwing."""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.widgets import Footer, Header

from clearwing.core.config import clearwing_home
from clearwing.core.events import EventBus, EventType

from .components.activity_feed import ActivityFeed
from .components.input_bar import SLASH_COMMANDS, InputBar
from .components.progress_panel import ProgressPanel
from .components.status_bar import StatusBar
from .screens.approval_screen import ApprovalDecision, ApprovalScreen
from .screens.help_screen import HelpScreen
from .screens.quit_screen import QuitScreen

logger = logging.getLogger(__name__)


def _levenshtein(a: str, b: str) -> int:
    """Compute small-string Levenshtein edit distance for slash-command suggestions."""
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def suggest_slash_command(cmd: str) -> str | None:
    """Suggest the closest known slash command within edit distance <= 2."""
    cleaned = cmd.strip().lower()
    best: tuple[int, str] | None = None
    for candidate in SLASH_COMMANDS:
        dist = _levenshtein(cleaned, candidate)
        if dist <= 2 and (best is None or dist < best[0]):
            best = (dist, candidate)
    return best[1] if best is not None else None


class ClearwingApp(App):
    """Textual TUI for the Clearwing autonomous agent."""

    CSS = """
    Screen {
        layout: grid;
        grid-size: 1;
        grid-rows: auto 1fr auto auto auto;
    }
    ActivityFeed {
        height: 1fr;
        border: solid $accent;
        scrollbar-gutter: stable;
    }
    StatusBar {
        height: 3;
        dock: bottom;
    }
    InputBar {
        height: auto;
        dock: bottom;
    }
    """

    BINDINGS = [
        Binding("ctrl+p", "toggle_pause", "Pause/Resume"),
        Binding("ctrl+o", "toggle_transcript", "Transcript"),
        Binding("ctrl+c", "interrupt_turn", "Interrupt/Cancel", priority=True),
        Binding("escape", "soft_interrupt", "Pause Turn", show=False),
        Binding("ctrl+q", "request_quit", "Quit"),
        Binding("f1", "show_help", "Help"),
        Binding("shift+up", "feed_scroll_up", "Scroll Up", show=False, priority=True),
        Binding("shift+down", "feed_scroll_down", "Scroll Down", show=False, priority=True),
        Binding("pageup", "feed_page_up", "Page Up", show=False, priority=True),
        Binding("pagedown", "feed_page_down", "Page Down", show=False, priority=True),
        Binding("home", "feed_home", "Scroll Top", show=False, priority=True),
        Binding("end", "feed_end", "Scroll Bottom", show=False, priority=True),
    ]

    def __init__(
        self,
        target=None,
        model=None,
        session_id=None,
        base_url=None,
        api_key=None,
        session=None,
    ):
        super().__init__()
        if model is None:
            try:
                from clearwing.core import Config
                from clearwing.providers import resolve_llm_endpoint

                ep = resolve_llm_endpoint(
                    cli_base_url=base_url,
                    cli_api_key=api_key,
                    config_provider=Config().get_provider_section(),
                )
                model = ep.model
                base_url = base_url or ep.base_url
                api_key = api_key or ep.api_key
            except Exception:
                model = "claude-sonnet-4-6"
        self.target = target
        self.model = model
        self.session_id = session_id
        self.session = session
        self.base_url = base_url
        self.api_key = api_key
        self.paused = False
        self.transcript_mode = False
        self._resume_event = asyncio.Event()
        self._resume_event.set()
        self._user_input_queue: asyncio.Queue[str] = asyncio.Queue()
        self._approval_queue: asyncio.Queue[ApprovalDecision] = asyncio.Queue()
        self._agent_graph: Any = None
        self._active_turn_task: asyncio.Task[Any] | None = None
        self._last_ctrl_c_ts: float = 0.0
        self._known_custom_tools: set[str] = set()
        self._turn_in_progress: bool = False

    def compose(self) -> ComposeResult:
        history_path = clearwing_home() / "tui_history.json"
        yield Header(show_clock=True)
        yield ActivityFeed()
        yield ProgressPanel()
        yield StatusBar(target=self.target, session_id=self.session_id)
        yield InputBar(history_path=history_path)
        yield Footer()

    def _build_graph(self, custom_tools=None) -> Any:
        from clearwing.agent.graph import create_agent

        graph = create_agent(
            model_name=self.model,
            custom_tools=custom_tools,
            session_id=self.session_id,
            base_url=self.base_url,
            api_key=self.api_key,
        )
        graph.on_text_delta = self._on_text_delta
        return graph

    def _on_text_delta(self, delta: str) -> None:
        if not getattr(self, "_bus_mounted", False) or not delta:
            return
        try:
            self.query_one(ActivityFeed).add_stream_delta(delta)
        except Exception:
            self._safe_call_from_thread(self._handle_stream_delta, delta)

    def _handle_stream_delta(self, delta: str) -> None:
        self.query_one(ActivityFeed).add_stream_delta(delta)

    def on_mount(self) -> None:
        """Subscribe to EventBus events and start the agent loop."""
        self._bus_mounted = True
        self.query_one(InputBar).focus()

        self._agent_graph = self._build_graph()
        thread_id = (
            getattr(self.session, "thread_id", None) or self.session_id or "tui-session"
        )
        self._agent_config = {"configurable": {"thread_id": thread_id}}

        feed = self.query_one(ActivityFeed)
        if self.target:
            feed.add_message(f"Target: {self.target}", "info")
        feed.add_message(f"Model: {self.model}", "info")
        feed.add_message(
            "Agent ready. Type a message or /help (Ctrl+O transcript, Ctrl+P pause, Ctrl+C interrupt).",
            "success",
        )

        self.run_worker(self._agent_loop(), exclusive=True)

        bus = EventBus()
        for event_type, handler in self._bus_subscriptions():
            bus.subscribe(event_type, handler)

    def _bus_subscriptions(self) -> list[tuple[EventType, Any]]:
        return [
            (EventType.MESSAGE, self._on_bus_message),
            (EventType.TOOL_START, self._on_bus_tool_start),
            (EventType.TOOL_RESULT, self._on_bus_tool_result),
            (EventType.FLAG_FOUND, self._on_bus_flag_found),
            (EventType.COST_UPDATE, self._on_bus_cost_update),
            (EventType.ERROR, self._on_bus_error),
            (EventType.APPROVAL_NEEDED, self._on_bus_approval_needed),
            (EventType.CAMPAIGN_PROGRESS, self._on_bus_campaign_progress),
            (EventType.SOURCEHUNT_STAGE, self._on_bus_sourcehunt_stage),
            (EventType.HUNT_PROGRESS, self._on_bus_hunt_progress),
            (EventType.VALIDATION_RESULT, self._on_bus_validation_result),
            (EventType.DISCLOSURE_UPDATE, self._on_bus_disclosure_update),
            (EventType.BENCHMARK_PROGRESS, self._on_bus_benchmark_progress),
            (EventType.EVAL_PROGRESS, self._on_bus_eval_progress),
            (EventType.FINDING_RECORDED, self._on_bus_finding_recorded),
            (EventType.ASSET_DISCOVERED, self._on_bus_asset_discovered),
        ]

    def on_unmount(self) -> None:
        """Unsubscribe from EventBus and clean up Kali containers before exit."""
        self._bus_mounted = False
        bus = EventBus()
        for event_type, handler in self._bus_subscriptions():
            bus.unsubscribe(event_type, handler)

        if self._agent_graph is not None:
            try:
                from clearwing.agent.tools.ops.kali_docker_tool import kali_cleanup

                final_state = self._agent_graph.get_state(self._agent_config)
                container_id = None
                if hasattr(final_state, "values"):
                    container_id = final_state.values.get("kali_container_id")
                if container_id:
                    kali_cleanup.invoke({"container_id": container_id})
            except Exception:
                logger.debug("Kali container cleanup on TUI unmount failed", exc_info=True)

    # ------------------------------------------------------------------
    # Event handlers — bridge from background threads into the TUI
    # ------------------------------------------------------------------

    def _safe_call_from_thread(self, callback, data):
        if not getattr(self, "_bus_mounted", False):
            return
        try:
            self.call_from_thread(callback, data)
        except RuntimeError:
            pass

    def _on_bus_message(self, data):
        self._safe_call_from_thread(self._handle_message, data)

    def _on_bus_tool_start(self, data):
        self._safe_call_from_thread(self._handle_tool_start, data)

    def _on_bus_tool_result(self, data):
        self._safe_call_from_thread(self._handle_tool_result, data)

    def _on_bus_flag_found(self, data):
        self._safe_call_from_thread(self._handle_flag_found, data)

    def _on_bus_cost_update(self, data):
        self._safe_call_from_thread(self._handle_cost_update, data)

    def _on_bus_error(self, data):
        self._safe_call_from_thread(self._handle_error, data)

    def _on_bus_approval_needed(self, data):
        self._safe_call_from_thread(self._handle_approval, data)

    def _on_bus_campaign_progress(self, data):
        self._safe_call_from_thread(self._handle_campaign_progress, data)

    def _on_bus_sourcehunt_stage(self, data):
        self._safe_call_from_thread(self._handle_sourcehunt_stage, data)

    def _on_bus_hunt_progress(self, data):
        self._safe_call_from_thread(self._handle_hunt_progress, data)

    def _on_bus_validation_result(self, data):
        self._safe_call_from_thread(self._handle_validation_result, data)

    def _on_bus_disclosure_update(self, data):
        self._safe_call_from_thread(self._handle_disclosure_update, data)

    def _on_bus_benchmark_progress(self, data):
        self._safe_call_from_thread(self._handle_benchmark_progress, data)

    def _on_bus_eval_progress(self, data):
        self._safe_call_from_thread(self._handle_eval_progress, data)

    def _on_bus_finding_recorded(self, data):
        self._safe_call_from_thread(self._handle_finding_recorded, data)

    def _on_bus_asset_discovered(self, data):
        self._safe_call_from_thread(self._handle_asset_discovered, data)

    # ------------------------------------------------------------------
    # Actual UI update methods (run on the Textual event loop thread)
    # ------------------------------------------------------------------

    def _handle_message(self, data):
        feed = self.query_one(ActivityFeed)
        msg_type = data.get("msg_type", "info") if isinstance(data, dict) else "info"
        content = data.get("content", str(data)) if isinstance(data, dict) else str(data)
        feed.add_message(content, msg_type)

    def _handle_tool_start(self, data):
        self.query_one(StatusBar).update_state("TOOL")
        feed = self.query_one(ActivityFeed)
        tool_name = data.get("tool_name", "unknown") if isinstance(data, dict) else "unknown"
        feed.add_tool_start(tool_name, data)

    def _handle_tool_result(self, data):
        if self._turn_in_progress:
            self.query_one(StatusBar).update_state("THINKING")
        feed = self.query_one(ActivityFeed)
        tool_name = data.get("tool_name", "unknown") if isinstance(data, dict) else "unknown"
        feed.add_tool_result(tool_name, data)

    def _handle_flag_found(self, data):
        feed = self.query_one(ActivityFeed)
        flag = data.get("flag", str(data)) if isinstance(data, dict) else str(data)
        context = data.get("context", "") if isinstance(data, dict) else ""
        feed.add_flag(flag, context)

    def _handle_cost_update(self, data):
        bar = self.query_one(StatusBar)
        if isinstance(data, dict):
            bar.update_cost(data.get("tokens", 0), data.get("cost_usd", 0.0))

    def _handle_error(self, data):
        feed = self.query_one(ActivityFeed)
        content = data.get("content", str(data)) if isinstance(data, dict) else str(data)
        feed.add_message(content, "error")

    def _handle_approval(self, data):
        feed = self.query_one(ActivityFeed)
        prompt = data.get("prompt", str(data)) if isinstance(data, dict) else str(data)
        feed.add_message(f"APPROVAL NEEDED: {prompt}", "warning")

    def _payload_dict(self, data) -> dict:
        if isinstance(data, dict):
            return data
        try:
            from dataclasses import asdict

            return asdict(data)
        except Exception:
            return {}

    def _handle_campaign_progress(self, data):
        self.query_one(ProgressPanel).update_campaign(data)

    def _handle_sourcehunt_stage(self, data):
        self.query_one(ProgressPanel).update_sourcehunt(data)

    def _handle_hunt_progress(self, data):
        self.query_one(ProgressPanel).update_hunt(data)

    def _handle_validation_result(self, data):
        d = self._payload_dict(data)
        self.query_one(ActivityFeed).add_validation(d)

    def _handle_disclosure_update(self, data):
        d = self._payload_dict(data)
        action = d.get("action", "update")
        fid = d.get("finding_id", "?")
        detail = d.get("detail", "")
        self.query_one(ActivityFeed).add_message(
            f"[DISCLOSURE] {fid}: {action}" + (f" — {detail}" if detail else ""),
            "warning",
        )

    def _handle_benchmark_progress(self, data):
        self.query_one(ProgressPanel).update_benchmark(data)

    def _handle_eval_progress(self, data):
        self.query_one(ProgressPanel).update_eval(data)

    def _handle_finding_recorded(self, data):
        self.query_one(ActivityFeed).add_finding(data)

    def _handle_asset_discovered(self, data):
        self.query_one(ActivityFeed).add_asset_discovered(self._payload_dict(data))

    # ------------------------------------------------------------------
    # Slash command router
    # ------------------------------------------------------------------

    def _handle_slash_command(self, text: str) -> bool:
        """Handle /slash commands directly in the TUI without hitting the LLM."""
        parts = text.strip().split(maxsplit=1)
        cmd = parts[0].lower()
        arg = parts[1].strip() if len(parts) > 1 else ""
        feed = self.query_one(ActivityFeed)
        bar = self.query_one(StatusBar)

        simple_actions = {
            "/status": lambda: feed.add_message(
                f"State: {bar.agent_state} | Model: {self.model} | Target: {self.target or 'none'} | "
                f"Paused: {self.paused} | Queued: {self._user_input_queue.qsize()} | "
                f"View: {'transcript' if self.transcript_mode else 'prompt'}",
                "info",
            ),
            "/cost": lambda: feed.add_message(
                f"Tokens: {bar.total_tokens:,} | Estimated Cost: ${bar.total_cost:.4f}",
                "info",
            ),
            "/pause": lambda: self.action_toggle_pause() if not self.paused else None,
            "/resume": lambda: self.action_toggle_pause() if self.paused else None,
            "/cancel": lambda: self._cancel_active_turn(hard=True),
            "/transcript": self.action_toggle_transcript,
            "/clear": feed.clear,
            "/help": self.action_show_help,
            "/quit": self.action_request_quit,
        }
        if cmd in simple_actions:
            simple_actions[cmd]()
            return True
        if cmd == "/model":
            if not arg:
                feed.add_message(
                    f"Active model: {self.model} (use `/model <name>` to switch live)", "info"
                )
            else:
                self.model = arg
                self._agent_graph = self._build_graph()
                feed.add_message(f"Switched active model to: {self.model}", "success")
            return True
        if cmd == "/btw":
            if not arg:
                feed.add_message("Usage: /btw <side question>", "warning")
            else:
                feed.add_message(f"[/btw] {arg}", "info")
                self._user_input_queue.put_nowait(f"[Side question — do not mutate state] {arg}")
                bar.update_queue(self._user_input_queue.qsize())
            return True

        suggestion = suggest_slash_command(cmd)
        if suggestion:
            feed.add_message(
                f"Unknown command '{cmd}'. Did you mean '{suggestion}'? Type /help for commands.",
                "warning",
            )
        else:
            feed.add_message(f"Unknown command '{cmd}'. Type /help for available commands.", "warning")
        return True

    # ------------------------------------------------------------------
    # Agent loop — runs as a Textual worker in the background
    # ------------------------------------------------------------------

    def _build_initial_state(self) -> dict[str, Any]:
        s = self.session
        state: dict[str, Any] = {
            "target": self.target,
            "open_ports": s.open_ports if s else [],
            "services": s.services if s else [],
            "vulnerabilities": s.vulnerabilities if s else [],
            "exploit_results": s.exploit_results if s else [],
            "os_info": s.os_info if s else None,
            "kali_container_id": s.kali_container_id if s else None,
            "custom_tool_names": s.custom_tool_names if s else [],
            "session_id": s.session_id if s else self.session_id,
            "flags_found": s.flags_found if s else [],
            "loaded_skills": [],
            "paused": False,
            "total_cost_usd": s.cost_usd if s else 0.0,
            "total_tokens": s.token_count if s else 0,
        }
        return state

    def _persist_session_state(self) -> None:
        if not self.session or self._agent_graph is None:
            return
        try:
            from clearwing.data.memory import SessionStore

            snap = self._agent_graph.get_state(self._agent_config)
            sv = snap.values if hasattr(snap, "values") else {}
            self.session.open_ports = sv.get("open_ports", self.session.open_ports)
            self.session.services = sv.get("services", self.session.services)
            self.session.vulnerabilities = sv.get("vulnerabilities", self.session.vulnerabilities)
            self.session.exploit_results = sv.get("exploit_results", self.session.exploit_results)
            self.session.os_info = sv.get("os_info", self.session.os_info)
            self.session.kali_container_id = sv.get(
                "kali_container_id", self.session.kali_container_id
            )
            self.session.custom_tool_names = sv.get(
                "custom_tool_names", self.session.custom_tool_names
            )
            self.session.flags_found = sv.get("flags_found", self.session.flags_found)
            self.session.cost_usd = sv.get("total_cost_usd", self.session.cost_usd)
            self.session.token_count = sv.get("total_tokens", self.session.token_count)
            SessionStore().save(self.session)
        except Exception:
            logger.debug("Failed to auto-save TUI session", exc_info=True)

    async def _request_approval_modal(self, prompt: str) -> ApprovalDecision:
        """Open ApprovalScreen and await the operator's decision without touching input queue."""
        bar = self.query_one(StatusBar)
        bar.update_state("APPROVAL")

        def _on_dismiss(decision: ApprovalDecision | None) -> None:
            self._approval_queue.put_nowait(
                decision if decision is not None else ApprovalDecision(action="deny")
            )

        self.push_screen(ApprovalScreen(prompt), callback=_on_dismiss)
        return await self._approval_queue.get()

    async def _run_graph_stream(self, input_payload: Any, feed: ActivityFeed) -> bool:
        from clearwing.llm.chat import extract_text_content

        got_response = False
        last_msg_count = 0
        async for event in self._agent_graph.astream(
            input_payload, self._agent_config, stream_mode="values"
        ):
            await self._resume_event.wait()
            msgs = event.get("messages", [])
            if len(msgs) <= last_msg_count:
                continue
            last_msg_count = len(msgs)
            last = msgs[-1]
            if (
                hasattr(last, "content")
                and last.content
                and getattr(last, "type", None) == "ai"
                and not getattr(last, "tool_calls", None)
            ):
                flushed = feed.flush_stream()
                if flushed:
                    got_response = True
                else:
                    text = extract_text_content(last.content)
                    if text:
                        feed.add_message(text, "success")
                        got_response = True
        if feed.flush_stream():
            got_response = True
        return got_response

    async def _agent_loop(self) -> None:
        """Read from the input queue, drive the agent, display responses."""
        from clearwing.agent.runtime import Command
        from clearwing.agent.tools.ops.dynamic_tool_creator import get_custom_tools

        initial_state = self._build_initial_state()
        bar = self.query_one(StatusBar)

        while True:
            bar.update_state("PAUSED" if self.paused else "IDLE")
            user_text = await self._user_input_queue.get()
            bar.update_queue(self._user_input_queue.qsize())
            await self._resume_event.wait()

            feed = self.query_one(ActivityFeed)
            feed.add_message(f"You: {user_text}", "info")
            bar.update_state("THINKING")
            self._turn_in_progress = True

            input_msg: dict[str, Any] = {"messages": [{"role": "user", "content": user_text}]}
            if initial_state:
                input_msg.update(initial_state)
                initial_state = {}

            try:
                self._active_turn_task = asyncio.create_task(
                    self._run_graph_stream(input_msg, feed)
                )
                got_response = await self._active_turn_task
                self._active_turn_task = None

                if not got_response:
                    feed.add_message("(no response from agent)", "warning")

                # Drain pending approvals via dedicated ApprovalScreen modal
                while True:
                    state = self._agent_graph.get_state(self._agent_config)
                    if not (state.next and state.tasks):
                        break
                    for task in state.tasks:
                        if hasattr(task, "interrupts") and task.interrupts:
                            for intr in task.interrupts:
                                decision = await self._request_approval_modal(str(intr.value))
                                bar.update_state("THINKING")
                                resume_input = Command(
                                    resume=decision.approved,
                                    redirect_args=decision.redirect_args,
                                    reason=decision.reason,
                                )
                                self._active_turn_task = asyncio.create_task(
                                    self._run_graph_stream(resume_input, feed)
                                )
                                await self._active_turn_task
                                self._active_turn_task = None

                # Recompile graph if new custom tools were created
                current_state = self._agent_graph.get_state(self._agent_config)
                if hasattr(current_state, "values"):
                    new_custom = set(current_state.values.get("custom_tool_names", []))
                    if new_custom - self._known_custom_tools:
                        self._known_custom_tools = new_custom
                        self._agent_graph = self._build_graph(custom_tools=get_custom_tools())
                        feed.add_message("Graph recompiled with new custom tools.", "info")

                self._persist_session_state()

            except asyncio.CancelledError:
                feed.flush_stream()
                feed.add_message("Turn cancelled by operator.", "warning")
            except Exception as exc:
                logger.exception("Agent loop error")
                feed.add_message(f"Error: {exc}", "error")
            finally:
                self._active_turn_task = None
                self._turn_in_progress = False
                bar.update_state("PAUSED" if self.paused else "IDLE")

    # ------------------------------------------------------------------
    # Key binding actions
    # ------------------------------------------------------------------

    def _cancel_active_turn(self, *, hard: bool) -> None:
        feed = self.query_one(ActivityFeed)
        if self._active_turn_task is not None and not self._active_turn_task.done():
            if hard:
                self._active_turn_task.cancel()
            else:
                if not self.paused:
                    self.action_toggle_pause()
                feed.add_message(
                    "Paused active turn. Press Ctrl+C again within 2s to hard-cancel, or Ctrl+P to resume.",
                    "warning",
                )
        elif hard:
            feed.add_message("No active turn to cancel.", "info")

    def action_interrupt_turn(self) -> None:
        now = time.monotonic()
        if now - self._last_ctrl_c_ts <= 2.0:
            self._last_ctrl_c_ts = 0.0
            self._cancel_active_turn(hard=True)
        else:
            self._last_ctrl_c_ts = now
            self._cancel_active_turn(hard=False)

    def action_soft_interrupt(self) -> None:
        if self._turn_in_progress and not self.paused:
            self.action_toggle_pause()

    def action_toggle_pause(self) -> None:
        self.paused = not self.paused
        bar = self.query_one(StatusBar)
        bar.update_pause(self.paused)
        feed = self.query_one(ActivityFeed)
        if self.paused:
            self._resume_event.clear()
            bar.update_state("PAUSED")
            feed.add_message("Agent PAUSED. Type /resume or Ctrl+P to continue.", "warning")
        else:
            self._resume_event.set()
            bar.update_state("THINKING" if self._turn_in_progress else "IDLE")
            feed.add_message("Agent RESUMED.", "info")

    def action_toggle_transcript(self) -> None:
        self.transcript_mode = not self.transcript_mode
        self.query_one(ActivityFeed).set_transcript_mode(self.transcript_mode)
        self.query_one(StatusBar).update_view_mode(self.transcript_mode)

    def action_feed_scroll_up(self) -> None:
        self.query_one(ActivityFeed).scroll_up(animate=False)

    def action_feed_scroll_down(self) -> None:
        self.query_one(ActivityFeed).scroll_down(animate=False)

    def action_feed_page_up(self) -> None:
        feed = self.query_one(ActivityFeed)
        feed.scroll_relative(y=-feed.size.height, animate=False)

    def action_feed_page_down(self) -> None:
        feed = self.query_one(ActivityFeed)
        feed.scroll_relative(y=feed.size.height, animate=False)

    def action_feed_home(self) -> None:
        self.query_one(ActivityFeed).scroll_home(animate=False)

    def action_feed_end(self) -> None:
        self.query_one(ActivityFeed).scroll_end(animate=False)

    def action_request_quit(self) -> None:
        self.push_screen(QuitScreen())

    def action_show_help(self) -> None:
        self.push_screen(HelpScreen())

    # ------------------------------------------------------------------
    # Public helpers for the agent loop
    # ------------------------------------------------------------------

    async def get_user_input(self) -> str:
        """Called by agent loop to get next user input."""
        return await self._user_input_queue.get()

    def submit_input(self, text: str) -> None:
        """Called by InputBar when user submits."""
        if text.startswith("/"):
            self._handle_slash_command(text)
            return
        self._user_input_queue.put_nowait(text)
        bar = self.query_one(StatusBar)
        bar.update_queue(self._user_input_queue.qsize())
        if self._turn_in_progress:
            self.query_one(ActivityFeed).add_message(
                f"[Queued #{self._user_input_queue.qsize()}] {text}", "info"
            )
