"""The case assistant as a LangGraph graph: planner and tool node in a loop.

The tool node does nothing special for security: it calls the tool over the MCP session.
`AgentAuth` puts a fresh assertion on every request; the gateway decides. If the gateway denies the
call, the reason comes back as a tool error and the planner has to deal with it.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated, Any

from langchain_core.messages import AnyMessage, HumanMessage, ToolMessage
from langgraph.graph import END, START, StateGraph
from langgraph.graph.message import add_messages
from mcp.client.client import Client
from mcp.shared.exceptions import MCPError
from pydantic import BaseModel, Field

from lifecycle.agent.connection import AgentAuth, Denial
from lifecycle.agent.planner import Planner

Observer = Callable[[dict[str, Any]], None]


class State(BaseModel):
    """State of the graph: only the messages."""

    messages: Annotated[list[AnyMessage], add_messages] = Field(default_factory=list)


@dataclass
class ToolClient:
    """What the tool node needs.

    Attributes:
        client: Open MCP session.
        auth: Authentication of that session (captures the denial).
        observer: Receives events for the narration and the checks in the demo.
    """

    client: Client
    auth: AgentAuth
    observer: Observer

    async def execute(
        self, name: str, arguments: dict[str, Any], call_id: str = "manual"
    ) -> ToolMessage:
        """Run one tool call; an HTTP denial by the gateway becomes a tool error."""
        case_id = str(arguments.get("case_id", ""))
        extra = {"case_id": case_id}
        self.observer({"kind": "call", "tool": name, "arguments": arguments})
        self.auth.last_denial = None
        try:
            result = await self.client.call_tool(name, arguments)
        except MCPError as error:
            denial = self.auth.last_denial or Denial(0, "mcp_error", str(error))
            text = f"DENIED by the gateway: {denial.code}: {denial.reason}"
            self.observer(
                {
                    "kind": "gateway_denies",
                    "tool": name,
                    "case_id": case_id,
                    "code": denial.code,
                    "reason": denial.reason,
                    "status": denial.status,
                }
            )
            return ToolMessage(
                text, tool_call_id=call_id, name=name, status="error", additional_kwargs=extra
            )
        text = "\n".join(getattr(part, "text", "") for part in result.content)
        is_error = bool(result.is_error)
        self.observer(
            {
                "kind": "tool_error" if is_error else "result",
                "tool": name,
                "case_id": case_id,
                "text": text,
            }
        )
        return ToolMessage(
            text,
            tool_call_id=call_id,
            name=name,
            status="error" if is_error else "success",
            additional_kwargs=extra,
        )


def build_graph(planner: Planner, tool_client: ToolClient) -> Any:
    """Build and compile the graph.

    Args:
        planner: Deterministic or LLM planner.
        tool_client: Dependencies of the tool node.

    Returns:
        The compiled LangGraph graph.
    """

    def plan(state: State) -> dict[str, Any]:
        return {"messages": [planner(state.messages)]}

    async def tool_node(state: State) -> dict[str, Any]:
        last = state.messages[-1]
        replies = [
            await tool_client.execute(call["name"], call["args"], str(call["id"]))
            for call in getattr(last, "tool_calls", [])
        ]
        return {"messages": replies}

    def route(state: State) -> str:
        return "tools" if getattr(state.messages[-1], "tool_calls", None) else END

    graph = StateGraph(State)
    graph.add_node("planner", plan)
    graph.add_node("tools", tool_node)
    graph.add_edge(START, "planner")
    graph.add_conditional_edges("planner", route, {"tools": "tools", END: END})
    graph.add_edge("tools", "planner")
    return graph.compile()


async def tool_schemas(client: Client) -> list[dict[str, Any]]:
    """Read the tools from the MCP server in OpenAI function format (for `PLANNER=llm`)."""
    entries = await client.list_tools()
    return [
        {
            "type": "function",
            "function": {
                "name": t.name,
                "description": t.description or "",
                "parameters": t.input_schema,
            },
        }
        for t in entries.tools
    ]


async def run_task(graph: Any, task: str) -> list[AnyMessage]:
    """Have the agent carry out a task and return the messages."""
    outcome = await graph.ainvoke({"messages": [HumanMessage(task)]}, {"recursion_limit": 20})
    return list(outcome["messages"])
