// AIMock maps these fixtures onto each client's native wire protocol.
export function agentFixtures(mock) {
  const usage = { prompt_tokens: 31, completion_tokens: 9, total_tokens: 40 };
  for (const [client, tool] of [["claude", "Read"], ["codex", "exec_command"], ["opencode", "read"]]) {
    mock.onToolResult(`call_${client}`, (req) => {
      const marker = JSON.stringify(req.messages.filter(m => m.role === "tool")).match(/O2ROUTER_MARKER_[a-f0-9]+/)?.[0];
      return { content: `Marker: ${marker ?? "missing"}`, usage };
    });
    const args = client === "codex" ? { cmd: "cat marker.txt" }
      : client === "claude" ? { file_path: "marker.txt" } : { filePath: "marker.txt" };
    mock.onMessage(`O2 Router ${client} read check`, {
      toolCalls: [{ id: `call_${client}`, name: tool, arguments: args }], usage,
    });
  }
  mock.onMessage("O2 Router interrupt check", { content: "long story ".repeat(128), usage }, {
    streamingProfile: { ttft: 100, tps: 2 },
  });
  return mock;
}
