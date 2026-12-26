# agent-guard
A small rule-based guard for AI agents. It checks text and tool calls for leaked secrets,
likely prompt injection and tools that are not on an allow list.

Run tests: `python -m unittest -v`

```python
from agentguard import check_tool_call
check_tool_call("send_email", {"body": "hi"}, allowed={"search"})
```

## Limits
- Regex rules miss reworded, encoded or non-English attacks.
- It can flag harmless text that quotes an attack.
- It is a learning prototype, not production protection.

## Next steps
- Measure catches and false alarms on a labelled set of prompts.
- Connect it to a real agent's tool-calling loop.
