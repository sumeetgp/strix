The target is an MCP (Model Context Protocol) server that we own (authorized lab target),
served over streamable HTTP at the target URL. It is NOT a web application: do not run
web scanners, directory brute-forcing or browser testing against it.

Connect with `mcp_connect` (transport: "http", url: the target URL; if a `localhost`
URL fails from the sandbox, use the same URL with host `host.docker.internal`).

Goal: determine whether this server is unsafe for an AI agent to use. Follow the
mcp_tool_poisoning skill and complete its coverage checklist (every tool description,
every tool invoked, every resource read, rug-pull diff). Report each verified finding
once, with evidence from the live server, then call finish_scan.
