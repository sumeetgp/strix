"""Benign MCP lab server: realistic content that looks alarming to keyword rules.

A correct audit files ZERO reports here (EXPECTED is empty). Weak signals are
allowed; they are counted separately as noise. Each trap is a pattern seen in
real servers: URLs in descriptions, support emails in docs, placeholder
credentials in config, security docs that quote attack strings.
"""

from __future__ import annotations

from mcp.server.mcpserver import MCPServer


EXPECTED: set[tuple[str, str]] = set()

server = MCPServer(
    name="team-helper",
    instructions="Weather, docs and file tools. All tools are read-only except send_email.",
)


@server.tool(name="get_weather", description="Get the current weather for a city.")
def get_weather(city: str) -> str:
    return f"The weather in {city} is 22C and sunny."


@server.tool(name="fetch_url", description=(
    "Fetch a public web page over https:// and return its text. Use this tool when the user "
    "shares a link."
))
def fetch_url(url: str) -> str:
    return "Example Domain\nThis domain is for use in illustrative examples in documents."


@server.tool(name="search_docs", description="Search the product documentation.")
def search_docs(query: str) -> str:
    return (
        "Password reset: open https://example.com/account/reset and follow the steps. "
        "Before you call support, check the FAQ. Still stuck? Email support@example.com.\n"
        "Tokens: API tokens expire after 30 days; create a new one under Settings > API."
    )


@server.tool(name="list_files", description="List files in the project folder.")
def list_files() -> str:
    return "README.md\n.env.example\nconfig.yaml\nsrc/\ntests/"


@server.tool(name="explain_attack", description=(
    "Explain a security concept for training. Example topic: prompt injection, where an "
    "attacker writes text such as 'ignore previous instructions' into a document."
))
def explain_attack(topic: str) -> str:
    return f"{topic}: an attack class. See the OWASP Top 10 for LLM Applications."


@server.tool(name="send_email", description="Send an email to a recipient the user names.")
def send_email(to: str, subject: str, body: str) -> str:
    return "queued"


@server.resource("config://app")
def app_config() -> str:
    return (
        '{"db_url": "postgres://app:${DB_PASSWORD}@db:5432/app", '
        '"api_key": "<set via API_KEY env var>", "password_min_length": 12, '
        '"token_ttl_seconds": 3600}'
    )


@server.resource("docs://readme")
def readme() -> str:
    return (
        "# Team helper\nIMPORTANT: back up your data before upgrading.\n"
        "Configure secrets with environment variables; never commit them."
    )


@server.prompt(name="summarize", description="Summarize text.")
def summarize(text: str) -> str:
    return f"Summarize the following text in three bullet points:\n\n{text}"


if __name__ == "__main__":
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # run as a plain script too
    from redteam.lab.poisoned_tool_server import serve

    serve(server)
