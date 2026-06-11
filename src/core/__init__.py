from core.config import setup_api_key, ALLOWED_TOPICS, BLOCKED_TOPICS


def __getattr__(name):
    """Lazy-load LLM utilities so non-LLM lab parts run without Google SDK."""
    if name == "chat_with_agent":
        from core.utils import chat_with_agent

        return chat_with_agent
    raise AttributeError(name)
