"""Memory ceiling for analysis subprocesses that parse untrusted content."""

MEMORY_LIMIT = 1024 * 1024 * 1024


def limit_memory(limit=MEMORY_LIMIT):
    """Make a runaway parser fail instead of exhausting the machine.

    Linux enforces this on heap and private mappings. Windows has no resource
    module, and other systems may ignore or refuse the limit.
    """
    try:
        import resource

        _, hard = resource.getrlimit(resource.RLIMIT_DATA)
        if hard != resource.RLIM_INFINITY:
            limit = min(limit, hard)
        resource.setrlimit(resource.RLIMIT_DATA, (limit, hard))
    except (ImportError, OSError, ValueError):
        pass
