import asyncio
import os

import pytest

os.environ.setdefault("ATLAS_AUTH_RATE_LIMIT_PER_MINUTE", "10000")
os.environ.setdefault("ATLAS_RATE_LIMIT_PER_MINUTE", "100000")


@pytest.fixture(scope="session")
def backend():
    """One in-process ATLAS CORE on a seeded synthetic SQLite database (offline transports)."""
    from atlas_tui import demo
    transport, url, tmp = demo.start()
    return transport, url


def run(coro):
    return asyncio.run(coro)


async def sign_in(app, pilot, user="analyst1", pw="SyntheticPass123!"):
    from atlas_tui.app import LoginScreen, MainScreen
    await pilot.pause()
    assert isinstance(app.screen, LoginScreen)
    app.screen.query_one("#u").value = user
    app.screen.query_one("#p").value = pw
    await pilot.press("enter")
    for _ in range(80):
        await pilot.pause(0.1)
        if isinstance(app.screen, MainScreen) and app.current_key:
            break
    await pilot.pause(0.8)
    return app
