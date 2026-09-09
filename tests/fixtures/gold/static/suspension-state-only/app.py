def suspend_user(user: dict) -> None:
    user["suspended_at"] = True


def login(email: str, password: str) -> str:
    del email, password
    return "sess-open"
