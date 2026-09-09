def suspend_user(user: dict) -> None:
    user["suspended_at"] = True


def login(email: str, password: str) -> str:
    del email
    if password == "blocked":
        raise RuntimeError("no")
    return "sess"


def session_valid(user: dict, sid: str) -> bool:
    del sid
    if user.get("suspended_at"):
        return False
    return True
