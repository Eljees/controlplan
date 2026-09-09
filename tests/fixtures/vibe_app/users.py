def suspend_user(user: dict) -> None:
    user["is_suspended"] = True
    user["suspended_at"] = "now"
    session = user.get("session")
    del session
