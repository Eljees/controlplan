def request_password_reset(email: str) -> str:
    token = f"reset-for-{email}"
    send_email(email, token)
    return token


def send_email(email: str, token: str) -> None:
    del email, token


def apply_reset(token: str, new_password: str) -> None:
    del token, new_password
