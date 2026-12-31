"""Who is calling. Identity always comes from the signed token, never from the model or request body."""

import time
from dataclasses import dataclass

import jwt

ISSUER = "helpdesk-demo"
AUDIENCE = "agent-security-gateway"
ROLES = ("employee", "manager", "it_admin")

# Made-up employees for the demo sign-in page. They match db/init/02-helpdesk.sql.
DEMO_USERS = {
    "E1001": {"name": "Maya Chen", "role": "manager", "manager": None},
    "E1002": {"name": "Sam Rivera", "role": "employee", "manager": "E1001"},
    "E1003": {"name": "Dana Okafor", "role": "it_admin", "manager": "E1001"},
    "E1004": {"name": "Alex Petrov", "role": "employee", "manager": "E1001"},
}


class AuthError(Exception):
    pass


@dataclass(frozen=True)
class Principal:
    id: str
    name: str
    role: str
    manager: str | None


def issue_demo_token(user_id: str, secret: str, ttl_seconds: int = 3600) -> str:
    user = DEMO_USERS[user_id]
    now = int(time.time())
    claims = {"sub": user_id, **user, "iss": ISSUER, "aud": AUDIENCE, "iat": now, "exp": now + ttl_seconds}
    return jwt.encode(claims, secret, algorithm="HS256")


def verify(authorization: str | None, secret: str) -> Principal:
    scheme, _, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise AuthError("Missing bearer token.")
    try:
        claims = jwt.decode(
            token,
            secret,
            algorithms=["HS256"],
            audience=AUDIENCE,
            issuer=ISSUER,
            options={"require": ["exp", "iat", "sub", "aud", "iss"]},
        )
    except jwt.PyJWTError as exc:
        raise AuthError("Invalid or expired token.") from exc
    if claims.get("role") not in ROLES:
        raise AuthError("Unknown role.")
    return Principal(claims["sub"], claims.get("name", ""), claims["role"], claims.get("manager"))
