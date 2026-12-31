"""Short-lived state in Redis: rate limits, token budgets, taint, masked values and the kill switch.

Session keys include the user's ID, so one user can never touch another user's session.
"""

import hashlib
from datetime import UTC, datetime

from redis.asyncio import Redis

_KILL_SWITCH = "killswitch"

# Counts one event and returns the new total. The expiry is set in the same step.
_COUNT = """
local n = redis.call('INCR', KEYS[1])
if n == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
return n
"""

# Reserves tokens before the model is called, so parallel requests cannot overspend together.
# Returns 0 on success, 1 if the daily budget is too low, 2 if the session budget is too low.
_RESERVE = """
local day = tonumber(redis.call('GET', KEYS[1]) or '0')
local session = tonumber(redis.call('GET', KEYS[2]) or '0')
local want = tonumber(ARGV[1])
if day + want > tonumber(ARGV[2]) then return 1 end
if session + want > tonumber(ARGV[3]) then return 2 end
redis.call('INCRBY', KEYS[1], want); redis.call('EXPIRE', KEYS[1], 172800)
redis.call('INCRBY', KEYS[2], want); redis.call('EXPIRE', KEYS[2], ARGV[4])
return 0
"""

# Replaces the reservation with what was really used.
_SETTLE = """
for i = 1, 2 do
  if redis.call('EXISTS', KEYS[i]) == 1 then redis.call('INCRBY', KEYS[i], ARGV[1]) end
end
return 0
"""

# Gives each private value a stable placeholder for the length of the session.
_PLACEHOLDER = """
local found = redis.call('HGET', KEYS[1], 'v:' .. ARGV[2])
if not found then
  local n = redis.call('HINCRBY', KEYS[1], 'n:' .. ARGV[1], 1)
  found = '<' .. ARGV[1] .. '_' .. n .. '>'
  redis.call('HSET', KEYS[1], 'v:' .. ARGV[2], found, 'p:' .. found, ARGV[2])
end
redis.call('EXPIRE', KEYS[1], ARGV[3])
return found
"""


class BudgetExceeded(Exception):
    pass


class State:
    def __init__(self, redis: Redis, session_ttl: int):
        self.redis = redis
        self.ttl = session_ttl

    @staticmethod
    def _key(kind: str, user: str, session: str) -> str:
        return f"{kind}:{user}:{hashlib.sha256(session.encode()).hexdigest()[:32]}"

    @staticmethod
    def _day_key(user: str) -> str:
        return f"tokens:day:{user}:{datetime.now(UTC):%Y%m%d}"

    async def kill_switch_on(self) -> bool:
        return bool(await self.redis.exists(_KILL_SWITCH))

    async def set_kill_switch(self, on: bool) -> None:
        # No expiry: only a person turns it back off.
        await (self.redis.set(_KILL_SWITCH, "1") if on else self.redis.delete(_KILL_SWITCH))

    async def requests_this_minute(self, user: str) -> int:
        minute = int(datetime.now(UTC).timestamp() // 60)
        return int(await self.redis.eval(_COUNT, 1, f"rpm:{user}:{minute}", 120))

    async def tool_calls_this_session(self, user: str, session: str) -> int:
        return int(await self.redis.eval(_COUNT, 1, self._key("calls", user, session), self.ttl))

    async def reserve_tokens(self, user: str, session: str, amount: int, day_limit: int, session_limit: int) -> str:
        """Returns the daily key used, so settling after midnight still adjusts the right day."""
        day_key = self._day_key(user)
        result = await self.redis.eval(
            _RESERVE, 2, day_key, self._key("tokens", user, session), amount, day_limit, session_limit, self.ttl
        )
        if int(result) == 1:
            raise BudgetExceeded("You have used today's token budget.")
        if int(result) == 2:
            raise BudgetExceeded("This conversation has used its token budget. Please start a new one.")
        return day_key

    async def settle_tokens(self, user: str, session: str, day_key: str, reserved: int, used: int) -> None:
        await self.redis.eval(_SETTLE, 2, day_key, self._key("tokens", user, session), used - reserved)

    async def tokens_used_today(self, user: str) -> int:
        return int(await self.redis.get(self._day_key(user)) or 0)

    async def taint(self, user: str, session: str) -> None:
        await self.redis.set(self._key("taint", user, session), "1", ex=self.ttl)

    async def is_tainted(self, user: str, session: str) -> bool:
        return bool(await self.redis.exists(self._key("taint", user, session)))

    async def placeholder(self, user: str, session: str, kind: str, value: str) -> str:
        found = await self.redis.eval(_PLACEHOLDER, 1, self._key("vault", user, session), kind, value, self.ttl)
        return found.decode() if isinstance(found, bytes) else found

    async def vault(self, user: str, session: str) -> dict[str, str]:
        items = await self.redis.hgetall(self._key("vault", user, session))
        return {k[2:]: v for k, v in items.items() if k.startswith("p:")}

    async def verdict(self, digest: str) -> bool:
        return bool(await self.redis.exists(f"guard-ok:{digest}"))

    async def remember_verdict(self, digest: str) -> None:
        await self.redis.set(f"guard-ok:{digest}", "1", ex=self.ttl)
