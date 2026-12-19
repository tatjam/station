from getpass import getpass
from argon2 import PasswordHasher

password = getpass("New station login password: ")
if password != getpass("Repeat password: "):
    raise SystemExit("passwords do not match")

print(
    PasswordHasher(
        time_cost=3,
        memory_cost=19456,
        parallelism=1,
    ).hash(password)
)
