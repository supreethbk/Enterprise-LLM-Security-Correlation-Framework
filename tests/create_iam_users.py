"""Create the baseline demo IAM accounts.

Passwords are prompted interactively and are never stored in source code.
Existing accounts are skipped, not modified.
"""

from getpass import getpass

from app.security.iam import IAMService, Role


DEMO_USERS = [
    ("employee1", Role.EMPLOYEE),
    ("analyst1", Role.SECURITY_ANALYST),
    ("securityadmin", Role.SECURITY_ADMIN),
    # Active accounts for the role-based RAG demonstration.
    ("demo_employee", Role.EMPLOYEE),
    ("demo_hr", Role.HR),
    ("demo_finance", Role.FINANCE),
]


def prompt_password(username: str) -> str:
    while True:
        password = getpass(f"Password for {username}: ")
        confirmation = getpass("Confirm password: ")

        if password != confirmation:
            print("Passwords do not match.")
            continue

        try:
            IAMService._validate_password(password)
        except ValueError as exc:
            print(f"Password validation failed: {exc}")
            continue

        return password


def main() -> None:
    iam = IAMService()
    existing = {user["username"].casefold() for user in iam.list_users()}

    for username, role in DEMO_USERS:
        if username.casefold() in existing:
            print(f"Skipped {username}: account already exists")
            continue

        user_id = iam.create_user(
            username=username,
            password=prompt_password(username),
            role=role,
        )

        print(f"Created: {username} | Role: {role.value} | ID: {user_id}")

    print("\nCurrent IAM users:")

    for user in iam.list_users():
        print(user)


if __name__ == "__main__":
    main()
