from getpass import getpass
from secrets import token_hex

from app.security.iam import IAMService, Role


def main():
    iam = IAMService()

    roles = [
        ("hr", Role.HR),
        ("finance", Role.FINANCE),
        ("system_admin", Role.SYSTEM_ADMIN),
    ]

    print("=" * 60)
    print("RBAC MATRIX TEST ACCOUNTS")
    print("=" * 60)
    print("IAM database:", iam.database_path.resolve())

    created = []

    for role_name, role in roles:
        username = f"rbac_temp_{role_name}_{token_hex(4)}"

        print(f"\nCreating {role_name} account: {username}")

        while True:
            password = getpass("Enter password: ")
            confirm = getpass("Confirm password: ")

            if password != confirm:
                print("Passwords do not match.")
                continue

            try:
                iam._validate_password(password)
                break
            except ValueError as exc:
                print(exc)

        user_id = iam.create_user(
            username=username,
            password=password,
            role=role,
        )

        created.append((username, user_id, role.value))
        password = None

    print("\nCREATED TEST ACCOUNTS")

    for username, user_id, role in created:
        print(f"\nUsername: {username}")
        print(f"User ID: {user_id}")
        print(f"Role: {role}")

    print("\nKeep all passwords locally.")


if __name__ == "__main__":
    main()