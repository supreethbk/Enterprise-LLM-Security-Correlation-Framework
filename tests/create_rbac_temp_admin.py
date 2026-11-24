from getpass import getpass
from secrets import token_hex

from app.security.iam import IAMService, Role


def main():

    iam_service = IAMService()

    username = f"rbac_temp_admin_{token_hex(4)}"

    print("=" * 60)
    print("TEMPORARY SECURITY ADMIN CREATION")
    print("=" * 60)

    print(f"Username: {username}")
    print(f"IAM database: {iam_service.database_path.resolve()}")

    while True:

        password = getpass("Enter password: ")
        confirmation = getpass("Confirm password: ")

        if not password:
            print("Password cannot be empty.")
            continue

        if password != confirmation:
            print("Passwords do not match.")
            continue

        try:
            iam_service._validate_password(password)
        except ValueError as exc:
            print(f"Password validation failed: {exc}")
            continue

        break

    user_id = iam_service.create_user(
        username=username,
        password=password,
        role=Role.SECURITY_ADMIN,
    )

    print("\nTEMPORARY SECURITY ADMIN CREATED")
    print(f"Username: {username}")
    print(f"User ID: {user_id}")
    print("Role: security_admin")
    print("Status: active")

    password = None

    print("\nKeep the credentials locally.")
    print("Do not share the password.")


if __name__ == "__main__":
    main()