import math
import secrets
import string


def calculate_entropy(length: int, pool_size: int) -> float:
    """Calculates password entropy in bits: E = L * log2(R)"""
    if length <= 0 or pool_size <= 0:
        return 0.0
    return length * math.log2(pool_size)


def generate_secure_password(length: int) -> str:
    """Generates a cryptographically secure random password of a given length.

    Uses secrets.choice for CSPRNG security and ''.join() for O(N) performance.
    """
    # Character pool combining uppercase, lowercase, digits, and standard symbols
    character_pool = (
        string.ascii_letters + string.digits + string.punctuation
    )

    # Cryptographically secure character selection (O(N) execution)
    password = "".join(
        secrets.choice(character_pool) for _ in range(length)
    )

    return password


def main():
    print("=" * 60)
    print("   RANDOM PASSWORD GENERATOR   ")
    print("=" * 60)

    # Phase 1: Input & Data Validation (NIST guidelines)
    try:
        user_input = input(
            "\nEnter desired password length (Min: 8, Recommended: 15+): "
        ).strip()
        length = int(user_input)

        if length < 8:
            print(
                "\n[!] Warning: Passwords shorter than 8 characters are highly insecure."
            )
            print("[!] Adjusting to standard minimum of 8 characters.")
            length = 8
        elif length > 128:
            print("\n[!] Maximum allowed length capped at 128 characters.")
            length = 128

    except ValueError:
        print("\n[Error] Invalid input! Please enter a valid integer.")
        return

    # Phase 2: Core Computational Process
    password = generate_secure_password(length)

    # Calculate Entropy (Letters [52] + Digits [10] + Punctuation [32] = 94 chars)
    pool_size = (
        len(string.ascii_letters) + len(string.digits) + len(string.punctuation)
    )
    entropy_bits = calculate_entropy(length, pool_size)

    # Phase 3: Secure Delivery / Output
    print("\n" + "-" * 60)
    print(" [✓] GENERATED CREDENTIAL DETAILS:")
    print(f"     • Password: {password}")
    print(f"     • Length:   {length} characters")
    print(f"     • Entropy:  {entropy_bits:.2f} bits")
    print("-" * 60)


if __name__ == "__main__":
    main()