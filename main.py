
import hashlib
import ipaddress
import re
from urllib.parse import urlparse


def password_checker():
    print("\n--- Password Strength Checker ---")
    password = input("Enter password: ")

    checks = [
        len(password) >= 8,
        bool(re.search(r"[A-Z]", password)),
        bool(re.search(r"[a-z]", password)),
        bool(re.search(r"\d", password)),
        bool(re.search(r"[^A-Za-z0-9]", password))
    ]

    score = sum(checks)

    levels = {
        0: "Very Weak",
        1: "Very Weak",
        2: "Weak",
        3: "Moderate",
        4: "Strong",
        5: "Very Strong"
    }

    print(f"\nPassword strength: {levels[score]}")
    print(f"Security score: {score}/5")

    if score < 4:
        print("Tip: Use a longer password with mixed characters.")


def hash_generator():
    print("\n--- SHA-256 Hash Generator ---")
    text = input("Enter text: ")

    result = hashlib.sha256(
        text.encode("utf-8")
    ).hexdigest()

    print("\nSHA-256:", result)


def ip_checker():
    print("\n--- IP Address Checker ---")
    address = input("Enter IP address: ")

    try:
        ip = ipaddress.ip_address(address)

        print("Valid IP address!")
        print("Version:", ip.version)
        print("Private:", ip.is_private)
        print("Global:", ip.is_global)
        print("Loopback:", ip.is_loopback)

    except ValueError:
        print("Invalid IP address!")


def url_checker():
    print("\n--- Basic URL Security Checker ---")
    url = input("Enter URL: ").strip()

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname

        if not hostname:
            print("Invalid URL!")
            return

        print("\nURL:", url)
        print("HTTPS:", parsed.scheme == "https")

        warnings = []

        if parsed.scheme != "https":
            warnings.append("Connection does not use HTTPS.")

        if "@" in parsed.netloc:
            warnings.append("URL contains an @ symbol.")

        try:
            ipaddress.ip_address(hostname)
            warnings.append("URL uses an IP address instead of a domain.")
        except ValueError:
            pass

        if hostname.startswith("xn--") or ".xn--" in hostname:
            warnings.append("Domain may use internationalized characters.")

        if warnings:
            print("\nWarnings:")
            for warning in warnings:
                print("-", warning)
        else:
            print("\nNo basic warning patterns detected.")

        print("\nNote: This is a basic checker, not a guarantee that a URL is safe.")

    except ValueError:
        print("Invalid URL!")


def cybersecurity_quiz():
    questions = [
        {
            "question": "What does HTTPS protect?",
            "options": [
                "A. Data in transit",
                "B. Computer hardware",
                "C. Screen brightness"
            ],
            "answer": "A"
        },
        {
            "question": "Which algorithm generates a SHA-256 hash?",
            "options": [
                "A. AES",
                "B. SHA-256",
                "C. FTP"
            ],
            "answer": "B"
        },
        {
            "question": "What does a firewall do?",
            "options": [
                "A. Edits photos",
                "B. Controls network traffic",
                "C. Creates passwords"
            ],
            "answer": "B"
        }
    ]

    score = 0

    print("\n--- Cybersecurity Quiz ---")

    for question in questions:
        print("\n" + question["question"])

        for option in question["options"]:
            print(option)

        answer = input("Your answer: ").strip().upper()

        if answer == question["answer"]:
            print("Correct!")
            score += 1
        else:
            print("Incorrect!")

    print(f"\nYour score: {score}/{len(questions)}")


def main():
    while True:
        print("\n" + "=" * 40)
        print("     UZBEK CYBERSECURITY TOOLKIT")
        print("=" * 40)
        print("1. Password Strength Checker")
        print("2. SHA-256 Hash Generator")
        print("3. IP Address Checker")
        print("4. Basic URL Security Checker")
        print("5. Cybersecurity Quiz")
        print("0. Exit")

        choice = input("\nSelect an option: ").strip()

        if choice == "1":
            password_checker()
        elif choice == "2":
            hash_generator()
        elif choice == "3":
            ip_checker()
        elif choice == "4":
            url_checker()
        elif choice == "5":
            cybersecurity_quiz()
        elif choice == "0":
            print("Thank you for using the toolkit!")
            break
        else:
            print("Invalid choice. Please try again.")


if __name__ == "__main__":
    main()
