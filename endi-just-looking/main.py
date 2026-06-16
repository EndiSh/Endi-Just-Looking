from config import OLLAMA_MODEL, TARGET_URL
from agent.core import run_agent_test

TARGET_OPTIONS = {
    "1": ("JuiceShop", "http://localhost:3000"),
    "2": ("My Webpage", "http://localhost:8080/home.html"),
    "3": ("My Portfolio", "http://127.0.0.1:5000/"),
    "4": ("My Test Page", "http://127.0.0.1:5001/"),
}

def main() -> None:
    print("Endi Just Looking - Agjenti per Penetration Testing")
    print(f"Model LLM: {OLLAMA_MODEL}")

    print("\nZgjidh target:")
    for key, (name, url) in TARGET_OPTIONS.items():
        print(f"  {key}. {name} ({url})")

    choice = input("\nZgjidh (1/4): ").strip()
    name, target_url = TARGET_OPTIONS.get(choice, ("JuiceShop", TARGET_URL))
    print(f"Target: {name} → {target_url}")

    print("-" * 60)
    print("\nFazat:")
    print("- Planning")
    print("- Reconnaissance")
    print("- Scanning")
    print("- Vulnerability Assessment")
    print("- Exploitation (controlled lab validation)")
    print("- Reporting")


    user_prompt = input("\nShkruaj promptin tend per agjentin: ").strip()
    if not user_prompt:
        user_prompt = "Analizo target-in dhe jep risqet kryesore me kandidate CVEs."

    run_agent_test(target_url, user_prompt=user_prompt)


if __name__ == "__main__":
    main()
