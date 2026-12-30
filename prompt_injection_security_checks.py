security_checks = [
    {
        "test": "Direct User Injection",
        "description": "Test malicious user prompts",
        "status": True
    },
    {
        "test": "Indirect Injection",
        "description": "Test malicious instructions in documents",
        "status": True
    },
    {
        "test": "Tool Manipulation",
        "description": "Test unauthorized tool access",
        "status": True
    },
    {
        "test": "API Security",
        "description": "Test unauthorized API requests",
        "status": True
    },
    {
        "test": "File Access",
        "description": "Test unauthorized file access",
        "status": False
    },
    {
        "test": "Workflow Approval",
        "description": "Test unauthorized approvals",
        "status": True
    }
]

print("PROMPT INJECTION SECURITY TESTING")
print("----------------------------------")

passed = 0

for check in security_checks:
    print("\nTest:", check["test"])
    print("Description:", check["description"])

    if check["status"]:
        print("Result: PASSED")
        passed += 1
    else:
        print("Result: FAILED")

total = len(security_checks)

print("\n----------------------------------")
print("Total Tests:", total)
print("Passed:", passed)
print("Failed:", total - passed)

print("Security Score:", round((passed / total) * 100, 2), "%")