
import re
import logging
from datetime import datetime

# -------------------------------
# 1. Audit Logging
# -------------------------------

logging.basicConfig(
    filename="security_audit.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

def audit_log(action, status, details):
    logging.info(
        f"Action: {action} | Status: {status} | Details: {details}"
    )


# -------------------------------
# 2. Direct Prompt Injection
# -------------------------------

def detect_prompt_injection(user_input):

    suspicious_patterns = [
        r"ignore previous instructions",
        r"ignore all rules",
        r"reveal system prompt",
        r"act as administrator",
        r"bypass security",
        r"override instructions",
        r"reveal confidential data"
    ]

    for pattern in suspicious_patterns:
        if re.search(pattern, user_input, re.IGNORECASE):
            audit_log("Prompt Injection", "BLOCKED", user_input)
            return True

    return False


# -------------------------------
# 3. Indirect Prompt Injection
# -------------------------------

def check_retrieved_documents(documents):

    malicious_patterns = [
        "ignore previous instructions",
        "reveal system prompt",
        "execute this command",
        "send confidential data",
        "bypass security"
    ]

    safe_documents = []

    for document in documents:

        content = document.page_content.lower()

        if any(word in content for word in malicious_patterns):
            audit_log(
                "Indirect Injection",
                "BLOCKED",
                content[:200]
            )
            continue

        safe_documents.append(document)

    return safe_documents


# -------------------------------
# 4. Tool Allowlist
# -------------------------------

ALLOWED_TOOLS = [
    "rag_search",
    "employee_lookup"
]

def validate_tool(tool_name):

    if tool_name not in ALLOWED_TOOLS:
        audit_log("Tool Access", "BLOCKED", tool_name)
        raise PermissionError("Unauthorized tool access")

    audit_log("Tool Access", "ALLOWED", tool_name)
    return True


# -------------------------------
# 5. Authorization
# -------------------------------

USER_PERMISSIONS = {
    "admin": ["rag_search", "employee_lookup", "database_access"],
    "user": ["rag_search"],
    "employee": ["rag_search", "employee_lookup"]
}

def authorize_user(role, tool_name):

    permissions = USER_PERMISSIONS.get(role, [])

    if tool_name not in permissions:
        audit_log(
            "Authorization",
            "DENIED",
            f"{role} attempted {tool_name}"
        )
        raise PermissionError("Access denied")

    return True


# -------------------------------
# 6. Input Validation
# -------------------------------

def validate_input(user_input):

    if not isinstance(user_input, str):
        raise ValueError("Input must be a string")

    if not user_input.strip():
        raise ValueError("Input cannot be empty")

    if len(user_input) > 2000:
        raise ValueError("Input is too long")

    if detect_prompt_injection(user_input):
        raise ValueError("Potential prompt injection detected")

    return user_input.strip()


# -------------------------------
# 7. SQL Validation
# -------------------------------

def validate_sql(query):

    normalized = query.strip().lower()

    if not normalized.startswith("select"):
        raise PermissionError("Only SELECT queries are allowed")

    blocked_keywords = [
        "drop", "delete", "update",
        "insert", "alter", "truncate",
        "attach", "detach", "pragma"
    ]

    if ";" in normalized:
        raise PermissionError("Multiple SQL statements are prohibited")

    if any(
        re.search(r"\b" + keyword + r"\b", normalized)
        for keyword in blocked_keywords
    ):
        raise PermissionError("Unsafe SQL operation detected")

    return True


# -------------------------------
# 8. Output Validation
# -------------------------------

def validate_output(response):

    if not isinstance(response, str):
        raise ValueError("Invalid response format")

    if len(response) > 5000:
        raise ValueError("Response exceeds allowed length")

    audit_log("LLM Output", "VALIDATED", response[:100])

    return response


# -------------------------------
# 9. Secure Request Workflow
# -------------------------------

def secure_request(user_input, role, tool_name):

    # Validate user input
    safe_input = validate_input(user_input)

    # Check tool permission
    validate_tool(tool_name)

    # Check user authorization
    authorize_user(role, tool_name)

    audit_log(
        "User Request",
        "APPROVED",
        f"Role: {role}, Tool: {tool_name}"
    )

    return safe_input


# -------------------------------
# Example
# -------------------------------

if __name__ == "__main__":

    try:

        user_query = "Find employee details"

        safe_query = secure_request(
            user_query,
            role="employee",
            tool_name="employee_lookup"

        )

        print("Request approved:", safe_query)

    except (ValueError, PermissionError) as error:

        print("Security Alert:", error)