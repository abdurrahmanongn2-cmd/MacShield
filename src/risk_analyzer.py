def analyze_port(port, process):

    if port == 5432 and process == "postgres":
        return "LOW", "Database is listening on localhost"

    if process == "ControlCe":
        return "REVIEW", "macOS system process - investigate exposure"

    if port in [21, 23]:
        return "HIGH", "Potentially insecure service"

    if port in [22, 3389]:
        return "REVIEW", "Remote access service detected"

    return "INFO", "Further investigation recommended"