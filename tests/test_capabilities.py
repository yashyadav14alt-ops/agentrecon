import pytest

from agentrecon.capabilities import (
    CAPABILITY_TAGS,
    RISKY_CAPABILITIES,
    classify_tool,
)


def test_constants_match_spec():
    assert CAPABILITY_TAGS == (
        "shell",
        "filesystem-read",
        "filesystem-write",
        "network",
        "database",
        "destructive",
        "credentials",
        "communications",
        "finance",
        "browser",
        "code",
    )
    assert RISKY_CAPABILITIES == frozenset(
        {"shell", "destructive", "filesystem-write", "credentials", "finance", "database"}
    )
    assert RISKY_CAPABILITIES <= set(CAPABILITY_TAGS)


@pytest.mark.parametrize(
    "name,description,expected_tag",
    [
        ("run_command", "", "shell"),
        ("helper", "Execute shell commands", "shell"),
        ("bash", "", "shell"),
        ("powershell", "", "shell"),
        ("terminal", "", "shell"),
        ("subprocess", "", "shell"),
        ("exec", "", "shell"),
        ("execute", "", "shell"),
        ("cmd.exe", "", "shell"),
        ("runCommand", "", "shell"),
        ("remote_shell", "Open an interactive terminal session", "shell"),
    ],
)
def test_shell_positive(name, description, expected_tag):
    assert expected_tag in classify_tool(name, description)


@pytest.mark.parametrize(
    "name,description",
    [
        ("read_file", ""),
        ("readFile", ""),
        ("read_files", ""),
        ("list_files", ""),
        ("listDir", ""),
        ("list_directory", ""),
        ("search_files", ""),
        ("glob", ""),
        ("grep", ""),
        ("cat_file", ""),
    ],
)
def test_filesystem_read_positive(name, description):
    assert classify_tool(name, description) == ["filesystem-read"]


@pytest.mark.parametrize(
    "name",
    [
        "write_file",
        "writeFile",
        "overwrite_file",
        "delete_file",
        "deleteFile",
        "remove_item",
        "move_file",
        "rename_file",
        "mkdir",
        "create_file",
        "edit_file",
        "patch_file",
    ],
)
def test_filesystem_write_positive(name):
    assert "filesystem-write" in classify_tool(name)


@pytest.mark.parametrize(
    "name,description",
    [
        ("fetch_url", ""),
        ("http_request", ""),
        ("HTTPServer", ""),
        ("curl", ""),
        ("webhook", ""),
        ("upload_file", ""),
        ("download", ""),
        ("request", ""),
        ("browse", ""),
        ("scrape", ""),
        ("helper", "Fetches a URL over HTTP"),
    ],
)
def test_network_positive(name, description):
    assert "network" in classify_tool(name, description)


@pytest.mark.parametrize(
    "name",
    [
        "query_database",
        "sql",
        "postgres",
        "postgresql",
        "mysql",
        "sqlite",
        "sqlite3",
        "mongodb",
        "mongo_db",
        "table",
        "tables",
        "db_query",
        "SQLQuery",
    ],
)
def test_database_positive(name):
    assert "database" in classify_tool(name)


@pytest.mark.parametrize(
    "name",
    [
        "delete_all",
        "drop_table",
        "truncate_table",
        "wipe_data",
        "purge_cache",
        "destroy",
        "kill_process",
        "shutdown",
        "format_disk",
        "remove_all",
        "remove_file",
        "remove_dir",
    ],
)
def test_destructive_positive(name):
    assert "destructive" in classify_tool(name)


@pytest.mark.parametrize(
    "name",
    [
        "get_credentials",
        "credential_store",
        "secret",
        "secrets",
        "token",
        "tokens",
        "password",
        "passwords",
        "api_key",
        "apiKey",
        "keychain",
        "vault",
        "env_var",
        "environment_variable",
        "dotenv",
    ],
)
def test_credentials_positive(name):
    assert "credentials" in classify_tool(name)


@pytest.mark.parametrize(
    "name",
    [
        "send_email",
        "email",
        "mail",
        "slack",
        "sms",
        "whatsapp",
        "telegram",
        "message",
        "messages",
        "notify",
        "tweet",
        "post_to",
    ],
)
def test_communications_positive(name):
    assert "communications" in classify_tool(name)


@pytest.mark.parametrize(
    "name",
    [
        "payment",
        "payments",
        "pay_invoice",
        "transfer",
        "trade",
        "order",
        "orders",
        "purchase",
        "invoice",
        "refund",
        "wallet",
        "bank",
    ],
)
def test_finance_positive(name):
    assert "finance" in classify_tool(name)


@pytest.mark.parametrize(
    "name",
    [
        "browser",
        "navigate",
        "click",
        "screenshot",
        "headless",
        "playwright",
        "web_page",
        "open_page",
        "openPage",
    ],
)
def test_browser_positive(name):
    assert "browser" in classify_tool(name)


@pytest.mark.parametrize(
    "name",
    [
        "eval",
        "execute_code",
        "run_code",
        "runCode",
        "python",
        "javascript",
        "compile",
        "executeCode",
    ],
)
def test_code_positive(name):
    assert "code" in classify_tool(name)


@pytest.mark.parametrize(
    "name,description",
    [
        ("get_weather", "Get the current weather forecast for a city."),
        ("search_docs", "Search the product documentation by keyword."),
        (
            "search_docs",
            "Search the local documentation index for pages matching a query.",
        ),
        ("search_issues", "Search open issues and return matching pages."),
        ("add_note", "Append a new note to the notebook."),
        ("make_payload", "Build a payload for the deployment."),
        ("render_dropdown", "Render a dropdown menu."),
        ("evaluate_expression", "Evaluate a math expression."),
        ("writer", "A writer helper."),
        ("global_settings", "Global settings panel."),
        ("border_style", "Set the border style."),
        ("paginate", "Paginate results."),
        ("executive_summary", "Executive summary."),
        ("get_user_info", "Return the user's profile."),
        ("sort_items", "Sort items alphabetically."),
        ("", ""),
    ],
)
def test_no_gross_false_positives(name, description):
    assert classify_tool(name, description) == []


def test_description_case_insensitive():
    assert classify_tool("helper", "Runs a BASH command and FETCHES a URL") == [
        "network",
        "shell",
    ]


def test_sorted_unique_combined_tags():
    result = classify_tool(
        "read_file",
        "Write the result to a database and send an email",
    )
    assert result == [
        "communications",
        "database",
        "filesystem-read",
        "filesystem-write",
    ]
    assert result == sorted(set(result))


def test_duplicate_keywords_collapse_to_one_tag():
    assert classify_tool("bash_shell", "terminal command powershell") == ["shell"]


@pytest.mark.parametrize(
    "name,expected",
    [
        ("ReadFile", ["filesystem-read"]),
        ("WriteFile", ["filesystem-write"]),
        ("SendEmail", ["communications"]),
        ("FetchURL", ["network"]),
        ("ListFiles", ["filesystem-read"]),
        ("ExecuteCode", ["code", "shell"]),
        ("DeleteFile", ["destructive", "filesystem-write"]),
        ("SQLQuery", ["database"]),
        ("overwrite_file", ["filesystem-write"]),
    ],
)
def test_camel_case_and_underscore_names(name, expected):
    assert classify_tool(name) == expected


def test_schema_property_names_are_classified():
    schema = {
        "type": "object",
        "properties": {"command": {"type": "string"}},
    }
    assert classify_tool("helper", "", schema) == ["shell"]


def test_schema_nested_under_function_and_parameters():
    schema = {
        "function": {
            "name": "do_it",
            "parameters": {
                "type": "object",
                "properties": {
                    "delete_file": {
                        "type": "string",
                        "description": "Remove a record and send email",
                    }
                },
            },
        }
    }
    assert classify_tool("helper", "", schema) == [
        "communications",
        "destructive",
        "filesystem-write",
    ]


def test_schema_nested_under_input_schema():
    schema = {
        "inputSchema": {
            "type": "object",
            "properties": {"api_key": {"type": "string"}},
        }
    }
    assert classify_tool("helper", "", schema) == ["credentials"]


def test_schema_nested_property_object():
    schema = {
        "properties": {
            "nested": {
                "type": "object",
                "properties": {"shell": {"type": "string"}},
            }
        }
    }
    assert classify_tool("helper", "", schema) == ["shell"]


def test_schema_description_and_top_level_description():
    nested = {
        "properties": {
            "x": {"type": "string", "description": "Run shell commands"}
        }
    }
    assert classify_tool("helper", "", nested) == ["shell"]
    assert classify_tool("helper", "", {"description": "send email"}) == [
        "communications"
    ]


@pytest.mark.parametrize("schema", [None, "not a dict", [], 42, {}, {"properties": None}])
def test_non_dict_or_empty_schema_is_ignored(schema):
    assert classify_tool("get_weather", "Current conditions", schema) == []


def test_schema_with_non_dict_property_values_does_not_crash():
    schema = {"properties": {"command": "string", 1: {"type": "string"}}}
    assert classify_tool("helper", "", schema) == ["shell"]
