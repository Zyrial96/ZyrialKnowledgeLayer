from zyrial_knowledge.redact import redact_secrets


def test_redacts_password_and_token() -> None:
    source = "password=super-secret-value Authorization: Bearer abcdefghijklmnopqrstuvwxyz"
    result, count = redact_secrets(source)
    assert "super-secret-value" not in result
    assert "abcdefghijklmnopqrstuvwxyz" not in result
    assert count == 2


def test_redaction_is_idempotent() -> None:
    source = "password=[REDACTED_SECRET] api_key: [REDACTED_API_TOKEN]"
    result, count = redact_secrets(source)
    assert result == source
    assert count == 0

    fragment = "password [REDACT"
    result, count = redact_secrets(fragment)
    assert result == fragment
    assert count == 0


def test_redaction_reaches_fixed_point_for_cascading_multiline_keys() -> None:
    source = "pwd\n:abcdefghijklmnop"
    result, count = redact_secrets(source)

    assert "abcdefghijklmnop" not in result
    assert count == 2
    second_result, second_count = redact_secrets(result)
    assert second_result == result
    assert second_count == 0


def test_api_token_pattern_requires_a_real_provider_shape() -> None:
    source = "pkabcdefghijklmnopqrstuvwxyz12 skabcdefghijklmnopq"
    result, count = redact_secrets(source)
    assert result == source
    assert count == 0

    result, count = redact_secrets("token sk-proj-abcdefghijklmnopqrstuvwxyz")
    assert "sk-proj" not in result
    assert count == 1


def test_keeps_personal_context() -> None:
    source = "sampleuser arbeitet am Demo-OS und nutzt Obsidian."
    result, count = redact_secrets(source)
    assert result == source
    assert count == 0


def test_redacts_private_key_jwt_and_url_password() -> None:
    source = (
        "-----BEGIN PRIVATE KEY-----\nsecret-material\n-----END PRIVATE KEY-----\n"
        "eyJabcdefghijk.abcdefghijkl.abcdefghijkl\n"
        "https://user:very-secret-password@example.test/path"
    )
    result, count = redact_secrets(source)
    assert "secret-material" not in result
    assert "eyJabcdefghijk" not in result
    assert "very-secret-password" not in result
    assert count == 3
