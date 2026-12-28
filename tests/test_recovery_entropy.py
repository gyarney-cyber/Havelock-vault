"""Current recovery-phrase shape. Later steps must replace the 6-word list."""

from recovery_key import RECOVERY_WORDS, generate_recovery_key


def test_desktop_recovery_phrase_is_six_words_from_the_fixed_list() -> None:
    phrase = generate_recovery_key()
    parts = phrase.split("-")
    assert len(parts) == 6
    assert all(part in RECOVERY_WORDS for part in parts)
    assert len(RECOVERY_WORDS) == 32
