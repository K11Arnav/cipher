import pandas as pd

from cipher.fasttext_model import write_fasttext_file


def test_fasttext_writer_uses_label_first_format_and_cleaned_text(tmp_path) -> None:
    rows = pd.DataFrame(
        {"clean_text": ["kya haal hai", "urgent verify now"], "label": ["legit", "scam"]}
    )
    path = tmp_path / "train.txt"

    write_fasttext_file(rows, path)

    assert path.read_text(encoding="utf-8").splitlines() == [
        "__label__legit kya haal hai", "__label__scam urgent verify now"
    ]
