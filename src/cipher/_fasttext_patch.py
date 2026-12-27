"""NumPy 2.x compatibility patch for ``fasttext`` predict."""

from __future__ import annotations

_PATCHED = False


def patch_fasttext_predict() -> None:
    """Monkey-patch fasttext predict to work with numpy>=2.0 (idempotent).

    fasttext uses ``np.array(probs, copy=False)`` which raises ValueError
    in numpy 2.x. Replace with ``np.asarray(probs)``.
    """
    global _PATCHED
    if _PATCHED:
        return

    import numpy as np
    import fasttext.FastText as _ft_module

    _orig_predict = _ft_module._FastText.predict

    def _patched_predict(self, text, k=1, threshold=0.0, on_unicode_error="strict"):
        if isinstance(text, list):
            return _orig_predict(self, text, k, threshold, on_unicode_error)

        if text.find("\n") != -1:
            raise ValueError("predict processes one line at a time (remove '\\n')")
        predictions = self.f.predict(text + "\n", k, threshold, on_unicode_error)
        if predictions:
            probs, labels = zip(*predictions)
        else:
            probs, labels = ([], ())
        return labels, np.asarray(probs)

    _ft_module._FastText.predict = _patched_predict
    _PATCHED = True
