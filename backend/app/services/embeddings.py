import threading
from typing import Any

_MODEL_NAME = "all-MiniLM-L6-v2"
_lock = threading.Lock()
_model: Any = None


def _get_model() -> Any:
    """Lazy-load and cache the sentence-transformers model as a singleton."""
    global _model
    if _model is None:
        with _lock:
            if _model is None:
                from sentence_transformers import SentenceTransformer

                _model = SentenceTransformer(_MODEL_NAME)
    return _model


def embed_text(text: str) -> list[float]:
    """Generate a 384-dim normalized embedding vector for a single string."""
    model = _get_model()
    vector = model.encode(text, normalize_embeddings=True)
    return vector.tolist()


def embed_batch(texts: list[str], batch_size: int = 32) -> list[list[float]]:
    """Generate 384-dim normalized embedding vectors for a batch of strings."""
    if not texts:
        return []
    model = _get_model()
    vectors = model.encode(texts, batch_size=batch_size, normalize_embeddings=True)
    return [vec.tolist() for vec in vectors]
