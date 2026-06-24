"""
Local embedder using sentence-transformers.
No API calls — runs fully offline.
Model downloads once (~90MB) and is cached in ~/.cache/huggingface.
"""

from functools import lru_cache
from sentence_transformers import SentenceTransformer

MODEL_NAME = "all-MiniLM-L6-v2"  # 384-dim, fast, good quality


@lru_cache(maxsize=1)
def _get_model() -> SentenceTransformer:
    return SentenceTransformer(MODEL_NAME)


def embed_text(text: str) -> list[float]:
    """Embed a string to a 384-dim float list."""
    if not text or not text.strip():
        return [0.0] * 384
    model = _get_model()
    return model.encode(text, normalize_embeddings=True).tolist()


def embed_batch(texts: list[str]) -> list[list[float]]:
    """Batch embed for efficiency."""
    model = _get_model()
    return model.encode(texts, normalize_embeddings=True).tolist()
